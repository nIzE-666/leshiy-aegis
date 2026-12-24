//! REALITY server CLI: init (keygen + config + URI) and run.
pub use crate::metrics::ServerReadiness;
use crate::metrics::{ServerMetrics, serve_metrics, validate_metrics_listen_addr};
use crate::reality_config::{RealityServerConfig, ServerRole};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use leshiy_dns::auth::{DnsDeviceCredential, InMemoryDnsCredentials, derive_device_psk};
use leshiy_reality::config::{
    AegisProfile, DnsEndpoint, QuicEndpoint, format_aegis_uri, format_aegis_uri_with_quic,
};
use leshiy_reality::control::{AegisIssuerExtras, UriIssuer, serve_control_aegis};
use leshiy_reality::egress::{BlackholeEgress, DirectEgress, Egress};
use leshiy_reality::handshake::ServerCert;
use leshiy_reality::server::{RealityServerOptions, run_reality_server_with_options};
use leshiy_reality::session_registry::{RegistryLimits, SessionRegistry};
use leshiy_reality::sqlite_store::SqliteUserStore;
use leshiy_reality::user::{InMemoryUserStore, User, UserAdmin, UserLimits, UserStatus, UserStore};
use rand::RngCore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Validate role-specific startup invariants BEFORE binding any sockets (Wave 4B / Problem #8).
///
/// Rejects hand-edited configs where `role == ServerRole::Exit` lacks `quic_listen`.
pub fn validate_server_startup_config(
    cfg: &RealityServerConfig,
    effective_role: ServerRole,
) -> Result<()> {
    if effective_role == ServerRole::Exit
        && cfg
            .quic_listen
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        anyhow::bail!("ServerRole::Exit requires quic_listen to be configured");
    }
    Ok(())
}

/// Stateful tracker for the AEGIS server readiness state machine (Stage 7.2 + Wave 4B).
///
/// Tracks `Starting -> Ready | Degraded | Unavailable`, plus `Recovering` and `Stopping`,
/// synchronizing every transition into [`ServerMetrics`] when attached.
#[derive(Debug)]
pub struct ReadinessTracker {
    state: ServerReadiness,
    sticky_degradations: Vec<String>,
    component_degradations: BTreeMap<String, String>,
    degradation_reasons: Vec<String>,
    metrics: Option<Arc<ServerMetrics>>,
}

impl ReadinessTracker {
    pub fn new(metrics: Option<Arc<ServerMetrics>>) -> Self {
        if let Some(ref m) = metrics {
            m.set_readiness(ServerReadiness::Starting);
        }
        Self {
            state: ServerReadiness::Starting,
            sticky_degradations: Vec::new(),
            component_degradations: BTreeMap::new(),
            degradation_reasons: Vec::new(),
            metrics,
        }
    }

    pub fn state(&self) -> ServerReadiness {
        self.state
    }

    pub fn degradation_reasons(&self) -> &[String] {
        &self.degradation_reasons
    }

    fn rebuild_degradation_reasons(&mut self) {
        self.degradation_reasons.clear();
        self.degradation_reasons
            .extend(self.sticky_degradations.iter().cloned());
        self.degradation_reasons
            .extend(self.component_degradations.values().cloned());
    }

    /// Evaluate listener startup confirmations and transition out of `Starting`.
    ///
    /// - If the primary REALITY listener or a required QUIC listener (Exit role) failed -> `Unavailable`.
    /// - Else if any optional secondary listener (QUIC, DNS, metrics) failed OR Entry egress
    ///   is blocked (`BlackholeEgress` without connector) -> `Degraded`.
    /// - Else -> `Ready`.
    pub fn evaluate_startup(
        &mut self,
        primary_reality_ok: bool,
        required_quic_ok: bool,
        mut optional_failures: Vec<String>,
        egress_blocked: bool,
    ) -> ServerReadiness {
        self.sticky_degradations.clear();
        self.component_degradations.clear();
        if egress_blocked {
            optional_failures.push(
                "strict-entry active without upstream connector (BlackholeEgress installed)"
                    .to_string(),
            );
        }
        let next = if !primary_reality_ok || !required_quic_ok {
            if !primary_reality_ok {
                self.sticky_degradations
                    .push("primary REALITY listener failed to bind".to_string());
            }
            if !required_quic_ok {
                self.sticky_degradations
                    .push("required QUIC listener failed to bind".to_string());
            }
            self.sticky_degradations.extend(optional_failures);
            ServerReadiness::Unavailable
        } else if !optional_failures.is_empty() {
            self.sticky_degradations = optional_failures;
            ServerReadiness::Degraded
        } else {
            ServerReadiness::Ready
        };
        self.rebuild_degradation_reasons();
        self.transition(next);
        next
    }

    /// Record a mid-run degradation for a named optional component and transition to `Degraded`.
    pub fn mark_component_degraded(
        &mut self,
        component: impl Into<String>,
        reason: impl Into<String>,
    ) -> ServerReadiness {
        self.component_degradations
            .insert(component.into(), reason.into());
        self.rebuild_degradation_reasons();
        self.transition(ServerReadiness::Degraded);
        self.state
    }

    /// Transition to `Recovering` while attempting to restart a degraded optional component.
    pub fn mark_recovering(&mut self) -> ServerReadiness {
        self.transition(ServerReadiness::Recovering);
        self.state
    }

    /// Clear a recovered optional component's degradation reason. Transitions to `Ready` if no
    /// other degradation reasons remain, otherwise returns to `Degraded`.
    pub fn clear_component_degraded(&mut self, component: &str) -> ServerReadiness {
        self.component_degradations.remove(component);
        self.rebuild_degradation_reasons();
        let next = if self.degradation_reasons.is_empty() {
            ServerReadiness::Ready
        } else {
            ServerReadiness::Degraded
        };
        self.transition(next);
        self.state
    }

    /// Mark the server `Unavailable` due to a required component failure.
    pub fn mark_unavailable(&mut self, reason: impl Into<String>) -> ServerReadiness {
        self.sticky_degradations.push(reason.into());
        self.rebuild_degradation_reasons();
        self.transition(ServerReadiness::Unavailable);
        self.state
    }

    pub fn transition(&mut self, next: ServerReadiness) {
        self.state = next;
        if let Some(ref m) = self.metrics {
            m.set_readiness(next);
        }
    }
}

/// Criticality of a supervised server component (Wave 4B / Problem #8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentCriticality {
    /// Unexpected exit immediately marks the server `Unavailable` and shuts down siblings.
    Required,
    /// Unexpected exit immediately marks the server `Degraded` and triggers bounded backoff
    /// restarts (`Degraded -> Recovering -> Ready` on success, else stays `Degraded`).
    Optional,
}

/// Bounded exponential backoff policy for restarting optional secondary components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisionPolicy {
    pub max_restarts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for SupervisionPolicy {
    fn default() -> Self {
        Self {
            max_restarts: 5,
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(10),
        }
    }
}

impl SupervisionPolicy {
    pub fn backoff_for_attempt(&self, attempt_zero_based: u32) -> Duration {
        let shift = attempt_zero_based.min(16);
        let mult = 1u32 << shift;
        self.initial_backoff
            .saturating_mul(mult)
            .min(self.max_backoff)
    }
}

/// Outcome of attempting to re-bind and respawn an optional component.
pub type ComponentRestartResult = std::result::Result<JoinHandle<Result<()>>, String>;

/// Async factory invoked by [`ComponentSupervisor`] to re-bind and respawn an optional component.
pub type ComponentRestarter =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ComponentRestartResult> + Send>> + Send + Sync>;

type PendingComponent<T> = (
    JoinHandle<Result<()>>,
    oneshot::Receiver<std::result::Result<T, String>>,
    ComponentRestarter,
);

type DnsBoundAddrs = (Option<std::net::SocketAddr>, Option<std::net::SocketAddr>);

struct SupervisedComponent {
    name: String,
    criticality: ComponentCriticality,
    initial_handle: Option<JoinHandle<Result<()>>>,
    restarter: Option<ComponentRestarter>,
    restart_attempts: u32,
}

/// RAII guard aborting a spawned inner component handle when its supervisor wrapper is dropped.
struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Continuous `tokio::select!` supervisor monitoring all required and optional server components.
pub struct ComponentSupervisor {
    policy: SupervisionPolicy,
    components: Vec<SupervisedComponent>,
    state_observer: Option<mpsc::UnboundedSender<ServerReadiness>>,
}

impl ComponentSupervisor {
    pub fn new(policy: SupervisionPolicy) -> Self {
        Self {
            policy,
            components: Vec::new(),
            state_observer: None,
        }
    }

    #[cfg(test)]
    pub fn with_state_observer(mut self, tx: mpsc::UnboundedSender<ServerReadiness>) -> Self {
        self.state_observer = Some(tx);
        self
    }

    pub fn add_required(&mut self, name: impl Into<String>, handle: JoinHandle<Result<()>>) {
        self.components.push(SupervisedComponent {
            name: name.into(),
            criticality: ComponentCriticality::Required,
            initial_handle: Some(handle),
            restarter: None,
            restart_attempts: 0,
        });
    }

    pub fn add_optional(
        &mut self,
        name: impl Into<String>,
        handle: JoinHandle<Result<()>>,
        restarter: Option<ComponentRestarter>,
    ) {
        self.components.push(SupervisedComponent {
            name: name.into(),
            criticality: ComponentCriticality::Optional,
            initial_handle: Some(handle),
            restarter,
            restart_attempts: 0,
        });
    }

    fn notify_state(
        observer: &Option<mpsc::UnboundedSender<ServerReadiness>>,
        state: ServerReadiness,
    ) {
        if let Some(tx) = observer {
            let _ = tx.send(state);
        }
    }

    fn spawn_watched(
        running: &mut JoinSet<(usize, Result<()>)>,
        id: usize,
        handle: JoinHandle<Result<()>>,
    ) {
        running.spawn(async move {
            let _abort_guard = AbortOnDrop(handle.abort_handle());
            match handle.await {
                Ok(res) => (id, res),
                Err(err) => (id, Err(anyhow::anyhow!("task panicked: {err}"))),
            }
        });
    }

    /// Supervise all registered components until either a required component exits unexpectedly
    /// (transitions to `Unavailable`, aborts siblings, returns `Err`) or `shutdown` fires
    /// (transitions to `Stopping`, aborts siblings, returns `Ok(())`).
    pub async fn run(
        mut self,
        readiness: &mut ReadinessTracker,
        mut shutdown: oneshot::Receiver<()>,
    ) -> Result<()> {
        let mut running: JoinSet<(usize, Result<()>)> = JoinSet::new();
        let mut backoff_timers: JoinSet<usize> = JoinSet::new();
        let mut restart_in_flight: JoinSet<(usize, ComponentRestartResult)> = JoinSet::new();

        for (id, comp) in self.components.iter_mut().enumerate() {
            if let Some(handle) = comp.initial_handle.take() {
                Self::spawn_watched(&mut running, id, handle);
            }
        }

        let mut shutdown_armed = true;

        loop {
            if running.is_empty() && backoff_timers.is_empty() && restart_in_flight.is_empty() {
                return Ok(());
            }

            tokio::select! {
                shutdown_res = &mut shutdown, if shutdown_armed => {
                    match shutdown_res {
                        Ok(()) => {
                            readiness.transition(ServerReadiness::Stopping);
                            Self::notify_state(&self.state_observer, readiness.state());
                            tracing::info!(readiness = %readiness.state(), "leshiy server stopping");
                            running.abort_all();
                            backoff_timers.abort_all();
                            restart_in_flight.abort_all();
                            return Ok(());
                        }
                        Err(_) => {
                            // Sender dropped without requesting shutdown; keep supervising.
                            shutdown_armed = false;
                        }
                    }
                }
                Some(joined) = running.join_next(), if !running.is_empty() => {
                    let (id, exit_res) = match joined {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!(error = %e, "supervisor wrapper task join error");
                            continue;
                        }
                    };
                    let reason = match exit_res {
                        Ok(()) => "exited unexpectedly".to_string(),
                        Err(e) => format!("{e:#}"),
                    };
                    let comp = &mut self.components[id];
                    match comp.criticality {
                        ComponentCriticality::Required => {
                            let msg = format!("required component '{}' exited: {reason}", comp.name);
                            tracing::error!(
                                component = %comp.name,
                                reason = %reason,
                                "required server component exited unexpectedly; marking Unavailable"
                            );
                            let st = readiness.mark_unavailable(msg.clone());
                            Self::notify_state(&self.state_observer, st);
                            running.abort_all();
                            backoff_timers.abort_all();
                            restart_in_flight.abort_all();
                            return Err(anyhow::anyhow!("{msg}"));
                        }
                        ComponentCriticality::Optional => {
                            let msg = format!("optional component '{}' exited: {reason}", comp.name);
                            tracing::warn!(
                                component = %comp.name,
                                reason = %reason,
                                attempts = comp.restart_attempts,
                                max_restarts = self.policy.max_restarts,
                                "optional server component exited unexpectedly; marking Degraded"
                            );
                            let st = readiness.mark_component_degraded(comp.name.clone(), msg);
                            Self::notify_state(&self.state_observer, st);

                            if comp.restarter.is_some()
                                && comp.restart_attempts < self.policy.max_restarts
                            {
                                let delay = self.policy.backoff_for_attempt(comp.restart_attempts);
                                comp.restart_attempts += 1;
                                backoff_timers.spawn(async move {
                                    tokio::time::sleep(delay).await;
                                    id
                                });
                            } else {
                                tracing::error!(
                                    component = %comp.name,
                                    attempts = comp.restart_attempts,
                                    max_restarts = self.policy.max_restarts,
                                    "optional component restart budget exhausted; staying Degraded"
                                );
                            }
                        }
                    }
                }
                Some(timer_res) = backoff_timers.join_next(), if !backoff_timers.is_empty() => {
                    let Ok(id) = timer_res else {
                        continue;
                    };
                    let comp = &self.components[id];
                    if let Some(ref restarter) = comp.restarter {
                        tracing::info!(
                            component = %comp.name,
                            attempt = comp.restart_attempts,
                            max_restarts = self.policy.max_restarts,
                            "attempting bounded recovery of optional server component"
                        );
                        let st = readiness.mark_recovering();
                        Self::notify_state(&self.state_observer, st);
                        let fut = (restarter)();
                        restart_in_flight.spawn(async move { (id, fut.await) });
                    }
                }
                Some(restart_res) = restart_in_flight.join_next(), if !restart_in_flight.is_empty() => {
                    let Ok((id, outcome)) = restart_res else {
                        continue;
                    };
                    let comp = &mut self.components[id];
                    match outcome {
                        Ok(new_handle) => {
                            tracing::info!(
                                component = %comp.name,
                                attempt = comp.restart_attempts,
                                "optional server component recovered"
                            );
                            Self::spawn_watched(&mut running, id, new_handle);
                            let st = readiness.clear_component_degraded(&comp.name);
                            Self::notify_state(&self.state_observer, st);
                        }
                        Err(err_msg) => {
                            let msg = format!(
                                "optional component '{}' restart failed: {err_msg}",
                                comp.name
                            );
                            tracing::warn!(
                                component = %comp.name,
                                attempt = comp.restart_attempts,
                                max_restarts = self.policy.max_restarts,
                                error = %err_msg,
                                "optional server component recovery failed"
                            );
                            let st = readiness.mark_component_degraded(comp.name.clone(), msg);
                            Self::notify_state(&self.state_observer, st);

                            if comp.restart_attempts < self.policy.max_restarts {
                                let delay = self.policy.backoff_for_attempt(comp.restart_attempts);
                                comp.restart_attempts += 1;
                                backoff_timers.spawn(async move {
                                    tokio::time::sleep(delay).await;
                                    id
                                });
                            } else {
                                tracing::error!(
                                    component = %comp.name,
                                    attempts = comp.restart_attempts,
                                    max_restarts = self.policy.max_restarts,
                                    "optional component restart budget exhausted; staying Degraded"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// [`UserStore`] decorator for the QUIC listener that mirrors connection auth outcomes and
/// relayed byte counts into privacy-safe aggregate [`ServerMetrics`].
struct MetricsQuicUserStore {
    inner: Arc<dyn UserStore>,
    metrics: Arc<ServerMetrics>,
}

impl UserStore for MetricsQuicUserStore {
    fn authorize(&self, short_id: &[u8; 8], now: u64) -> Option<UserLimits> {
        self.metrics.record_connection_attempt();
        let res = self.inner.authorize(short_id, now);
        if res.is_some() {
            self.metrics.record_connection_success();
        } else {
            self.metrics.record_connection_failure();
        }
        res
    }

    fn add_usage(&self, short_id: &[u8; 8], up: u64, down: u64) {
        self.inner.add_usage(short_id, up, down);
        if up > 0 {
            self.metrics.add_bytes_uploaded(up);
        }
        if down > 0 {
            self.metrics.add_bytes_downloaded(down);
        }
    }

    fn still_allowed(&self, short_id: &[u8; 8], now: u64) -> bool {
        self.inner.still_allowed(short_id, now)
    }
}

/// Map a [`leshiy_core::ResourceProfile`] to concrete [`SessionRegistry`] [`RegistryLimits`]
/// (Stage 4.3: default `SmallVps` caps at 128 sessions / 128 MiB for 2 GB VPS safety).
#[allow(dead_code)]
pub fn registry_limits_for_profile(profile: leshiy_core::ResourceProfile) -> RegistryLimits {
    let lim = profile.limits();
    RegistryLimits {
        max_sessions: lim.max_logical_sessions,
        max_total_buffer_bytes: lim.max_total_buffer_bytes,
        max_sessions_per_user: lim.max_sessions_per_user,
        max_orphaned_sessions: lim.max_orphaned_sessions,
        orphan_ttl: lim.orphan_ttl,
    }
}

/// Map a [`leshiy_core::ResourceProfile`] to bounded QUIC server connection admission caps (H4).
///
/// Ties total concurrent QUIC connections directly to `profile.limits().max_logical_sessions`
/// (`SmallVps` = 128, `StandardVps` = 512, `PerformanceVps` = 1024) instead of an uncapped 4096
/// constant on a 1.9 GiB VPS, bounding per-IP buckets and concurrent pending handshakes as well.
pub fn quic_connection_limits_for_profile(
    profile: leshiy_core::ResourceProfile,
) -> leshiy_quic::server::QuicConnectionLimits {
    let lim = profile.limits();
    let max_conns = lim.max_logical_sessions;
    let max_conns_per_ip = lim
        .max_sessions_per_user
        .saturating_mul(2)
        .clamp(8, 64)
        .min(max_conns);
    let max_pending_handshakes = lim.max_orphaned_sessions.clamp(16, 256).min(max_conns);
    leshiy_quic::server::QuicConnectionLimits {
        max_conns,
        max_conns_per_ip,
        max_pending_handshakes,
    }
}

/// Shared process-wide L1 (QUIC) + L2 (REALITY) session and concurrent egress admission budgets
/// derived from a [`leshiy_core::ResourceProfile`] (High #5).
#[derive(Clone)]
pub struct SharedAdmissionBudgets {
    /// Global L1+L2 concurrent session/connection budget (`profile.limits().max_logical_sessions`).
    pub session_semaphore: Arc<tokio::sync::Semaphore>,
    /// Global concurrent outbound egress tunnel budget across L1+L2.
    pub egress_semaphore: Arc<tokio::sync::Semaphore>,
    pub max_sessions: usize,
    pub max_concurrent_egress: usize,
}

/// Concurrent outbound egress tunnel budget for a [`leshiy_core::ResourceProfile`] (High #5).
pub fn max_concurrent_egress_for_profile(profile: leshiy_core::ResourceProfile) -> usize {
    match profile {
        leshiy_core::ResourceProfile::SmallVps => 256,
        leshiy_core::ResourceProfile::StandardVps => 1024,
        leshiy_core::ResourceProfile::PerformanceVps => 2048,
    }
}

/// Construct the single process-wide shared session & egress admission semaphores for `profile` (High #5).
pub fn shared_admission_budgets_for_profile(
    profile: leshiy_core::ResourceProfile,
) -> SharedAdmissionBudgets {
    let max_sessions = profile.limits().max_logical_sessions;
    let max_concurrent_egress = max_concurrent_egress_for_profile(profile);
    SharedAdmissionBudgets {
        session_semaphore: Arc::new(tokio::sync::Semaphore::new(max_sessions)),
        egress_semaphore: Arc::new(tokio::sync::Semaphore::new(max_concurrent_egress)),
        max_sessions,
        max_concurrent_egress,
    }
}

/// Build [`RealityServerOptions`] bound to `sessions`, `metrics`, and the shared L1+L2
/// `budgets` semaphores so QUIC (L1) and REALITY (L2) draw from ONE process-wide session and
/// egress admission cap (High #5).
fn build_reality_server_options(
    sessions: Arc<SessionRegistry>,
    metrics: Arc<ServerMetrics>,
    budgets: &SharedAdmissionBudgets,
) -> RealityServerOptions {
    RealityServerOptions::new()
        .with_sessions(sessions)
        .with_metrics(metrics)
        .with_shared_session_semaphore(Arc::clone(&budgets.session_semaphore))
        .with_shared_egress_semaphore(Arc::clone(&budgets.egress_semaphore))
}

/// Build [`leshiy_quic::server::QuicServerOptions`] bound to `profile` and shared L1+L2
/// `budgets`, with a rate-limited, privacy-safe datagram diagnostic logging hook (P0.0 / H4 / H5).
fn build_quic_server_options(
    profile: leshiy_core::ResourceProfile,
    budgets: &SharedAdmissionBudgets,
) -> leshiy_quic::server::QuicServerOptions {
    let limits = quic_connection_limits_for_profile(profile);
    let hook: leshiy_quic::stats::DatagramDiagHook = Arc::new(|ev| {
        // Rate-limit to first 4 events, powers of two, and every 1000th event so floods never
        // spam logs. Privacy & cardinality invariant (Low-2): log ONLY kind, direction, monotonic
        // opaque session conn_id, stream_id, elapsed_ms, count — never payload bytes, target
        // addresses, credentials, or high-cardinality Prometheus metric labels.
        if ev.count <= 4 || ev.count.is_power_of_two() || ev.count.is_multiple_of(1000) {
            tracing::debug!(
                kind = ?ev.kind,
                direction = ?ev.direction,
                conn_id = ev.conn_id,
                stream_id = ev.stream_id,
                elapsed_ms = ev.elapsed_ms,
                count = ev.count,
                "QUIC datagram diagnostic event"
            );
        }
    });
    leshiy_quic::server::QuicServerOptions::new()
        .with_connection_limits(limits)
        .with_shared_session_semaphore(budgets.session_semaphore.clone())
        .with_shared_egress_semaphore(budgets.egress_semaphore.clone())
        .with_datagram_hook(hook)
}

/// Log effective pre/post-wrap UDP `SO_RCVBUF`/`SO_SNDBUF` readback and any `setsockopt` errors
/// captured when binding the QUIC server endpoint (M6).
fn log_quic_socket_buffer_audit(
    listen: std::net::SocketAddr,
    profile: leshiy_core::ResourceProfile,
    limits: leshiy_quic::server::QuicConnectionLimits,
    audit: &leshiy_quic::stats::UdpSocketBuffers,
) {
    tracing::info!(
        quic_listen = %listen,
        resource_profile = %profile,
        quic_max_conns = limits.max_conns,
        quic_max_conns_per_ip = limits.max_conns_per_ip,
        quic_max_pending_handshakes = limits.max_pending_handshakes,
        is_ipv6 = audit.is_ipv6,
        requested_recv = ?audit.requested_recv,
        effective_recv_before_wrap = ?audit.effective_recv_before_wrap,
        effective_recv_after_wrap = ?audit.effective_recv_after_wrap,
        requested_send = ?audit.requested_send,
        effective_send_before_wrap = ?audit.effective_send_before_wrap,
        effective_send_after_wrap = ?audit.effective_send_after_wrap,
        "QUIC server endpoint socket buffer audit"
    );
    if audit.recv_set_err.is_some() || audit.send_set_err.is_some() {
        tracing::warn!(
            quic_listen = %listen,
            recv_set_err = ?audit.recv_set_err,
            send_set_err = ?audit.send_set_err,
            "QUIC server UDP socket buffer configuration reported OS error"
        );
    }
    if let (Some(req), Some(eff)) = (audit.requested_recv, audit.effective_recv_after_wrap)
        && eff < req
    {
        tracing::warn!(
            quic_listen = %listen,
            requested_recv = req,
            effective_recv_after_wrap = eff,
            "QUIC server SO_RCVBUF clamped below requested size by OS limits"
        );
    }
    if let (Some(req), Some(eff)) = (audit.requested_send, audit.effective_send_after_wrap)
        && eff < req
    {
        tracing::warn!(
            quic_listen = %listen,
            requested_send = req,
            effective_send_after_wrap = eff,
            "QUIC server SO_SNDBUF clamped below requested size by OS limits"
        );
    }
}

/// Seed an [`InMemoryDnsCredentials`] store from every user in `admin`, deriving
/// cryptographically isolated per-device PSKs via HKDF-SHA256 (`derive_device_psk`).
pub(crate) fn seed_dns_credentials(
    admin: &dyn UserAdmin,
    creds: &InMemoryDnsCredentials,
    master_psk: &[u8; 32],
) {
    for status in admin.snapshot() {
        let user = status.user;
        let psk = derive_device_psk(master_psk, &user.short_id);
        creds.add_device(DnsDeviceCredential {
            device_id: user.short_id,
            label: hex::encode(user.short_id),
            psk,
            revoked: false,
            expires_at_unix: user.expires_at,
        });
        if !user.enabled {
            creds.set_suspended(&user.short_id, true);
        }
    }
}

/// [`UserAdmin`] decorator that keeps [`SessionRegistry`] (Stage 4.3) and
/// [`InMemoryDnsCredentials`] (Stage 7.3) synchronized on live user add/disable/remove.
pub(crate) struct SyncedUserAdmin {
    inner: Arc<dyn UserAdmin>,
    sessions: Arc<SessionRegistry>,
    dns_sync: Option<(Arc<InMemoryDnsCredentials>, [u8; 32])>,
}

impl SyncedUserAdmin {
    pub(crate) fn new(
        inner: Arc<dyn UserAdmin>,
        sessions: Arc<SessionRegistry>,
        dns_sync: Option<(Arc<InMemoryDnsCredentials>, [u8; 32])>,
    ) -> Self {
        Self {
            inner,
            sessions,
            dns_sync,
        }
    }
}

impl UserAdmin for SyncedUserAdmin {
    fn upsert(&self, user: User) {
        self.inner.upsert(user.clone());
        if let Some((ref creds, ref master_psk)) = self.dns_sync {
            let psk = derive_device_psk(master_psk, &user.short_id);
            creds.add_device(DnsDeviceCredential {
                device_id: user.short_id,
                label: hex::encode(user.short_id),
                psk,
                revoked: false,
                expires_at_unix: user.expires_at,
            });
            if !user.enabled {
                creds.set_suspended(&user.short_id, true);
            }
        }
        if !user.enabled {
            self.sessions.revoke_user(user.short_id);
        }
    }

    fn remove(&self, short_id: &[u8; 8]) -> bool {
        let removed = self.inner.remove(short_id);
        if let Some((ref creds, _)) = self.dns_sync {
            creds.revoke_device(short_id);
        }
        self.sessions.revoke_user(*short_id);
        removed
    }

    fn set_enabled(&self, short_id: &[u8; 8], on: bool) -> bool {
        let found = self.inner.set_enabled(short_id, on);
        if let Some((ref creds, _)) = self.dns_sync {
            creds.set_suspended(short_id, !on);
        }
        if !on {
            self.sessions.revoke_user(*short_id);
        }
        found
    }

    fn reset_usage(&self, short_id: &[u8; 8]) -> bool {
        self.inner.reset_usage(short_id)
    }

    fn snapshot(&self) -> Vec<UserStatus> {
        self.inner.snapshot()
    }
}

/// Build [`AegisIssuerExtras`] from server config + active DNS config so `user add`,
/// `user uri`, and startup URI issuance NEVER drop AEGIS extensions (`&snis=`, `&fp=`,
/// `&desync=`, `&qhop=`, `&dns=`).
pub fn build_aegis_issuer_extras(
    cfg: &RealityServerConfig,
    dns_cfg: Option<&leshiy_dns::DnsServerConfig>,
) -> AegisIssuerExtras {
    let sni_pool = if cfg.server_names.len() > 1 {
        cfg.server_names.clone()
    } else {
        Vec::new()
    };
    let dns = dns_cfg.and_then(|dc| {
        let psk: [u8; 32] = dc.psk.as_slice().try_into().ok()?;
        Some(DnsEndpoint {
            domain: dc.base_domain.clone(),
            resolvers: cfg.dns_resolvers.clone(),
            psk,
        })
    });
    AegisIssuerExtras {
        sni_pool,
        fingerprint: cfg.fingerprint.clone(),
        desync: cfg.desync.clone(),
        quic_port: None,
        quic_hop_ports: cfg.quic_hop_ports,
        dns,
        label: cfg.profile_label.clone(),
        experimental_features: cfg.experimental_features.clone(),
    }
}

/// What `init` produced — consumed by `quickstart` and the installer.
pub struct InitOutput {
    pub config_path: String,
    pub uri: String,
    pub listen: String,
    pub quic_listen: Option<String>,
    /// `tg://proxy` link when the Telegram MTProxy was enabled.
    pub mtproxy_link: Option<String>,
}

/// Options for `server-init`. Bundles all the CLI args into one struct to avoid
/// clippy::too-many-arguments on the `init` function.
pub struct InitOptions<'a> {
    pub host: &'a str,
    pub dest: &'a str,
    pub listen: Option<&'a str>,
    pub out: &'a str,
    pub quic_listen: Option<&'a str>,
    pub quic_domain: Option<&'a str>,
    pub quic_cert: Option<&'a str>,
    pub quic_key: Option<&'a str>,
    /// Optional exit-node `leshiy://` URI (must have a `quic=` endpoint).
    pub connector: Option<&'a str>,
    /// Also serve Telegram MTProxy clients on the REALITY listener (ADR-0035).
    pub mtproxy: bool,
    /// Server operational role (`single`, `entry`, `exit`, `standby`).
    pub role: ServerRole,
    /// Enforce `Ingress != Egress` (install `BlackholeEgress` if `connector` is absent).
    /// Always forced to `true` when `role == ServerRole::Entry`.
    pub strict_entry: bool,
    /// VPS resource profile persisted in config (`SmallVps` default for 2 GB VPS safety).
    pub resource_profile: leshiy_core::ResourceProfile,
}

/// Ensure a borrowed-site `dest` carries an explicit port, defaulting to 443.
/// The REALITY server dials `dest` verbatim (`TcpStream::connect`) for every
/// connection to borrow its TLS handshake, so a port-less `www.example.com`
/// would fail to connect and break every handshake. Hostnames never contain a
/// `:`, so "has a numeric suffix after the last `:`" reliably detects a port.
pub fn ensure_dest_port(dest: &str) -> String {
    // Bracket-aware so a bare IPv6 `dest` becomes `[v6]:443`, not `v6:443`.
    leshiy_reality::addr::ensure_port(dest, 443)
}

/// Bind the REALITY/TCP listener. For a v6 wildcard/literal (`[::]`), enable
/// dual-stack (`IPV6_V6ONLY=false`) so the one socket also accepts IPv4 clients
/// as v4-mapped; a v4 literal binds v4-only. A non-literal listen string
/// (hostname) falls back to tokio's resolver bind.
async fn bind_reality_listener(listen: &str) -> Result<tokio::net::TcpListener> {
    let addr: std::net::SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(_) => {
            return tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("bind {listen}"));
        }
    };
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .with_context(|| format!("socket {addr}"))?;
    if addr.is_ipv6() {
        // Serve IPv4 (v4-mapped) on the same [::] socket.
        sock.set_only_v6(false).context("set IPV6_V6ONLY(false)")?;
    }
    sock.set_reuse_address(true).ok();
    sock.set_nonblocking(true).context("set_nonblocking")?;
    sock.bind(&addr.into())
        .with_context(|| format!("bind {addr}"))?;
    sock.listen(1024).context("listen")?;
    tokio::net::TcpListener::from_std(sock.into()).context("listener from_std")
}

pub fn init(opts: InitOptions<'_>) -> Result<InitOutput> {
    let InitOptions {
        host,
        dest,
        listen,
        out,
        quic_listen,
        quic_domain,
        quic_cert,
        quic_key,
        connector,
        mtproxy,
        role,
        strict_entry,
        resource_profile,
    } = opts;
    // Stage 7.1: Entry role ALWAYS enforces strict_entry = true automatically.
    let strict_entry = strict_entry || role == ServerRole::Entry;
    // Borrowed sites are host:port; default the port so the REALITY server can
    // dial dest even when the operator passed a bare hostname (`--dest host`).
    let dest_owned = ensure_dest_port(dest);
    let dest = dest_owned.as_str();
    // server static x25519 keypair (raw bytes zeroized on drop)
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *sk_bytes);
    let sk = StaticSecret::from(*sk_bytes);
    let pk = PublicKey::from(&sk).to_bytes();
    // random short_id
    let mut short_id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut short_id);
    // sni/server_names = the dest hostname
    let sni = dest
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(dest)
        .to_string();
    let port = host
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(443);
    let listen = listen
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("0.0.0.0:{port}"));

    // Provision the sqlite user DB in the same directory as the config file.
    let out_path = Path::new(out);
    let out_dir = out_path.parent().unwrap_or(Path::new("."));
    let db_path = out_dir.join("leshiy-users.db");
    let db_path_str = db_path.to_string_lossy().into_owned();

    // Open the DB, upsert the first user (unlimited), and flush to disk.
    {
        let store = SqliteUserStore::open(&db_path)
            .with_context(|| format!("create user DB at {db_path_str}"))?;
        store.upsert(User {
            short_id,
            enabled: true,
            expires_at: None,
            data_cap: None,
            rate_up: None,
            rate_down: None,
        });
        store
            .flush_now()
            .with_context(|| format!("flush user DB at {db_path_str}"))?;
    }
    // Restrict the DB file to owner-only (0600) — consistent with the config file.
    // The DB holds short_ids + usage counters, not private keys, but 0600 is defence-in-depth.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
    }

    // --- Validate --connector URI (must parse and have a quic= endpoint) ---
    if let Some(uri) = connector {
        let u = leshiy_reality::config::RealityUri::parse(uri).context("connector uri")?;
        if u.quic.is_none() {
            return Err(anyhow::anyhow!("--connector uri has no quic= endpoint"));
        }
    }

    // --- Optional QUIC provisioning ---
    let quic_endpoint: Option<QuicEndpoint> = if let Some(ql) = quic_listen {
        // Require cert+key to be provided together; one without the other is a footgun.
        if quic_cert.is_some() != quic_key.is_some() {
            return Err(anyhow::anyhow!(
                "--quic-cert and --quic-key must be provided together"
            ));
        }
        // Default the QUIC SNI to the dest's hostname (a plausible borrowed name) when the
        // operator didn't set one explicitly — far better than a bare `example.com`.
        let domain = quic_domain.unwrap_or(sni.as_str()).to_string();
        let (_cert_path_str, _key_path_str, cert_sha256_hex) =
            if let (Some(cp), Some(kp)) = (quic_cert, quic_key) {
                // Operator-provided cert/key: compute the fingerprint from the PEM.
                let cert_pem = std::fs::read(cp).with_context(|| format!("read quic cert {cp}"))?;
                let der = CertificateDer::pem_slice_iter(&cert_pem)
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("no cert in {cp}"))?
                    .with_context(|| format!("parse cert {cp}"))?;
                let fingerprint = leshiy_quic::endpoint::cert_sha256(der.as_ref());
                (cp.to_string(), kp.to_string(), hex::encode(fingerprint))
            } else {
                // Self-signed: generate with rcgen.
                let cert_key = rcgen::generate_simple_self_signed(vec![domain.clone()])
                    .context("generate self-signed QUIC cert")?;
                let cert_pem = cert_key.cert.pem();
                let key_pem = cert_key.key_pair.serialize_pem();
                let cert_path = out_dir.join("leshiy-quic.crt");
                let key_path = out_dir.join("leshiy-quic.key");
                let cert_path_str = cert_path.to_string_lossy().into_owned();
                let key_path_str = key_path.to_string_lossy().into_owned();
                // Write cert (world-readable is fine; it's a public cert).
                std::fs::write(&cert_path, &cert_pem)
                    .with_context(|| format!("write quic cert {cert_path_str}"))?;
                // Write key with 0600 permissions.
                write_secret_file(&key_path_str, &key_pem)?;
                // Compute SHA-256 fingerprint from the DER bytes.
                let fingerprint = leshiy_quic::endpoint::cert_sha256(cert_key.cert.der().as_ref());
                println!("QUIC cert written to {cert_path_str}");
                println!("QUIC key written to {key_path_str}");
                (cert_path_str, key_path_str, hex::encode(fingerprint))
            };
        let fingerprint_bytes = hex::decode(&cert_sha256_hex)
            .ok()
            .and_then(|v| v.as_slice().try_into().ok());
        Some(QuicEndpoint {
            // Advertise the QUIC endpoint on the PUBLIC host, not the bind address (`ql`, which
            // is typically 0.0.0.0 and undialable). The runtime still BINDS `ql`.
            addr: advertised_quic_addr(host, ql),
            sni: domain,
            cert_sha256: fingerprint_bytes,
        })
    } else {
        None
    };

    let mtproxy_secret = mtproxy.then(leshiy_reality::mtproxy::MtProxySecret::generate);
    let cfg = RealityServerConfig {
        listen,
        dest: dest.to_string(),
        dest_by_sni: Default::default(),
        server_names: vec![sni.clone()],
        static_private_key_b64: URL_SAFE_NO_PAD.encode(*sk_bytes),
        short_ids: vec![], // DB is the registry; short_ids unused when user_db is set.
        max_time_diff_secs: 120,
        host: host.to_string(),
        control_socket: None,
        masquerade_origin: None,
        user_db: Some(db_path_str),
        // The BIND address (e.g. 0.0.0.0:443) — what the server listens on at runtime.
        quic_listen: quic_listen.map(|s| s.to_string()),
        quic_cert_path: quic_endpoint.as_ref().and_then(|_| {
            if quic_cert.is_some() {
                quic_cert.map(|s| s.to_string())
            } else {
                // self-signed path: derive from out_dir
                Some(
                    out_path
                        .parent()
                        .unwrap_or(Path::new("."))
                        .join("leshiy-quic.crt")
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        }),
        quic_key_path: quic_endpoint.as_ref().and_then(|_| {
            if quic_key.is_some() {
                quic_key.map(|s| s.to_string())
            } else {
                Some(
                    out_path
                        .parent()
                        .unwrap_or(Path::new("."))
                        .join("leshiy-quic.key")
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        }),
        quic_domain: quic_endpoint.as_ref().map(|q| q.sni.clone()),
        quic_cert_sha256: quic_endpoint
            .as_ref()
            .and_then(|q| q.cert_sha256.as_ref().map(hex::encode)),
        connector: connector.map(|s| s.to_string()),
        allow_private_egress: false,
        mtproxy_secret: mtproxy_secret.as_ref().map(|s| s.to_hex()),
        role,
        strict_entry,
        resource_profile,
        dns_domain: None,
        dns_listen_udp: None,
        dns_listen_tcp: None,
        dns_psk: None,
        dns_resolvers: Vec::new(),
        fingerprint: None,
        desync: None,
        quic_hop_ports: None,
        profile_label: None,
        experimental_features: Vec::new(),
        metrics_listen: None,
    };
    let aegis_profile = AegisProfile::new(host, pk, short_id, sni.clone());
    let uri = if quic_endpoint.is_some() {
        format_aegis_uri_with_quic(&aegis_profile, quic_endpoint.as_ref())
    } else {
        format_aegis_uri(&aegis_profile)
    };
    write_secret_file(out, &toml::to_string_pretty(&cfg)?)?;
    crate::ui::ok(&format!("REALITY server config written to {out}"));
    crate::ui::eline(&crate::ui::heading("Share this URI with clients:"));
    println!("{uri}"); // stdout: raw URI (script-consumable)
    let mtproxy_link = mtproxy_secret
        .as_ref()
        .map(|s| leshiy_reality::mtproxy::tg_link(host, s, &sni));
    if let Some(link) = &mtproxy_link {
        crate::ui::eline(&crate::ui::heading(
            "Telegram proxy — open this link in Telegram:",
        ));
        crate::ui::eline(link);
    }
    Ok(InitOutput {
        config_path: out.to_string(),
        uri,
        listen: cfg.listen.clone(),
        quic_listen: cfg.quic_listen.clone(),
        mtproxy_link,
    })
}

/// Write a config containing the static key with owner-only perms (0600).
/// Uses `create_new` so it never clobbers an existing server identity.
pub(crate) fn write_secret_file(path: &str, contents: &str) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("create {path} (refusing to overwrite)"))?;
    f.write_all(contents.as_bytes())
        .with_context(|| format!("write {path}"))?;
    Ok(())
}

/// Derive the publicly-advertised QUIC endpoint address from the public `host` and the QUIC
/// `bind` address. The bind address is often `0.0.0.0:<port>` (all interfaces), which must NOT
/// be put in a client URI — advertise the public host's IP with the QUIC bind port instead.
fn advertised_quic_addr(host: &str, bind: &str) -> String {
    let host_ip = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    let port = bind.rsplit_once(':').map(|(_, p)| p).unwrap_or("443");
    format!("{host_ip}:{port}")
}

/// Compute the default control socket path: `<config_dir>/leshiy.sock`.
pub(crate) fn default_sock_path(config: &str) -> String {
    let p = Path::new(config);
    let dir = p.parent().unwrap_or(Path::new("."));
    dir.join("leshiy.sock").to_string_lossy().into_owned()
}

/// Derive the x25519 public key bytes from the auth config's static secret.
fn pubkey_bytes(auth: &leshiy_reality::config::ServerAuthConfig) -> [u8; 32] {
    let sk = StaticSecret::from(*auth.static_secret);
    PublicKey::from(&sk).to_bytes()
}

/// Resolved boot-time configuration from environment variables.
pub struct BootConfig {
    pub host: String,
    pub dest: String,
    pub listen: String,
    pub quic_listen: Option<String>,
    pub quic_domain: Option<String>,
    pub config: String,
    pub connector: Option<String>,
    /// `LESHIY_MTPROXY=1`: enable the Telegram MTProxy on first boot.
    pub mtproxy: bool,
    /// `LESHIY_ROLE=single|entry|exit|standby` (defaults to `entry` if `LESHIY_CONNECTOR` is set).
    pub role: ServerRole,
    /// `LESHIY_STRICT_ENTRY=1` (always forced `true` for `ServerRole::Entry`).
    pub strict_entry: bool,
    /// `LESHIY_RESOURCE_PROFILE=small|standard|performance` (default `small`).
    pub resource_profile: leshiy_core::ResourceProfile,
}

fn parse_env_role(raw: &str) -> Result<ServerRole> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "single" => Ok(ServerRole::Single),
        "entry" => Ok(ServerRole::Entry),
        "exit" => Ok(ServerRole::Exit),
        "standby" => Ok(ServerRole::Standby),
        other => anyhow::bail!(
            "invalid LESHIY_ROLE {other:?} (expected single, entry, exit, or standby)"
        ),
    }
}

/// Read boot config from an env accessor. `LESHIY_HOST` and `LESHIY_DEST` are
/// required; the rest have defaults.
pub fn resolve_boot_config(get: impl Fn(&str) -> Option<String>) -> Result<BootConfig> {
    let host = get("LESHIY_HOST").ok_or_else(|| anyhow::anyhow!("LESHIY_HOST is required"))?;
    let dest = get("LESHIY_DEST").ok_or_else(|| anyhow::anyhow!("LESHIY_DEST is required"))?;
    let connector = get("LESHIY_CONNECTOR");
    let role = match get("LESHIY_ROLE") {
        Some(raw) => parse_env_role(&raw)?,
        None if connector.is_some() => ServerRole::Entry,
        None => ServerRole::Single,
    };
    let env_strict =
        get("LESHIY_STRICT_ENTRY").is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
    let resource_profile = match get("LESHIY_RESOURCE_PROFILE") {
        Some(raw) => raw
            .parse::<leshiy_core::ResourceProfile>()
            .map_err(|e| anyhow::anyhow!("invalid LESHIY_RESOURCE_PROFILE: {e}"))?,
        None => leshiy_core::ResourceProfile::SmallVps,
    };
    Ok(BootConfig {
        host,
        dest,
        listen: get("LESHIY_LISTEN").unwrap_or_else(|| "0.0.0.0:443".to_string()),
        quic_listen: get("LESHIY_QUIC_LISTEN"),
        quic_domain: get("LESHIY_QUIC_DOMAIN"),
        config: get("LESHIY_CONFIG").unwrap_or_else(|| "/etc/leshiy/server.toml".to_string()),
        connector,
        mtproxy: get("LESHIY_MTPROXY").is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes")),
        role,
        strict_entry: env_strict || role == ServerRole::Entry,
        resource_profile,
    })
}

/// Container entrypoint: generate config from env on first boot, then run.
pub async fn boot() -> Result<()> {
    let c = resolve_boot_config(|k| std::env::var(k).ok())?;
    if !std::path::Path::new(&c.config).exists() {
        if let Some(parent) = std::path::Path::new(&c.config).parent() {
            std::fs::create_dir_all(parent).ok();
        }
        init(InitOptions {
            host: &c.host,
            dest: &c.dest,
            listen: Some(&c.listen),
            out: &c.config,
            quic_listen: c.quic_listen.as_deref(),
            quic_domain: c.quic_domain.as_deref(),
            quic_cert: None,
            quic_key: None,
            connector: c.connector.as_deref(),
            mtproxy: c.mtproxy,
            role: c.role,
            strict_entry: c.strict_entry,
            resource_profile: c.resource_profile,
        })?;
    }
    run_with_overrides(
        &c.config,
        ServerRunOverrides {
            role: Some(c.role),
            strict_entry: c.strict_entry,
            resource_profile: Some(c.resource_profile),
            ..Default::default()
        },
    )
    .await
}

/// Optional CLI runtime overrides applied on top of `RealityServerConfig`.
#[derive(Debug, Default, Clone)]
pub struct ServerRunOverrides {
    pub role: Option<ServerRole>,
    pub strict_entry: bool,
    pub resource_profile: Option<leshiy_core::ResourceProfile>,
    pub dns_domain: Option<String>,
    pub dns_listen_udp: Option<String>,
    pub dns_listen_tcp: Option<String>,
    pub dns_psk: Option<String>,
    pub metrics_listen: Option<String>,
}

/// Result of constructing the server's shared [`Egress`].
pub(crate) struct BuiltEgress {
    pub egress: Arc<dyn Egress>,
    /// `true` when `strict_entry` or `ServerRole::Entry` is active.
    pub strict_entry: bool,
    /// `true` when `BlackholeEgress` was installed because no upstream connector is configured.
    pub blocked: bool,
}

/// Build the shared [`Egress`] for REALITY, QUIC, and Tier-4 DNS fronts.
///
/// Enforces the AEGIS `Ingress != Egress` invariant (Stage 7.1):
/// - Whenever `role == ServerRole::Entry` (from TOML or CLI `--role entry`), `strict_entry`
///   is ALWAYS enforced automatically.
/// - If `connector` is absent under `strict_entry` / `Entry`, `DirectEgress` is REFUSED and
///   [`BlackholeEgress`] is installed instead (`blocked = true`).
/// - If `connector` is present and invalid or unreachable, returns `Err` (NEVER silently
///   falls back to `DirectEgress`).
pub(crate) async fn build_egress(
    cfg: &RealityServerConfig,
    role_override: Option<ServerRole>,
    strict_entry_override: bool,
) -> Result<BuiltEgress> {
    let effective_role = cfg.effective_role(role_override);
    let strict_entry = cfg.effective_strict_entry(role_override, strict_entry_override);
    match &cfg.connector {
        Some(uri) => {
            let u = leshiy_reality::config::RealityUri::parse(uri)
                .map_err(|e| anyhow::anyhow!("connector uri: {e}"))?;
            let q = u
                .quic
                .ok_or_else(|| anyhow::anyhow!("connector uri has no quic= endpoint"))?;
            let v = match q.cert_sha256 {
                Some(p) => leshiy_quic::endpoint::CertVerification::Pinned(p),
                None => leshiy_quic::endpoint::CertVerification::Roots,
            };
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host(&q.addr).await?.collect();
            if addrs.is_empty() {
                return Err(anyhow::anyhow!("resolve connector addr {}", q.addr));
            }
            tracing::info!(
                exit = %q.addr,
                role = %effective_role,
                strict_entry,
                "connector enabled"
            );
            // Try each resolved address (e.g. AAAA then A) until the exit connects, so a
            // leading unreachable address doesn't fail the whole connector chain.
            let mut egress = None;
            let mut last_err = None;
            for addr in addrs {
                match leshiy_quic::connector::ConnectorEgress::connect(
                    addr,
                    &q.sni,
                    u.client.short_id,
                    v.clone(),
                )
                .await
                {
                    Ok(c) => {
                        egress = Some(c);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let conn = egress.ok_or_else(|| {
                last_err
                    .map(|e| anyhow::anyhow!("connect to exit: {e}"))
                    .unwrap_or_else(|| anyhow::anyhow!("connect to exit"))
            })?;
            Ok(BuiltEgress {
                egress: Arc::new(conn) as Arc<dyn Egress>,
                strict_entry,
                blocked: false,
            })
        }
        None if strict_entry => {
            tracing::warn!(
                role = %effective_role,
                "strict-entry mode enabled without an upstream connector (exit); \
                 refusing DirectEgress and installing BlackholeEgress (Ingress != Egress)"
            );
            Ok(BuiltEgress {
                egress: Arc::new(BlackholeEgress),
                strict_entry: true,
                blocked: true,
            })
        }
        None => {
            let egress: Arc<dyn Egress> = if cfg.allow_private_egress {
                Arc::new(DirectEgress::allowing_private())
            } else {
                Arc::new(DirectEgress::new())
            };
            Ok(BuiltEgress {
                egress,
                strict_entry: false,
                blocked: false,
            })
        }
    }
}

/// Resolve and validate optional Tier-4 DNS tunnel server configuration from CLI overrides
/// and `RealityServerConfig`.
pub(crate) fn build_dns_server_config(
    cfg: &RealityServerConfig,
    overrides: &ServerRunOverrides,
) -> Result<Option<leshiy_dns::DnsServerConfig>> {
    let domain = overrides
        .dns_domain
        .as_deref()
        .or(cfg.dns_domain.as_deref());
    let udp = overrides
        .dns_listen_udp
        .as_deref()
        .or(cfg.dns_listen_udp.as_deref());
    let tcp = overrides
        .dns_listen_tcp
        .as_deref()
        .or(cfg.dns_listen_tcp.as_deref());
    let psk_hex = overrides.dns_psk.as_deref().or(cfg.dns_psk.as_deref());

    if domain.is_none() && udp.is_none() && tcp.is_none() && psk_hex.is_none() {
        return Ok(None);
    }

    let domain = domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Tier-4 DNS tunnel requires --dns-domain <DOMAIN>"))?;
    let psk_hex = psk_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("Tier-4 DNS tunnel requires --dns-psk <HEX64> (32-byte hex PSK)")
        })?;
    let psk_bytes = hex::decode(psk_hex).context("decode --dns-psk hex")?;
    if psk_bytes.len() != 32 {
        anyhow::bail!(
            "--dns-psk must be 64 hex characters (32 bytes), got {} bytes",
            psk_bytes.len()
        );
    }
    if udp.is_none() && tcp.is_none() {
        anyhow::bail!(
            "Tier-4 DNS tunnel requires at least one of --dns-listen-udp or --dns-listen-tcp"
        );
    }
    let udp_bind = udp
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .with_context(|| format!("parse --dns-listen-udp {s}"))
        })
        .transpose()?;
    let tcp_bind = tcp
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .with_context(|| format!("parse --dns-listen-tcp {s}"))
        })
        .transpose()?;

    Ok(Some(leshiy_dns::DnsServerConfig::new(
        domain.to_string(),
        psk_bytes,
        udp_bind,
        tcp_bind,
    )))
}

/// RAII guard balancing `active_streams` increments/decrements on Tier-4 DNS streams.
struct DnsStreamMetricsGuard {
    metrics: Arc<ServerMetrics>,
}

impl DnsStreamMetricsGuard {
    fn open(metrics: Arc<ServerMetrics>) -> Self {
        metrics.inc_active_streams();
        Self { metrics }
    }
}

impl Drop for DnsStreamMetricsGuard {
    fn drop(&mut self) {
        self.metrics.dec_active_streams();
    }
}

/// Accept loop bridging incoming Tier-4 [`leshiy_dns::DnsTunnelServer`] sessions into `egress`.
async fn serve_dns_tunnel_server(
    mut dns_server: leshiy_dns::DnsTunnelServer,
    egress: Arc<dyn Egress>,
    metrics: Arc<ServerMetrics>,
) -> Result<()> {
    loop {
        let stream = dns_server
            .accept()
            .await
            .map_err(|e| anyhow::anyhow!("Tier-4 DNS accept loop exited: {e}"))?;
        let session_id = stream.session_id();
        let eg = egress.clone();
        let m = metrics.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_dns_mux_session(stream, eg, m).await {
                tracing::debug!(session_id, error = %e, "Tier-4 DNS tunnel session ended");
            }
        });
    }
}

/// Drive a single Tier-4 DNS `Mux` session, forwarding TCP/UDP/ICMP streams through `egress`.
async fn serve_dns_mux_session(
    tunnel_stream: leshiy_dns::DnsTunnelStream,
    egress: Arc<dyn Egress>,
    metrics: Arc<ServerMetrics>,
) -> Result<()> {
    metrics.record_connection_attempt();
    let (r, w) = tunnel_stream.split();
    let hello = leshiy_core::version::Hello {
        version: leshiy_core::handshake::PROTOCOL_MAJOR,
        min_supported: 1,
        capabilities: leshiy_core::version::CAP_DATAGRAM
            | leshiy_core::version::CAP_KEEPALIVE
            | leshiy_core::version::CAP_FLOWCONTROL
            | leshiy_core::version::CAP_ICMP
            | leshiy_core::version::CAP_IDLE_TOLERANCE
            | leshiy_core::version::CAP_QOS_VIP,
        idle_tolerance: leshiy_core::version::DEFAULT_IDLE_TOLERANCE,
    };
    let opts = leshiy_core::mux::MuxOptions {
        keepalive: leshiy_core::mux::KeepaliveConfig::aegis_default(),
        // Never waste narrow DNS bandwidth on TLS-in-TLS early padding frames.
        early_padding: leshiy_core::shaping::EarlyPaddingConfig::disabled(),
        qos_vip: true,
        ..leshiy_core::mux::MuxOptions::default()
    };
    let mut mux = match leshiy_core::mux::Mux::start_with_options(
        r,
        w,
        hello,
        leshiy_core::mux::Role::Server,
        opts,
    )
    .await
    {
        Ok(m) => {
            metrics.record_connection_success();
            m
        }
        Err(e) => {
            metrics.record_connection_failure();
            return Err(anyhow::anyhow!("dns mux handshake: {e}"));
        }
    };

    loop {
        let mut stream = mux
            .accept()
            .await
            .map_err(|e| anyhow::anyhow!("dns mux accept: {e}"))?;
        let eg = egress.clone();
        let m = metrics.clone();
        tokio::spawn(async move {
            let _stream_guard = DnsStreamMetricsGuard::open(m.clone());
            match stream.kind {
                leshiy_core::mux::StreamKind::Tcp => {
                    let _ = relay_dns_tcp_stream(&mut stream, eg, &m).await;
                }
                leshiy_core::mux::StreamKind::Udp => {
                    let _ = relay_dns_udp_stream(&mut stream, eg, &m).await;
                }
                leshiy_core::mux::StreamKind::Icmp => {
                    let _ = relay_dns_icmp_stream(&mut stream, eg, &m).await;
                }
            }
            let _ = stream.close().await;
        });
    }
}

async fn relay_dns_tcp_stream(
    stream: &mut leshiy_core::mux::Stream,
    egress: Arc<dyn Egress>,
    metrics: &ServerMetrics,
) -> Result<()> {
    let (mut ur, mut uw) = egress
        .open(&stream.target)
        .await
        .map_err(|e| anyhow::anyhow!("dns tcp egress: {e}"))?;
    let stream = &*stream;
    let upload = async {
        while let Ok(b) = stream.recv().await {
            uw.write_all(&b).await?;
            metrics.add_bytes_uploaded(b.len() as u64);
        }
        Result::<()>::Ok(())
    };
    let download = async {
        let chunk = 4096.min(leshiy_core::frame::MAX_FRAME_PAYLOAD);
        loop {
            let mut b = vec![0u8; chunk];
            let n = ur.read(&mut b).await?;
            if n == 0 {
                break;
            }
            b.truncate(n);
            stream
                .send(b.into())
                .await
                .map_err(|e| anyhow::anyhow!("dns mux send: {e}"))?;
            metrics.add_bytes_downloaded(n as u64);
        }
        Result::<()>::Ok(())
    };
    tokio::select! {
        r = upload => r,
        r = download => r,
    }
}

async fn relay_dns_udp_stream(
    stream: &mut leshiy_core::mux::Stream,
    egress: Arc<dyn Egress>,
    metrics: &ServerMetrics,
) -> Result<()> {
    let udp = egress
        .open_udp(&stream.target)
        .await
        .map_err(|e| anyhow::anyhow!("dns udp egress: {e}"))?;
    let stream = &*stream;
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let upload = async {
        while let Ok(b) = stream.recv().await {
            *activity.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
            if udp.send(&b).await.is_ok() {
                metrics.add_bytes_uploaded(b.len() as u64);
            }
        }
        Result::<()>::Ok(())
    };
    let download = async {
        let mut buf = vec![0u8; 65535];
        while let Ok(n) = udp.recv(&mut buf).await {
            *activity.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
            stream
                .send(buf[..n].to_vec().into())
                .await
                .map_err(|e| anyhow::anyhow!("dns mux udp send: {e}"))?;
            metrics.add_bytes_downloaded(n as u64);
        }
        Result::<()>::Ok(())
    };
    let idle = std::time::Duration::from_secs(60);
    let expired = async {
        loop {
            let deadline = *activity.lock().unwrap_or_else(|e| e.into_inner()) + idle;
            tokio::time::sleep_until(deadline).await;
            if activity.lock().unwrap_or_else(|e| e.into_inner()).elapsed() >= idle {
                return;
            }
        }
    };
    tokio::select! {
        r = upload => r,
        r = download => r,
        () = expired => Ok(()),
    }
}

async fn relay_dns_icmp_stream(
    stream: &mut leshiy_core::mux::Stream,
    egress: Arc<dyn Egress>,
    metrics: &ServerMetrics,
) -> Result<()> {
    let v6 = stream
        .target
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false);
    let icmp = egress
        .open_icmp(&stream.target)
        .await
        .map_err(|e| anyhow::anyhow!("dns icmp egress: {e}"))?;
    let stream = &*stream;
    let activity = std::sync::Mutex::new(tokio::time::Instant::now());
    let last_id = std::sync::Mutex::new(None);
    let upload = async {
        while let Ok(b) = stream.recv().await {
            let Some(echo) = leshiy_core::icmp::parse_echo_request(&b, v6) else {
                continue;
            };
            *activity.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
            *last_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(echo.id);
            if icmp.send(&b).await.is_ok() {
                metrics.add_bytes_uploaded(b.len() as u64);
            }
        }
        Result::<()>::Ok(())
    };
    let download = async {
        let mut buf = vec![0u8; 65535];
        while let Ok(n) = icmp.recv(&mut buf).await {
            *activity.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
            let mut msg = buf[..n].to_vec();
            if let Some(id) = *last_id.lock().unwrap_or_else(|e| e.into_inner())
                && leshiy_core::icmp::set_id(&mut msg, id)
                && !v6
            {
                let _ = leshiy_core::icmp::set_v4_checksum(&mut msg);
            }
            stream
                .send(msg.into())
                .await
                .map_err(|e| anyhow::anyhow!("dns mux icmp send: {e}"))?;
            metrics.add_bytes_downloaded(n as u64);
        }
        Result::<()>::Ok(())
    };
    let idle = std::time::Duration::from_secs(30);
    let expired = async {
        loop {
            let deadline = *activity.lock().unwrap_or_else(|e| e.into_inner()) + idle;
            tokio::time::sleep_until(deadline).await;
            if activity.lock().unwrap_or_else(|e| e.into_inner()).elapsed() >= idle {
                return;
            }
        }
    };
    tokio::select! {
        r = upload => r,
        r = download => r,
        () = expired => Ok(()),
    }
}

#[allow(dead_code)]
pub async fn run(config: &str) -> Result<()> {
    run_with_overrides(config, ServerRunOverrides::default()).await
}

pub async fn run_with_overrides(config: &str, overrides: ServerRunOverrides) -> Result<()> {
    let toml_str = std::fs::read_to_string(config).with_context(|| format!("read {config}"))?;
    let cfg: RealityServerConfig = toml::from_str(&toml_str).context("parse config")?;
    let effective_role = cfg.effective_role(overrides.role);

    // Wave 4B / Problem #8: enforce strict startup validation before binding any sockets
    // (e.g. hand-edited config with role = "exit" and no quic_listen MUST refuse to start).
    validate_server_startup_config(&cfg, effective_role)?;

    let auth = Arc::new(cfg.to_auth_config()?);

    let effective_profile = overrides.resource_profile.unwrap_or(cfg.resource_profile);
    let sessions = Arc::new(SessionRegistry::from_resource_profile(effective_profile));
    let registry_limits = sessions.limits();
    // Single shared L1+L2 session and egress admission semaphores sized to ResourceProfile (High #5),
    // wired into both QuicServerOptions (L1) and RealityServerOptions (L2) below.
    let shared_budgets = shared_admission_budgets_for_profile(effective_profile);

    let metrics = Arc::new(ServerMetrics::new());
    let mut readiness = ReadinessTracker::new(Some(metrics.clone()));

    // Validate optional DNS and loopback-only metrics configs up front before binding sockets.
    let dns_cfg_opt = build_dns_server_config(&cfg, &overrides)?;
    let metrics_addr_opt = overrides
        .metrics_listen
        .as_deref()
        .or(cfg.metrics_listen.as_deref())
        .map(validate_metrics_listen_addr)
        .transpose()?;

    let mut housekeeping_handles: Vec<JoinHandle<()>> = Vec::new();

    // Build the user store. When user_db is configured, open the sqlite store and spawn
    // a background flusher (sqlite off the tokio runtime via spawn_blocking). Otherwise,
    // fall back to the M1.5b in-memory store seeded from short_ids (back-compat).
    let (user_store, admin_store): (Arc<dyn UserStore>, Arc<dyn UserAdmin>) =
        if let Some(ref db_path) = cfg.user_db {
            let store = Arc::new(
                SqliteUserStore::open(Path::new(db_path))
                    .with_context(|| format!("open user DB at {db_path}"))?,
            );
            // Background flusher: persist in-memory usage counters every 10 s.
            // Uses spawn_blocking so sqlite I/O never blocks a tokio worker thread.
            {
                let s = store.clone();
                housekeeping_handles.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
                loop {
                    tick.tick().await;
                    let flusher = s.clone();
                    match tokio::task::spawn_blocking(move || flusher.flush_now()).await {
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "usage flush failed; will retry next tick")
                        }
                        Err(e) => tracing::warn!(error = %e, "usage flush task panicked"),
                        Ok(Ok(())) => {}
                    }
                }
            }));
            }
            (store.clone(), store)
        } else {
            let store: Arc<InMemoryUserStore> = Arc::new(InMemoryUserStore::from_short_ids(
                auth.short_ids.iter().copied(),
            ));
            (store.clone(), store)
        };

    // --- Stage 7.3: Per-device DNS credentials synced from UserStore via derive_device_psk ---
    let dns_sync = if let Some(ref dns_cfg) = dns_cfg_opt {
        let master_psk: [u8; 32] = dns_cfg
            .psk
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Tier-4 DNS master PSK must be 32 bytes"))?;
        let creds = Arc::new(InMemoryDnsCredentials::new());
        seed_dns_credentials(admin_store.as_ref(), &creds, &master_psk);
        Some((creds, master_psk))
    } else {
        None
    };

    let synced_admin: Arc<dyn UserAdmin> = Arc::new(SyncedUserAdmin::new(
        admin_store,
        sessions.clone(),
        dns_sync.clone(),
    ));

    // --- Stage 7.1: Build the shared egress (Entry ALWAYS forces strict_entry) ---
    let built_egress = build_egress(&cfg, overrides.role, overrides.strict_entry).await?;
    let egress = built_egress.egress;

    let mut optional_failures: Vec<String> = Vec::new();

    // --- Optional loopback-only Prometheus metrics server (Stage 2.6) ---
    let mut metrics_component: Option<PendingComponent<std::net::SocketAddr>> = metrics_addr_opt
        .map(|maddr| {
            let (tx, rx) = oneshot::channel();
            let m = metrics.clone();
            let handle = tokio::spawn(async move {
                serve_metrics(maddr, m, tx).await;
                Err(anyhow::anyhow!("metrics HTTP listener exited unexpectedly"))
            });
            let restarter_metrics = metrics.clone();
            let restarter: ComponentRestarter = Arc::new(move || {
                let m = restarter_metrics.clone();
                Box::pin(async move {
                    let (tx, rx) = oneshot::channel();
                    let handle = tokio::spawn(async move {
                        serve_metrics(maddr, m, tx).await;
                        Err(anyhow::anyhow!("metrics HTTP listener exited unexpectedly"))
                    });
                    match rx.await {
                        Ok(Ok(_)) => Ok(handle),
                        Ok(Err(e)) => {
                            handle.abort();
                            Err(e)
                        }
                        Err(_) => {
                            handle.abort();
                            Err("metrics listener exited before binding".to_string())
                        }
                    }
                })
            });
            (handle, rx, restarter)
        });

    // --- Optional Tier-4 DNS tunnel server (shares egress + synced per-device credentials) ---
    let mut dns_component: Option<PendingComponent<DnsBoundAddrs>> =
        if let Some(dns_cfg) = dns_cfg_opt.clone() {
            let (tx, rx) = oneshot::channel();
            let dns_egress = egress.clone();
            let dns_creds = dns_sync.as_ref().map(|(c, _)| c.clone());
            let dns_metrics = metrics.clone();
            let initial_cfg = dns_cfg.clone();
            let initial_egress = dns_egress.clone();
            let initial_creds = dns_creds.clone();
            let initial_metrics = dns_metrics.clone();
            let handle = tokio::spawn(async move {
                match leshiy_dns::DnsTunnelServer::bind(initial_cfg).await {
                    Ok(mut dns_server) => {
                        if let Some(creds) = initial_creds {
                            dns_server = dns_server.with_credential_store(creds);
                        }
                        let addrs = (dns_server.udp_local_addr(), dns_server.tcp_local_addr());
                        let _ = tx.send(Ok(addrs));
                        serve_dns_tunnel_server(dns_server, initial_egress, initial_metrics).await
                    }
                    Err(e) => {
                        let msg = format!("bind Tier-4 DNS tunnel server: {e}");
                        tracing::error!("{msg}");
                        let _ = tx.send(Err(msg.clone()));
                        Err(anyhow::anyhow!("{msg}"))
                    }
                }
            });
            let restarter: ComponentRestarter = Arc::new(move || {
                let cfg_clone = dns_cfg.clone();
                let eg = dns_egress.clone();
                let creds = dns_creds.clone();
                let m = dns_metrics.clone();
                Box::pin(async move {
                    let mut dns_server = leshiy_dns::DnsTunnelServer::bind(cfg_clone)
                        .await
                        .map_err(|e| format!("bind Tier-4 DNS tunnel server: {e}"))?;
                    if let Some(c) = creds {
                        dns_server = dns_server.with_credential_store(c);
                    }
                    Ok(tokio::spawn(async move {
                        serve_dns_tunnel_server(dns_server, eg, m).await
                    }))
                })
            });
            Some((handle, rx, restarter))
        } else {
            None
        };

    // --- Optional (or required for Exit) QUIC server (shares UserStore + egress + metrics) ---
    let mut quic_candidate_cfg: Option<QuicEndpoint> = None;
    let mut quic_component: Option<PendingComponent<std::net::SocketAddr>> = if let Some(ref ql) =
        cfg.quic_listen
    {
        let qaddr: std::net::SocketAddr = ql
            .parse()
            .with_context(|| format!("quic_listen addr: {ql}"))?;
        let cert_path = cfg
            .quic_cert_path
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("quic_listen set but quic_cert_path missing"))?;
        let key_path = cfg
            .quic_key_path
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("quic_listen set but quic_key_path missing"))?;

        // Parse PEM cert chain.
        let cert_pem =
            std::fs::read(cert_path).with_context(|| format!("read quic cert {cert_path}"))?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("parse quic cert PEM {cert_path}"))?;

        // Parse PEM private key (first key of any supported kind) and retain PEM bytes (zeroized)
        // so bounded optional QUIC recovery can re-bind cleanly if the UDP endpoint drops mid-run.
        let key_pem = Zeroizing::new(
            std::fs::read(key_path).with_context(|| format!("read quic key {key_path}"))?,
        );
        let key = PrivateKeyDer::from_pem_slice(&key_pem)
            .with_context(|| format!("parse quic key PEM {key_path}"))?;

        let domain = cfg
            .quic_domain
            .clone()
            .unwrap_or_else(|| "cdn.example.com".into());

        // Always derive the pin from the cert we actually loaded, so issued URIs stay
        // consistent even if the operator rotated the cert without updating the config hash.
        let pin = leshiy_quic::endpoint::cert_sha256(certs[0].as_ref());
        if let Some(config_hash) = cfg.quic_cert_sha256.as_deref() {
            let config_bytes: Option<[u8; 32]> = hex::decode(config_hash)
                .ok()
                .and_then(|v| v.as_slice().try_into().ok());
            if config_bytes.as_ref() != Some(&pin) {
                tracing::warn!(
                    "config quic_cert_sha256 does not match the loaded cert; \
                     using the loaded cert's fingerprint"
                );
            }
        }
        let cert_sha256 = Some(pin);

        quic_candidate_cfg = Some(QuicEndpoint {
            // Advertise on the public host, not the bind address (`ql`, often 0.0.0.0).
            addr: advertised_quic_addr(&cfg.host, ql),
            sni: domain,
            cert_sha256,
        });

        let qstore: Arc<dyn UserStore> = Arc::new(MetricsQuicUserStore {
            inner: user_store.clone(),
            metrics: metrics.clone(),
        });
        let masq = match &cfg.masquerade_origin {
            Some(origin) => leshiy_quic::masquerade::Masquerade::Reverse(origin.clone()),
            None => leshiy_quic::masquerade::Masquerade::default(),
        };
        let qegress = egress.clone();
        let (tx, rx) = oneshot::channel::<std::result::Result<std::net::SocketAddr, String>>();

        let quic_options = build_quic_server_options(effective_profile, &shared_budgets);
        let quic_limits = quic_options.connection_limits;
        let quic_tuning = leshiy_quic::endpoint::QuicTuningConfig::aegis_default();

        let initial_certs = certs.clone();
        let initial_qstore = qstore.clone();
        let initial_masq = masq.clone();
        let initial_qegress = qegress.clone();
        let initial_quic_options = quic_options.clone();
        let handle = tokio::spawn(async move {
            match leshiy_quic::endpoint::server_endpoint_with_limits(
                qaddr,
                initial_certs,
                key,
                leshiy_quic::endpoint::QuicTransportProfile::default(),
                quic_tuning,
                Some(quic_limits.max_pending_handshakes),
            ) {
                Ok((ep, audit)) => {
                    let local = ep.local_addr().unwrap_or(qaddr);
                    log_quic_socket_buffer_audit(local, effective_profile, quic_limits, &audit);
                    let _ = tx.send(Ok(local));
                    leshiy_quic::server::serve_quic_on_endpoint_with_options(
                        ep,
                        initial_qstore,
                        initial_masq,
                        initial_qegress,
                        initial_quic_options,
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("QUIC server exited: {e}"))
                }
                Err(e) => {
                    let msg = format!("bind QUIC endpoint on {qaddr}: {e}");
                    tracing::error!("{msg}");
                    let _ = tx.send(Err(msg.clone()));
                    Err(anyhow::anyhow!("{msg}"))
                }
            }
        });

        let restarter_key_pem = Arc::new(key_pem);
        let restarter: ComponentRestarter = Arc::new(move || {
            let c = certs.clone();
            let kp = restarter_key_pem.clone();
            let qs = qstore.clone();
            let mq = masq.clone();
            let qe = qegress.clone();
            let qopts = quic_options.clone();
            Box::pin(async move {
                let parsed_key = PrivateKeyDer::from_pem_slice(&kp)
                    .map_err(|e| format!("parse quic key PEM: {e}"))?;
                let (ep, audit) = leshiy_quic::endpoint::server_endpoint_with_limits(
                    qaddr,
                    c,
                    parsed_key,
                    leshiy_quic::endpoint::QuicTransportProfile::default(),
                    quic_tuning,
                    Some(quic_limits.max_pending_handshakes),
                )
                .map_err(|e| format!("bind QUIC endpoint on {qaddr}: {e}"))?;
                let local = ep.local_addr().unwrap_or(qaddr);
                log_quic_socket_buffer_audit(local, effective_profile, quic_limits, &audit);
                Ok(tokio::spawn(async move {
                    leshiy_quic::server::serve_quic_on_endpoint_with_options(ep, qs, mq, qe, qopts)
                        .await
                        .map_err(|e| anyhow::anyhow!("QUIC server exited: {e}"))
                }))
            })
        });

        Some((handle, rx, restarter))
    } else {
        None
    };

    // --- Primary REALITY/TCP listener (required; confirmed via oneshot; live MetricsSink wired) ---
    let cert = Arc::new(ServerCert::generate());
    let (reality_ready_tx, reality_ready_rx) =
        oneshot::channel::<std::result::Result<std::net::SocketAddr, String>>();
    let reality_handle = {
        let listen_addr = cfg.listen.clone();
        let auth = auth.clone();
        let user_store = user_store.clone();
        let egress = egress.clone();
        let cert = cert.clone();
        let sessions = sessions.clone();
        let metrics = metrics.clone();
        let shared_budgets = shared_budgets.clone();
        tokio::spawn(async move {
            let listener = match bind_reality_listener(&listen_addr).await {
                Ok(l) => l,
                Err(e) => {
                    let msg = format!("{e:#}");
                    let _ = reality_ready_tx.send(Err(msg.clone()));
                    return Err(anyhow::anyhow!(msg));
                }
            };
            let local = listener
                .local_addr()
                .map_err(|e| anyhow::anyhow!("reality local_addr: {e}"))?;
            let _ = reality_ready_tx.send(Ok(local));
            let options = build_reality_server_options(sessions, metrics, &shared_budgets);
            run_reality_server_with_options(listener, auth, user_store, egress, cert, options)
                .await
                .map_err(|e| anyhow::anyhow!("server: {e}"))
        })
    };

    // --- Stage 7.2: Await actual listener bind confirmations before reporting readiness ---
    let mut primary_err: Option<String> = None;
    let reality_local_addr = match reality_ready_rx.await {
        Ok(Ok(addr)) => Some(addr),
        Ok(Err(msg)) => {
            primary_err = Some(msg);
            None
        }
        Err(_) => {
            primary_err = Some("primary REALITY listener task exited before binding".to_string());
            None
        }
    };

    let quic_required = effective_role == ServerRole::Exit;
    let mut required_quic_ok = true;
    let mut quic_endpoint_cfg = quic_candidate_cfg;
    let mut quic_running: Option<(JoinHandle<Result<()>>, ComponentRestarter)> = None;
    if let Some((handle, rx, restarter)) = quic_component.take() {
        match rx.await {
            Ok(Ok(addr)) => {
                tracing::info!(quic_listen = %addr, "leshiy QUIC listener bound");
                quic_running = Some((handle, restarter));
            }
            Ok(Err(msg)) => {
                handle.abort();
                quic_endpoint_cfg = None;
                if quic_required {
                    required_quic_ok = false;
                }
                optional_failures.push(msg);
            }
            Err(_) => {
                handle.abort();
                quic_endpoint_cfg = None;
                let msg = "QUIC listener task exited before binding".to_string();
                if quic_required {
                    required_quic_ok = false;
                }
                optional_failures.push(msg);
            }
        }
    }

    let mut active_dns_cfg = dns_cfg_opt;
    let mut dns_running: Option<(JoinHandle<Result<()>>, ComponentRestarter)> = None;
    if let Some((handle, rx, restarter)) = dns_component.take() {
        match rx.await {
            Ok(Ok((udp, tcp))) => {
                if let Some(ref dc) = active_dns_cfg {
                    tracing::info!(
                        domain = %dc.base_domain,
                        ?udp,
                        ?tcp,
                        "leshiy Tier-4 DNS listener bound (per-device credentials active)"
                    );
                }
                dns_running = Some((handle, restarter));
            }
            Ok(Err(msg)) => {
                handle.abort();
                active_dns_cfg = None;
                optional_failures.push(msg);
            }
            Err(_) => {
                handle.abort();
                active_dns_cfg = None;
                optional_failures.push("DNS listener task exited before binding".to_string());
            }
        }
    }

    let mut metrics_running: Option<(JoinHandle<Result<()>>, ComponentRestarter)> = None;
    if let Some((handle, rx, restarter)) = metrics_component.take() {
        match rx.await {
            Ok(Ok(addr)) => {
                tracing::info!(metrics_listen = %addr, "privacy-safe Prometheus metrics bound");
                metrics_running = Some((handle, restarter));
            }
            Ok(Err(msg)) => {
                handle.abort();
                optional_failures.push(msg);
            }
            Err(_) => {
                handle.abort();
                optional_failures.push("metrics listener task exited before binding".into());
            }
        }
    }

    let state = readiness.evaluate_startup(
        reality_local_addr.is_some(),
        required_quic_ok,
        optional_failures,
        built_egress.blocked,
    );

    if state == ServerReadiness::Unavailable {
        reality_handle.abort();
        if let Some((h, _)) = quic_running {
            h.abort();
        }
        if let Some((h, _)) = dns_running {
            h.abort();
        }
        if let Some((h, _)) = metrics_running {
            h.abort();
        }
        for h in housekeeping_handles {
            h.abort();
        }
        let reason = primary_err.unwrap_or_else(|| readiness.degradation_reasons().join("; "));
        anyhow::bail!("server startup failed (readiness=unavailable): {reason}");
    }

    // --- Stage 8.1: Spawn control socket using serve_control_aegis + AegisIssuerExtras ---
    let sock_path = cfg
        .control_socket
        .clone()
        .unwrap_or_else(|| default_sock_path(config));
    let server_public = pubkey_bytes(&auth);
    let issuer = UriIssuer {
        server_public,
        host: cfg.host.clone(),
        quic: quic_endpoint_cfg,
        default_sni: cfg.server_names.first().cloned(),
    };
    let aegis_extras = build_aegis_issuer_extras(&cfg, active_dns_cfg.as_ref());
    let control_handle = {
        let sp = sock_path.clone();
        let adm = synced_admin.clone();
        let iss = issuer.clone();
        let ext = aegis_extras.clone();
        tokio::spawn(async move {
            serve_control_aegis(Path::new(&sp), adm, iss, ext)
                .await
                .map_err(|e| anyhow::anyhow!("control socket ({sp}) exited: {e}"))
        })
    };
    let control_restarter: ComponentRestarter = {
        let sp = sock_path.clone();
        let adm = synced_admin.clone();
        let iss = issuer.clone();
        let ext = aegis_extras.clone();
        Arc::new(move || {
            let sp = sp.clone();
            let adm = adm.clone();
            let iss = iss.clone();
            let ext = ext.clone();
            Box::pin(async move {
                Ok(tokio::spawn(async move {
                    serve_control_aegis(Path::new(&sp), adm, iss, ext)
                        .await
                        .map_err(|e| anyhow::anyhow!("control socket ({sp}) exited: {e}"))
                }))
            })
        })
    };

    // Periodically mirror bounded SessionRegistry stats into privacy-safe aggregate metrics.
    {
        let m = metrics.clone();
        let s = sessions.clone();
        housekeeping_handles.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tick.tick().await;
                m.set_active_sessions(s.len() as u64);
                m.set_buffer_memory_bytes(s.total_buffer_bytes() as u64);
            }
        }));
    }

    let bound_listen = reality_local_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| cfg.listen.clone());
    match state {
        ServerReadiness::Ready => {
            tracing::info!(
                readiness = %state,
                role = %effective_role,
                resource_profile = %effective_profile,
                max_sessions = registry_limits.max_sessions,
                shared_max_sessions = shared_budgets.max_sessions,
                max_concurrent_egress = shared_budgets.max_concurrent_egress,
                max_buffer_mib = registry_limits.max_total_buffer_bytes / (1024 * 1024),
                strict_entry = built_egress.strict_entry,
                listen = %bound_listen,
                dest = %cfg.dest,
                sock = %sock_path,
                "leshiy REALITY server ready"
            );
            crate::sdnotify::ready(&format!(
                "ready (role={effective_role}, profile={effective_profile}, listen={bound_listen})"
            ));
        }
        ServerReadiness::Degraded => {
            let reasons = readiness.degradation_reasons().join("; ");
            tracing::warn!(
                readiness = %state,
                role = %effective_role,
                resource_profile = %effective_profile,
                listen = %bound_listen,
                sock = %sock_path,
                reasons = %reasons,
                "leshiy REALITY server started in DEGRADED state"
            );
            crate::sdnotify::ready(&format!("degraded ({reasons})"));
        }
        _ => {}
    }

    if auth.mtproxy.is_some() {
        tracing::info!("Telegram MTProxy enabled on the REALITY listener");
    }

    // --- Wave 4B / Problem #8: Continuous ComponentSupervisor over ALL spawned listeners ---
    let mut supervisor = ComponentSupervisor::new(SupervisionPolicy::default());
    supervisor.add_required("reality", reality_handle);
    if let Some((qhandle, qrestarter)) = quic_running {
        if quic_required {
            supervisor.add_required("quic", qhandle);
        } else {
            supervisor.add_optional("quic", qhandle, Some(qrestarter));
        }
    }
    if let Some((dhandle, drestarter)) = dns_running {
        supervisor.add_optional("dns", dhandle, Some(drestarter));
    }
    if let Some((mhandle, mrestarter)) = metrics_running {
        supervisor.add_optional("metrics", mhandle, Some(mrestarter));
    }
    supervisor.add_optional("control-socket", control_handle, Some(control_restarter));

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    if let Ok(mut sigs) = crate::signals::install() {
        housekeeping_handles.push(tokio::spawn(async move {
            let sig = sigs.recv().await;
            tracing::info!(signal = sig, "shutdown signal received");
            crate::sdnotify::stopping();
            let _ = shutdown_tx.send(());
        }));
    } else {
        // Keep sender alive in a parked task so shutdown_rx stays armed without triggering.
        housekeeping_handles.push(tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(shutdown_tx);
        }));
    }

    let res = supervisor.run(&mut readiness, shutdown_rx).await;
    for h in housekeeping_handles {
        h.abort();
    }
    res
}

#[cfg(test)]
mod boot_tests {
    use super::*;
    use std::collections::HashMap;

    fn env<'a>(m: &'a HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| m.get(k).map(|v| v.to_string())
    }

    #[test]
    fn ensure_dest_port_defaults_to_443() {
        // Bare hostname → append the standard HTTPS port.
        assert_eq!(
            super::ensure_dest_port("www.microsoft.com"),
            "www.microsoft.com:443"
        );
        // Explicit port is preserved.
        assert_eq!(
            super::ensure_dest_port("www.microsoft.com:8443"),
            "www.microsoft.com:8443"
        );
        assert_eq!(
            super::ensure_dest_port("example.com:443"),
            "example.com:443"
        );
        // Bare IPv6 literal is bracketed before the port is appended.
        assert_eq!(super::ensure_dest_port("2001:db8::1"), "[2001:db8::1]:443");
        assert_eq!(
            super::ensure_dest_port("[2001:db8::1]:8443"),
            "[2001:db8::1]:8443"
        );
    }

    #[test]
    fn resolve_boot_defaults_listen_and_config() {
        let m = HashMap::from([
            ("LESHIY_HOST", "1.2.3.4:443"),
            ("LESHIY_DEST", "www.microsoft.com:443"),
        ]);
        let c = resolve_boot_config(env(&m)).unwrap();
        assert_eq!(c.host, "1.2.3.4:443");
        assert_eq!(c.dest, "www.microsoft.com:443");
        assert_eq!(c.listen, "0.0.0.0:443");
        assert_eq!(c.config, "/etc/leshiy/server.toml");
        assert!(c.quic_listen.is_none());
        assert!(!c.mtproxy);
    }

    #[test]
    fn resolve_boot_reads_mtproxy_flag() {
        let m = HashMap::from([
            ("LESHIY_HOST", "h:443"),
            ("LESHIY_DEST", "d:443"),
            ("LESHIY_MTPROXY", "1"),
        ]);
        assert!(resolve_boot_config(env(&m)).unwrap().mtproxy);
    }

    #[test]
    fn resolve_boot_requires_host_and_dest() {
        let m = HashMap::from([("LESHIY_DEST", "x:443")]);
        assert!(resolve_boot_config(env(&m)).is_err());
        let m2 = HashMap::from([("LESHIY_HOST", "h:443")]);
        assert!(resolve_boot_config(env(&m2)).is_err());
    }

    #[test]
    fn resolve_boot_reads_connector() {
        let m = HashMap::from([
            ("LESHIY_HOST", "h:443"),
            ("LESHIY_DEST", "d:443"),
            (
                "LESHIY_CONNECTOR",
                "leshiy://PUB@exit:443?sni=d&sid=0102030400000000&quic=exit:443&qsni=cdn&qcert=ab",
            ),
        ]);
        let c = resolve_boot_config(env(&m)).unwrap();
        assert!(c.connector.as_deref().unwrap().contains("quic=exit:443"));
    }

    #[test]
    fn resolve_boot_connector_absent_is_none() {
        let m = HashMap::from([("LESHIY_HOST", "h:443"), ("LESHIY_DEST", "d:443")]);
        assert!(resolve_boot_config(env(&m)).unwrap().connector.is_none());
    }

    #[test]
    fn resolve_boot_passes_quic_and_overrides() {
        let m = HashMap::from([
            ("LESHIY_HOST", "h:443"),
            ("LESHIY_DEST", "d:443"),
            ("LESHIY_LISTEN", "0.0.0.0:8443"),
            ("LESHIY_QUIC_LISTEN", "0.0.0.0:8444"),
            ("LESHIY_QUIC_DOMAIN", "cdn.example.org"),
            ("LESHIY_CONFIG", "/tmp/x.toml"),
        ]);
        let c = resolve_boot_config(env(&m)).unwrap();
        assert_eq!(c.listen, "0.0.0.0:8443");
        assert_eq!(c.quic_listen.as_deref(), Some("0.0.0.0:8444"));
        assert_eq!(c.quic_domain.as_deref(), Some("cdn.example.org"));
        assert_eq!(c.config, "/tmp/x.toml");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn init_returns_uri_and_listen() {
        let dir = std::env::temp_dir().join(format!("leshiy-init-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("server.toml");
        let out_s = out.to_str().unwrap();
        let res = init(InitOptions {
            host: "203.0.113.5:443",
            dest: "www.microsoft.com:443",
            listen: None,
            out: out_s,
            quic_listen: None,
            quic_domain: None,
            quic_cert: None,
            quic_key: None,
            connector: None,
            mtproxy: false,
            role: ServerRole::Single,
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
        })
        .unwrap();
        assert!(res.uri.starts_with("leshiy://"));
        assert!(
            res.uri.contains("v=2"),
            "init emits unified AEGIS v2 URI: {}",
            res.uri
        );
        assert_eq!(res.listen, "0.0.0.0:443");
        assert!(res.quic_listen.is_none());
        assert_eq!(res.config_path, out_s);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn init_with_mtproxy_persists_secret_and_returns_link() {
        let dir = std::env::temp_dir().join(format!("leshiy-mtp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("server.toml");
        let res = init(InitOptions {
            host: "203.0.113.5:443",
            dest: "www.microsoft.com:443",
            listen: None,
            out: out.to_str().unwrap(),
            quic_listen: None,
            quic_domain: None,
            quic_cert: None,
            quic_key: None,
            connector: None,
            mtproxy: true,
            role: ServerRole::Single,
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
        })
        .unwrap();
        let cfg: RealityServerConfig =
            toml::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let secret = cfg.mtproxy_secret.expect("secret persisted");
        let link = res.mtproxy_link.expect("link returned");
        let sni_hex = hex::encode("www.microsoft.com");
        assert_eq!(
            link,
            format!("tg://proxy?server=203.0.113.5&port=443&secret=ee{secret}{sni_hex}")
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn advertised_quic_addr_uses_public_host_with_bind_port() {
        assert_eq!(
            advertised_quic_addr("203.0.113.5:443", "0.0.0.0:443"),
            "203.0.113.5:443"
        );
        assert_eq!(
            advertised_quic_addr("203.0.113.5:443", "0.0.0.0:8443"),
            "203.0.113.5:8443"
        );
        // IPv6 host literal: rsplit on ':' keeps the bracketed address intact.
        assert_eq!(
            advertised_quic_addr("[2001:db8::1]:443", "0.0.0.0:443"),
            "[2001:db8::1]:443"
        );
    }

    #[tokio::test]
    async fn bind_reality_listener_v6_is_dual_stack() {
        let l = bind_reality_listener("[::]:0").await.unwrap();
        assert!(l.local_addr().unwrap().is_ipv6());
    }

    #[tokio::test]
    async fn bind_reality_listener_v4_binds_v4() {
        let l = bind_reality_listener("127.0.0.1:0").await.unwrap();
        assert!(l.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn bind_reality_listener_v6_accepts_v4_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A dual-stack [::] listener must accept an IPv4 client (v4-mapped), so a
        // single bind serves both families.
        let l = bind_reality_listener("[::]:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        c.write_all(b"hey").await.unwrap();
        let mut got = [0u8; 3];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hey");
    }

    #[test]
    fn init_advertises_quic_on_public_host_not_bind_addr() {
        let dir = std::env::temp_dir().join(format!("leshiy-quic-adv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("server.toml");
        let out_s = out.to_str().unwrap();
        let res = init(InitOptions {
            host: "203.0.113.5:443",
            dest: "www.microsoft.com:443",
            listen: None,
            out: out_s,
            quic_listen: Some("0.0.0.0:443"),
            quic_domain: None,
            quic_cert: None,
            quic_key: None,
            connector: None,
            mtproxy: false,
            role: ServerRole::Single,
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
        })
        .unwrap();
        // The client URI must advertise the PUBLIC host, never the all-interfaces bind addr.
        assert!(
            res.uri.contains("quic=203.0.113.5:443"),
            "uri should advertise public host: {}",
            res.uri
        );
        assert!(
            !res.uri.contains("0.0.0.0"),
            "uri must not leak the bind addr: {}",
            res.uri
        );
        // The written config still BINDS on all interfaces.
        let cfg_txt = std::fs::read_to_string(&out).unwrap();
        assert!(
            cfg_txt.contains("quic_listen = \"0.0.0.0:443\""),
            "config should bind 0.0.0.0: {cfg_txt}"
        );
        // The QUIC SNI defaults to the dest hostname (not a bare example.com).
        assert!(
            res.uri.contains("qsni=www.microsoft.com"),
            "qsni should default to the dest host: {}",
            res.uri
        );
        assert!(!res.uri.contains("cdn.example.com"), "uri: {}", res.uri);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn init_quic_sni_override_is_used() {
        let dir = std::env::temp_dir().join(format!("leshiy-qsni-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("server.toml");
        let res = init(InitOptions {
            host: "203.0.113.5:443",
            dest: "www.microsoft.com:443",
            listen: None,
            out: out.to_str().unwrap(),
            quic_listen: Some("0.0.0.0:443"),
            quic_domain: Some("cdn.cloudflare.com"),
            quic_cert: None,
            quic_key: None,
            connector: None,
            mtproxy: false,
            role: ServerRole::Single,
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
        })
        .unwrap();
        assert!(
            res.uri.contains("qsni=cdn.cloudflare.com"),
            "explicit --quic-sni must win: {}",
            res.uri
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn init_entry_role_always_forces_strict_entry_in_config() {
        let dir = std::env::temp_dir().join(format!("leshiy-entry-strict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("entry.toml");
        let key = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let exit_uri = format!(
            "leshiy://{key}@198.51.100.7:443?sni=www.cloudflare.com&sid=0102030405060708&quic=198.51.100.7:443&qsni=www.cloudflare.com"
        );
        init(InitOptions {
            host: "203.0.113.9:443",
            dest: "www.microsoft.com:443",
            listen: None,
            out: out.to_str().unwrap(),
            quic_listen: None,
            quic_domain: None,
            quic_cert: None,
            quic_key: None,
            connector: Some(&exit_uri),
            mtproxy: false,
            role: ServerRole::Entry,
            // Even when caller passes strict_entry: false, ServerRole::Entry MUST force true!
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
        })
        .unwrap();
        let cfg: RealityServerConfig =
            toml::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(cfg.role, ServerRole::Entry);
        assert!(
            cfg.strict_entry,
            "ServerRole::Entry must always persist strict_entry = true"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn secret_file_is_owner_only_and_no_clobber() {
        let p = std::env::temp_dir().join(format!("leshiy-sec-{}.toml", std::process::id()));
        let ps = p.to_str().unwrap();
        let _ = std::fs::remove_file(&p);

        write_secret_file(ps, "key=secret").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600, got {mode:o}");

        // create_new must refuse to overwrite an existing identity file
        assert!(write_secret_file(ps, "key=other").is_err());

        std::fs::remove_file(&p).unwrap();
    }

    fn minimal_server_cfg() -> RealityServerConfig {
        RealityServerConfig {
            listen: "127.0.0.1:443".into(),
            dest: "www.microsoft.com:443".into(),
            dest_by_sni: Default::default(),
            server_names: vec!["www.microsoft.com".into()],
            static_private_key_b64: URL_SAFE_NO_PAD.encode([7u8; 32]),
            short_ids: vec![],
            max_time_diff_secs: 120,
            host: "127.0.0.1:443".into(),
            control_socket: None,
            user_db: None,
            quic_listen: None,
            quic_cert_path: None,
            quic_key_path: None,
            quic_domain: None,
            quic_cert_sha256: None,
            connector: None,
            allow_private_egress: true,
            masquerade_origin: None,
            mtproxy_secret: None,
            role: ServerRole::Single,
            strict_entry: false,
            resource_profile: leshiy_core::ResourceProfile::SmallVps,
            dns_domain: None,
            dns_listen_udp: None,
            dns_listen_tcp: None,
            dns_psk: None,
            dns_resolvers: Vec::new(),
            fingerprint: None,
            desync: None,
            quic_hop_ports: None,
            profile_label: None,
            experimental_features: Vec::new(),
            metrics_listen: None,
        }
    }

    /// AEGIS invariant (`Ingress != Egress`): `--strict-entry`, TOML `strict_entry = true`, OR
    /// `role = ServerRole::Entry` (from TOML or CLI) without a configured `connector` must
    /// install `BlackholeEgress` and refuse all direct TCP/UDP/ICMP outbound connections —
    /// even when `allow_private_egress = true` and `strict_entry = false` in TOML.
    #[tokio::test]
    async fn strict_entry_and_entry_role_without_connector_install_blackhole_egress() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().to_string();

        // 1. CLI override `--strict-entry`
        let cfg_cli = minimal_server_cfg();
        let built_cli = build_egress(&cfg_cli, None, true).await.unwrap();
        assert!(built_cli.strict_entry);
        assert!(built_cli.blocked);
        let err = match built_cli.egress.open(&target).await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("strict-entry CLI override must refuse direct TCP egress"),
        };
        assert!(
            err.contains(leshiy_reality::egress::BLACKHOLE_EGRESS_ERROR),
            "expected BlackholeEgress error, got: {err}"
        );
        assert!(built_cli.egress.open_udp(&target).await.is_err());
        assert!(built_cli.egress.open_icmp("127.0.0.1").await.is_err());

        // 2. TOML `strict_entry = true`
        let mut cfg_toml = minimal_server_cfg();
        cfg_toml.strict_entry = true;
        let built_toml = build_egress(&cfg_toml, None, false).await.unwrap();
        assert!(built_toml.strict_entry);
        assert!(built_toml.blocked);
        assert!(built_toml.egress.open(&target).await.is_err());

        // 3. TOML `role = Entry` with `strict_entry = false` MUST still forbid DirectEgress!
        let mut cfg_entry = minimal_server_cfg();
        cfg_entry.role = ServerRole::Entry;
        cfg_entry.strict_entry = false;
        let built_entry = build_egress(&cfg_entry, None, false).await.unwrap();
        assert!(built_entry.strict_entry);
        assert!(built_entry.blocked);
        let err = match built_entry.egress.open(&target).await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("Entry role without connector must NEVER fall back to DirectEgress"),
        };
        assert!(err.contains(leshiy_reality::egress::BLACKHOLE_EGRESS_ERROR));

        // 4. CLI `--role entry` on a `Single` config MUST also forbid DirectEgress!
        let built_cli_entry = build_egress(&cfg_cli, Some(ServerRole::Entry), false)
            .await
            .unwrap();
        assert!(built_cli_entry.strict_entry);
        assert!(built_cli_entry.blocked);
        assert!(built_cli_entry.egress.open(&target).await.is_err());

        // 5. Control: `Single` without strict_entry allows direct egress when permitted.
        let built_direct = build_egress(&cfg_cli, None, false).await.unwrap();
        assert!(!built_direct.strict_entry);
        assert!(!built_direct.blocked);
        assert!(built_direct.egress.open(&target).await.is_ok());
    }

    #[test]
    fn server_readiness_state_machine_transitions() {
        let metrics = Arc::new(ServerMetrics::new());

        // Starting -> Ready when all listeners succeed and egress is healthy.
        let mut t1 = ReadinessTracker::new(Some(metrics.clone()));
        assert_eq!(t1.state(), ServerReadiness::Starting);
        assert_eq!(metrics.readiness(), ServerReadiness::Starting);
        assert_eq!(
            t1.evaluate_startup(true, true, Vec::new(), false),
            ServerReadiness::Ready
        );
        assert_eq!(metrics.readiness(), ServerReadiness::Ready);
        assert!(t1.degradation_reasons().is_empty());

        // Starting -> Degraded when optional secondary listener fails while primary REALITY is up.
        let mut t2 = ReadinessTracker::new(Some(metrics.clone()));
        assert_eq!(
            t2.evaluate_startup(true, true, vec!["QUIC bind failed".into()], false),
            ServerReadiness::Degraded
        );
        assert_eq!(metrics.readiness(), ServerReadiness::Degraded);
        assert_eq!(t2.degradation_reasons(), &["QUIC bind failed"]);

        // Degraded -> Recovering -> Ready -> Stopping.
        t2.transition(ServerReadiness::Recovering);
        assert_eq!(t2.state(), ServerReadiness::Recovering);
        assert_eq!(metrics.readiness(), ServerReadiness::Recovering);
        t2.transition(ServerReadiness::Ready);
        assert_eq!(t2.state(), ServerReadiness::Ready);
        t2.transition(ServerReadiness::Stopping);
        assert_eq!(t2.state(), ServerReadiness::Stopping);
        assert_eq!(metrics.readiness(), ServerReadiness::Stopping);

        // Starting -> Degraded when Entry node has blocked egress (BlackholeEgress).
        let mut t3 = ReadinessTracker::new(None);
        assert_eq!(
            t3.evaluate_startup(true, true, Vec::new(), true),
            ServerReadiness::Degraded
        );
        assert!(
            t3.degradation_reasons()
                .iter()
                .any(|r| r.contains("BlackholeEgress"))
        );

        // Starting -> Unavailable when primary REALITY or required Exit QUIC listener fails.
        let mut t4 = ReadinessTracker::new(Some(metrics.clone()));
        assert_eq!(
            t4.evaluate_startup(false, true, Vec::new(), false),
            ServerReadiness::Unavailable
        );
        assert_eq!(metrics.readiness(), ServerReadiness::Unavailable);

        let mut t5 = ReadinessTracker::new(None);
        assert_eq!(
            t5.evaluate_startup(true, false, Vec::new(), false),
            ServerReadiness::Unavailable
        );
    }

    #[test]
    fn registry_limits_match_resource_profiles() {
        let small = registry_limits_for_profile(leshiy_core::ResourceProfile::SmallVps);
        assert_eq!(small.max_sessions, 128);
        assert_eq!(small.max_total_buffer_bytes, 128 * 1024 * 1024);
        assert_eq!(small.max_sessions_per_user, 8);
        assert_eq!(small.max_orphaned_sessions, 32);

        let std_lim = registry_limits_for_profile(leshiy_core::ResourceProfile::StandardVps);
        assert_eq!(std_lim.max_sessions, 512);
        assert_eq!(std_lim.max_total_buffer_bytes, 512 * 1024 * 1024);

        let perf = registry_limits_for_profile(leshiy_core::ResourceProfile::PerformanceVps);
        assert_eq!(perf.max_sessions, 1024);
        assert_eq!(perf.max_total_buffer_bytes, 1024 * 1024 * 1024);
    }

    #[test]
    fn quic_connection_limits_match_resource_profiles() {
        let small = quic_connection_limits_for_profile(leshiy_core::ResourceProfile::SmallVps);
        assert_eq!(small.max_conns, 128);
        assert_eq!(small.max_conns_per_ip, 16);
        assert_eq!(small.max_pending_handshakes, 32);

        let std_lim = quic_connection_limits_for_profile(leshiy_core::ResourceProfile::StandardVps);
        assert_eq!(std_lim.max_conns, 512);
        assert_eq!(std_lim.max_conns_per_ip, 32);
        assert_eq!(std_lim.max_pending_handshakes, 128);

        let perf = quic_connection_limits_for_profile(leshiy_core::ResourceProfile::PerformanceVps);
        assert_eq!(perf.max_conns, 1024);
        assert_eq!(perf.max_conns_per_ip, 64);
        assert_eq!(perf.max_pending_handshakes, 256);

        // Server options inherit profile limits, share the single session/egress semaphores, and
        // attach the privacy-safe datagram hook.
        let budgets = shared_admission_budgets_for_profile(leshiy_core::ResourceProfile::SmallVps);
        let opts = build_quic_server_options(leshiy_core::ResourceProfile::SmallVps, &budgets);
        assert_eq!(opts.connection_limits, small);
        assert!(opts.datagram_hook.is_some());
        assert!(Arc::ptr_eq(
            opts.shared_session_semaphore
                .as_ref()
                .expect("shared session semaphore wired"),
            &budgets.session_semaphore
        ));
        assert!(Arc::ptr_eq(
            opts.shared_egress_semaphore
                .as_ref()
                .expect("shared egress semaphore wired"),
            &budgets.egress_semaphore
        ));
    }

    #[test]
    fn shared_admission_budgets_match_resource_profiles_and_share_permits() {
        let small = shared_admission_budgets_for_profile(leshiy_core::ResourceProfile::SmallVps);
        assert_eq!(small.max_sessions, 128);
        assert_eq!(small.max_concurrent_egress, 256);
        assert_eq!(small.session_semaphore.available_permits(), 128);
        assert_eq!(small.egress_semaphore.available_permits(), 256);

        let std_b = shared_admission_budgets_for_profile(leshiy_core::ResourceProfile::StandardVps);
        assert_eq!(std_b.max_sessions, 512);
        assert_eq!(std_b.max_concurrent_egress, 1024);
        assert_eq!(std_b.session_semaphore.available_permits(), 512);
        assert_eq!(std_b.egress_semaphore.available_permits(), 1024);

        let perf =
            shared_admission_budgets_for_profile(leshiy_core::ResourceProfile::PerformanceVps);
        assert_eq!(perf.max_sessions, 1024);
        assert_eq!(perf.max_concurrent_egress, 2048);
        assert_eq!(perf.session_semaphore.available_permits(), 1024);
        assert_eq!(perf.egress_semaphore.available_permits(), 2048);

        // Acquiring from the shared budget immediately reduces permits seen by QUIC options, and
        // dropping releases them synchronously.
        let opts = build_quic_server_options(leshiy_core::ResourceProfile::SmallVps, &small);
        let q_sess = opts.shared_session_semaphore.as_ref().unwrap();
        let q_eg = opts.shared_egress_semaphore.as_ref().unwrap();
        let l2_sess = small
            .session_semaphore
            .clone()
            .try_acquire_many_owned(128)
            .unwrap();
        assert_eq!(q_sess.available_permits(), 0);
        assert!(q_sess.clone().try_acquire_owned().is_err());
        drop(l2_sess);
        assert_eq!(q_sess.available_permits(), 128);

        let l2_eg = small
            .egress_semaphore
            .clone()
            .try_acquire_many_owned(256)
            .unwrap();
        assert_eq!(q_eg.available_permits(), 0);
        assert!(q_eg.clone().try_acquire_owned().is_err());
        drop(l2_eg);
        assert_eq!(q_eg.available_permits(), 256);
    }

    #[tokio::test]
    async fn shared_admission_budgets_enforce_live_quic_session_and_egress_caps() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let echo_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_l.local_addr().unwrap().to_string();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let sid = [0x61; 8];
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        let pin = leshiy_quic::endpoint::cert_sha256(cert_der.as_ref());

        let budgets = SharedAdmissionBudgets {
            session_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            egress_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            max_sessions: 1,
            max_concurrent_egress: 1,
        };
        let opts = build_quic_server_options(leshiy_core::ResourceProfile::SmallVps, &budgets);
        let ep = leshiy_quic::endpoint::server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            vec![cert_der],
            key_der,
        )
        .unwrap();
        let addr = ep.local_addr().unwrap();
        let srv_task = tokio::spawn(leshiy_quic::server::serve_quic_on_endpoint_with_options(
            ep.clone(),
            Arc::new(InMemoryUserStore::from_short_ids([sid])),
            leshiy_quic::masquerade::Masquerade::default(),
            Arc::new(DirectEgress::allowing_private()),
            opts,
        ));

        // 1st QUIC connection occupies the single shared session permit.
        let conn = leshiy_quic::client::connect_quic(
            addr,
            "example.test",
            sid,
            leshiy_quic::endpoint::CertVerification::Pinned(pin),
        )
        .await
        .expect("first QUIC connection admitted");
        assert_eq!(budgets.session_semaphore.available_permits(), 0);

        // 2nd QUIC connection is silently ignored while the shared session cap is full.
        let second = tokio::time::timeout(
            Duration::from_millis(250),
            leshiy_quic::client::connect_quic(
                addr,
                "example.test",
                sid,
                leshiy_quic::endpoint::CertVerification::Pinned(pin),
            ),
        )
        .await;
        assert!(
            second.is_err(),
            "2nd QUIC conn must be rejected at shared cap=1"
        );

        // 1st egress tunnel occupies the single shared egress permit; 2nd gets HTTP 503.
        let (mut send1, mut recv1) = leshiy_quic::client::open_connect(&conn, &echo_addr)
            .await
            .expect("first egress tunnel admitted");
        assert_eq!(budgets.egress_semaphore.available_permits(), 0);
        let over = leshiy_quic::client::open_connect(&conn, &echo_addr).await;
        assert!(matches!(
            over,
            Err(leshiy_quic::QuicError::ConnectStatus(503))
        ));

        // Closing the 1st egress tunnel releases the egress permit immediately.
        send1.finish().await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), recv1.recv_data()).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while budgets.egress_semaphore.available_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("egress permit must release immediately on stream close");

        // Closing the connection releases the shared session permit immediately.
        drop(conn);
        ep.close(0u32.into(), b"done");
        tokio::time::timeout(Duration::from_secs(2), async {
            while budgets.session_semaphore.available_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("session permit must release immediately on connection close");

        srv_task.abort();
        echo_task.abort();
    }

    #[test]
    fn aegis_issuer_extras_preserves_all_extensions_on_uri_issuance() {
        let mut cfg = minimal_server_cfg();
        cfg.server_names = vec!["www.microsoft.com".into(), "www.apple.com".into()];
        cfg.fingerprint = Some("chrome120".into());
        cfg.desync = Some("split2".into());
        cfg.quic_hop_ports = Some((40000, 41000));
        cfg.dns_resolvers = vec!["1.1.1.1:53".into()];
        cfg.profile_label = Some("frankfurt".into());
        cfg.experimental_features = vec!["pq".into()];

        let psk = [0x33u8; 32];
        let dns_cfg = leshiy_dns::DnsServerConfig::new(
            "t.aegis.test",
            psk.to_vec(),
            Some("127.0.0.1:5353".parse().unwrap()),
            None,
        );
        let extras = build_aegis_issuer_extras(&cfg, Some(&dns_cfg));
        let issuer = UriIssuer {
            server_public: [0x11u8; 32],
            host: "203.0.113.5:443".into(),
            quic: Some(QuicEndpoint {
                addr: "203.0.113.5:443".into(),
                sni: "www.microsoft.com".into(),
                cert_sha256: Some([0x22u8; 32]),
            }),
            default_sni: Some("www.microsoft.com".into()),
        };
        let ctx = issuer.with_aegis(extras);
        let uri = ctx.issue_uri(&[1, 2, 3, 4, 5, 6, 7, 8], None, None);

        assert!(uri.contains("v=2"), "uri: {uri}");
        assert!(
            uri.contains("snis=www.microsoft.com,www.apple.com"),
            "uri: {uri}"
        );
        assert!(uri.contains("fp=chrome120"), "uri: {uri}");
        assert!(uri.contains("desync=split2"), "uri: {uri}");
        assert!(uri.contains("qhop=40000-41000"), "uri: {uri}");
        assert!(uri.contains("dns=t.aegis.test"), "uri: {uri}");
        assert!(uri.contains("dnsr=1.1.1.1:53"), "uri: {uri}");
        assert!(
            uri.contains(&format!("dnsk={}", hex::encode(psk))),
            "uri: {uri}"
        );
        assert!(uri.ends_with("#frankfurt"), "uri: {uri}");
    }

    #[test]
    fn build_dns_server_config_validates_and_merges_overrides() {
        let cfg = minimal_server_cfg();
        assert!(
            build_dns_server_config(&cfg, &ServerRunOverrides::default())
                .unwrap()
                .is_none()
        );

        let psk = "11".repeat(32);
        let overrides = ServerRunOverrides {
            role: None,
            strict_entry: false,
            resource_profile: None,
            dns_domain: Some("t.example.com".into()),
            dns_listen_udp: Some("127.0.0.1:5353".into()),
            dns_listen_tcp: Some("127.0.0.1:5354".into()),
            dns_psk: Some(psk.clone()),
            metrics_listen: None,
        };
        let built = build_dns_server_config(&cfg, &overrides)
            .unwrap()
            .expect("valid DNS config");
        assert_eq!(built.base_domain, "t.example.com");
        assert_eq!(built.psk, vec![0x11u8; 32]);
        assert_eq!(built.udp_bind, Some("127.0.0.1:5353".parse().unwrap()));
        assert_eq!(built.tcp_bind, Some("127.0.0.1:5354".parse().unwrap()));

        // Partial config (missing PSK or missing bind addr) must fail explicitly.
        assert!(
            build_dns_server_config(
                &cfg,
                &ServerRunOverrides {
                    dns_domain: Some("t.example.com".into()),
                    dns_listen_udp: Some("127.0.0.1:5353".into()),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            build_dns_server_config(
                &cfg,
                &ServerRunOverrides {
                    dns_domain: Some("t.example.com".into()),
                    dns_psk: Some(psk),
                    ..Default::default()
                }
            )
            .is_err()
        );
        // Short PSK must fail.
        assert!(
            build_dns_server_config(
                &cfg,
                &ServerRunOverrides {
                    dns_domain: Some("t.example.com".into()),
                    dns_listen_udp: Some("127.0.0.1:5353".into()),
                    dns_psk: Some("deadbeef".into()),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn synced_user_admin_derives_and_revokes_per_device_dns_credentials() {
        use leshiy_dns::auth::DnsCredentialStore as _;

        let master_psk = [0x55u8; 32];
        let alice: [u8; 8] = [0xaa; 8];
        let bob: [u8; 8] = [0xbb; 8];

        let base_store = Arc::new(InMemoryUserStore::from_short_ids([alice]));
        let creds = Arc::new(InMemoryDnsCredentials::new());
        seed_dns_credentials(base_store.as_ref(), &creds, &master_psk);

        let sessions = Arc::new(SessionRegistry::with_limits(registry_limits_for_profile(
            leshiy_core::ResourceProfile::SmallVps,
        )));
        let admin = SyncedUserAdmin::new(base_store, sessions, Some((creds.clone(), master_psk)));

        // Alice was seeded from UserStore with her derived per-device PSK.
        assert_eq!(
            creds.resolve_key(&alice),
            Some(derive_device_psk(&master_psk, &alice))
        );
        assert_eq!(creds.resolve_key(&bob), None);

        // Adding Bob syncs his derived per-device PSK into InMemoryDnsCredentials.
        admin.upsert(User {
            short_id: bob,
            enabled: true,
            expires_at: None,
            data_cap: None,
            rate_up: None,
            rate_down: None,
        });
        assert_eq!(
            creds.resolve_key(&bob),
            Some(derive_device_psk(&master_psk, &bob))
        );

        // Disabling Alice suspends her DNS access without touching Bob.
        assert!(admin.set_enabled(&alice, false));
        assert_eq!(creds.resolve_key(&alice), None);
        assert!(creds.resolve_key(&bob).is_some());

        // Re-enabling Alice restores her DNS access.
        assert!(admin.set_enabled(&alice, true));
        assert!(creds.resolve_key(&alice).is_some());

        // Removing Bob permanently revokes his DNS access.
        assert!(admin.remove(&bob));
        assert!(creds.is_revoked(&bob));
        assert_eq!(creds.resolve_key(&bob), None);
        assert!(creds.resolve_key(&alice).is_some());
    }

    #[tokio::test]
    async fn dns_tunnel_server_bridges_mux_streams_into_shared_egress() {
        use leshiy_client::Tunnel as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Spawn local TCP echo server.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let psk = [0x42u8; 32];
        let dns_cfg = leshiy_dns::DnsServerConfig::new(
            "t.unit.test",
            psk.to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        );
        let dns_server = leshiy_dns::DnsTunnelServer::bind(dns_cfg).await.unwrap();
        let udp_addr = dns_server.udp_local_addr().unwrap();

        let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
        let metrics = Arc::new(ServerMetrics::new());
        let srv_task = tokio::spawn(serve_dns_tunnel_server(dns_server, egress, metrics.clone()));

        let client_cfg = leshiy_dns::DnsClientConfig::new(
            "t.unit.test",
            psk.to_vec(),
            leshiy_dns::DnsTransportMode::Udp(udp_addr),
        );
        let tunnel = leshiy_client::DnsTunnel::connect_config(client_cfg)
            .await
            .expect("DNS tunnel client should connect");
        let stream = tunnel.open(&echo_addr).await.unwrap();
        stream
            .send(b"dns-tier4-ping".to_vec().into())
            .await
            .unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), stream.recv())
            .await
            .expect("echo timed out")
            .expect("echo recv failed");
        assert_eq!(got.as_ref(), b"dns-tier4-ping");
        let _ = stream.close().await;

        // Wait briefly for server-side stream close guard to settle.
        for _ in 0..50 {
            if metrics.snapshot().active_streams == 0 && metrics.snapshot().bytes_downloaded >= 14 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let snap = metrics.snapshot();
        assert!(snap.connection_attempts >= 1);
        assert!(snap.successful_connections >= 1);
        assert!(snap.bytes_uploaded >= 14);
        assert!(snap.bytes_downloaded >= 14);
        assert_eq!(snap.active_streams, 0);

        srv_task.abort();
    }

    #[tokio::test]
    async fn live_loopback_reality_traffic_increments_server_metrics_and_prometheus() {
        use leshiy_reality::config::{AegisProfile, ServerAuthConfig, format_aegis_uri};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;
        use tokio_rustls::rustls::{
            self,
            pki_types::{CertificateDer, PrivateKeyDer},
        };

        // 1. Self-signed TLS 1.3 dest server for REALITY camouflage.
        let dest_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(dest_cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(dest_cert.key_pair.serialize_der().into());
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let dest_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_l.local_addr().unwrap().to_string();
        let dest_task = tokio::spawn(async move {
            while let Ok((sock, _)) = dest_l.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acc.accept(sock).await;
                });
            }
        });

        // 2. Local TCP echo target.
        let echo_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_l.local_addr().unwrap().to_string();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // 3. REALITY server wired with SessionRegistry::from_resource_profile + live ServerMetrics.
        let sk_bytes = [0x29u8; 32];
        let sk = StaticSecret::from(sk_bytes);
        let pk = PublicKey::from(&sk).to_bytes();
        let short_id = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let auth = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(sk_bytes),
            server_names: ["localhost".to_string()].into_iter().collect(),
            short_ids: [short_id].into_iter().collect(),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let user_store: Arc<dyn UserStore> =
            Arc::new(InMemoryUserStore::from_short_ids([short_id]));
        let egress: Arc<dyn Egress> = Arc::new(DirectEgress::allowing_private());
        let cert = Arc::new(ServerCert::generate());
        let sessions = Arc::new(SessionRegistry::from_resource_profile(
            leshiy_core::ResourceProfile::SmallVps,
        ));
        let metrics = Arc::new(ServerMetrics::new());
        metrics.set_readiness(ServerReadiness::Ready);

        let srv_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_l.local_addr().unwrap().to_string();
        let srv_options = RealityServerOptions::new()
            .with_sessions(sessions)
            .with_metrics(metrics.clone());
        let srv_task = tokio::spawn(async move {
            let _ =
                run_reality_server_with_options(srv_l, auth, user_store, egress, cert, srv_options)
                    .await;
        });

        // 4. Connect a real client, send payload through the tunnel, verify round-trip, close stream.
        let profile = AegisProfile::new(srv_addr, pk, short_id, "localhost");
        let uri = format_aegis_uri(&profile);
        let parsed = leshiy_reality::config::RealityUri::parse(&uri).unwrap();
        let tunnel = leshiy_reality::client::connect_reality(&parsed.server_addr, parsed.client)
            .await
            .expect("REALITY client should connect");

        let payload = b"wave4b-live-reality-metrics-verification-payload";
        let stream = tunnel.open(&echo_addr).await.unwrap();
        stream.send(payload.to_vec().into()).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(5), stream.recv())
            .await
            .expect("echo timed out")
            .expect("echo recv failed");
        assert_eq!(echoed.as_ref(), payload);
        let _ = stream.close().await;
        drop(stream);
        drop(tunnel);

        // Wait until server-side stream close guard decrements active_streams back to 0.
        for _ in 0..100 {
            let snap = metrics.snapshot();
            if snap.active_streams == 0
                && snap.bytes_uploaded >= payload.len() as u64
                && snap.bytes_downloaded >= payload.len() as u64
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let snap = metrics.snapshot();
        assert!(
            snap.connection_attempts >= 1,
            "expected connection_attempts >= 1, got {snap:?}"
        );
        assert!(
            snap.successful_connections >= 1,
            "expected successful_connections >= 1, got {snap:?}"
        );
        assert!(
            snap.bytes_uploaded >= payload.len() as u64,
            "expected bytes_uploaded >= {}, got {snap:?}",
            payload.len()
        );
        assert!(
            snap.bytes_downloaded >= payload.len() as u64,
            "expected bytes_downloaded >= {}, got {snap:?}",
            payload.len()
        );
        assert_eq!(
            snap.active_streams, 0,
            "active_streams must balance back to 0 after stream close: {snap:?}"
        );

        let prom = metrics.render_prometheus();
        assert!(
            prom.contains(&format!(
                "leshiy_successful_connections_total {}\n",
                snap.successful_connections
            )),
            "prometheus output missing successful_connections:\n{prom}"
        );
        assert!(
            prom.contains(&format!(
                "leshiy_bytes_uploaded_total {}\n",
                snap.bytes_uploaded
            )),
            "prometheus output missing bytes_uploaded:\n{prom}"
        );
        assert!(
            prom.contains(&format!(
                "leshiy_bytes_downloaded_total {}\n",
                snap.bytes_downloaded
            )),
            "prometheus output missing bytes_downloaded:\n{prom}"
        );
        assert!(
            prom.contains("leshiy_active_streams 0\n"),
            "prometheus output missing balanced active_streams 0:\n{prom}"
        );

        srv_task.abort();
        echo_task.abort();
        dest_task.abort();
    }

    #[test]
    fn metrics_quic_user_store_records_auth_outcomes_and_usage_bytes() {
        let alice = [0xabu8; 8];
        let unknown = [0x00u8; 8];
        let inner: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::from_short_ids([alice]));
        let metrics = Arc::new(ServerMetrics::new());
        let wrapped = MetricsQuicUserStore {
            inner,
            metrics: metrics.clone(),
        };

        assert!(wrapped.authorize(&alice, 100).is_some());
        assert!(wrapped.authorize(&unknown, 100).is_none());
        wrapped.add_usage(&alice, 4096, 8192);
        assert!(wrapped.still_allowed(&alice, 100));

        let snap = metrics.snapshot();
        assert_eq!(snap.connection_attempts, 2);
        assert_eq!(snap.successful_connections, 1);
        assert_eq!(snap.failed_connections, 1);
        assert_eq!(snap.bytes_uploaded, 4096);
        assert_eq!(snap.bytes_downloaded, 8192);
    }

    #[tokio::test]
    async fn hand_edited_exit_role_without_quic_listen_is_rejected_at_startup() {
        let mut cfg = minimal_server_cfg();
        cfg.role = ServerRole::Exit;
        cfg.quic_listen = None;

        let err = validate_server_startup_config(&cfg, ServerRole::Exit).unwrap_err();
        assert!(
            format!("{err}").contains("ServerRole::Exit requires quic_listen to be configured"),
            "unexpected error: {err}"
        );

        // Blank/whitespace quic_listen is also rejected.
        cfg.quic_listen = Some("   ".into());
        assert!(validate_server_startup_config(&cfg, ServerRole::Exit).is_err());

        // Configured quic_listen passes validation.
        cfg.quic_listen = Some("0.0.0.0:443".into());
        assert!(validate_server_startup_config(&cfg, ServerRole::Exit).is_ok());

        // End-to-end startup check via run_with_overrides on a hand-edited TOML file.
        let dir = std::env::temp_dir().join(format!(
            "leshiy-exit-no-quic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("exit.toml");
        cfg.quic_listen = None;
        std::fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

        let run_err = run_with_overrides(cfg_path.to_str().unwrap(), ServerRunOverrides::default())
            .await
            .unwrap_err();
        assert!(
            format!("{run_err}").contains("ServerRole::Exit requires quic_listen to be configured"),
            "run_with_overrides must reject Exit without quic_listen: {run_err}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn supervisor_optional_quic_drop_transitions_degraded_recovering_ready_on_single() {
        let metrics = Arc::new(ServerMetrics::new());
        let mut readiness = ReadinessTracker::new(Some(metrics.clone()));
        assert_eq!(
            readiness.evaluate_startup(true, true, Vec::new(), false),
            ServerReadiness::Ready
        );

        let (state_tx, mut state_rx) = mpsc::unbounded_channel();
        let policy = SupervisionPolicy {
            max_restarts: 5,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        };
        let mut supervisor = ComponentSupervisor::new(policy).with_state_observer(state_tx);

        // Required REALITY stays running cleanly.
        supervisor.add_required(
            "reality",
            tokio::spawn(async {
                std::future::pending::<()>().await;
                Ok(())
            }),
        );

        // Optional QUIC (Single role) drops mid-run via trigger, then recovers cleanly on restart.
        let (drop_quic_tx, drop_quic_rx) = oneshot::channel::<()>();
        let restart_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let rc = restart_count.clone();
        let quic_restarter: ComponentRestarter = Arc::new(move || {
            let rc = rc.clone();
            Box::pin(async move {
                rc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(tokio::spawn(async {
                    std::future::pending::<()>().await;
                    Ok(())
                }))
            })
        });
        supervisor.add_optional(
            "quic",
            tokio::spawn(async move {
                let _ = drop_quic_rx.await;
                Err(anyhow::anyhow!("simulated QUIC UDP socket error"))
            }),
            Some(quic_restarter),
        );

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let sup_task = tokio::spawn(async move {
            let res = supervisor.run(&mut readiness, shutdown_rx).await;
            (res, readiness.state())
        });

        // Trigger mid-run optional QUIC crash.
        let _ = drop_quic_tx.send(());

        // Deterministically verify exact state sequence: Degraded -> Recovering -> Ready.
        let s1 = tokio::time::timeout(Duration::from_secs(2), state_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let s2 = tokio::time::timeout(Duration::from_secs(2), state_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let s3 = tokio::time::timeout(Duration::from_secs(2), state_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            vec![s1, s2, s3],
            vec![
                ServerReadiness::Degraded,
                ServerReadiness::Recovering,
                ServerReadiness::Ready,
            ]
        );
        assert_eq!(metrics.readiness(), ServerReadiness::Ready);
        assert_eq!(restart_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Shut down supervisor cleanly.
        let _ = shutdown_tx.send(());
        let (res, final_state) = sup_task.await.unwrap();
        assert!(res.is_ok());
        assert_eq!(final_state, ServerReadiness::Stopping);
        assert_eq!(metrics.readiness(), ServerReadiness::Stopping);
    }

    #[tokio::test]
    async fn supervisor_optional_component_stays_degraded_after_bounded_restart_exhaustion() {
        let metrics = Arc::new(ServerMetrics::new());
        let mut readiness = ReadinessTracker::new(Some(metrics.clone()));
        readiness.evaluate_startup(true, true, Vec::new(), false);

        let (state_tx, mut state_rx) = mpsc::unbounded_channel();
        let policy = SupervisionPolicy {
            max_restarts: 2,
            initial_backoff: Duration::from_millis(2),
            max_backoff: Duration::from_millis(5),
        };
        let mut supervisor = ComponentSupervisor::new(policy).with_state_observer(state_tx);
        supervisor.add_required(
            "reality",
            tokio::spawn(async {
                std::future::pending::<()>().await;
                Ok(())
            }),
        );

        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let att_clone = attempts.clone();
        let failing_restarter: ComponentRestarter = Arc::new(move || {
            let a = att_clone.clone();
            Box::pin(async move {
                a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err("port already in use".to_string())
            })
        });
        supervisor.add_optional(
            "dns",
            tokio::spawn(async { Err(anyhow::anyhow!("DNS UDP socket closed")) }),
            Some(failing_restarter),
        );

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let sup_task = tokio::spawn(async move {
            let res = supervisor.run(&mut readiness, shutdown_rx).await;
            (res, readiness.state())
        });

        // Initial exit -> Degraded, attempt 1 -> Recovering -> Degraded, attempt 2 -> Recovering -> Degraded.
        let mut observed = Vec::new();
        for _ in 0..5 {
            observed.push(
                tokio::time::timeout(Duration::from_secs(2), state_rx.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(
            observed,
            vec![
                ServerReadiness::Degraded,
                ServerReadiness::Recovering,
                ServerReadiness::Degraded,
                ServerReadiness::Recovering,
                ServerReadiness::Degraded,
            ]
        );
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(metrics.readiness(), ServerReadiness::Degraded);

        // No further recovery attempts after budget exhaustion.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), state_rx.recv())
                .await
                .is_err(),
            "supervisor must not retry beyond max_restarts"
        );

        let _ = shutdown_tx.send(());
        let (res, _) = sup_task.await.unwrap();
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn supervisor_required_exit_quic_drop_immediately_marks_unavailable_and_aborts_siblings()
    {
        let metrics = Arc::new(ServerMetrics::new());
        let mut readiness = ReadinessTracker::new(Some(metrics.clone()));
        readiness.evaluate_startup(true, true, Vec::new(), false);

        let (state_tx, mut state_rx) = mpsc::unbounded_channel();
        let mut supervisor =
            ComponentSupervisor::new(SupervisionPolicy::default()).with_state_observer(state_tx);

        // Sibling REALITY task tracks whether it was aborted on Exit QUIC crash.
        let sibling_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let flag = sibling_dropped.clone();
        supervisor.add_required(
            "reality",
            tokio::spawn(async move {
                let _guard = DropFlag(flag);
                std::future::pending::<()>().await;
                Ok(())
            }),
        );

        // On ServerRole::Exit, QUIC is registered as Required!
        let (drop_quic_tx, drop_quic_rx) = oneshot::channel::<()>();
        supervisor.add_required(
            "quic",
            tokio::spawn(async move {
                let _ = drop_quic_rx.await;
                Err(anyhow::anyhow!("Exit QUIC endpoint crashed"))
            }),
        );

        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let sup_task = tokio::spawn(async move {
            let res = supervisor.run(&mut readiness, shutdown_rx).await;
            (res, readiness.state())
        });

        let _ = drop_quic_tx.send(());

        let st = tokio::time::timeout(Duration::from_secs(2), state_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(st, ServerReadiness::Unavailable);

        let (res, final_state) = tokio::time::timeout(Duration::from_secs(2), sup_task)
            .await
            .unwrap()
            .unwrap();
        let err = res.expect_err("required Exit QUIC drop must return Err");
        assert!(format!("{err}").contains("required component 'quic' exited"));
        assert_eq!(final_state, ServerReadiness::Unavailable);
        assert_eq!(metrics.readiness(), ServerReadiness::Unavailable);

        // Verify sibling REALITY task was cleanly aborted.
        for _ in 0..50 {
            if sibling_dropped.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            sibling_dropped.load(std::sync::atomic::Ordering::SeqCst),
            "sibling tasks must be aborted when a required component fails"
        );
    }

    #[test]
    fn shared_admission_budgets_wire_same_semaphores_into_both_l1_and_l2_options() {
        let profile = leshiy_core::ResourceProfile::SmallVps;
        let budgets = shared_admission_budgets_for_profile(profile);
        let sessions = Arc::new(SessionRegistry::from_resource_profile(profile));
        let metrics = Arc::new(ServerMetrics::new());

        let quic_opts = build_quic_server_options(profile, &budgets);
        let reality_opts = build_reality_server_options(sessions, metrics, &budgets);

        let q_sess = quic_opts
            .shared_session_semaphore
            .as_ref()
            .expect("QUIC must share session semaphore");
        let r_sess = reality_opts
            .shared_session_semaphore
            .as_ref()
            .expect("REALITY must share session semaphore");
        assert!(
            Arc::ptr_eq(q_sess, r_sess),
            "L1 QUIC and L2 REALITY must share the exact same session semaphore instance"
        );
        assert_eq!(q_sess.available_permits(), 128);

        let q_eg = quic_opts
            .shared_egress_semaphore
            .as_ref()
            .expect("QUIC must share egress semaphore");
        let r_eg = reality_opts
            .shared_egress_semaphore
            .as_ref()
            .expect("REALITY must share egress semaphore");
        assert!(
            Arc::ptr_eq(q_eg, r_eg),
            "L1 QUIC and L2 REALITY must share the exact same egress semaphore instance"
        );
        assert_eq!(q_eg.available_permits(), 256);
    }

    #[tokio::test]
    async fn simultaneous_real_l1_and_l2_share_admission_budgets_with_continuity_migrations() {
        use leshiy_client::adapter::quic::QuicTunnel;
        use leshiy_client::stream::Bytes;
        use leshiy_client::transport::Tunnel;
        use leshiy_quic::client::{connect_quic, open_connect};
        use leshiy_quic::endpoint::{CertVerification, cert_sha256, server_endpoint};
        use leshiy_quic::masquerade::Masquerade;
        use leshiy_quic::server::serve_quic_on_endpoint_with_options;
        use leshiy_reality::client::{ClientDialOptions, connect_reality_with_options};
        use leshiy_reality::config::{ClientAuthConfig, ServerAuthConfig};
        use leshiy_reality::egress::DirectEgress;
        use leshiy_reality::handshake::ServerCert;
        use leshiy_reality::micro_pool::{connect_reality_resumable, dial_reality_carrier};
        use leshiy_reality::server::run_reality_server_with_options;
        use leshiy_reality::session_registry::SessionState;
        use leshiy_reality::user::InMemoryUserStore;
        use std::collections::HashSet;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use x25519_dalek::{PublicKey, StaticSecret};

        // 1. Spawn a real loopback TCP echo target for both L1 and L2 streams.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap().to_string();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // 2. Spawn a real loopback rustls dest for REALITY handshake borrowing.
        let sni = "www.example.com";
        let rcgen::CertifiedKey {
            cert: dest_cert,
            key_pair: dest_key,
        } = rcgen::generate_simple_self_signed(vec![sni.into()]).unwrap();
        let dest_tls = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(dest_cert.der().to_vec())],
            PrivateKeyDer::try_from(dest_key.serialize_der()).unwrap(),
        )
        .unwrap();
        let dest_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(dest_tls));
        let dest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_listener.local_addr().unwrap().to_string();
        let dest_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = dest_listener.accept().await else {
                    break;
                };
                let acc = dest_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(sock).await {
                        let mut b = [0u8; 256];
                        let _ = tls.read(&mut b).await;
                    }
                });
            }
        });

        // 3. Build ONE SharedAdmissionBudgets (2 sessions, 2 egress slots) shared by BOTH real
        //    L1 QUIC and real L2 REALITY servers via the production option builders.
        let budgets = SharedAdmissionBudgets {
            session_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
            egress_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
            max_sessions: 2,
            max_concurrent_egress: 2,
        };
        let profile = leshiy_core::ResourceProfile::SmallVps;
        let sessions = Arc::new(SessionRegistry::with_limits(RegistryLimits {
            max_sessions: 16,
            max_total_buffer_bytes: 16
                * leshiy_reality::session_registry::DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 16,
            max_orphaned_sessions: 16,
            orphan_ttl: Duration::from_millis(200),
        }));
        let metrics = Arc::new(ServerMetrics::new());
        let user_id = [0x77u8; 8];
        let store: Arc<dyn UserStore> = Arc::new(InMemoryUserStore::from_short_ids([user_id]));
        let egress: Arc<dyn leshiy_reality::egress::Egress> =
            Arc::new(DirectEgress::allowing_private());

        // Start real L1 QUIC server bound to `budgets`.
        let rcgen::CertifiedKey {
            cert: qcert,
            key_pair: qkey,
        } = rcgen::generate_simple_self_signed(vec!["shared-pool.test".into()]).unwrap();
        let qcert_der = CertificateDer::from(qcert.der().to_vec());
        let qpin = cert_sha256(qcert_der.as_ref());
        let qkey_der = PrivateKeyDer::try_from(qkey.serialize_der()).unwrap();
        let quic_ep =
            server_endpoint("127.0.0.1:0".parse().unwrap(), vec![qcert_der], qkey_der).unwrap();
        let quic_addr = quic_ep.local_addr().unwrap();
        let quic_opts = build_quic_server_options(profile, &budgets);
        let quic_srv = tokio::spawn(serve_quic_on_endpoint_with_options(
            quic_ep.clone(),
            store.clone(),
            Masquerade::default(),
            egress.clone(),
            quic_opts,
        ));

        // Start real L2 REALITY server bound to the EXACT SAME `budgets`.
        let reality_secret = [0x91u8; 32];
        let reality_public = PublicKey::from(&StaticSecret::from(reality_secret)).to_bytes();
        let reality_cfg = Arc::new(ServerAuthConfig {
            static_secret: Zeroizing::new(reality_secret),
            server_names: HashSet::from([sni.to_string()]),
            short_ids: HashSet::from([user_id]),
            max_time_diff: Duration::from_secs(120),
            dest: dest_addr,
            dest_by_sni: Default::default(),
            mtproxy: None,
        });
        let reality_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reality_addr = reality_listener.local_addr().unwrap().to_string();
        let reality_opts = build_reality_server_options(sessions.clone(), metrics, &budgets);
        let reality_srv = tokio::spawn(run_reality_server_with_options(
            reality_listener,
            reality_cfg,
            store,
            egress,
            Arc::new(ServerCert::generate()),
            reality_opts,
        ));

        let l2_client_cfg = || ClientAuthConfig {
            server_public: reality_public,
            short_id: user_id,
            sni: sni.into(),
        };

        // 4. Simultaneous real L1 + L2 consume both shared session permits (2 -> 1 -> 0).
        let l1_conn = connect_quic(
            quic_addr,
            "shared-pool.test",
            user_id,
            CertVerification::Pinned(qpin),
        )
        .await
        .expect("real L1 QUIC connection takes slot 1/2");
        assert_eq!(budgets.session_semaphore.available_permits(), 1);

        let (l2_conn, l2_ctrl) =
            connect_reality_resumable(&reality_addr, l2_client_cfg(), ClientDialOptions::default())
                .await
                .expect("real L2 Continuity connection takes slot 2/2");
        let l2_sid = l2_ctrl.session_id();
        assert_eq!(budgets.session_semaphore.available_permits(), 0);
        assert_eq!(
            sessions.lifecycle_state(&l2_sid),
            Some(SessionState::Active)
        );

        // 5. While pool is FULL (1 real L1 + 1 real L2), excess L1 AND excess L2 are BOTH rejected!
        assert!(
            tokio::time::timeout(
                Duration::from_millis(300),
                connect_quic(
                    quic_addr,
                    "shared-pool.test",
                    user_id,
                    CertVerification::Pinned(qpin),
                ),
            )
            .await
            .is_err(),
            "excess L1 QUIC must be rejected when shared L1+L2 session pool is full"
        );
        assert!(
            connect_reality_with_options(
                &reality_addr,
                l2_client_cfg(),
                ClientDialOptions::default(),
            )
            .await
            .is_err(),
            "excess L2 REALITY must be rejected when shared L1+L2 session pool is full"
        );

        // 6. Simultaneous real L1 + L2 egress sharing ONE 2-slot egress semaphore.
        let l1_tunnel = QuicTunnel::from_conn(l1_conn);
        let l1_stream = l1_tunnel
            .open(&echo_addr)
            .await
            .expect("real L1 TCP CONNECT takes egress slot 1/2");
        assert_eq!(budgets.egress_semaphore.available_permits(), 1);

        let l2_s = l2_conn
            .open(&echo_addr)
            .await
            .expect("real L2 TCP stream takes egress slot 2/2");
        l2_s.send(Bytes::from_static(b"l2-pre-migrate"))
            .await
            .unwrap();
        let l2_echo1 = tokio::time::timeout(Duration::from_secs(2), l2_s.recv_chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(l2_echo1.as_ref(), b"l2-pre-migrate");
        assert_eq!(budgets.egress_semaphore.available_permits(), 0);

        // Excess L1 gets HTTP 503; excess L2 resets cleanly without killing either session.
        assert!(matches!(
            open_connect(l1_tunnel.conn(), &echo_addr).await,
            Err(leshiy_quic::QuicError::ConnectStatus(503))
        ));
        let l2_over = l2_conn.open(&echo_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), l2_over.recv_chunk())
                .await
                .expect("excess L2 stream must reset promptly")
                .is_err()
        );
        drop(l2_over);

        // 7. Successful real L2 Continuity migration (epoch 1) WHILE pool is 100% full (0 session
        //    permits, 0 egress permits), with live L1 & L2 streams surviving across migration!
        let (mr1, mw1) = dial_reality_carrier(
            &reality_addr,
            &l2_client_cfg(),
            &ClientDialOptions::default(),
        )
        .await
        .expect("dial epoch-1 carrier");
        l2_ctrl
            .swap_carrier(mr1, mw1)
            .await
            .expect("epoch-1 migration must succeed at full shared L1+L2 pool");
        assert_eq!(l2_ctrl.epoch(), 1);
        assert_eq!(budgets.session_semaphore.available_permits(), 0);

        // Live L2 stream continues seamlessly across epoch-1 carrier handover!
        l2_s.send(Bytes::from_static(b"l2-post-ep1")).await.unwrap();
        let l2_echo2 = tokio::time::timeout(Duration::from_secs(2), l2_s.recv_chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(l2_echo2.as_ref(), b"l2-post-ep1");

        // 8. Cancelled migration at full pool (RAII MigrationGuard drop) followed by REPEATED
        //    migrations (epoch 2 and epoch 3)!
        {
            let _cancelled = sessions
                .begin_migration(&l2_sid, &user_id, 2)
                .expect("begin_migration at full pool");
            assert_eq!(
                sessions.lifecycle_state(&l2_sid),
                Some(SessionState::Resuming)
            );
        }
        // R4-04: dropping an uncommitted proactive MigrationGuard while the live carrier is still
        // Active restores SessionState::Active (no TTL eviction ticket on a healthy live carrier).
        assert_eq!(
            sessions.lifecycle_state(&l2_sid),
            Some(SessionState::Active)
        );

        for expected_epoch in [2u32, 3u32] {
            let (mr, mw) = dial_reality_carrier(
                &reality_addr,
                &l2_client_cfg(),
                &ClientDialOptions::default(),
            )
            .await
            .expect("dial repeated migration carrier");
            l2_ctrl
                .swap_carrier(mr, mw)
                .await
                .expect("repeated migration at full pool must succeed");
            assert_eq!(l2_ctrl.epoch(), expected_epoch);
            assert_eq!(budgets.session_semaphore.available_permits(), 0);
        }

        // Verify live L1 stream and migrated L2 stream BOTH still transfer cleanly.
        l1_stream.send(Bytes::from_static(b"l1-ok")).await.unwrap();
        let l1_chunk = tokio::time::timeout(Duration::from_secs(2), l1_stream.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(l1_chunk.as_ref(), b"l1-ok");
        l2_s.send(Bytes::from_static(b"l2-post-ep3")).await.unwrap();
        let l2_echo3 = tokio::time::timeout(Duration::from_secs(2), l2_s.recv_chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(l2_echo3.as_ref(), b"l2-post-ep3");

        // 9. Close streams and both real L1 + L2 sessions -> FULL slot release to baseline (2, 2).
        l1_stream.shutdown_write().await.unwrap();
        let _ = l1_stream.recv().await;
        drop(l1_stream);
        let _ = l2_s.reset().await;
        drop(l2_s);
        tokio::time::timeout(Duration::from_secs(3), async {
            while budgets.egress_semaphore.available_permits() != 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("closing real L1 and L2 streams must restore all egress permits");

        drop(l1_tunnel);
        l2_ctrl.close().await;
        drop(l2_conn);
        tokio::time::timeout(Duration::from_secs(3), async {
            while budgets.session_semaphore.available_permits() != 2 || !sessions.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("closing real L1 and L2 sessions must restore all shared session permits");

        quic_srv.abort();
        reality_srv.abort();
        dest_task.abort();
        echo_task.abort();
    }
}
