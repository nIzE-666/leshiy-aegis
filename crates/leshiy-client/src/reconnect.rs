//! `ReconnectingTunnel`: a [`Tunnel`] that transparently re-dials its upstream when the
//! underlying connection drops, so a long-lived session (notably the full-tunnel `tun`
//! engine) survives network blips without being torn down and rebuilt.
//!
//! The full-tunnel engine ([`leshiy_tun::TunEngine`]) takes a single `Arc<dyn Tunnel>` and
//! loops forever reading packets from the device; it never re-dials. So if the one tunnel it
//! was handed dies (WSL2 NAT reset, sleep/resume, idle eviction, …), every new flow's
//! `tunnel.open()` fails and the session wedges — new connections surface as "connection
//! refused" — until the user restarts. Wrapping the dialed tunnel in a `ReconnectingTunnel`
//! fixes that without touching the engine: the device, routes, and DNS stay in place while a
//! background task re-dials with backoff and swaps in the fresh tunnel.
//!
//! While a re-dial is in flight, `open`/`open_datagram` **hold briefly** (waiting for the new
//! tunnel) and then **fail closed** — a quick reconnect is invisible to apps, and a longer
//! outage fails the flow rather than leaking traffic outside the tunnel.
use crate::error::{ClientError, Result};
use crate::failover::{
    FailoverPool, extract_uri_server_addr, parse_literal_ip, resolve_hostname_ips,
    split_host_and_port,
};
use crate::failure::classify_client_error;
use crate::health::{NetworkFingerprint, TransportKind};
use crate::ladder::capture_deferred_dial;
use crate::settings::TransportPref;
use crate::stream::{DatagramFlow, ProxyStream};
use crate::supervisor::backoff_delay;
use crate::transport::{Transport, Tunnel};
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, sleep_until, timeout_at};

/// Interval at which live tunnel `rtt_micros()` is fed back into [`FailoverPool`].
const LIVE_RTT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Short bounded DNS lookup budget when resolving a failover candidate hostname prior to
/// `transport.dial()`, so a blackholed resolver under a dead TUN / Strict Kill Switch cannot
/// stall failover.
const PRE_DIAL_RESOLVE_TIMEOUT: Duration = Duration::from_millis(500);

/// Bounded wait when retiring an old live tunnel before dialing its replacement so in-flight
/// `open()` callers release their `Arc` clones and single-slot servers free the old session slot
/// before the next dial arrives (M3).
const RETIRE_TEARDOWN_BUDGET: Duration = Duration::from_millis(80);
const RETIRE_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// Consistent point-in-time snapshot of a [`ReconnectingTunnel`]'s live state for telemetry
/// samplers, synchronized with `network_epoch` transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconnectLiveSnapshot {
    pub reconnecting: bool,
    pub network_epoch: u64,
    pub tunnel_generation: u64,
    pub active_server_id: Option<String>,
    pub active_dial_generation: Option<u64>,
    pub remote_addr: Option<SocketAddr>,
    pub transport_kind: Option<TransportKind>,
    pub rtt_micros: Option<u64>,
}

/// Default reconnect tuning, matching the SOCKS supervisor's backoff
/// ([`crate::runtime::SupervisorConfig`]).
#[derive(Clone, Copy, Debug)]
pub struct ReconnectParams {
    /// Initial backoff between re-dial attempts.
    pub base: Duration,
    /// Backoff cap (`min(base * 2^attempt, max)`).
    pub max: Duration,
    /// Total deadline for TCP/UDP/ICMP opens, including attempts on the live tunnel and
    /// waiting for replacements, before failing closed.
    pub hold: Duration,
}

impl Default for ReconnectParams {
    fn default() -> Self {
        Self {
            base: Duration::from_millis(500),
            max: Duration::from_secs(30),
            hold: Duration::from_secs(5),
        }
    }
}

/// Aborts the wrapped task on drop, tying the reconnect supervisor's lifetime to the
/// `ReconnectingTunnel`: when the engine releases its `Arc`, the background re-dial loop stops
/// instead of running forever.
struct AbortOnDrop(JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A [`Tunnel`] that owns reconnection internally. Construct with [`ReconnectingTunnel::spawn`],
/// [`ReconnectingTunnel::spawn_with_kick`], or [`ReconnectingTunnel::spawn_with_failover`].
pub struct ReconnectingTunnel {
    /// The current live tunnel, or `None` while a re-dial is in flight. Republished by the
    /// background supervisor task; `open`/`open_datagram` read it and await changes.
    current: watch::Receiver<Option<Arc<dyn Tunnel>>>,
    /// Shared sender so synchronous callers such as [`Self::notify_network_change`] can
    /// immediately publish `None` before waking the supervisor, preventing new `open()` calls
    /// from racing onto a dying old-network tunnel before `supervise` swaps it out.
    current_tx: Arc<watch::Sender<Option<Arc<dyn Tunnel>>>>,
    /// Live connected upstream server IP (derived from `Tunnel::remote_addr().ip()`), updated
    /// on every reconnect/failover so TUN engines can refresh host bypass routes dynamically.
    server_ip: watch::Receiver<Option<IpAddr>>,
    /// Currently connected server ID when running with a [`FailoverPool`].
    active_server: Arc<Mutex<Option<String>>>,
    /// Exact dial generation committed for the currently published tunnel (when dialed via
    /// [`crate::RealTransport`] / [`crate::ladder::DeferredDialCommit`]), cleared on disconnect
    /// or network change so helper telemetry can enforce exact generation matching.
    active_dial_generation: Arc<Mutex<Option<u64>>>,
    /// Optional multi-server failover pool (TiredVPN `EndpointSelector` + `HealthHistory`).
    failover: Option<Arc<FailoverPool>>,
    /// Monotonic OS network epoch bumped under [`Self::publish_guard`] by
    /// [`Self::notify_network_change`] so stale-epoch dials are never published.
    network_epoch: Arc<AtomicU64>,
    /// Monotonic tunnel publication generation bumped under [`Self::publish_guard`] on every
    /// disconnect, network invalidation, and newly published tunnel so stale live-RTT reports from
    /// an earlier generation inside the SAME network epoch are always rejected (M4).
    tunnel_generation: Arc<AtomicU64>,
    /// Tiny synchronous guard serializing network-change invalidations against supervisor
    /// publication of newly dialed tunnels.
    publish_guard: Arc<Mutex<()>>,
    /// Kick handle used to force an immediate reconnect (e.g. on OS network change).
    kick: Arc<Notify>,
    hold: Duration,
    _task: AbortOnDrop,
}

impl ReconnectingTunnel {
    /// Wrap an already-dialed `seed` tunnel so subsequent drops auto-reconnect. The initial
    /// dial is the caller's responsibility (preserving its fail-fast semantics); this only
    /// handles re-dials after the seed — or a later tunnel — drops.
    pub fn spawn<T: Transport + 'static>(
        transport: T,
        uri: impl Into<String>,
        pref: TransportPref,
        seed: Arc<dyn Tunnel>,
        params: ReconnectParams,
    ) -> Arc<dyn Tunnel> {
        Self::spawn_with_kick(transport, uri, pref, seed, params, Arc::new(Notify::new()))
    }

    /// As [`spawn`](Self::spawn), but `kick` forces an immediate re-dial without waiting for the
    /// current tunnel to work out that it is dead.
    ///
    /// Android signals this when the default network changes. The old socket's source address is
    /// gone the moment Wi-Fi drops to cellular, but nothing on the wire says so — the peer simply
    /// stops being reachable — so the mux would burn its whole idle timeout discovering what the
    /// OS already told us. Callers that cannot observe network changes pass a `Notify` that never
    /// fires and behave exactly as before.
    pub fn spawn_with_kick<T: Transport + 'static>(
        transport: T,
        uri: impl Into<String>,
        pref: TransportPref,
        seed: Arc<dyn Tunnel>,
        params: ReconnectParams,
        kick: Arc<Notify>,
    ) -> Arc<Self> {
        let initial_ip = seed.remote_addr().map(|a| a.ip());
        let (tx, rx) = watch::channel(Some(seed.clone()));
        let tx = Arc::new(tx);
        let (ip_tx, ip_rx) = watch::channel(initial_ip);
        let network_epoch = Arc::new(AtomicU64::new(0));
        let tunnel_generation = Arc::new(AtomicU64::new(1));
        let publish_guard = Arc::new(Mutex::new(()));
        let active_dial_generation = Arc::new(Mutex::new(None));
        let uri = uri.into();
        let kick_for_task = Arc::clone(&kick);
        let task = tokio::spawn(supervise(
            transport,
            uri,
            pref,
            seed,
            params,
            Arc::clone(&tx),
            ip_tx,
            Arc::clone(&active_dial_generation),
            Arc::clone(&network_epoch),
            Arc::clone(&tunnel_generation),
            Arc::clone(&publish_guard),
            kick_for_task,
        ));
        Arc::new(ReconnectingTunnel {
            current: rx,
            current_tx: tx,
            server_ip: ip_rx,
            active_server: Arc::new(Mutex::new(None)),
            active_dial_generation,
            failover: None,
            network_epoch,
            tunnel_generation,
            publish_guard,
            kick,
            hold: params.hold,
            _task: AbortOnDrop(task),
        })
    }

    /// Spawn a [`ReconnectingTunnel`] backed by a multi-server [`FailoverPool`] (TiredVPN
    /// [`crate::EndpointSelector`] + [`crate::HealthHistory`] + per-network
    /// [`crate::NetworkProfileCache`]).
    ///
    /// On disconnect or network change:
    /// 1. Queries [`FailoverPool::select_ordered_candidates`] and dials candidates in priority
    ///    order via `transport.dial(&cand.uri, pref)` (which runs
    ///    [`crate::ConnectionManager::race_transports`] for [`crate::RealTransport`] in `Auto`);
    /// 2. Records failures and successes into `EndpointSelector` & `DecisionLog`, failing over
    ///    immediately from dead servers to healthy alternatives without backoff delay;
    /// 3. Announces each candidate's target [`IpAddr`] on [`Self::subscribe_server_ip`] **before**
    ///    dialing (so a watching `TunEngine` can refresh OS bypass routes and Strict Kill Switch
    ///    allowlists before packets leave the host), and reconciles with `tunnel.remote_addr()`
    ///    after `dial()` succeeds if the connected peer IP differs;
    /// 4. Periodically feeds live `rtt_micros()` back into `EndpointSelector`.
    pub fn spawn_with_failover<T: Transport + 'static>(
        transport: T,
        pool: Arc<FailoverPool>,
        pref: TransportPref,
        seed_uri_id: impl Into<String>,
        seed_tunnel: Arc<dyn Tunnel>,
        params: ReconnectParams,
        kick: Arc<Notify>,
    ) -> Arc<Self> {
        let seed_id = seed_uri_id.into();
        pool.set_active_server(&seed_id);
        let initial_ip = seed_tunnel.remote_addr().map(|a| a.ip());
        let (tx, rx) = watch::channel(Some(seed_tunnel.clone()));
        let tx = Arc::new(tx);
        let (ip_tx, ip_rx) = watch::channel(initial_ip);
        let active_server = Arc::new(Mutex::new(Some(seed_id.clone())));
        let initial_dial_gen = pool
            .cache()
            .active_dial_info()
            .filter(|info| {
                info.server_addr == seed_id
                    || pool
                        .candidate_by_id(&seed_id)
                        .is_some_and(|c| c.uri.contains(&info.server_addr))
            })
            .map(|info| info.dial_generation);
        let active_dial_generation = Arc::new(Mutex::new(initial_dial_gen));
        let network_epoch = Arc::new(AtomicU64::new(0));
        let tunnel_generation = Arc::new(AtomicU64::new(1));
        let publish_guard = Arc::new(Mutex::new(()));
        let task = tokio::spawn(supervise_failover(
            transport,
            Arc::clone(&pool),
            pref,
            seed_id,
            seed_tunnel,
            params,
            Arc::clone(&tx),
            ip_tx,
            Arc::clone(&active_server),
            Arc::clone(&active_dial_generation),
            Arc::clone(&network_epoch),
            Arc::clone(&tunnel_generation),
            Arc::clone(&publish_guard),
            Arc::clone(&kick),
        ));
        Arc::new(ReconnectingTunnel {
            current: rx,
            current_tx: tx,
            server_ip: ip_rx,
            active_server,
            active_dial_generation,
            failover: Some(pool),
            network_epoch,
            tunnel_generation,
            publish_guard,
            kick,
            hold: params.hold,
            _task: AbortOnDrop(task),
        })
    }

    /// Whether the supervisor is currently dialing or backing off without a live tunnel.
    pub fn is_reconnecting(&self) -> bool {
        self.current.borrow().is_none()
    }

    /// Subscribe to upstream server [`IpAddr`] updates (announced prior to failover dials so OS
    /// bypass routes / Strict Kill Switch allowlists can be refreshed before packets are sent, and
    /// reconciled with the connected peer address after `dial()` succeeds).
    pub fn subscribe_server_ip(&self) -> watch::Receiver<Option<IpAddr>> {
        self.server_ip.clone()
    }

    /// Return the currently connected failover candidate ID, if running with a [`FailoverPool`].
    pub fn active_server_id(&self) -> Option<String> {
        self.active_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return the exact committed dial generation for the currently live tunnel, if any.
    pub fn active_dial_generation(&self) -> Option<u64> {
        *self
            .active_dial_generation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Return the current monotonic OS network epoch observed by this tunnel supervisor.
    pub fn network_epoch(&self) -> u64 {
        self.network_epoch.load(Ordering::Acquire)
    }

    /// Return the current monotonic tunnel publication generation observed by this supervisor.
    pub fn tunnel_generation(&self) -> u64 {
        self.tunnel_generation.load(Ordering::Acquire)
    }

    /// Capture a consistent snapshot of the live tunnel's state synchronized with `network_epoch`
    /// and `tunnel_generation`.
    pub fn live_telemetry_snapshot(&self) -> ReconnectLiveSnapshot {
        let (tunnel_opt, epoch, tun_gen, active_server_id, active_dial_generation) = {
            let _guard = self.publish_guard.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = self.network_epoch.load(Ordering::Acquire);
            let tun_gen = self.tunnel_generation.load(Ordering::Acquire);
            let tunnel_opt = self.current_tx.borrow().clone();
            let active_server_id = self
                .active_server
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let active_dial_generation = *self
                .active_dial_generation
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                tunnel_opt,
                epoch,
                tun_gen,
                active_server_id,
                active_dial_generation,
            )
        };
        let (remote_addr, transport_kind, rtt_micros) = match tunnel_opt.as_ref() {
            Some(t) => (t.remote_addr(), t.transport_kind(), t.rtt_micros()),
            None => (None, None, None),
        };
        let still_same_state = self.network_epoch.load(Ordering::Acquire) == epoch
            && self.tunnel_generation.load(Ordering::Acquire) == tun_gen;
        if !still_same_state {
            return ReconnectLiveSnapshot {
                reconnecting: true,
                network_epoch: self.network_epoch.load(Ordering::Acquire),
                tunnel_generation: self.tunnel_generation.load(Ordering::Acquire),
                active_server_id: None,
                active_dial_generation: None,
                remote_addr: None,
                transport_kind: None,
                rtt_micros: None,
            };
        }
        ReconnectLiveSnapshot {
            reconnecting: tunnel_opt.is_none(),
            network_epoch: epoch,
            tunnel_generation: tun_gen,
            active_server_id,
            active_dial_generation,
            remote_addr,
            transport_kind,
            rtt_micros,
        }
    }

    /// Report live tunnel RTT into the attached [`FailoverPool`] ONLY if `expected_epoch` matches
    /// `self.network_epoch`, `expected_dial_generation` matches the currently published tunnel's
    /// exact committed dial generation, `active_server` matches `server_id`, and a live tunnel is
    /// published under `publish_guard` (M4).
    pub fn report_live_rtt_for_epoch(
        &self,
        expected_epoch: u64,
        expected_dial_generation: Option<u64>,
        server_id: &str,
        rtt_ms: f64,
        kind: TransportKind,
    ) -> bool {
        let Some(ref pool) = self.failover else {
            return false;
        };
        let _guard = self.publish_guard.lock().unwrap_or_else(|e| e.into_inner());
        if self.network_epoch.load(Ordering::Acquire) != expected_epoch
            || self.current_tx.borrow().is_none()
        {
            return false;
        }
        let current_dial_gen = *self
            .active_dial_generation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if current_dial_gen != expected_dial_generation {
            return false;
        }
        if self
            .active_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            != Some(server_id)
        {
            return false;
        }
        pool.report_live_rtt(server_id, rtt_ms, kind);
        true
    }

    /// Report live tunnel RTT bound to an exact [`ReconnectLiveSnapshot`], validating
    /// `network_epoch`, `tunnel_generation`, `active_dial_generation`, `active_server`, and live
    /// tunnel presence atomically under `publish_guard` (M4).
    pub fn report_live_rtt_for_snapshot(
        &self,
        snapshot: &ReconnectLiveSnapshot,
        server_id: &str,
        rtt_ms: f64,
        kind: TransportKind,
    ) -> bool {
        if snapshot.reconnecting {
            return false;
        }
        let Some(ref pool) = self.failover else {
            return false;
        };
        let _guard = self.publish_guard.lock().unwrap_or_else(|e| e.into_inner());
        if self.network_epoch.load(Ordering::Acquire) != snapshot.network_epoch
            || self.tunnel_generation.load(Ordering::Acquire) != snapshot.tunnel_generation
            || self.current_tx.borrow().is_none()
        {
            return false;
        }
        let current_dial_gen = *self
            .active_dial_generation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if current_dial_gen != snapshot.active_dial_generation {
            return false;
        }
        if self
            .active_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            != Some(server_id)
        {
            return false;
        }
        pool.report_live_rtt(server_id, rtt_ms, kind);
        true
    }

    /// Return the attached [`FailoverPool`], if constructed via [`Self::spawn_with_failover`].
    pub fn failover_pool(&self) -> Option<Arc<FailoverPool>> {
        self.failover.clone()
    }

    /// Notify that the active OS network changed to `fp`: updates BOTH
    /// [`crate::NetworkProfileCache`] and [`crate::EndpointSelector`] (when a [`FailoverPool`]
    /// is attached), synchronously invalidates the stale old-network tunnel so new `open()` calls
    /// hold cleanly for the re-dialed tunnel, and kicks an immediate reconnect on the new network.
    pub fn notify_network_change(&self, fp: NetworkFingerprint) {
        {
            let _guard = self.publish_guard.lock().unwrap_or_else(|e| e.into_inner());
            self.network_epoch.fetch_add(1, Ordering::AcqRel);
            self.tunnel_generation.fetch_add(1, Ordering::AcqRel);
            let retired_gen = self
                .active_dial_generation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(ref pool) = self.failover {
                let cache = pool.cache();
                if let Some(gen_id) = retired_gen {
                    cache.invalidate_active_connection_generation_id(gen_id);
                }
                let cache_epoch_before = cache.network_epoch();
                pool.on_network_changed(fp);
                if cache.network_epoch() == cache_epoch_before {
                    // Same-fingerprint OS network change (e.g. interface flap / IP renewal):
                    // still bump cache epoch so in-flight dials and stale ActiveDialInfo invalidate.
                    cache.bump_network_epoch();
                }
            }
            self.current_tx.send_if_modified(|cur| cur.take().is_some());
        }
        self.kick.notify_one();
    }
}

fn default_transport_kind(pref: TransportPref) -> TransportKind {
    match pref {
        TransportPref::Quic | TransportPref::Dns => TransportKind::Udp,
        TransportPref::Tcp | TransportPref::MicroPool | TransportPref::Auto => TransportKind::Tcp,
    }
}

/// Publish `ip` on `ip_tx` if it differs from the currently published value, returning `true`
/// when watchers were notified.
fn publish_ip(ip_tx: &watch::Sender<Option<IpAddr>>, ip: IpAddr) -> bool {
    ip_tx.send_if_modified(|cur| {
        let next = Some(ip);
        if *cur != next {
            *cur = next;
            true
        } else {
            false
        }
    })
}

fn publish_server_ip(ip_tx: &watch::Sender<Option<IpAddr>>, tunnel: &dyn Tunnel) {
    if let Some(ip) = tunnel.remote_addr().map(|a| a.ip()) {
        publish_ip(ip_tx, ip);
    }
}

/// Extract or resolve the candidate server's target [`IpAddr`] from `uri` prior to calling
/// `transport.dial()`.
///
/// Performs a fast non-blocking parse for literal IPv4 / bracketed IPv6 hosts first, falling back
/// to a short bounded `tokio::net::lookup_host` when the host is a DNS hostname.
async fn extract_uri_ip(uri: &str) -> Option<IpAddr> {
    let server_addr = extract_uri_server_addr(uri)?;
    if let Some(ip) = parse_literal_ip(server_addr) {
        return Some(ip);
    }
    let (host, port) = split_host_and_port(server_addr)?;
    resolve_hostname_ips(host, port, PRE_DIAL_RESOLVE_TIMEOUT)
        .await
        .into_iter()
        .next()
}

/// Retire and drop an old tunnel before dialing its replacement so its underlying transport
/// sockets/keepalives close and single-slot servers release the old session slot (M3).
///
/// Waits briefly (strictly bounded by [`RETIRE_TEARDOWN_BUDGET`]) for any in-flight `open()`
/// tasks woken by `tx -> None` to release their `Arc<dyn Tunnel>` clones so `Drop` runs before
/// the replacement dial starts.
async fn retire_tunnel(old: Arc<dyn Tunnel>) {
    let weak = Arc::downgrade(&old);
    drop(old);
    let deadline = Instant::now() + RETIRE_TEARDOWN_BUDGET;
    tokio::task::yield_now().await;
    while weak.strong_count() > 0 && Instant::now() < deadline {
        tokio::time::sleep(RETIRE_POLL_INTERVAL).await;
    }
    if weak.strong_count() == 0 {
        tokio::task::yield_now().await;
    }
}

/// Background loop: wait for the live tunnel to drop, then re-dial with capped exponential
/// backoff, republishing the new tunnel each time it succeeds. Exits when the wrapper is
/// dropped (the `watch::Sender` send fails) or aborted.
#[allow(clippy::too_many_arguments)]
async fn supervise<T: Transport>(
    transport: T,
    uri: String,
    pref: TransportPref,
    seed: Arc<dyn Tunnel>,
    params: ReconnectParams,
    tx: Arc<watch::Sender<Option<Arc<dyn Tunnel>>>>,
    ip_tx: watch::Sender<Option<IpAddr>>,
    active_dial_generation: Arc<Mutex<Option<u64>>>,
    network_epoch: Arc<AtomicU64>,
    tunnel_generation: Arc<AtomicU64>,
    publish_guard: Arc<Mutex<()>>,
    kick: Arc<Notify>,
) {
    let mut current: Option<Arc<dyn Tunnel>> = Some(seed);
    loop {
        if let Some(live) = current.as_ref() {
            // Either the tunnel worked out it was dead, or the host told us the ground moved under it.
            tokio::select! {
                biased;
                () = kick.notified() => tracing::info!("network changed; forcing reconnect"),
                () = live.closed() => tracing::warn!("tunnel dropped; reconnecting"),
            }
        }
        // Publish "no tunnel" so in-flight `open()`s hold rather than hit a dead/retiring tunnel.
        // If all receivers are gone the wrapper was dropped — stop.
        {
            let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
            if tx.is_closed() {
                return;
            }
            tunnel_generation.fetch_add(1, Ordering::AcqRel);
            *active_dial_generation
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            tx.send_if_modified(|cur| cur.take().is_some());
        }
        // M3: Retire & drop the old session BEFORE redialing so its keepalives stop and any
        // single-slot server frees its session slot before the replacement dial arrives.
        if let Some(old) = current.take() {
            retire_tunnel(old).await;
        }
        // Re-dial with capped exponential backoff until it succeeds.
        let mut attempt = 0u32;
        loop {
            let dial_epoch = network_epoch.load(Ordering::Acquire);
            let (result, deferred_commit) = tokio::select! {
                // Consume network changes before accepting a result from the old network.
                biased;
                () = kick.notified() => {
                    attempt = 0;
                    continue;
                }
                res = capture_deferred_dial(transport.dial(&uri, pref)) => res,
            };
            match result {
                Ok(tunnel) => {
                    let tunnel: Arc<dyn Tunnel> = Arc::from(tunnel);
                    let publish_outcome = {
                        let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
                        if network_epoch.load(Ordering::Acquire) != dial_epoch {
                            if let Some(commit) = deferred_commit {
                                commit.discard();
                            }
                            Err(tunnel)
                        } else {
                            let committed_gen = match deferred_commit {
                                Some(commit) => commit.apply_if_epoch_current().ok(),
                                None => Some(None),
                            };
                            match committed_gen {
                                None => Err(tunnel),
                                Some(gen_id) => {
                                    tunnel_generation.fetch_add(1, Ordering::AcqRel);
                                    *active_dial_generation
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner()) = gen_id;
                                    publish_server_ip(&ip_tx, tunnel.as_ref());
                                    if tx.send(Some(tunnel.clone())).is_err() {
                                        return; // wrapper dropped
                                    }
                                    Ok(tunnel)
                                }
                            }
                        }
                    };
                    match publish_outcome {
                        Ok(tunnel) => {
                            current = Some(tunnel);
                            tracing::info!("tunnel reconnected");
                            break;
                        }
                        Err(stale_tunnel) => {
                            retire_tunnel(stale_tunnel).await;
                            tracing::debug!(
                                dial_epoch,
                                current_epoch = network_epoch.load(Ordering::Acquire),
                                "discarding stale-epoch tunnel dial result after network change"
                            );
                            attempt = 0;
                            continue;
                        }
                    }
                }
                Err(_) => {
                    let stale = {
                        let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
                        if network_epoch.load(Ordering::Acquire) != dial_epoch {
                            if let Some(commit) = deferred_commit {
                                commit.discard();
                            }
                            true
                        } else if let Some(commit) = deferred_commit {
                            commit.apply_if_epoch_current().is_err()
                        } else {
                            false
                        }
                    };
                    if stale {
                        attempt = 0;
                        continue;
                    }
                    let delay = backoff_delay(attempt, params.base, params.max);
                    tracing::debug!(attempt, ?delay, "reconnect dial failed; backing off");
                    attempt = attempt.saturating_add(1);
                    tokio::select! {
                        biased;
                        () = kick.notified() => attempt = 0,
                        () = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    }
}

/// Multi-server failover reconnect supervisor backed by [`FailoverPool`].
#[allow(clippy::too_many_arguments)]
async fn supervise_failover<T: Transport>(
    transport: T,
    pool: Arc<FailoverPool>,
    pref: TransportPref,
    seed_id: String,
    seed: Arc<dyn Tunnel>,
    params: ReconnectParams,
    tx: Arc<watch::Sender<Option<Arc<dyn Tunnel>>>>,
    ip_tx: watch::Sender<Option<IpAddr>>,
    active_server: Arc<Mutex<Option<String>>>,
    active_dial_generation: Arc<Mutex<Option<u64>>>,
    network_epoch: Arc<AtomicU64>,
    tunnel_generation: Arc<AtomicU64>,
    publish_guard: Arc<Mutex<()>>,
    kick: Arc<Notify>,
) {
    let mut current: Option<Arc<dyn Tunnel>> = Some(seed);
    let mut current_id = seed_id;
    let mut current_epoch = network_epoch.load(Ordering::Acquire);
    let mut current_tunnel_gen = tunnel_generation.load(Ordering::Acquire);
    let mut rtt_poll = tokio::time::interval_at(
        Instant::now() + LIVE_RTT_POLL_INTERVAL,
        LIVE_RTT_POLL_INTERVAL,
    );
    rtt_poll.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        // Wait for disconnect or network change while periodically feeding live RTT into
        // EndpointSelector and observing dynamic peer IP updates.
        if let Some(live) = current.as_ref() {
            loop {
                tokio::select! {
                    biased;
                    () = kick.notified() => {
                        tracing::info!(server = %current_id, "network changed; forcing failover reconnect");
                        break;
                    }
                    () = live.closed() => {
                        tracing::warn!(server = %current_id, "tunnel dropped; starting failover reconnect");
                        break;
                    }
                    _ = rtt_poll.tick() => {
                        let rtt = live.rtt_micros();
                        let kind = live.transport_kind().unwrap_or_else(|| default_transport_kind(pref));
                        let peer_ip = live.remote_addr().map(|a| a.ip());
                        let still_current = {
                            let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
                            if network_epoch.load(Ordering::Acquire) != current_epoch
                                || tunnel_generation.load(Ordering::Acquire) != current_tunnel_gen
                            {
                                false
                            } else {
                                if let Some(us) = rtt {
                                    pool.report_live_rtt(&current_id, (us as f64) / 1000.0, kind);
                                }
                                if let Some(ip) = peer_ip {
                                    publish_ip(&ip_tx, ip);
                                }
                                true
                            }
                        };
                        if !still_current {
                            break;
                        }
                    }
                }
            }
        }

        // Publish "no tunnel" so in-flight `open()`s hold rather than hit a dead/retiring tunnel.
        {
            let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
            if tx.is_closed() {
                return;
            }
            tunnel_generation.fetch_add(1, Ordering::AcqRel);
            if let Some(retired_gen) = active_dial_generation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                pool.cache()
                    .invalidate_active_connection_generation_id(retired_gen);
            }
            tx.send_if_modified(|cur| cur.take().is_some());
        }

        // M3: Retire & drop the old session BEFORE redialing so its keepalives stop and any
        // single-slot server frees its session slot before the next candidate dial arrives.
        if let Some(old) = current.take() {
            retire_tunnel(old).await;
        }

        let mut attempt = 0u32;
        'reconnect: loop {
            let pass_epoch = network_epoch.load(Ordering::Acquire);
            let candidates = pool.select_ordered_candidates();
            let mut kicked_mid_pass = false;

            for cand in candidates {
                if network_epoch.load(Ordering::Acquire) != pass_epoch {
                    attempt = 0;
                    kicked_mid_pass = true;
                    break;
                }
                // Under an active Strict System VPN, announce the candidate's target IP on
                // `ip_tx` BEFORE dialing so a watching `TunEngine` can add its bypass route and
                // firewall allowlist rule before packets leave the host (avoiding TUN-loop /
                // Strict Kill Switch deadlock on backup VPS or DNS rotation).
                let candidate_ip = tokio::select! {
                    biased;
                    () = kick.notified() => {
                        attempt = 0;
                        kicked_mid_pass = true;
                        break;
                    }
                    ip = extract_uri_ip(&cand.uri) => ip,
                };
                // Guard pre-dial IP publication under `publish_guard` against concurrent
                // `network_epoch` changes so stale-epoch candidate IPs are never announced late.
                let announced = {
                    let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
                    if network_epoch.load(Ordering::Acquire) != pass_epoch {
                        Err(())
                    } else {
                        Ok(candidate_ip.is_some_and(|ip| publish_ip(&ip_tx, ip)))
                    }
                };
                match announced {
                    Err(()) => {
                        attempt = 0;
                        kicked_mid_pass = true;
                        break;
                    }
                    Ok(true) => {
                        if let Some(candidate_ip) = candidate_ip {
                            tracing::debug!(
                                server = %cand.id,
                                %candidate_ip,
                                "announced failover candidate server IP prior to dial"
                            );
                        }
                        // Yield briefly so a watching `TunEngine` task observes the pre-dial update
                        // before `transport.dial()` transmits its first packet.
                        tokio::task::yield_now().await;
                    }
                    Ok(false) => {}
                }
                if network_epoch.load(Ordering::Acquire) != pass_epoch {
                    attempt = 0;
                    kicked_mid_pass = true;
                    break;
                }

                let dial_epoch = network_epoch.load(Ordering::Acquire);
                let dial_started = std::time::Instant::now();
                let (dial_res, deferred_commit) = tokio::select! {
                    biased;
                    () = kick.notified() => {
                        attempt = 0;
                        kicked_mid_pass = true;
                        break;
                    }
                    res = capture_deferred_dial(transport.dial(&cand.uri, pref)) => res,
                };

                match dial_res {
                    Ok(tunnel) => {
                        let tunnel: Arc<dyn Tunnel> = Arc::from(tunnel);
                        let kind = tunnel
                            .transport_kind()
                            .unwrap_or_else(|| default_transport_kind(pref));
                        let rtt_ms = tunnel
                            .rtt_micros()
                            .map(|us| (us as f64) / 1000.0)
                            .unwrap_or_else(|| dial_started.elapsed().as_secs_f64() * 1000.0);

                        let publish_outcome = {
                            let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
                            if network_epoch.load(Ordering::Acquire) != dial_epoch {
                                if let Some(commit) = deferred_commit {
                                    commit.discard();
                                }
                                Err(tunnel)
                            } else {
                                let committed_gen = match deferred_commit {
                                    Some(commit) => commit.apply_if_epoch_current().ok(),
                                    None => Some(None),
                                };
                                match committed_gen {
                                    None => Err(tunnel),
                                    Some(gen_id) => {
                                        let next_tun_gen =
                                            tunnel_generation.fetch_add(1, Ordering::AcqRel) + 1;
                                        pool.report_dial_success(&cand.id, rtt_ms, kind);
                                        *active_server.lock().unwrap_or_else(|e| e.into_inner()) =
                                            Some(cand.id.clone());
                                        *active_dial_generation
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) = gen_id;
                                        // Reconcile with the actual connected peer IP if it differs
                                        // from the pre-dial IP (e.g. Happy Eyeballs).
                                        publish_server_ip(&ip_tx, tunnel.as_ref());
                                        if tx.send(Some(tunnel.clone())).is_err() {
                                            return; // wrapper dropped
                                        }
                                        Ok((tunnel, next_tun_gen))
                                    }
                                }
                            }
                        };
                        match publish_outcome {
                            Ok((tunnel, next_tun_gen)) => {
                                current = Some(tunnel);
                                current_id = cand.id.clone();
                                current_epoch = dial_epoch;
                                current_tunnel_gen = next_tun_gen;
                                tracing::info!(server = %current_id, "failover tunnel reconnected");
                                break 'reconnect;
                            }
                            Err(stale_tunnel) => {
                                retire_tunnel(stale_tunnel).await;
                                tracing::debug!(
                                    server = %cand.id,
                                    dial_epoch,
                                    current_epoch = network_epoch.load(Ordering::Acquire),
                                    "discarding stale-epoch failover dial result after network change"
                                );
                                attempt = 0;
                                kicked_mid_pass = true;
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        let stale = {
                            let _guard = publish_guard.lock().unwrap_or_else(|e| e.into_inner());
                            if network_epoch.load(Ordering::Acquire) != dial_epoch {
                                if let Some(commit) = deferred_commit {
                                    commit.discard();
                                }
                                true
                            } else {
                                let cache_stale = match deferred_commit {
                                    Some(commit) => commit.apply_if_epoch_current().is_err(),
                                    None => false,
                                };
                                if cache_stale {
                                    true
                                } else {
                                    let failure = classify_client_error(&err);
                                    if pref == TransportPref::Auto {
                                        pool.report_dial_failure_all_transports(&cand.id, failure);
                                    } else {
                                        pool.report_dial_failure(
                                            &cand.id,
                                            failure,
                                            default_transport_kind(pref),
                                        );
                                    }
                                    false
                                }
                            }
                        };
                        if stale {
                            attempt = 0;
                            kicked_mid_pass = true;
                            break;
                        }
                        tracing::debug!(
                            server = %cand.id,
                            "failover candidate dial failed; trying next candidate"
                        );
                    }
                }
            }

            if kicked_mid_pass {
                continue;
            }

            let delay = backoff_delay(attempt, params.base, params.max);
            tracing::debug!(
                attempt,
                ?delay,
                "all failover candidates failed; backing off"
            );
            attempt = attempt.saturating_add(1);
            tokio::select! {
                biased;
                () = kick.notified() => attempt = 0,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}

#[async_trait]
impl Tunnel for ReconnectingTunnel {
    async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
        let deadline = Instant::now() + self.hold;
        let mut rx = self.current.clone();
        loop {
            if Instant::now() >= deadline {
                return Err(ClientError::ConnectFailed);
            }
            // `borrow_and_update` marks the current version seen, so a later `changed()` waits
            // for the *next* publish (no missed wakeup if the supervisor swaps mid-call).
            let cur = rx.borrow_and_update().clone();
            if let Some(tunnel) = cur {
                tokio::select! {
                    // Prefer expiry/replacement over a simultaneously ready stale open.
                    biased;
                    () = sleep_until(deadline) => return Err(ClientError::ConnectFailed),
                    changed = rx.changed() => {
                        changed.map_err(|_| ClientError::ConnectFailed)?;
                        continue;
                    }
                    result = tunnel.open(target) => {
                        if let Ok(stream) = result {
                            return Ok(stream);
                        }
                    }
                }
            }
            // Wait (bounded) for the supervisor to republish. Timed out, or the sender dropped
            // (wrapper gone) → fail closed.
            match timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => continue,
                _ => return Err(ClientError::ConnectFailed),
            }
        }
    }

    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let deadline = Instant::now() + self.hold;
        let mut rx = self.current.clone();
        loop {
            if Instant::now() >= deadline {
                return Err(ClientError::ConnectFailed);
            }
            let cur = rx.borrow_and_update().clone();
            if let Some(tunnel) = cur {
                tokio::select! {
                    biased;
                    () = sleep_until(deadline) => return Err(ClientError::ConnectFailed),
                    changed = rx.changed() => {
                        changed.map_err(|_| ClientError::ConnectFailed)?;
                        continue;
                    }
                    result = tunnel.open_datagram(target) => {
                        if let Ok(flow) = result {
                            return Ok(flow);
                        }
                    }
                }
            }
            match timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => continue,
                _ => return Err(ClientError::ConnectFailed),
            }
        }
    }

    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let deadline = Instant::now() + self.hold;
        let mut rx = self.current.clone();
        loop {
            if Instant::now() >= deadline {
                return Err(ClientError::ConnectFailed);
            }
            let cur = rx.borrow_and_update().clone();
            if let Some(tunnel) = cur {
                tokio::select! {
                    biased;
                    () = sleep_until(deadline) => return Err(ClientError::ConnectFailed),
                    changed = rx.changed() => {
                        changed.map_err(|_| ClientError::ConnectFailed)?;
                        continue;
                    }
                    result = tunnel.open_icmp(target) => {
                        if let Ok(flow) = result {
                            return Ok(flow);
                        }
                    }
                }
            }
            match timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => continue,
                _ => return Err(ClientError::ConnectFailed),
            }
        }
    }

    async fn closed(&self) {
        // The wrapper self-heals, so from the engine's perspective it never closes.
        std::future::pending::<()>().await;
    }

    fn rtt_micros(&self) -> Option<u64> {
        // Report the live generation's latency.
        self.current.borrow().as_ref().and_then(|t| t.rtt_micros())
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        // Report the live generation's remote peer address.
        self.current.borrow().as_ref().and_then(|t| t.remote_addr())
    }

    fn transport_kind(&self) -> Option<TransportKind> {
        self.current
            .borrow()
            .as_ref()
            .and_then(|t| t.transport_kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;
    use tokio::time::timeout;

    /// A fake tunnel. `open` succeeds while `alive` is true and fails once it's cleared (like a
    /// real tunnel whose mux has closed). `closed()` resolves when `drop_signal` fires. Each
    /// generation has its own `alive`/`drop_signal`, so dropping one never affects another.
    struct FakeTunnel {
        drop_signal: Arc<Notify>,
        alive: Arc<AtomicBool>,
    }
    #[async_trait]
    impl Tunnel for FakeTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(Box::new(OkStream))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
        async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(Box::new(OkStream))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
        async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
            self.open_datagram(target).await
        }
        async fn closed(&self) {
            self.drop_signal.notified().await;
        }
    }

    struct PendingTunnel {
        started: Arc<Notify>,
        cancelled: Arc<AtomicUsize>,
    }

    struct CancelledOpen(Arc<AtomicUsize>);
    impl Drop for CancelledOpen {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl PendingTunnel {
        async fn wait<T>(&self) -> Result<T> {
            let _cancelled = CancelledOpen(self.cancelled.clone());
            self.started.notify_one();
            std::future::pending().await
        }
    }

    #[async_trait]
    impl Tunnel for PendingTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            self.wait().await
        }
        async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
            self.wait().await
        }
        async fn open_icmp(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
            self.wait().await
        }
        async fn closed(&self) {
            std::future::pending::<()>().await;
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum OpenKind {
        Tcp,
        Udp,
        Icmp,
    }

    impl OpenKind {
        async fn open(self, tunnel: &dyn Tunnel) -> Result<()> {
            match self {
                Self::Tcp => tunnel.open("example.com:443").await.map(|_| ()),
                Self::Udp => tunnel.open_datagram("example.com:53").await.map(|_| ()),
                Self::Icmp => tunnel.open_icmp("1.1.1.1").await.map(|_| ()),
            }
        }
    }

    async fn pending_open_obeys_hold(kind: OpenKind) {
        let cancelled = Arc::new(AtomicUsize::new(0));
        let tunnel = ReconnectingTunnel::spawn(
            CountingTransport {
                dials: Arc::new(AtomicUsize::new(0)),
                dial_ok: false,
            },
            "leshiy://x",
            TransportPref::Tcp,
            Arc::new(PendingTunnel {
                started: Arc::new(Notify::new()),
                cancelled: cancelled.clone(),
            }),
            ReconnectParams {
                hold: Duration::from_millis(50),
                ..fast_params()
            },
        );
        let result = timeout(Duration::from_millis(300), kind.open(tunnel.as_ref())).await;
        assert!(
            result.is_ok(),
            "{kind:?} inner open exceeded the hold deadline"
        );
        assert!(matches!(result.unwrap(), Err(ClientError::ConnectFailed)));
        assert_eq!(cancelled.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn pending_tcp_open_obeys_hold() {
        pending_open_obeys_hold(OpenKind::Tcp).await;
    }

    #[tokio::test]
    async fn pending_udp_open_obeys_hold() {
        pending_open_obeys_hold(OpenKind::Udp).await;
    }

    #[tokio::test]
    async fn pending_icmp_open_obeys_hold() {
        pending_open_obeys_hold(OpenKind::Icmp).await;
    }

    struct OkStream;
    #[async_trait]
    impl ProxyStream for OkStream {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }
        async fn recv(&self) -> Result<bytes::Bytes> {
            Ok(bytes::Bytes::new())
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl DatagramFlow for OkStream {
        async fn send(&mut self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Result<bytes::Bytes> {
            Ok(bytes::Bytes::new())
        }
        async fn close(&mut self) -> Result<()> {
            Ok(())
        }
    }

    struct QueuedTransport(std::sync::Mutex<std::collections::VecDeque<Box<dyn Tunnel>>>);

    #[async_trait]
    impl Transport for QueuedTransport {
        async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .ok_or(ClientError::ConnectFailed)
        }
    }

    #[tokio::test]
    async fn pending_opens_retry_across_two_generation_changes() {
        for kind in [OpenKind::Tcp, OpenKind::Udp, OpenKind::Icmp] {
            let first_started = Arc::new(Notify::new());
            let second_started = Arc::new(Notify::new());
            let cancelled = Arc::new(AtomicUsize::new(0));
            let transport =
                QueuedTransport(std::sync::Mutex::new(std::collections::VecDeque::from([
                    Box::new(PendingTunnel {
                        started: second_started.clone(),
                        cancelled: cancelled.clone(),
                    }) as Box<dyn Tunnel>,
                    Box::new(FakeTunnel {
                        drop_signal: Arc::new(Notify::new()),
                        alive: Arc::new(AtomicBool::new(true)),
                    }),
                ])));
            let kick = Arc::new(Notify::new());
            let tunnel = ReconnectingTunnel::spawn_with_kick(
                transport,
                "leshiy://x",
                TransportPref::Tcp,
                Arc::new(PendingTunnel {
                    started: first_started.clone(),
                    cancelled: cancelled.clone(),
                }),
                fast_params(),
                kick.clone(),
            );
            let changes = async {
                first_started.notified().await;
                kick.notify_one();
                second_started.notified().await;
                assert_eq!(cancelled.load(Ordering::SeqCst), 1);
                kick.notify_one();
            };
            timeout(Duration::from_secs(1), async {
                let (result, ()) = tokio::join!(kind.open(tunnel.as_ref()), changes);
                assert!(result.is_ok(), "{kind:?} must open on the fresh generation");
            })
            .await
            .expect("generation changes must cancel pending opens");
            assert_eq!(cancelled.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn generation_change_does_not_restart_hold_deadline() {
        for kind in [OpenKind::Tcp, OpenKind::Udp, OpenKind::Icmp] {
            let started = Arc::new(Notify::new());
            let cancelled = Arc::new(AtomicUsize::new(0));
            let second_started = Arc::new(Notify::new());
            let transport =
                QueuedTransport(std::sync::Mutex::new(std::collections::VecDeque::from([
                    Box::new(PendingTunnel {
                        started: second_started.clone(),
                        cancelled: cancelled.clone(),
                    }) as Box<dyn Tunnel>,
                ])));
            let kick = Arc::new(Notify::new());
            let tunnel = ReconnectingTunnel::spawn_with_kick(
                transport,
                "leshiy://x",
                TransportPref::Tcp,
                Arc::new(PendingTunnel {
                    started: started.clone(),
                    cancelled: cancelled.clone(),
                }),
                ReconnectParams {
                    hold: Duration::from_millis(300),
                    ..fast_params()
                },
                kick.clone(),
            );
            let change = async {
                started.notified().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                kick.notify_one();
                second_started.notified().await;
            };
            timeout(Duration::from_millis(450), async {
                let (result, ()) = tokio::join!(kind.open(tunnel.as_ref()), change);
                assert!(matches!(result, Err(ClientError::ConnectFailed)));
            })
            .await
            .expect("replacement must retain the original hold deadline");
            assert_eq!(cancelled.load(Ordering::SeqCst), 2);
        }
    }

    /// A transport that hands out fresh, independent `FakeTunnel`s and counts dials. `dial_ok`
    /// toggles whether re-dials succeed (to exercise the fail-closed path).
    struct CountingTransport {
        dials: Arc<AtomicUsize>,
        dial_ok: bool,
    }
    #[async_trait]
    impl Transport for CountingTransport {
        async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            if self.dial_ok {
                Ok(Box::new(FakeTunnel {
                    drop_signal: Arc::new(Notify::new()), // fresh; never fired by these tests
                    alive: Arc::new(AtomicBool::new(true)),
                }))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
    }

    struct InterruptedTransport {
        dials: Arc<AtomicUsize>,
        started: Arc<Notify>,
        pending_first: bool,
    }

    #[async_trait]
    impl Transport for InterruptedTransport {
        async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
            if self.dials.fetch_add(1, Ordering::SeqCst) == 0 {
                self.started.notify_one();
                if self.pending_first {
                    return std::future::pending().await;
                }
                return Err(ClientError::ConnectFailed);
            }
            Ok(Box::new(FakeTunnel {
                drop_signal: Arc::new(Notify::new()),
                alive: Arc::new(AtomicBool::new(true)),
            }))
        }
    }

    async fn kick_interrupts_reconnect(pending_first: bool) {
        let dials = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let kick = Arc::new(Notify::new());
        let (seed, alive, dropped) = seed();
        let tunnel = ReconnectingTunnel::spawn_with_kick(
            InterruptedTransport {
                dials: dials.clone(),
                started: started.clone(),
                pending_first,
            },
            "leshiy://x",
            TransportPref::Tcp,
            seed,
            ReconnectParams {
                base: Duration::from_secs(60),
                max: Duration::from_secs(60),
                ..fast_params()
            },
            kick.clone(),
        );
        assert!(!tunnel.is_reconnecting(), "seed starts connected");
        alive.store(false, Ordering::SeqCst);
        dropped.notify_one();
        started.notified().await;
        assert!(tunnel.is_reconnecting(), "outage must be observable");
        kick.notify_one();
        timeout(Duration::from_millis(200), tunnel.open("example.com:443"))
            .await
            .expect("network kick must interrupt the old reconnect attempt or backoff")
            .expect("fresh network dial must succeed");
        tokio::task::yield_now().await;
        assert!(
            !tunnel.is_reconnecting(),
            "successful dial restores connected status"
        );
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "consumed kick must not reconnect the fresh tunnel"
        );
    }

    #[tokio::test]
    async fn kick_interrupts_reconnect_backoff_without_stale_redial() {
        kick_interrupts_reconnect(false).await;
    }

    #[tokio::test]
    async fn kick_interrupts_in_flight_reconnect_without_stale_redial() {
        kick_interrupts_reconnect(true).await;
    }

    fn fast_params() -> ReconnectParams {
        ReconnectParams {
            base: Duration::from_millis(5),
            max: Duration::from_millis(20),
            hold: Duration::from_millis(500),
        }
    }

    /// Build a seed tunnel plus the handles to drop it: clear `alive`, then `notify_one()`
    /// (latches, so the supervisor sees the drop even if it isn't yet awaiting `closed()`).
    fn seed() -> (Arc<dyn Tunnel>, Arc<AtomicBool>, Arc<Notify>) {
        let alive = Arc::new(AtomicBool::new(true));
        let signal = Arc::new(Notify::new());
        let t: Arc<dyn Tunnel> = Arc::new(FakeTunnel {
            drop_signal: signal.clone(),
            alive: alive.clone(),
        });
        (t, alive, signal)
    }

    #[tokio::test]
    async fn reconnects_after_drop() {
        let dials = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            dials: dials.clone(),
            dial_ok: true,
        };
        let (seed, alive, signal) = seed();
        let tunnel = ReconnectingTunnel::spawn(
            transport,
            "leshiy://x",
            TransportPref::Tcp,
            seed,
            fast_params(),
        );

        // Seeded: open works immediately, no dial yet.
        assert!(tunnel.open("example.com:443").await.is_ok());
        assert_eq!(dials.load(Ordering::SeqCst), 0);

        // Drop the seed: its open() now fails and closed() resolves, so the supervisor re-dials.
        alive.store(false, Ordering::SeqCst);
        signal.notify_one();

        // open() holds through the reconnect and then succeeds on the fresh tunnel.
        assert!(
            tunnel.open("example.com:443").await.is_ok(),
            "open must succeed again after auto-reconnect"
        );
        assert!(
            dials.load(Ordering::SeqCst) >= 1,
            "supervisor must have re-dialed at least once"
        );
    }

    /// The point of the kick: the seed here never drops — `closed()` never resolves and `open()`
    /// keeps succeeding — exactly like a tunnel whose network vanished without a FIN. Only the
    /// kick can force the re-dial; without it the supervisor would sit on `closed()` forever.
    #[tokio::test]
    async fn kick_forces_a_redial_on_a_tunnel_that_still_looks_alive() {
        let dials = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            dials: dials.clone(),
            dial_ok: true,
        };
        let (seed, _alive, _signal) = seed(); // never dropped, never signalled
        let kick = Arc::new(Notify::new());
        let tunnel = ReconnectingTunnel::spawn_with_kick(
            transport,
            "leshiy://x",
            TransportPref::Tcp,
            seed,
            fast_params(),
            kick.clone(),
        );
        assert_eq!(dials.load(Ordering::SeqCst), 0, "seeded; no dial yet");

        kick.notify_one();

        // The supervisor must re-dial off the back of the kick alone.
        for _ in 0..100 {
            if dials.load(Ordering::SeqCst) >= 1 {
                assert!(tunnel.open("example.com:443").await.is_ok());
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("kick did not force a re-dial");
    }

    /// `notify_one` latches, so a kick raised before the supervisor reaches its `select!` must
    /// still be honoured — otherwise a network change during startup would be silently swallowed
    /// and the tunnel left on a dead socket.
    #[tokio::test]
    async fn a_kick_raised_before_the_supervisor_waits_is_not_lost() {
        let dials = Arc::new(AtomicUsize::new(0));
        let kick = Arc::new(Notify::new());
        kick.notify_one(); // fired before spawn — nothing is waiting yet
        let (seed, _alive, _signal) = seed();
        let _tunnel = ReconnectingTunnel::spawn_with_kick(
            CountingTransport {
                dials: dials.clone(),
                dial_ok: true,
            },
            "leshiy://x",
            TransportPref::Tcp,
            seed,
            fast_params(),
            kick,
        );
        for _ in 0..100 {
            if dials.load(Ordering::SeqCst) >= 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("a kick raised before the supervisor waited was lost");
    }

    #[tokio::test]
    async fn open_during_failed_reconnect_holds_then_fails_closed() {
        let dials = Arc::new(AtomicUsize::new(0));
        // Re-dials always fail, so after the seed drops there is never a live tunnel.
        let transport = CountingTransport {
            dials: dials.clone(),
            dial_ok: false,
        };
        let (seed, alive, signal) = seed();
        let tunnel = ReconnectingTunnel::spawn(
            transport,
            "leshiy://x",
            TransportPref::Tcp,
            seed,
            fast_params(),
        );

        alive.store(false, Ordering::SeqCst);
        signal.notify_one(); // drop the seed; reconnect will loop forever failing

        let start = Instant::now();
        let res = tunnel.open("example.com:443").await;
        assert!(res.is_err(), "must fail closed when no tunnel comes back");
        assert!(
            start.elapsed() >= Duration::from_millis(400),
            "must hold ~the configured window before failing, not fail instantly"
        );
    }

    // ---- Wave 3 Problem #2 & #4 tests: FailoverPool + live server_ip_rx + network change ----

    struct AddressedFakeTunnel {
        drop_signal: Arc<Notify>,
        alive: Arc<AtomicBool>,
        addr: SocketAddr,
        rtt_us: Option<u64>,
        kind: TransportKind,
    }

    #[async_trait]
    impl Tunnel for AddressedFakeTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(Box::new(OkStream))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
        async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(Box::new(OkStream))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
        async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
            self.open_datagram(target).await
        }
        async fn closed(&self) {
            self.drop_signal.notified().await;
        }
        fn rtt_micros(&self) -> Option<u64> {
            self.rtt_us
        }
        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.addr)
        }
        fn transport_kind(&self) -> Option<TransportKind> {
            Some(self.kind)
        }
    }

    struct MultiServerTransport {
        dialed_uris: Arc<Mutex<Vec<String>>>,
        server_a_up: Arc<AtomicBool>,
        addr_a: SocketAddr,
        addr_b: SocketAddr,
    }

    #[async_trait]
    impl Transport for MultiServerTransport {
        async fn dial(&self, uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
            self.dialed_uris.lock().unwrap().push(uri.to_string());
            if uri.contains("server-a") {
                if self.server_a_up.load(Ordering::SeqCst) {
                    Ok(Box::new(AddressedFakeTunnel {
                        drop_signal: Arc::new(Notify::new()),
                        alive: Arc::new(AtomicBool::new(true)),
                        addr: self.addr_a,
                        rtt_us: Some(25_000),
                        kind: TransportKind::Udp,
                    }))
                } else {
                    Err(ClientError::ConnectFailed)
                }
            } else {
                Ok(Box::new(AddressedFakeTunnel {
                    drop_signal: Arc::new(Notify::new()),
                    alive: Arc::new(AtomicBool::new(true)),
                    addr: self.addr_b,
                    rtt_us: Some(40_000),
                    kind: TransportKind::Tcp,
                }))
            }
        }
    }

    #[tokio::test]
    async fn failover_switches_dead_server_a_to_server_b_and_updates_server_ip_rx() {
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;

        let addr_a: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let addr_b: SocketAddr = "203.0.113.20:443".parse().unwrap();

        let cache = Arc::new(NetworkProfileCache::new());
        let pool = Arc::new(FailoverPool::new(
            vec![
                FailoverCandidate::new("srv-a", "Server A", "leshiy://k@server-a:443"),
                FailoverCandidate::new("srv-b", "Server B", "leshiy://k@server-b:443"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        ));

        let seed_alive = Arc::new(AtomicBool::new(true));
        let seed_drop = Arc::new(Notify::new());
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(AddressedFakeTunnel {
            drop_signal: Arc::clone(&seed_drop),
            alive: Arc::clone(&seed_alive),
            addr: addr_a,
            rtt_us: Some(20_000),
            kind: TransportKind::Udp,
        });

        let dialed_uris = Arc::new(Mutex::new(Vec::new()));
        let server_a_up = Arc::new(AtomicBool::new(false)); // Server A is dead on reconnect!
        let transport = MultiServerTransport {
            dialed_uris: Arc::clone(&dialed_uris),
            server_a_up: Arc::clone(&server_a_up),
            addr_a,
            addr_b,
        };

        let tunnel = ReconnectingTunnel::spawn_with_failover(
            transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_tunnel,
            fast_params(),
            Arc::new(Notify::new()),
        );

        let mut ip_rx = tunnel.subscribe_server_ip();
        assert_eq!(*ip_rx.borrow_and_update(), Some(addr_a.ip()));
        assert_eq!(tunnel.remote_addr(), Some(addr_a));
        assert_eq!(tunnel.active_server_id().as_deref(), Some("srv-a"));

        // Kill Server A's live tunnel -> supervisor must automatically fail over to Server B!
        seed_alive.store(false, Ordering::SeqCst);
        seed_drop.notify_one();

        // Wait for live server IP update to publish Server B's IP!
        timeout(Duration::from_secs(2), ip_rx.changed())
            .await
            .expect("server_ip_rx must notify on failover")
            .expect("sender must stay alive");
        assert_eq!(*ip_rx.borrow(), Some(addr_b.ip()));

        // Wait for open() to succeed on Server B's fresh tunnel.
        timeout(Duration::from_secs(2), tunnel.open("target.example:443"))
            .await
            .expect("open must not time out after failover")
            .expect("open must succeed on Server B");

        assert_eq!(tunnel.remote_addr(), Some(addr_b));
        assert_eq!(tunnel.active_server_id().as_deref(), Some("srv-b"));
        assert_eq!(pool.active_candidate().unwrap().id, "srv-b");
        assert!(
            !pool.decision_log_snapshot(10).is_empty(),
            "failover must populate DecisionLog"
        );

        // Now notify_network_change: must update BOTH NetworkProfileCache and EndpointSelector
        // AND trigger an immediate reconnect via kick!
        server_a_up.store(true, Ordering::SeqCst);
        let lte = NetworkFingerprint::from_typed(InterfaceType::Cellular, "lte-gw", IpFamily::Ipv4);
        let dials_before = dialed_uris.lock().unwrap().len();
        tunnel.notify_network_change(lte.clone());

        assert_eq!(cache.current_network(), lte.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &lte);

        for _ in 0..100 {
            if dialed_uris.lock().unwrap().len() > dials_before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("notify_network_change did not trigger immediate reconnect");
    }

    struct StrictKillSwitchTransport {
        server_ip_rx: Arc<Mutex<Option<watch::Receiver<Option<IpAddr>>>>>,
        allowed_ips: Arc<Mutex<std::collections::HashSet<IpAddr>>>,
        allowlist_updated: Arc<Notify>,
        observed_pre_dial: Arc<AtomicBool>,
        dead_server_host: String,
        expected_pre_dial_ip: IpAddr,
        connected_addr: SocketAddr,
    }

    #[async_trait]
    impl Transport for StrictKillSwitchTransport {
        async fn dial(&self, uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
            if uri.contains(&self.dead_server_host) {
                return Err(ClientError::ConnectFailed);
            }

            let mut rx = self
                .server_ip_rx
                .lock()
                .unwrap()
                .clone()
                .expect("server_ip_rx must be registered before failover starts");
            if *rx.borrow() == Some(self.expected_pre_dial_ip) {
                self.observed_pre_dial.store(true, Ordering::SeqCst);
            }

            // Simulate a Strict Kill Switch + TunEngine: dial() cannot complete until
            // `server_ip_rx` has observed Server B's IP and the watcher task has installed
            // Server B into the OS allowlist. Without pre-dial announcement this deadlocks.
            timeout(Duration::from_secs(1), async {
                rx.wait_for(|ip| *ip == Some(self.expected_pre_dial_ip))
                    .await
                    .expect("server_ip sender must remain alive");
                loop {
                    let notified = self.allowlist_updated.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self
                        .allowed_ips
                        .lock()
                        .unwrap()
                        .contains(&self.expected_pre_dial_ip)
                    {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .expect(
                "Strict Kill Switch deadlock: backup Server B IP was not announced before dial()",
            );

            Ok(Box::new(AddressedFakeTunnel {
                drop_signal: Arc::new(Notify::new()),
                alive: Arc::new(AtomicBool::new(true)),
                addr: self.connected_addr,
                rtt_us: Some(30_000),
                kind: TransportKind::Tcp,
            }))
        }
    }

    #[tokio::test]
    async fn failover_announces_backup_server_ip_before_dial_completes_under_strict_kill_switch() {
        use crate::failover::FailoverCandidate;
        use crate::health::{SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;
        use std::collections::HashSet;

        let addr_a: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let addr_b: SocketAddr = "203.0.113.20:443".parse().unwrap();

        let cache = Arc::new(NetworkProfileCache::new());
        let pool = Arc::new(FailoverPool::new(
            vec![
                FailoverCandidate::new("srv-a", "Server A", "leshiy://k@198.51.100.10:443"),
                FailoverCandidate::new("srv-b", "Server B", "leshiy://k@203.0.113.20:443"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache,
        ));

        let seed_alive = Arc::new(AtomicBool::new(true));
        let seed_drop = Arc::new(Notify::new());
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(AddressedFakeTunnel {
            drop_signal: Arc::clone(&seed_drop),
            alive: Arc::clone(&seed_alive),
            addr: addr_a,
            rtt_us: Some(20_000),
            kind: TransportKind::Udp,
        });

        let server_ip_slot = Arc::new(Mutex::new(None));
        let allowed_ips = Arc::new(Mutex::new(HashSet::from([addr_a.ip()])));
        let allowlist_updated = Arc::new(Notify::new());
        let observed_pre_dial = Arc::new(AtomicBool::new(false));

        let transport = StrictKillSwitchTransport {
            server_ip_rx: Arc::clone(&server_ip_slot),
            allowed_ips: Arc::clone(&allowed_ips),
            allowlist_updated: Arc::clone(&allowlist_updated),
            observed_pre_dial: Arc::clone(&observed_pre_dial),
            dead_server_host: "198.51.100.10".to_string(),
            expected_pre_dial_ip: addr_b.ip(),
            connected_addr: addr_b,
        };

        let tunnel = ReconnectingTunnel::spawn_with_failover(
            transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_tunnel,
            fast_params(),
            Arc::new(Notify::new()),
        );

        *server_ip_slot.lock().unwrap() = Some(tunnel.subscribe_server_ip());

        // Simulated TunEngine watcher that opens the Strict Kill Switch for newly announced IPs.
        let mut watcher_rx = tunnel.subscribe_server_ip();
        let watcher_allowed = Arc::clone(&allowed_ips);
        let watcher_notify = Arc::clone(&allowlist_updated);
        let watcher_task = tokio::spawn(async move {
            let _ = watcher_rx.borrow_and_update();
            while watcher_rx.changed().await.is_ok() {
                if let Some(new_ip) = *watcher_rx.borrow_and_update() {
                    watcher_allowed.lock().unwrap().insert(new_ip);
                    watcher_notify.notify_waiters();
                }
            }
        });
        tokio::task::yield_now().await;

        // Kill Server A -> supervisor must announce Server B's IP BEFORE dial() completes.
        seed_alive.store(false, Ordering::SeqCst);
        seed_drop.notify_one();

        timeout(Duration::from_secs(2), tunnel.open("target.example:443"))
            .await
            .expect("failover must not deadlock under Strict Kill Switch")
            .expect("open must succeed on backup Server B");

        assert!(
            observed_pre_dial.load(Ordering::SeqCst),
            "Server B IP must already be published on server_ip_rx when transport.dial() starts"
        );
        assert!(allowed_ips.lock().unwrap().contains(&addr_b.ip()));
        assert_eq!(tunnel.remote_addr(), Some(addr_b));
        assert_eq!(tunnel.active_server_id().as_deref(), Some("srv-b"));

        watcher_task.abort();
    }

    #[tokio::test]
    async fn failover_reconciles_secondary_connected_ip_after_pre_dial_announcement() {
        use crate::failover::FailoverCandidate;
        use crate::health::{SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;
        use std::collections::HashSet;

        let addr_a: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let pre_dial_b_ip: IpAddr = "203.0.113.20".parse().unwrap();
        let connected_b_secondary: SocketAddr = "203.0.113.21:443".parse().unwrap();

        let cache = Arc::new(NetworkProfileCache::new());
        let pool = Arc::new(FailoverPool::new(
            vec![
                FailoverCandidate::new("srv-a", "Server A", "leshiy://k@198.51.100.10:443"),
                FailoverCandidate::new("srv-b", "Server B", "leshiy://k@203.0.113.20:443"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            cache,
        ));

        let seed_alive = Arc::new(AtomicBool::new(true));
        let seed_drop = Arc::new(Notify::new());
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(AddressedFakeTunnel {
            drop_signal: Arc::clone(&seed_drop),
            alive: Arc::clone(&seed_alive),
            addr: addr_a,
            rtt_us: Some(20_000),
            kind: TransportKind::Udp,
        });

        let server_ip_slot = Arc::new(Mutex::new(None));
        let allowed_ips = Arc::new(Mutex::new(HashSet::from([addr_a.ip()])));
        let allowlist_updated = Arc::new(Notify::new());
        let observed_pre_dial = Arc::new(AtomicBool::new(false));

        let transport = StrictKillSwitchTransport {
            server_ip_rx: Arc::clone(&server_ip_slot),
            allowed_ips: Arc::clone(&allowed_ips),
            allowlist_updated: Arc::clone(&allowlist_updated),
            observed_pre_dial: Arc::clone(&observed_pre_dial),
            dead_server_host: "198.51.100.10".to_string(),
            expected_pre_dial_ip: pre_dial_b_ip,
            connected_addr: connected_b_secondary,
        };

        let tunnel = ReconnectingTunnel::spawn_with_failover(
            transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_tunnel,
            fast_params(),
            Arc::new(Notify::new()),
        );

        *server_ip_slot.lock().unwrap() = Some(tunnel.subscribe_server_ip());

        let mut watcher_rx = tunnel.subscribe_server_ip();
        let watcher_allowed = Arc::clone(&allowed_ips);
        let watcher_notify = Arc::clone(&allowlist_updated);
        let watcher_task = tokio::spawn(async move {
            let _ = watcher_rx.borrow_and_update();
            while watcher_rx.changed().await.is_ok() {
                if let Some(new_ip) = *watcher_rx.borrow_and_update() {
                    watcher_allowed.lock().unwrap().insert(new_ip);
                    watcher_notify.notify_waiters();
                }
            }
        });
        tokio::task::yield_now().await;

        let mut final_ip_rx = tunnel.subscribe_server_ip();
        seed_alive.store(false, Ordering::SeqCst);
        seed_drop.notify_one();

        timeout(Duration::from_secs(2), tunnel.open("target.example:443"))
            .await
            .expect("failover must succeed")
            .expect("open must succeed on Server B secondary IP");

        timeout(
            Duration::from_secs(1),
            final_ip_rx.wait_for(|ip| *ip == Some(connected_b_secondary.ip())),
        )
        .await
        .expect("post-dial secondary IP must be published on server_ip_rx")
        .expect("server_ip sender must stay alive");

        assert!(observed_pre_dial.load(Ordering::SeqCst));
        assert_eq!(tunnel.remote_addr(), Some(connected_b_secondary));

        watcher_task.abort();
    }

    #[tokio::test]
    async fn extract_uri_ip_handles_ipv4_bracketed_ipv6_localhost_and_invalid_uris() {
        assert_eq!(
            extract_uri_ip("leshiy://secret@198.51.100.42:443?sni=example.com&sid=1111").await,
            Some("198.51.100.42".parse().unwrap())
        );
        assert_eq!(
            extract_uri_ip("leshiy://secret@[2001:db8::42]:443?sni=example.com#EU").await,
            Some("2001:db8::42".parse().unwrap())
        );
        let local = extract_uri_ip("leshiy://secret@localhost:443").await;
        assert!(
            local.is_some_and(|ip| ip.is_loopback()),
            "localhost URI must resolve to a loopback IP, got {local:?}"
        );
        assert_eq!(extract_uri_ip("not-a-uri").await, None);
    }

    struct StaleTrackingTunnel {
        drop_signal: Arc<Notify>,
        alive: Arc<AtomicBool>,
        addr: SocketAddr,
        kind: TransportKind,
        dropped: Arc<AtomicBool>,
        on_rtt_barriers: Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
    }

    impl Drop for StaleTrackingTunnel {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl Tunnel for StaleTrackingTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(Box::new(OkStream))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
        async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(Box::new(OkStream))
            } else {
                Err(ClientError::ConnectFailed)
            }
        }
        async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
            self.open_datagram(target).await
        }
        async fn closed(&self) {
            self.drop_signal.notified().await;
        }
        fn rtt_micros(&self) -> Option<u64> {
            if let Some((entered, release)) = self.on_rtt_barriers.lock().unwrap().take() {
                entered.wait();
                release.wait();
            }
            Some(25_000)
        }
        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.addr)
        }
        fn transport_kind(&self) -> Option<TransportKind> {
            Some(self.kind)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_epoch_failover_dial_never_publishes_or_records_stale_failover_connected() {
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;
        use std::sync::Barrier;

        let addr_a_seed: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let addr_stale_b: SocketAddr = "198.51.100.99:443".parse().unwrap();
        let addr_fresh_a: SocketAddr = "203.0.113.55:443".parse().unwrap();

        let cache = Arc::new(NetworkProfileCache::new());
        let pool = Arc::new(FailoverPool::new(
            vec![
                FailoverCandidate::new("srv-a", "Server A", "leshiy://k@198.51.100.10:443"),
                FailoverCandidate::new("srv-b", "Server B", "leshiy://k@198.51.100.20:443"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        ));

        let seed_alive = Arc::new(AtomicBool::new(true));
        let seed_drop = Arc::new(Notify::new());
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(AddressedFakeTunnel {
            drop_signal: Arc::clone(&seed_drop),
            alive: Arc::clone(&seed_alive),
            addr: addr_a_seed,
            rtt_us: Some(20_000),
            kind: TransportKind::Udp,
        });

        let post_dial_entered = Arc::new(Barrier::new(2));
        let post_dial_release = Arc::new(Barrier::new(2));
        let stale_dropped = Arc::new(AtomicBool::new(false));
        let stale_dispatched = Arc::new(AtomicBool::new(false));
        let fresh_dial_started = Arc::new(Notify::new());
        let release_fresh_dial = Arc::new(Notify::new());

        struct StaleRaceFailoverTransport {
            stale_dispatched: Arc<AtomicBool>,
            post_dial_entered: Arc<Barrier>,
            post_dial_release: Arc<Barrier>,
            stale_dropped: Arc<AtomicBool>,
            fresh_dial_started: Arc<Notify>,
            release_fresh_dial: Arc<Notify>,
            addr_stale_b: SocketAddr,
            addr_fresh_a: SocketAddr,
        }

        #[async_trait]
        impl Transport for StaleRaceFailoverTransport {
            async fn dial(&self, uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                if self.stale_dispatched.load(Ordering::SeqCst) {
                    // Any dial AFTER the stale epoch-0 dial notifies the test and waits for
                    // release, so both failing (buggy) and passing (fixed) paths synchronize
                    // immediately without blocking or timing out.
                    self.fresh_dial_started.notify_one();
                    self.release_fresh_dial.notified().await;
                    return Ok(Box::new(AddressedFakeTunnel {
                        drop_signal: Arc::new(Notify::new()),
                        alive: Arc::new(AtomicBool::new(true)),
                        addr: self.addr_fresh_a,
                        rtt_us: Some(15_000),
                        kind: TransportKind::Tcp,
                    }));
                }
                if uri.contains("198.51.100.10") {
                    return Err(ClientError::ConnectFailed);
                }
                self.stale_dispatched.store(true, Ordering::SeqCst);
                // Candidate srv-b returns a tunnel whose post-dial `rtt_micros()` synchronizes
                // with two rapid `notify_network_change()` calls before publication.
                Ok(Box::new(StaleTrackingTunnel {
                    drop_signal: Arc::new(Notify::new()),
                    alive: Arc::new(AtomicBool::new(true)),
                    addr: self.addr_stale_b,
                    kind: TransportKind::Tcp,
                    dropped: Arc::clone(&self.stale_dropped),
                    on_rtt_barriers: Mutex::new(Some((
                        Arc::clone(&self.post_dial_entered),
                        Arc::clone(&self.post_dial_release),
                    ))),
                }))
            }
        }

        let transport = StaleRaceFailoverTransport {
            stale_dispatched: Arc::clone(&stale_dispatched),
            post_dial_entered: Arc::clone(&post_dial_entered),
            post_dial_release: Arc::clone(&post_dial_release),
            stale_dropped: Arc::clone(&stale_dropped),
            fresh_dial_started: Arc::clone(&fresh_dial_started),
            release_fresh_dial: Arc::clone(&release_fresh_dial),
            addr_stale_b,
            addr_fresh_a,
        };

        let tunnel = ReconnectingTunnel::spawn_with_failover(
            transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_tunnel,
            fast_params(),
            Arc::new(Notify::new()),
        );

        let cur_rx = Arc::new(Mutex::new(tunnel.current.clone()));
        let ip_rx = tunnel.subscribe_server_ip();

        // Dedicated OS thread waits right after `dial()` finishes for srv-b, fires two rapid
        // `notify_network_change()` transitions, snapshots `current` at epoch 2 (`None`), and
        // releases the supervisor to attempt publication.
        let notifier = {
            let tunnel = Arc::clone(&tunnel);
            let cur_rx = Arc::clone(&cur_rx);
            let entered = Arc::clone(&post_dial_entered);
            let release = Arc::clone(&post_dial_release);
            std::thread::spawn(move || {
                entered.wait();
                let net_2 = NetworkFingerprint::from_typed(
                    InterfaceType::Cellular,
                    "lte-gw",
                    IpFamily::Ipv4,
                );
                let net_3 = NetworkFingerprint::from_typed(
                    InterfaceType::Wifi,
                    "wifi-gw-2",
                    IpFamily::Ipv4,
                );
                tunnel.notify_network_change(net_2);
                tunnel.notify_network_change(net_3);
                // Mark `None` at the post-network-change version as seen.
                assert!(cur_rx.lock().unwrap().borrow_and_update().is_none());
                release.wait();
            })
        };

        // Kill seed -> srv-a fails -> srv-b dials -> races with two rapid network changes.
        seed_alive.store(false, Ordering::SeqCst);
        seed_drop.notify_one();

        timeout(Duration::from_secs(2), fresh_dial_started.notified())
            .await
            .expect("supervisor must retry on the new epoch after discarding stale tunnel");
        notifier.join().expect("notifier thread must succeed");

        assert!(
            stale_dropped.load(Ordering::SeqCst),
            "stale-epoch tunnel must be dropped immediately without publishing"
        );
        assert!(
            !cur_rx.lock().unwrap().has_changed().unwrap(),
            "stale-epoch tunnel must NEVER be published to `current`"
        );
        assert!(
            tunnel.is_reconnecting(),
            "`current` must remain None while fresh-epoch dial is still in flight"
        );
        assert_eq!(
            tunnel.active_server_id().as_deref(),
            Some("srv-a"),
            "stale-epoch dial must NEVER overwrite `active_server` with srv-b"
        );
        assert_eq!(
            pool.active_candidate().map(|c| c.id),
            Some("srv-a".to_string()),
            "stale-epoch dial must NEVER record srv-b as active in FailoverPool"
        );
        assert_ne!(
            *ip_rx.borrow(),
            Some(addr_stale_b.ip()),
            "stale-epoch tunnel remote IP must NEVER be published"
        );
        let events = pool.decision_log_snapshot(50);
        assert!(
            !events.iter().any(|e| e.reason_code == "failover_connected"
                && e.server_id.as_deref() == Some("srv-b")),
            "stale-epoch dial must NEVER record `failover_connected` for srv-b, events: {events:?}"
        );

        // Now release the fresh epoch-2 dial and verify normal publication succeeds.
        release_fresh_dial.notify_one();
        timeout(Duration::from_secs(2), tunnel.open("target.example:443"))
            .await
            .expect("open must succeed after fresh-epoch dial completes")
            .expect("fresh-epoch tunnel must open streams");
        assert_eq!(tunnel.remote_addr(), Some(addr_fresh_a));
        assert_eq!(tunnel.active_server_id().as_deref(), Some("srv-a"));
    }

    #[tokio::test]
    async fn stale_epoch_single_server_dial_never_publishes_to_current() {
        use crate::health::{InterfaceType, IpFamily};

        type CurrentTunnelRx = watch::Receiver<Option<Arc<dyn Tunnel>>>;

        let addr_stale: SocketAddr = "198.51.100.88:443".parse().unwrap();
        let addr_fresh: SocketAddr = "203.0.113.66:443".parse().unwrap();

        let tunnel_slot: Arc<Mutex<Option<Arc<ReconnectingTunnel>>>> = Arc::new(Mutex::new(None));
        let cur_rx_slot: Arc<Mutex<Option<CurrentTunnelRx>>> = Arc::new(Mutex::new(None));
        let dial1_started = Arc::new(Notify::new());
        let release_dial1 = Arc::new(Notify::new());
        let dial2_started = Arc::new(Notify::new());
        let release_dial2 = Arc::new(Notify::new());
        let stale_dropped = Arc::new(AtomicBool::new(false));
        let dials = Arc::new(AtomicUsize::new(0));

        struct StaleRaceSingleTransport {
            dials: Arc<AtomicUsize>,
            tunnel_slot: Arc<Mutex<Option<Arc<ReconnectingTunnel>>>>,
            cur_rx_slot: Arc<Mutex<Option<CurrentTunnelRx>>>,
            dial1_started: Arc<Notify>,
            release_dial1: Arc<Notify>,
            dial2_started: Arc<Notify>,
            release_dial2: Arc<Notify>,
            stale_dropped: Arc<AtomicBool>,
            addr_stale: SocketAddr,
            addr_fresh: SocketAddr,
        }

        #[async_trait]
        impl Transport for StaleRaceSingleTransport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                let n = self.dials.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    self.dial1_started.notify_one();
                    self.release_dial1.notified().await;
                    // Right as dial #1 finishes on the same poll, trigger two rapid
                    // `notify_network_change` calls so `select!` still returns `Ok(stale_tunnel)`
                    // while the network epoch has already advanced twice.
                    let rt = self.tunnel_slot.lock().unwrap().clone().unwrap();
                    rt.notify_network_change(NetworkFingerprint::from_typed(
                        InterfaceType::Cellular,
                        "lte-1",
                        IpFamily::Ipv4,
                    ));
                    rt.notify_network_change(NetworkFingerprint::from_typed(
                        InterfaceType::Wifi,
                        "wifi-2",
                        IpFamily::Ipv4,
                    ));
                    let mut rx_guard = self.cur_rx_slot.lock().unwrap();
                    assert!(rx_guard.as_mut().unwrap().borrow_and_update().is_none());
                    return Ok(Box::new(StaleTrackingTunnel {
                        drop_signal: Arc::new(Notify::new()),
                        alive: Arc::new(AtomicBool::new(true)),
                        addr: self.addr_stale,
                        kind: TransportKind::Tcp,
                        dropped: Arc::clone(&self.stale_dropped),
                        on_rtt_barriers: Mutex::new(None),
                    }));
                }
                self.dial2_started.notify_one();
                self.release_dial2.notified().await;
                Ok(Box::new(AddressedFakeTunnel {
                    drop_signal: Arc::new(Notify::new()),
                    alive: Arc::new(AtomicBool::new(true)),
                    addr: self.addr_fresh,
                    rtt_us: Some(12_000),
                    kind: TransportKind::Tcp,
                }))
            }
        }

        let (seed, alive, signal) = seed();
        let tunnel = ReconnectingTunnel::spawn_with_kick(
            StaleRaceSingleTransport {
                dials: Arc::clone(&dials),
                tunnel_slot: Arc::clone(&tunnel_slot),
                cur_rx_slot: Arc::clone(&cur_rx_slot),
                dial1_started: Arc::clone(&dial1_started),
                release_dial1: Arc::clone(&release_dial1),
                dial2_started: Arc::clone(&dial2_started),
                release_dial2: Arc::clone(&release_dial2),
                stale_dropped: Arc::clone(&stale_dropped),
                addr_stale,
                addr_fresh,
            },
            "leshiy://x",
            TransportPref::Tcp,
            seed,
            fast_params(),
            Arc::new(Notify::new()),
        );
        *tunnel_slot.lock().unwrap() = Some(Arc::clone(&tunnel));
        *cur_rx_slot.lock().unwrap() = Some(tunnel.current.clone());
        let ip_rx = tunnel.subscribe_server_ip();

        alive.store(false, Ordering::SeqCst);
        signal.notify_one();

        timeout(Duration::from_secs(2), dial1_started.notified())
            .await
            .expect("first dial must start");
        release_dial1.notify_one();

        timeout(Duration::from_secs(2), dial2_started.notified())
            .await
            .expect("second dial must start on new epoch");

        assert!(
            stale_dropped.load(Ordering::SeqCst),
            "stale single-server tunnel must be dropped immediately"
        );
        assert!(
            !cur_rx_slot
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .has_changed()
                .unwrap(),
            "stale single-server tunnel must NEVER be published to `current`"
        );
        assert!(tunnel.is_reconnecting());
        assert_ne!(*ip_rx.borrow(), Some(addr_stale.ip()));

        release_dial2.notify_one();
        timeout(Duration::from_secs(2), tunnel.open("example.com:443"))
            .await
            .expect("open must succeed on fresh tunnel")
            .expect("fresh tunnel open ok");
        assert_eq!(tunnel.remote_addr(), Some(addr_fresh));
    }

    #[tokio::test]
    async fn r3_m3_single_slot_server_forced_reconnect_releases_old_slot_in_simple_and_failover_modes()
     {
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;
        use bytes::Bytes;

        /// Strict 1-slot mock server: only 1 live session may exist at a time; live tunnels keep
        /// `closed()` pending forever (simulating active keepalives) and release their slot ONLY
        /// when dropped.
        struct OneSlotServer {
            active_slots: AtomicUsize,
            accepted_generations: AtomicUsize,
            rejected_busy: AtomicUsize,
        }

        impl OneSlotServer {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    active_slots: AtomicUsize::new(0),
                    accepted_generations: AtomicUsize::new(0),
                    rejected_busy: AtomicUsize::new(0),
                })
            }

            fn accept(
                self: &Arc<Self>,
                addr: SocketAddr,
            ) -> Result<(OneSlotTunnel, Arc<AtomicUsize>)> {
                if self
                    .active_slots
                    .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    self.rejected_busy.fetch_add(1, Ordering::SeqCst);
                    return Err(ClientError::ConnectFailed);
                }
                let gen_id = self.accepted_generations.fetch_add(1, Ordering::SeqCst) + 1;
                let alive = Arc::new(AtomicBool::new(true));
                let writes = Arc::new(AtomicUsize::new(0));
                Ok((
                    OneSlotTunnel {
                        server: Arc::clone(self),
                        gen_id,
                        addr,
                        alive,
                        writes: Arc::clone(&writes),
                    },
                    writes,
                ))
            }
        }

        struct OneSlotStream {
            alive: Arc<AtomicBool>,
            writes: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl ProxyStream for OneSlotStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                if !self.alive.load(Ordering::Acquire) {
                    return Err(ClientError::ConnectFailed);
                }
                self.writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                Ok(Bytes::new())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct OneSlotTunnel {
            server: Arc<OneSlotServer>,
            gen_id: usize,
            addr: SocketAddr,
            alive: Arc<AtomicBool>,
            writes: Arc<AtomicUsize>,
        }

        impl Drop for OneSlotTunnel {
            fn drop(&mut self) {
                self.alive.store(false, Ordering::Release);
                let prev = self.server.active_slots.fetch_sub(1, Ordering::AcqRel);
                assert_eq!(prev, 1, "1-slot server active count must never underflow");
            }
        }

        #[async_trait]
        impl Tunnel for OneSlotTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                if !self.alive.load(Ordering::Acquire) {
                    return Err(ClientError::ConnectFailed);
                }
                Ok(Box::new(OneSlotStream {
                    alive: Arc::clone(&self.alive),
                    writes: Arc::clone(&self.writes),
                }))
            }
            async fn closed(&self) {
                // Keepalives stay healthy: closed() NEVER fires while the tunnel is held!
                std::future::pending::<()>().await;
            }
            fn rtt_micros(&self) -> Option<u64> {
                Some(15_000 + self.gen_id as u64)
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some(self.addr)
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        struct OneSlotTransport {
            server: Arc<OneSlotServer>,
            addr: SocketAddr,
            writes_per_gen: Arc<Mutex<Vec<Arc<AtomicUsize>>>>,
        }

        #[async_trait]
        impl Transport for OneSlotTransport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                let (tun, writes) = self.server.accept(self.addr)?;
                self.writes_per_gen.lock().unwrap().push(writes);
                Ok(Box::new(tun))
            }
        }

        // Part A: Simple mode (`spawn_with_kick`) — forced kick & network change while live seed
        // holds the sole server slot must retire seed BEFORE redialing and NEVER retry user writes!
        {
            let server = OneSlotServer::new();
            let addr: SocketAddr = "198.51.100.180:443".parse().unwrap();
            let (seed, seed_writes) = server.accept(addr).expect("seed acquires sole slot");
            let writes_per_gen = Arc::new(Mutex::new(vec![seed_writes]));
            let kick = Arc::new(Notify::new());
            let rt = ReconnectingTunnel::spawn_with_kick(
                OneSlotTransport {
                    server: Arc::clone(&server),
                    addr,
                    writes_per_gen: Arc::clone(&writes_per_gen),
                },
                "leshiy://k@198.51.100.180:443",
                TransportPref::Tcp,
                Arc::new(seed),
                fast_params(),
                Arc::clone(&kick),
            );

            // Open a user stream on gen 1 before forced reconnect.
            let pre_kick_stream = rt.open("app.example:443").await.unwrap();
            pre_kick_stream
                .send(Bytes::from_static(b"first-write"))
                .await
                .unwrap();

            // Trigger forced kick while gen 1 is still alive!
            kick.notify_one();
            timeout(Duration::from_secs(2), async {
                while server.accepted_generations.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect(
                "simple-mode forced kick must retire gen 1 and reconnect gen 2 on 1-slot server",
            );

            assert_eq!(server.active_slots.load(Ordering::Acquire), 1);
            assert_eq!(
                server.rejected_busy.load(Ordering::SeqCst),
                0,
                "old slot must be released before redial arrives"
            );
            // User write on the retired gen-1 stream MUST fail cleanly and NOT auto-retry onto gen 2!
            assert!(
                pre_kick_stream
                    .send(Bytes::from_static(b"after-kick-write"))
                    .await
                    .is_err()
            );
            assert_eq!(
                writes_per_gen.lock().unwrap()[1].load(Ordering::SeqCst),
                0,
                "user write on retired stream must NOT be auto-retried on gen 2"
            );
            assert!(rt.open("after-kick.example:443").await.is_ok());

            // Also trigger notify_network_change in simple mode -> connects gen 3 in finite time!
            rt.notify_network_change(NetworkFingerprint::from_typed(
                InterfaceType::Cellular,
                "lte-m3",
                IpFamily::Ipv4,
            ));
            timeout(Duration::from_secs(2), async {
                while server.accepted_generations.load(Ordering::SeqCst) < 3 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("simple-mode network change must retire gen 2 and connect gen 3");
            assert_eq!(server.active_slots.load(Ordering::Acquire), 1);
        }

        // Part B: Failover mode (`spawn_with_failover`) — forced network change & kick while live
        // seed holds the sole server slot must retire seed BEFORE redialing and connect gen 2 & 3!
        {
            let server = OneSlotServer::new();
            let addr: SocketAddr = "198.51.100.181:443".parse().unwrap();
            let (seed, seed_writes) = server.accept(addr).expect("seed acquires sole slot");
            let writes_per_gen = Arc::new(Mutex::new(vec![seed_writes]));
            let cache = Arc::new(NetworkProfileCache::new());
            let pool = Arc::new(FailoverPool::new(
                vec![FailoverCandidate::new(
                    "srv-1slot",
                    "One Slot VPS",
                    "leshiy://k@198.51.100.181:443",
                )],
                SelectorMode::Auto,
                UsageProfile::Auto,
                cache,
            ));
            let kick = Arc::new(Notify::new());
            let rt = ReconnectingTunnel::spawn_with_failover(
                OneSlotTransport {
                    server: Arc::clone(&server),
                    addr,
                    writes_per_gen,
                },
                pool,
                TransportPref::Auto,
                "srv-1slot",
                Arc::new(seed),
                fast_params(),
                Arc::clone(&kick),
            );

            // Forced network change while gen 1 holds the sole server slot:
            rt.notify_network_change(NetworkFingerprint::from_typed(
                InterfaceType::Cellular,
                "lte-failover-m3",
                IpFamily::Ipv4,
            ));
            timeout(Duration::from_secs(2), async {
                while server.accepted_generations.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("failover-mode network change must retire gen 1 and reconnect gen 2 on 1-slot server");
            assert_eq!(server.active_slots.load(Ordering::Acquire), 1);
            assert_eq!(server.rejected_busy.load(Ordering::SeqCst), 0);
            assert!(rt.open("failover-gen2.example:443").await.is_ok());

            // Forced kick while gen 2 holds the sole slot:
            kick.notify_one();
            timeout(Duration::from_secs(2), async {
                while server.accepted_generations.load(Ordering::SeqCst) < 3 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("failover-mode kick must retire gen 2 and connect gen 3");
            assert_eq!(server.active_slots.load(Ordering::Acquire), 1);
            assert!(rt.open("failover-gen3.example:443").await.is_ok());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3_m4_barrier_a_b_a_stale_dial_blocks_all_side_effects_and_preserves_fresh_udp_dead() {
        use crate::adapter::dial::{build_auto_candidates, race_auto_candidates};
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::{AegisTier, NetworkProfileCache};
        use crate::{CancelToken, DialBudget};
        use leshiy_reality::config::{
            AegisUriOptions, QuicEndpoint, RealityUri, format_reality_uri_aegis,
        };

        let addr_seed: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let addr_stale_l1: SocketAddr = "198.51.100.11:8443".parse().unwrap();
        let addr_fresh_l2: SocketAddr = "198.51.100.12:443".parse().unwrap();

        let qep = QuicEndpoint {
            addr: "198.51.100.10:8443".into(),
            sni: "a.example.com".into(),
            cert_sha256: Some([0x77u8; 32]),
        };
        let uri_str = format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.10:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed_uri = RealityUri::parse(&uri_str).unwrap();

        let net_a =
            NetworkFingerprint::from_typed(InterfaceType::Wifi, "wifi-gw-a", IpFamily::Ipv4);
        let net_b =
            NetworkFingerprint::from_typed(InterfaceType::Cellular, "lte-gw-b", IpFamily::Ipv4);

        let cache = Arc::new(NetworkProfileCache::new());
        cache.set_network_fingerprint(&net_a);
        let route_key_a = cache.scoped_route_key_for_uri(&parsed_uri).as_key();

        let pool = Arc::new(FailoverPool::new(
            vec![FailoverCandidate::new("srv-a", "Server A", uri_str.clone())],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        ));
        pool.on_network_changed(net_a.clone());

        let seed_alive = Arc::new(AtomicBool::new(true));
        let seed_drop = Arc::new(Notify::new());
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(AddressedFakeTunnel {
            drop_signal: Arc::clone(&seed_drop),
            alive: Arc::clone(&seed_alive),
            addr: addr_seed,
            rtt_us: Some(20_000),
            kind: TransportKind::Tcp,
        });

        let dial1_after_race = Arc::new(Notify::new());
        let release_dial1 = Arc::new(Notify::new());
        let dial2_started = Arc::new(Notify::new());
        let release_dial2 = Arc::new(Notify::new());
        let stale_l1_dropped = Arc::new(AtomicBool::new(false));
        let dial2_chosen_tiers = Arc::new(Mutex::new(Vec::<AegisTier>::new()));
        let dial_counter = Arc::new(AtomicUsize::new(0));

        struct DeferredRaceTransport {
            cache: Arc<NetworkProfileCache>,
            decision_log: Arc<Mutex<crate::health::DecisionLog>>,
            parsed: RealityUri,
            dial_counter: Arc<AtomicUsize>,
            dial1_after_race: Arc<Notify>,
            release_dial1: Arc<Notify>,
            dial2_started: Arc<Notify>,
            release_dial2: Arc<Notify>,
            stale_l1_dropped: Arc<AtomicBool>,
            dial2_chosen_tiers: Arc<Mutex<Vec<AegisTier>>>,
            addr_stale_l1: SocketAddr,
            addr_fresh_l2: SocketAddr,
        }

        #[async_trait]
        impl Transport for DeferredRaceTransport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                let n = self.dial_counter.fetch_add(1, Ordering::SeqCst);
                let rk = self.cache.scoped_route_key_for_uri(&self.parsed).as_key();
                let candidates = build_auto_candidates(&self.cache, &rk, &self.parsed);

                if n == 0 {
                    // Epoch 0 on Network A: real `race_auto_candidates` lets L1 win and stages
                    // its `DeferredDialCommit` into `capture_deferred_dial` WITHOUT mutating cache!
                    let stale_dropped = Arc::clone(&self.stale_l1_dropped);
                    let addr = self.addr_stale_l1;
                    let tun = race_auto_candidates(
                        candidates,
                        &rk,
                        &self.cache,
                        &self.decision_log,
                        DialBudget {
                            total: Duration::from_secs(2),
                            stagger_delay: Duration::from_millis(200),
                            max_concurrent: 2,
                        },
                        CancelToken::new(),
                        Arc::new(AtomicBool::new(true)),
                        move |cand| {
                            let stale_dropped = Arc::clone(&stale_dropped);
                            async move {
                                if cand.tier == Some(AegisTier::L1QuicV2) {
                                    Ok(Box::new(StaleTrackingTunnel {
                                        drop_signal: Arc::new(Notify::new()),
                                        alive: Arc::new(AtomicBool::new(true)),
                                        addr,
                                        kind: TransportKind::Udp,
                                        dropped: stale_dropped,
                                        on_rtt_barriers: Mutex::new(None),
                                    }) as Box<dyn Tunnel>)
                                } else {
                                    std::future::pending().await
                                }
                            }
                        },
                    )
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;

                    // Hold right after `race_auto_candidates` returned `Ok` (before `supervise_failover`
                    // reaches `publish_guard`) so the test can execute A -> B -> A + fresh `mark_udp_dead`!
                    self.dial1_after_race.notify_one();
                    self.release_dial1.notified().await;
                    return Ok(tun);
                }

                // Fresh epoch-2 dial back on Network A: record candidates & chosen tier!
                let cand_tiers: Vec<AegisTier> = candidates.iter().filter_map(|c| c.tier).collect();
                *self.dial2_chosen_tiers.lock().unwrap() = cand_tiers;
                self.dial2_started.notify_one();
                self.release_dial2.notified().await;

                let addr = self.addr_fresh_l2;
                race_auto_candidates(
                    candidates,
                    &rk,
                    &self.cache,
                    &self.decision_log,
                    DialBudget {
                        total: Duration::from_secs(2),
                        stagger_delay: Duration::from_millis(200),
                        max_concurrent: 2,
                    },
                    CancelToken::new(),
                    Arc::new(AtomicBool::new(false)),
                    move |cand| async move {
                        if cand.tier == Some(AegisTier::L2Reality) {
                            Ok(Box::new(AddressedFakeTunnel {
                                drop_signal: Arc::new(Notify::new()),
                                alive: Arc::new(AtomicBool::new(true)),
                                addr,
                                rtt_us: Some(22_000),
                                kind: TransportKind::Tcp,
                            }) as Box<dyn Tunnel>)
                        } else {
                            std::future::pending().await
                        }
                    },
                )
                .await
                .map_err(|_| ClientError::ConnectFailed)
            }
        }

        let tunnel = ReconnectingTunnel::spawn_with_failover(
            DeferredRaceTransport {
                cache: Arc::clone(&cache),
                decision_log: pool.decision_log(),
                parsed: RealityUri::parse(&uri_str).unwrap(),
                dial_counter: Arc::clone(&dial_counter),
                dial1_after_race: Arc::clone(&dial1_after_race),
                release_dial1: Arc::clone(&release_dial1),
                dial2_started: Arc::clone(&dial2_started),
                release_dial2: Arc::clone(&release_dial2),
                stale_l1_dropped: Arc::clone(&stale_l1_dropped),
                dial2_chosen_tiers: Arc::clone(&dial2_chosen_tiers),
                addr_stale_l1,
                addr_fresh_l2,
            },
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_tunnel,
            fast_params(),
            Arc::new(Notify::new()),
        );

        let mut cur_rx = tunnel.current.clone();
        let ip_rx = tunnel.subscribe_server_ip();

        // Trigger initial reconnect on Network A (epoch 0).
        seed_alive.store(false, Ordering::SeqCst);
        seed_drop.notify_one();

        timeout(Duration::from_secs(2), dial1_after_race.notified())
            .await
            .expect("epoch-0 L1 race must complete and pause at barrier");

        // BEFORE publish_guard runs, ZERO side effects from epoch-0 L1 dial may have leaked!
        assert!(
            cache
                .transport_history_summary(&route_key_a, AegisTier::L1QuicV2)
                .is_none(),
            "staged dial side effects MUST NOT mutate transport_history before publish_guard"
        );
        assert!(
            cache.active_dial_info().is_none(),
            "staged dial MUST NOT set ActiveDialInfo before publish_guard"
        );
        assert_eq!(
            cache.active_connection_generation(&route_key_a),
            None,
            "staged dial MUST NOT register active_connection_generation before publish_guard"
        );

        // Execute A -> B -> A network transitions AND record a fresh UDP blackout on A at epoch 2!
        tunnel.notify_network_change(net_b);
        tunnel.notify_network_change(net_a);
        cache.mark_udp_dead(&route_key_a);
        assert!(cur_rx.borrow_and_update().is_none());

        // Release stale epoch-0 L1 dial: supervisor MUST discard it and its DeferredDialCommit!
        release_dial1.notify_one();

        timeout(Duration::from_secs(2), dial2_started.notified())
            .await
            .expect("fresh epoch-2 dial must start on A after discarding stale epoch-0 dial");

        // Assert ALL 6 invariants before releasing fresh epoch-2 dial:
        // 1. Watch (`current`) never published stale L1 tunnel, and stale tunnel was dropped.
        assert!(
            stale_l1_dropped.load(Ordering::SeqCst),
            "stale epoch-0 L1 tunnel must be retired/dropped"
        );
        assert!(
            !cur_rx.has_changed().unwrap(),
            "stale epoch-0 L1 tunnel must NEVER publish to watch"
        );
        assert!(tunnel.is_reconnecting());
        // 2. Server IP never published stale L1 IP.
        assert_ne!(
            *ip_rx.borrow(),
            Some(addr_stale_l1.ip()),
            "stale epoch-0 L1 IP must NEVER be published"
        );
        // 3. History has ZERO L1 connect successes from stale dial.
        assert!(
            cache
                .transport_history_summary(&route_key_a, AegisTier::L1QuicV2)
                .is_none(),
            "stale epoch-0 L1 dial must NEVER record connect success in transport_history"
        );
        // 4. Active generation / ActiveDialInfo untouched by stale dial.
        assert_eq!(tunnel.active_dial_generation(), None);
        assert!(cache.active_dial_info().is_none());
        assert_eq!(cache.active_connection_generation(&route_key_a), None);
        // 5. Fresh udp_dead mark on A is intact (NOT downgraded or cleared by stale L1!).
        assert!(
            cache.is_udp_dead(&route_key_a),
            "fresh udp_dead mark on A must NOT be downgraded/wiped by stale epoch-0 L1 dial"
        );
        // 6. Fresh epoch-2 dial on A skipped L1 and chose L2Reality!
        assert_eq!(
            *dial2_chosen_tiers.lock().unwrap(),
            vec![AegisTier::L2Reality],
            "fresh epoch-2 dial on A must observe intact udp_dead and select L2Reality, not L1"
        );

        // Release fresh epoch-2 L2 dial and verify it commits cleanly!
        release_dial2.notify_one();
        timeout(Duration::from_secs(2), tunnel.open("fresh-l2.example:443"))
            .await
            .expect("open must succeed on fresh epoch-2 L2 tunnel")
            .expect("fresh epoch-2 L2 tunnel open ok");
        assert_eq!(tunnel.remote_addr(), Some(addr_fresh_l2));
        assert_eq!(tunnel.transport_kind(), Some(TransportKind::Tcp));
        let active_info = cache
            .active_dial_info()
            .expect("fresh L2 dial must commit ActiveDialInfo");
        assert_eq!(active_info.tier, AegisTier::L2Reality);
        assert_eq!(
            tunnel.active_dial_generation(),
            Some(active_info.dial_generation)
        );
        assert_eq!(
            cache.active_connection_generation(&route_key_a),
            Some(active_info.dial_generation)
        );
        assert!(
            cache.is_udp_dead(&route_key_a),
            "udp_dead on A must remain intact after fresh L2 connect"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_m3_real_one_slot_tcp_mux_server_delayed_close_forced_reconnect_no_deadlock() {
        use crate::adapter::reality::MuxProxyStream;
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;
        use bytes::Bytes;
        use leshiy_core::frame::Frame;
        use leshiy_core::handshake::PROTOCOL_MAJOR;
        use leshiy_core::mux::{Mux, Role};
        use leshiy_core::transport::{FrameRead, FrameWrite};
        use leshiy_core::version::{CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_KEEPALIVE, Hello};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::Semaphore;

        struct TcpFrameReader(OwnedReadHalf);
        struct TcpFrameWriter(OwnedWriteHalf);

        impl FrameRead for TcpFrameReader {
            async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
                let mut len_buf = [0u8; 4];
                self.0
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(leshiy_core::Error::Io)?;
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut buf = vec![0u8; len];
                self.0
                    .read_exact(&mut buf)
                    .await
                    .map_err(leshiy_core::Error::Io)?;
                Frame::decode(&buf)
            }
        }

        impl FrameWrite for TcpFrameWriter {
            async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
                let enc = frame.encode();
                let len = (enc.len() as u32).to_be_bytes();
                self.0
                    .write_all(&len)
                    .await
                    .map_err(leshiy_core::Error::Io)?;
                self.0
                    .write_all(&enc)
                    .await
                    .map_err(leshiy_core::Error::Io)?;
                self.0.flush().await.map_err(leshiy_core::Error::Io)
            }
        }

        /// Real loopback TCP + `Mux` 1-slot server with explicit delayed server-side close
        /// (`close_delay > RETIRE_TEARDOWN_BUDGET`) AFTER observing real client TCP EOF.
        struct RealOneSlotServer {
            addr: SocketAddr,
            slot: Arc<Semaphore>,
            accepted_generations: Arc<AtomicUsize>,
            rejected_busy: Arc<AtomicUsize>,
            server_eof_observed: Arc<AtomicUsize>,
            _accept_task: AbortOnDrop,
        }

        impl RealOneSlotServer {
            async fn spawn(close_delay: Duration) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let slot = Arc::new(Semaphore::new(1));
                let accepted_generations = Arc::new(AtomicUsize::new(0));
                let rejected_busy = Arc::new(AtomicUsize::new(0));
                let server_eof_observed = Arc::new(AtomicUsize::new(0));

                let slot_c = Arc::clone(&slot);
                let acc_c = Arc::clone(&accepted_generations);
                let rej_c = Arc::clone(&rejected_busy);
                let eof_c = Arc::clone(&server_eof_observed);

                let task = tokio::spawn(async move {
                    while let Ok((mut sock, _)) = listener.accept().await {
                        let _ = sock.set_nodelay(true);
                        match Arc::clone(&slot_c).try_acquire_owned() {
                            Err(_) => {
                                // Real server-side 1-slot busy rejection on the wire.
                                rej_c.fetch_add(1, Ordering::SeqCst);
                                let _ = sock.write_all(b"B").await;
                                let _ = sock.shutdown().await;
                            }
                            Ok(permit) => {
                                acc_c.fetch_add(1, Ordering::SeqCst);
                                let eof_inner = Arc::clone(&eof_c);
                                tokio::spawn(async move {
                                    // Hold the real 1-slot permit across the entire live session
                                    // PLUS `close_delay` AFTER client EOF is observed!
                                    let _permit = permit;
                                    if sock.write_all(b"O").await.is_err() {
                                        return;
                                    }
                                    let (r, w) = sock.into_split();
                                    let Ok(mut mux) = Mux::start(
                                        TcpFrameReader(r),
                                        TcpFrameWriter(w),
                                        Hello::new(
                                            PROTOCOL_MAJOR,
                                            1,
                                            CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
                                        ),
                                        Role::Server,
                                    )
                                    .await
                                    else {
                                        return;
                                    };
                                    while let Ok(stream) = mux.accept().await {
                                        tokio::spawn(async move {
                                            while let Ok(chunk) = stream.recv().await {
                                                if chunk.is_empty() {
                                                    break;
                                                }
                                                if stream.send(chunk).await.is_err() {
                                                    break;
                                                }
                                            }
                                            let _ = stream.close().await;
                                        });
                                    }
                                    // Client TCP connection closed -> server observed real EOF.
                                    eof_inner.fetch_add(1, Ordering::SeqCst);
                                    // Simulate delayed server-side teardown longer than
                                    // `RETIRE_TEARDOWN_BUDGET` (80ms) before releasing the slot!
                                    tokio::time::sleep(close_delay).await;
                                });
                            }
                        }
                    }
                });

                Self {
                    addr,
                    slot,
                    accepted_generations,
                    rejected_busy,
                    server_eof_observed,
                    _accept_task: AbortOnDrop(task),
                }
            }
        }

        struct RealMuxTunnel {
            mux: tokio::sync::Mutex<Mux>,
            closed: watch::Receiver<bool>,
            remote: SocketAddr,
        }

        #[async_trait]
        impl Tunnel for RealMuxTunnel {
            async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
                let s = self
                    .mux
                    .lock()
                    .await
                    .open(target)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;
                Ok(Box::new(MuxProxyStream(s)))
            }
            async fn closed(&self) {
                let mut rx = self.closed.clone();
                let _ = rx.wait_for(|v| *v).await;
            }
            fn rtt_micros(&self) -> Option<u64> {
                Some(12_000)
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some(self.remote)
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        #[derive(Clone)]
        struct RealMuxTransport {
            addr: SocketAddr,
        }

        impl RealMuxTransport {
            async fn dial_real(&self) -> Result<RealMuxTunnel> {
                let mut sock = TcpStream::connect(self.addr)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;
                let _ = sock.set_nodelay(true);
                let mut tag = [0u8; 1];
                sock.read_exact(&mut tag)
                    .await
                    .map_err(|_| ClientError::ConnectFailed)?;
                if tag[0] != b'O' {
                    return Err(ClientError::ConnectFailed);
                }
                let (r, w) = sock.into_split();
                let mux = Mux::start(
                    TcpFrameReader(r),
                    TcpFrameWriter(w),
                    Hello::new(
                        PROTOCOL_MAJOR,
                        1,
                        CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
                    ),
                    Role::Client,
                )
                .await
                .map_err(|_| ClientError::ConnectFailed)?;
                let closed = mux.closed_receiver();
                Ok(RealMuxTunnel {
                    mux: tokio::sync::Mutex::new(mux),
                    closed,
                    remote: self.addr,
                })
            }
        }

        #[async_trait]
        impl Transport for RealMuxTransport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                Ok(Box::new(self.dial_real().await?))
            }
        }

        // Delayed server-side close (160ms) strictly exceeds RETIRE_TEARDOWN_BUDGET (80ms), so the
        // first reconnect attempt MUST observe a real 1-slot busy rejection and retry cleanly!
        let close_delay = Duration::from_millis(160);
        let params = ReconnectParams {
            base: Duration::from_millis(25),
            max: Duration::from_millis(60),
            hold: Duration::from_secs(3),
        };

        // Part A: Simple mode (`spawn_with_kick`) against REAL 1-slot TCP/MUX server.
        {
            let server = RealOneSlotServer::spawn(close_delay).await;
            let transport = RealMuxTransport { addr: server.addr };
            let seed = transport.dial_real().await.expect("gen 1 connects");
            assert_eq!(server.slot.available_permits(), 0);
            let kick = Arc::new(Notify::new());
            let rt = ReconnectingTunnel::spawn_with_kick(
                transport,
                format!("leshiy://k@{}", server.addr),
                TransportPref::Tcp,
                Arc::new(seed),
                params,
                Arc::clone(&kick),
            );

            // Verify gen-1 stream works end-to-end before forced reconnect.
            let gen1_stream = rt.open("echo1.example:443").await.unwrap();
            gen1_stream
                .send(Bytes::from_static(b"gen1-hello"))
                .await
                .unwrap();
            assert_eq!(gen1_stream.recv().await.unwrap().as_ref(), b"gen1-hello");

            // Force reconnect while gen-1 keepalive Mux is completely healthy!
            kick.notify_one();

            timeout(Duration::from_secs(3), async {
                while server.accepted_generations.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("forced reconnect must retry past delayed 1-slot server close and succeed");

            assert!(
                server.server_eof_observed.load(Ordering::SeqCst) >= 1,
                "server must have observed real TCP EOF after client retired old Mux"
            );
            assert!(
                server.rejected_busy.load(Ordering::SeqCst) >= 1,
                "delayed 160ms server close (> 80ms retire budget) must trigger real 1-slot busy rejection before retry succeeds"
            );

            // Pre-kick stream from gen 1 must fail cleanly (old Mux closed) and NOT retry on gen 2!
            let _ = gen1_stream.send(Bytes::from_static(b"after-kick")).await;
            let gen1_after = timeout(Duration::from_secs(1), gen1_stream.recv()).await;
            assert!(
                matches!(gen1_after, Ok(Err(_)))
                    || matches!(gen1_after, Ok(Ok(ref b)) if b.is_empty()),
                "retired gen-1 stream must not receive echoed bytes after reconnect: {gen1_after:?}"
            );

            // New stream on gen 2 must echo cleanly end-to-end!
            let gen2_stream = timeout(Duration::from_secs(2), rt.open("echo2.example:443"))
                .await
                .expect("open on gen 2 must not time out")
                .expect("open on gen 2 succeeds");
            gen2_stream
                .send(Bytes::from_static(b"r4-m3-real-1slot-gen2"))
                .await
                .unwrap();
            assert_eq!(
                gen2_stream.recv().await.unwrap().as_ref(),
                b"r4-m3-real-1slot-gen2"
            );
            drop(gen2_stream);
            drop(gen1_stream);
            drop(rt);

            // Dropping ReconnectingTunnel closes gen-2 TCP socket and releases the sole permit!
            timeout(Duration::from_secs(2), async {
                while server.slot.available_permits() == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("dropping ReconnectingTunnel must free gen-2 server slot");
        }

        // Part B: Failover mode (`spawn_with_failover`) against REAL 1-slot TCP/MUX server.
        {
            let server = RealOneSlotServer::spawn(close_delay).await;
            let transport = RealMuxTransport { addr: server.addr };
            let seed = transport.dial_real().await.expect("gen 1 connects");
            let cache = Arc::new(NetworkProfileCache::new());
            let pool = Arc::new(FailoverPool::new(
                vec![FailoverCandidate::new(
                    "srv-real-1slot",
                    "Real 1-Slot VPS",
                    format!("leshiy://k@{}", server.addr),
                )],
                SelectorMode::Auto,
                UsageProfile::Auto,
                cache,
            ));
            let rt = ReconnectingTunnel::spawn_with_failover(
                transport,
                pool,
                TransportPref::Auto,
                "srv-real-1slot",
                Arc::new(seed),
                params,
                Arc::new(Notify::new()),
            );

            rt.notify_network_change(NetworkFingerprint::from_typed(
                InterfaceType::Cellular,
                "lte-real-1slot",
                IpFamily::Ipv4,
            ));

            timeout(Duration::from_secs(3), async {
                while server.accepted_generations.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("failover-mode forced reconnect must retry past delayed 1-slot close without deadlock");

            assert!(server.server_eof_observed.load(Ordering::SeqCst) >= 1);
            assert!(server.rejected_busy.load(Ordering::SeqCst) >= 1);

            let s2 = timeout(Duration::from_secs(2), rt.open("failover-gen2.example:443"))
                .await
                .expect("open on failover gen 2 must not time out")
                .expect("open on failover gen 2 succeeds");
            s2.send(Bytes::from_static(b"failover-gen2-ok"))
                .await
                .unwrap();
            assert_eq!(s2.recv().await.unwrap().as_ref(), b"failover-gen2-ok");
            drop(s2);
            drop(rt);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_m4_generation_change_inside_network_a_rejects_stale_live_rtt_and_isolates_addr_cache_across_a_b_a()
     {
        use crate::adapter::dial::{build_auto_candidates, race_auto_candidates};
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::{AegisTier, NetworkProfileCache};
        use crate::{CancelToken, DialBudget};
        use leshiy_quic::client::{
            QuicAddrCacheAction, QuicAddrCacheUpdate, last_good_addr_cache, scoped_host_cache_key,
        };
        use leshiy_quic::endpoint::CertVerification;
        use leshiy_reality::config::{
            AegisUriOptions, QuicEndpoint, RealityUri, format_reality_uri_aegis,
        };

        let addr_gen1: SocketAddr = "198.51.100.201:443".parse().unwrap();
        let addr_gen2: SocketAddr = "198.51.100.202:443".parse().unwrap();
        let qep = QuicEndpoint {
            addr: "198.51.100.201:8443".into(),
            sni: "gen-inside-a.example.test".into(),
            cert_sha256: Some([0x91u8; 32]),
        };
        let uri_str = format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.201:443",
            "gen-inside-a.example.test",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed = RealityUri::parse(&uri_str).unwrap();
        let net_a =
            NetworkFingerprint::from_typed(InterfaceType::Wifi, "wifi-gen-a", IpFamily::Ipv4);
        let net_b =
            NetworkFingerprint::from_typed(InterfaceType::Cellular, "lte-gen-b", IpFamily::Ipv4);

        let cache = Arc::new(NetworkProfileCache::new());
        cache.set_network_fingerprint(&net_a);
        let pool = Arc::new(FailoverPool::new(
            vec![FailoverCandidate::new("srv-a", "Server A", uri_str.clone())],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        ));
        pool.on_network_changed(net_a.clone());

        // Seed gen 1 with committed ActiveDialInfo on Network A.
        let seed_drop = Arc::new(Notify::new());
        let seed_alive = Arc::new(AtomicBool::new(true));
        let seed_rk = cache.scoped_route_key_for_uri(&parsed).as_key();
        let gen1_id = cache.next_connection_generation();
        cache.set_active_dial(crate::ladder::ActiveDialInfo {
            dial_generation: gen1_id,
            tier: AegisTier::L2Reality,
            transport_kind: TransportKind::Tcp,
            route_key: seed_rk.clone(),
            server_addr: parsed.server_addr.clone(),
            network_scope: cache.current_network(),
            decision_reason: Some("seed-gen1".into()),
            established_at: std::time::Instant::now(),
        });
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(AddressedFakeTunnel {
            drop_signal: Arc::clone(&seed_drop),
            alive: Arc::clone(&seed_alive),
            addr: addr_gen1,
            rtt_us: Some(20_000),
            kind: TransportKind::Tcp,
        });

        struct Gen2RaceTransport {
            cache: Arc<NetworkProfileCache>,
            decision_log: Arc<Mutex<crate::health::DecisionLog>>,
            parsed: RealityUri,
            addr_gen2: SocketAddr,
        }

        #[async_trait]
        impl Transport for Gen2RaceTransport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                let rk = self.cache.scoped_route_key_for_uri(&self.parsed).as_key();
                let cands = build_auto_candidates(&self.cache, &rk, &self.parsed);
                let addr = self.addr_gen2;
                race_auto_candidates(
                    cands,
                    &rk,
                    &self.cache,
                    &self.decision_log,
                    DialBudget {
                        total: Duration::from_secs(2),
                        stagger_delay: Duration::from_millis(50),
                        max_concurrent: 2,
                    },
                    CancelToken::new(),
                    Arc::new(AtomicBool::new(false)),
                    move |cand| async move {
                        if cand.tier == Some(AegisTier::L2Reality) {
                            Ok(Box::new(AddressedFakeTunnel {
                                drop_signal: Arc::new(Notify::new()),
                                alive: Arc::new(AtomicBool::new(true)),
                                addr,
                                rtt_us: Some(18_000),
                                kind: TransportKind::Tcp,
                            }) as Box<dyn Tunnel>)
                        } else {
                            std::future::pending().await
                        }
                    },
                )
                .await
                .map_err(|_| ClientError::ConnectFailed)
            }
        }

        let tunnel = ReconnectingTunnel::spawn_with_failover(
            Gen2RaceTransport {
                cache: Arc::clone(&cache),
                decision_log: pool.decision_log(),
                parsed: RealityUri::parse(&uri_str).unwrap(),
                addr_gen2,
            },
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_tunnel,
            fast_params(),
            Arc::new(Notify::new()),
        );

        let snap_gen1 = tunnel.live_telemetry_snapshot();
        assert!(!snap_gen1.reconnecting);
        assert_eq!(snap_gen1.active_dial_generation, Some(gen1_id));
        let epoch_a = snap_gen1.network_epoch;

        // Trigger a generation change INSIDE Network A (SAME network_epoch, NO network switch!).
        seed_alive.store(false, Ordering::SeqCst);
        seed_drop.notify_one();
        timeout(Duration::from_secs(2), async {
            while tunnel.active_dial_generation() == Some(gen1_id)
                || tunnel.active_dial_generation().is_none()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("gen 2 must connect within Network A");

        let snap_gen2 = tunnel.live_telemetry_snapshot();
        assert_eq!(
            snap_gen2.network_epoch, epoch_a,
            "generation swap inside Network A keeps the same network_epoch"
        );
        assert_ne!(
            snap_gen2.active_dial_generation,
            snap_gen1.active_dial_generation
        );
        assert!(snap_gen2.tunnel_generation > snap_gen1.tunnel_generation);

        let ewma_before = pool
            .selector()
            .lock()
            .unwrap()
            .history()
            .get(&net_a, "srv-a")
            .and_then(|h| h.transport_stats(TransportKind::Tcp).rtt_ms);

        // Stale gen-1 live RTT reports (both by epoch+dial_gen AND by snapshot) MUST be rejected!
        assert!(
            !tunnel.report_live_rtt_for_epoch(
                epoch_a,
                Some(gen1_id),
                "srv-a",
                999.0,
                TransportKind::Tcp,
            ),
            "stale dial_generation inside the same epoch MUST be rejected by report_live_rtt_for_epoch"
        );
        assert!(
            !tunnel.report_live_rtt_for_snapshot(&snap_gen1, "srv-a", 999.0, TransportKind::Tcp),
            "stale snapshot inside the same epoch MUST be rejected by report_live_rtt_for_snapshot"
        );
        let ewma_after_stale = pool
            .selector()
            .lock()
            .unwrap()
            .history()
            .get(&net_a, "srv-a")
            .and_then(|h| h.transport_stats(TransportKind::Tcp).rtt_ms);
        assert_eq!(
            ewma_before, ewma_after_stale,
            "rejected stale-generation live RTT must NOT mutate EndpointSelector EWMA"
        );

        // Fresh gen-2 live RTT reports succeed cleanly!
        assert!(tunnel.report_live_rtt_for_epoch(
            epoch_a,
            snap_gen2.active_dial_generation,
            "srv-a",
            14.0,
            TransportKind::Tcp,
        ));
        assert!(
            tunnel.report_live_rtt_for_snapshot(&snap_gen2, "srv-a", 12.0, TransportKind::Tcp,)
        );

        // Part B: Verify scoped QUIC LastGoodAddrCache isolation across A -> B -> A!
        let ver = CertVerification::Pinned(qep.cert_sha256.unwrap());
        let key_a_e0 = scoped_host_cache_key(
            Some(&cache.current_network()),
            Some(cache.network_epoch()),
            &qep.sni,
            &ver,
        );
        let stale_addr: SocketAddr = "198.51.100.201:8443".parse().unwrap();
        let fresh_addr: SocketAddr = "198.51.100.209:8443".parse().unwrap();
        last_good_addr_cache().invalidate(&key_a_e0);

        // Stage an epoch-0 commit with addr_update BEFORE switching A -> B -> A.
        let snap_e0 = cache.snapshot_dial_context(&parsed, None);
        let stale_commit = crate::ladder::DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap_e0,
            connect_records: Vec::new(),
            udp_action: crate::ladder::DeferredUdpAction::None,
            reality_updates: crate::ladder::DeferredRealityHealthUpdates::default(),
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: key_a_e0.clone(),
                action: QuicAddrCacheAction::Record(stale_addr),
            }),
            success: None,
        };

        tunnel.notify_network_change(net_b);
        let key_b_e1 = scoped_host_cache_key(
            Some(&cache.current_network()),
            Some(cache.network_epoch()),
            &qep.sni,
            &ver,
        );
        tunnel.notify_network_change(net_a);
        let key_a_e2 = scoped_host_cache_key(
            Some(&cache.current_network()),
            Some(cache.network_epoch()),
            &qep.sni,
            &ver,
        );
        last_good_addr_cache().invalidate(&key_b_e1);
        last_good_addr_cache().invalidate(&key_a_e2);

        // Epoch-2 fresh commit succeeds and records fresh_addr ONLY for key_a_e2.
        let snap_e2 = cache.snapshot_dial_context(&parsed, None);
        let fresh_commit = crate::ladder::DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap_e2,
            connect_records: Vec::new(),
            udp_action: crate::ladder::DeferredUdpAction::None,
            reality_updates: crate::ladder::DeferredRealityHealthUpdates::default(),
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: key_a_e2.clone(),
                action: QuicAddrCacheAction::Record(fresh_addr),
            }),
            success: None,
        };
        assert!(fresh_commit.apply_if_epoch_current().is_ok());

        // Stale epoch-0 commit is rejected and NEVER writes stale_addr!
        assert!(stale_commit.apply_if_epoch_current().is_err());
        assert_eq!(last_good_addr_cache().get(&key_a_e0), None);
        assert_eq!(last_good_addr_cache().get(&key_b_e1), None);
        assert_eq!(last_good_addr_cache().get(&key_a_e2), Some(fresh_addr));

        last_good_addr_cache().invalidate(&key_a_e0);
        last_good_addr_cache().invalidate(&key_b_e1);
        last_good_addr_cache().invalidate(&key_a_e2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r5_r406_same_epoch_failover_reconnect_gen1_surviving_freeze_stream_never_poisons_gen2()
    {
        use crate::adapter::dial::{
            FreezeDetectingTunnel, build_auto_candidates, race_auto_candidates,
        };
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::{
            AegisTier, DEFAULT_FREEZE_MAX_BYTES, DEFAULT_FREEZE_MIN_BYTES, NetworkProfileCache,
        };
        use crate::{CancelToken, DialBudget};
        use bytes::Bytes;
        use leshiy_reality::config::{AegisUriOptions, RealityUri, format_reality_uri_aegis};

        struct StallingInnerStream;
        #[async_trait]
        impl ProxyStream for StallingInnerStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                std::future::pending::<Result<Bytes>>().await
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct DroppableStallingTunnel {
            drop_signal: Arc<Notify>,
            addr: SocketAddr,
        }
        #[async_trait]
        impl Tunnel for DroppableStallingTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(StallingInnerStream))
            }
            async fn closed(&self) {
                self.drop_signal.notified().await;
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some(self.addr)
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Tcp)
            }
        }

        let addr_a: SocketAddr = "198.51.100.240:443".parse().unwrap();
        let uri_str = format_reality_uri_aegis(
            &[0x22u8; 32],
            "198.51.100.240:443",
            "same-epoch-freeze.example.test",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions::default(),
        );
        let parsed = RealityUri::parse(&uri_str).unwrap();
        let net_a = NetworkFingerprint::from_typed(
            InterfaceType::Wifi,
            "wifi-same-epoch-freeze",
            IpFamily::Ipv4,
        );

        let cache = Arc::new(NetworkProfileCache::new());
        cache.set_network_fingerprint(&net_a);
        let pool = Arc::new(FailoverPool::new(
            vec![FailoverCandidate::new("srv-a", "Server A", uri_str.clone())],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        ));
        pool.on_network_changed(net_a.clone());

        let rk = cache.scoped_route_key_for_uri(&parsed).as_key();
        let cache_epoch = cache.network_epoch();

        // Seed Gen-1 FreezeDetectingTunnel (stall timeout = 120ms so Gen-2 has plenty of time to
        // replace Gen-1 while Gen-1's stream is armed and waiting!).
        let gen1_drop = Arc::new(Notify::new());
        let seed_freeze = Arc::new(FreezeDetectingTunnel::with_thresholds_for_epoch(
            Box::new(DroppableStallingTunnel {
                drop_signal: Arc::clone(&gen1_drop),
                addr: addr_a,
            }),
            Arc::clone(&cache),
            &rk,
            cache_epoch,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            Duration::from_millis(120),
        ));
        let gen1_id = seed_freeze.connection_generation();
        cache.set_active_dial(crate::ladder::ActiveDialInfo {
            dial_generation: gen1_id,
            tier: AegisTier::L2Reality,
            transport_kind: TransportKind::Tcp,
            route_key: rk.clone(),
            server_addr: parsed.server_addr.clone(),
            network_scope: cache.current_network(),
            decision_reason: Some("gen1-l2".into()),
            established_at: std::time::Instant::now(),
        });

        struct SameEpochGen2Transport {
            cache: Arc<NetworkProfileCache>,
            decision_log: Arc<Mutex<crate::health::DecisionLog>>,
            parsed: RealityUri,
            addr: SocketAddr,
        }
        #[async_trait]
        impl Transport for SameEpochGen2Transport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                let rk = self.cache.scoped_route_key_for_uri(&self.parsed).as_key();
                let cands = build_auto_candidates(&self.cache, &rk, &self.parsed);
                let addr = self.addr;
                race_auto_candidates(
                    cands,
                    &rk,
                    &self.cache,
                    &self.decision_log,
                    DialBudget {
                        total: Duration::from_secs(2),
                        stagger_delay: Duration::from_millis(50),
                        max_concurrent: 2,
                    },
                    CancelToken::new(),
                    Arc::new(AtomicBool::new(false)),
                    move |_cand| async move {
                        Ok(Box::new(AddressedFakeTunnel {
                            drop_signal: Arc::new(Notify::new()),
                            alive: Arc::new(AtomicBool::new(true)),
                            addr,
                            rtt_us: Some(15_000),
                            kind: TransportKind::Tcp,
                        }) as Box<dyn Tunnel>)
                    },
                )
                .await
                .map_err(|_| ClientError::ConnectFailed)
            }
        }

        let rt = ReconnectingTunnel::spawn_with_failover(
            SameEpochGen2Transport {
                cache: Arc::clone(&cache),
                decision_log: pool.decision_log(),
                parsed: RealityUri::parse(&uri_str).unwrap(),
                addr: addr_a,
            },
            Arc::clone(&pool),
            TransportPref::Auto,
            "srv-a",
            seed_freeze.clone(),
            fast_params(),
            Arc::new(Notify::new()),
        );
        let rt_epoch = rt.network_epoch();
        assert_eq!(rt.active_dial_generation(), Some(gen1_id));

        // Open a stream on Gen-1 and arm its 16 KiB freeze corridor.
        let s1 = rt.open("surviving-gen1.example:443").await.unwrap();
        s1.send(Bytes::from(vec![0x42; 16 * 1024])).await.unwrap();

        // Drop Gen-1's outer carrier -> ReconnectingTunnel replaces it with healthy Gen-2 on the
        // SAME route in the SAME network (NO network change, network_epoch UNCHANGED!).
        gen1_drop.notify_one();
        timeout(Duration::from_secs(2), async {
            while rt.active_dial_generation() == Some(gen1_id)
                || rt.active_dial_generation().is_none()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Gen-2 must connect within the same network epoch");

        let gen2_id = rt.active_dial_generation().expect("gen2 active dial gen");
        assert!(gen2_id > gen1_id);
        assert_eq!(
            rt.network_epoch(),
            rt_epoch,
            "same-network reconnect keeps network_epoch"
        );
        assert_eq!(cache.network_epoch(), cache_epoch);
        assert_eq!(cache.active_connection_generation(&rk), Some(gen2_id));

        // Surviving Gen-1 stream (still holding Arc<FreezeState> even while seed_freeze is held!)
        // triggers 16 KiB freeze -> MUST fail cleanly WITHOUT poisoning Gen-2's route health!
        let err = timeout(Duration::from_secs(2), s1.recv())
            .await
            .expect("surviving gen1 stream must abort on freeze timeout")
            .expect_err("stalled gen1 stream must return TimedOut");
        assert!(
            matches!(err, ClientError::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut)
        );
        assert!(seed_freeze.is_frozen());
        assert!(
            !cache.is_16kb_cut(&rk),
            "late gen1 freeze after same-epoch reconnect MUST NOT mark cut_16kb on gen2 route"
        );
        assert_eq!(
            cache
                .transport_history_summary(&rk, AegisTier::L2Reality)
                .map(|s| s.stalls),
            Some(0),
            "late gen1 freeze MUST NOT increment stall count on gen2 route"
        );
        // Gen-2 remains completely healthy and serves new streams cleanly!
        let s2 = timeout(Duration::from_secs(2), rt.open("healthy-gen2.example:443"))
            .await
            .expect("gen2 open must not time out")
            .expect("gen2 open must succeed");
        drop(s2);
    }
}
