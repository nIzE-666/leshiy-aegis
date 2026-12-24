//! The `VpnRunner` seam: "start/stop a VPN + observe state/stats". The control server is
//! generic over it, so unit tests drive a privilege-free fake while production uses
//! `EngineRunner` (builds the multi-server failover tunnel + runs `TunEngine` with live
//! server-IP route/kill-switch sync and 1 Hz telemetry sampling in a managed task).
use crate::error::HelperError;
use crate::proto::{HelperPhase, StartParams, StatusTelemetry};
use leshiy_client::ladder::{AegisTier, capture_deferred_dial};
use leshiy_client::settings::TransportPref;
use leshiy_client::{
    ByteCounters, ConnectionFailure, FailoverCandidate, FailoverPool, HandshakePacer, IpFamily,
    NetworkFingerprint, NetworkProfileCache, Rates, RealTransport, ReconnectParams,
    ReconnectingTunnel, SelectorMode, State, Throughput, Transport, TransportKind, Tunnel,
    UsageProfile, classify_client_error, redact_uri,
};
use leshiy_reality::config::RealityUri;
use leshiy_tun::{MAX_TUN_MTU, MIN_TUN_MTU, TunConfig, TunEngine, TunReadyInfo, clamp_tun_mtu};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinHandle;

/// How long to wait for a candidate REALITY/QUIC dial/handshake before failing over or giving up.
/// A stuck dial must fail so `start` can try backup servers or reset state to `Disconnected`
/// rather than leave the GUI spinning forever.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Warn when graceful teardown takes this long, but keep owning and awaiting cleanup.
/// Process exit or a new session before route/DNS restoration is unsafe.
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// Capacity for the ordered telemetry event broadcast channel (phase transitions + updates).
const TELEMETRY_EVENT_CAPACITY: usize = 64;

/// Cadence of the live tunnel telemetry sampler (RTT, peer IP, active server label, decision log).
const TELEMETRY_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum number of recent human-readable [`leshiy_client::DecisionEvent`] summaries included in
/// [`StatusTelemetry::decision_log_tail`].
const DECISION_LOG_TAIL_LIMIT: usize = 10;

/// Validate a client-supplied TUN interface name before it reaches privileged
/// command construction (H5).
///
/// `tun_name` flows from the unprivileged caller into root-run network tooling:
/// on Linux it is *text-templated* into an `ip -batch` script, and on Windows
/// into `netsh`/`route` argv. An unvalidated value (newline, leading `-`, `=`,
/// spaces, shell/option metacharacters) can inject extra commands or options
/// run as root. We accept only a conservative interface-name charset within the
/// Linux IFNAMSIZ limit.
fn validate_tun_name(name: &str) -> Result<(), HelperError> {
    if name.is_empty() || name.len() > 15 {
        return Err(HelperError::Engine(
            "invalid tun name: length must be 1..=15".into(),
        ));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(HelperError::Engine(
            "invalid tun name: only [A-Za-z0-9_] allowed".into(),
        ));
    }
    Ok(())
}

fn transport_label(t: TransportPref) -> &'static str {
    match t {
        TransportPref::Auto => "auto",
        TransportPref::Quic => "quic",
        TransportPref::Tcp => "tcp",
        TransportPref::MicroPool => "micropool",
        TransportPref::Dns => "dns",
    }
}

fn default_transport_kind(pref: TransportPref) -> TransportKind {
    match pref {
        TransportPref::Quic | TransportPref::Dns => TransportKind::Udp,
        TransportPref::Tcp | TransportPref::MicroPool | TransportPref::Auto => TransportKind::Tcp,
    }
}

/// Build an anonymized [`NetworkFingerprint`] from wire `NotifyNetworkChange` components.
/// Never retains raw SSIDs or gateway strings — delegates immediately to
/// [`NetworkFingerprint::from_components`].
pub(crate) fn build_network_fingerprint(
    interface_type: &str,
    gateway_hash: &str,
    has_v4: bool,
    has_v6: bool,
) -> NetworkFingerprint {
    let iface = match interface_type.trim() {
        "" => "other",
        other => other,
    };
    let ip_family = match (has_v4, has_v6) {
        (true, true) => IpFamily::DualStack,
        (true, false) => IpFamily::Ipv4,
        (false, true) => IpFamily::Ipv6,
        (false, false) => IpFamily::Unknown,
    };
    NetworkFingerprint::from_components(iface, gateway_hash, ip_family.as_str())
}

/// Parse optional `StartParams::selector_mode` (`"auto"`, `"manual"`, `"disabled"`, or
/// `"manual:<id>"` / `"country:<CC>"`) cleanly into [`SelectorMode`].
fn parse_selector_mode(raw: Option<&str>, primary_id: &str) -> SelectorMode {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return SelectorMode::Auto;
    };
    let lower = raw.to_ascii_lowercase();
    if lower == "auto" {
        return SelectorMode::Auto;
    }
    if matches!(lower.as_str(), "manual" | "manual-pinned" | "manual_pinned") {
        return SelectorMode::ManualPinned(primary_id.to_string());
    }
    if lower.starts_with("manual:")
        || lower.starts_with("manual-pinned:")
        || lower.starts_with("manual_pinned:")
    {
        let target = raw
            .split_once(':')
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
            .unwrap_or(primary_id);
        return SelectorMode::ManualPinned(target.to_string());
    }
    if let Some((_, cc)) = raw.split_once(':')
        && (lower.starts_with("country:")
            || lower.starts_with("country-locked:")
            || lower.starts_with("country_locked:"))
    {
        let cc = cc.trim();
        if !cc.is_empty() {
            return SelectorMode::CountryLocked(cc.to_ascii_uppercase());
        }
    }
    if matches!(lower.as_str(), "disabled" | "off") {
        return SelectorMode::Disabled;
    }
    tracing::warn!(
        selector_mode = raw,
        "unknown selector_mode; defaulting to auto"
    );
    SelectorMode::Auto
}

/// Parse optional `StartParams::usage_profile` (`"auto"`, `"gaming"`, `"video"`, `"work"`,
/// `"battery-saver"`) cleanly into [`UsageProfile`].
fn parse_usage_profile(raw: Option<&str>) -> UsageProfile {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return UsageProfile::Auto;
    };
    match raw.to_ascii_lowercase().as_str() {
        "auto" => UsageProfile::Auto,
        "gaming" => UsageProfile::Gaming,
        "video" => UsageProfile::Video,
        "work" => UsageProfile::Work,
        "battery-saver" | "battery_saver" | "batterysaver" => UsageProfile::BatterySaver,
        other => {
            tracing::warn!(
                usage_profile = other,
                "unknown usage_profile; defaulting to auto"
            );
            UsageProfile::Auto
        }
    }
}

/// Default on-disk persistence path for [`FailoverPool`] health history (`health.json`).
#[cfg(not(test))]
fn default_health_snapshot_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("leshiy")
                .join("health.json")
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(state_home) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(state_home).join("leshiy").join("health.json"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("leshiy")
                    .join("health.json"),
            );
        }
        Some(PathBuf::from("/var/lib/leshiy/health.json"))
    }
    #[cfg(windows)]
    {
        std::env::var_os("PROGRAMDATA")
            .or_else(|| std::env::var_os("LOCALAPPDATA"))
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join("Leshiy").join("health.json"))
    }
}

/// Build deduplicated [`FailoverCandidate`]s from `params.uri` (primary) and
/// `params.failover_uris` (optional backups). Candidate IDs are deterministic and secret-free
/// (`server_addr`, disambiguated if two distinct URIs share one `server_addr`) so health history
/// persists cleanly across restarts without ever writing secrets to `health.json`.
fn build_failover_candidates(params: &StartParams) -> Result<Vec<FailoverCandidate>, HelperError> {
    let primary_uri = params.uri.trim();
    let primary_parsed =
        RealityUri::parse(primary_uri).map_err(|e| HelperError::Engine(format!("bad uri: {e}")))?;

    let mut seen_uris = HashSet::new();
    let mut addr_counts: HashMap<String, usize> = HashMap::new();
    let mut candidates = Vec::with_capacity(1 + params.failover_uris.len());

    let mut push_candidate = |uri: &str, parsed: &RealityUri| {
        let count = addr_counts.entry(parsed.server_addr.clone()).or_insert(0);
        *count += 1;
        let id = if *count == 1 {
            parsed.server_addr.clone()
        } else {
            format!("{}#{}", parsed.server_addr, *count)
        };
        let label = parsed
            .label
            .as_deref()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| parsed.server_addr.clone());
        candidates.push(FailoverCandidate::new(id, label, uri));
    };

    seen_uris.insert(primary_uri.to_string());
    push_candidate(primary_uri, &primary_parsed);

    for raw in &params.failover_uris {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !seen_uris.insert(trimmed.to_string()) {
            continue;
        }
        match RealityUri::parse(trimmed) {
            Ok(parsed) => push_candidate(trimmed, &parsed),
            Err(err) => {
                tracing::warn!(
                    uri = %redact_uri(trimmed),
                    %err,
                    "ignoring malformed failover URI"
                );
            }
        }
    }

    Ok(candidates)
}

/// Construct a [`FailoverPool`] for `params`, sharing `cache` and restoring optional atomic
/// `health.json` persistence + current network fingerprint.
fn build_failover_pool(
    params: &StartParams,
    cache: Arc<NetworkProfileCache>,
    current_network: Option<&NetworkFingerprint>,
    persistence_path: Option<&PathBuf>,
) -> Result<Arc<FailoverPool>, HelperError> {
    let candidates = build_failover_candidates(params)?;
    let primary_id = candidates[0].id.clone();
    let selector_mode = parse_selector_mode(params.selector_mode.as_deref(), &primary_id);
    let usage_profile = parse_usage_profile(params.usage_profile.as_deref());

    let mut pool = FailoverPool::new(candidates, selector_mode, usage_profile, Arc::clone(&cache))
        .with_preferred_server(Some(primary_id));
    if let Some(path) = persistence_path {
        pool = pool.with_persistence(path);
    }
    if let Some(fp) = current_network {
        cache.set_network_fingerprint(fp);
        pool.selector()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_network(fp.clone());
    }
    Ok(Arc::new(pool))
}

/// Extract up to [`DECISION_LOG_TAIL_LIMIT`] most recent human-readable decision summaries.
fn decision_log_summaries(pool: &FailoverPool) -> Vec<String> {
    pool.decision_log_snapshot(DECISION_LOG_TAIL_LIMIT)
        .into_iter()
        .map(|ev| ev.summary)
        .collect()
}

/// Shared network-epoch synchronization handle passed from [`EngineRunner`] into `prepare()`
/// and [`dial_initial_candidate_guarded`] so initial dials, health writes, post-dial gateway
/// discovery, telemetry publication, and supervisor handoff execute transactionally against
/// concurrent `notify_network_change` calls (M4).
#[derive(Clone)]
struct NetworkEpochGuard {
    network_sync: Arc<Mutex<()>>,
    network_change_seq: Arc<AtomicU64>,
    current_network: Arc<Mutex<Option<NetworkFingerprint>>>,
}

impl NetworkEpochGuard {
    #[cfg(test)]
    fn standalone() -> Self {
        Self {
            network_sync: Arc::new(Mutex::new(())),
            network_change_seq: Arc::new(AtomicU64::new(0)),
            current_network: Arc::new(Mutex::new(None)),
        }
    }

    /// Atomically sync `pool`'s `EndpointSelector` & `NetworkProfileCache` to the latest
    /// `current_network` fingerprint under `network_sync` and return
    /// `(network_change_seq, cache_network_epoch)`.
    fn sync_pool_and_capture_epoch(&self, pool: &FailoverPool) -> (u64, u64) {
        let _guard = self.network_sync.lock().unwrap_or_else(|e| e.into_inner());
        let seq = self.network_change_seq.load(Ordering::Acquire);
        if let Some(fp) = self
            .current_network
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            {
                let selector = pool.selector();
                let mut sel = selector.lock().unwrap_or_else(|e| e.into_inner());
                if sel.network() != &fp {
                    sel.set_network(fp.clone());
                }
            }
            if pool.cache().current_network() != fp.as_str() {
                pool.cache().set_network_fingerprint(&fp);
            }
        }
        let epoch = pool.cache().network_epoch();
        (seq, epoch)
    }

    fn is_current(&self, pool: &FailoverPool, expected_seq: u64, expected_epoch: u64) -> bool {
        self.network_change_seq.load(Ordering::Acquire) == expected_seq
            && pool.cache().network_epoch() == expected_epoch
    }
}

struct InitialDialOutcome {
    candidate: FailoverCandidate,
    tunnel: Arc<dyn Tunnel>,
    rtt_ms: u64,
    kind: TransportKind,
    dial_seq: u64,
    dial_epoch: u64,
    dial_generation: Option<u64>,
}

/// Dial initial candidates in [`FailoverPool::select_ordered_candidates`] order using `transport`
/// (which runs [`leshiy_client::ConnectionManager::race_transports`] for [`RealTransport`] in
/// `Auto` mode), synchronizing deferred dial commits AND `EndpointSelector` health updates
/// atomically under `net_guard.network_sync` against concurrent `notify_network_change` (M4).
async fn dial_initial_candidate_guarded<T: Transport>(
    transport: &T,
    pool: &FailoverPool,
    pref: TransportPref,
    dial_timeout: Duration,
    telemetry: &TelemetryUpdater,
    net_guard: &NetworkEpochGuard,
) -> Result<InitialDialOutcome, HelperError> {
    let mut last_err = String::from("dial failed");

    for _network_restart in 0..6 {
        let (pass_seq, pass_epoch) = net_guard.sync_pool_and_capture_epoch(pool);
        let candidates = pool.select_ordered_candidates();
        if candidates.is_empty() {
            return Err(HelperError::Engine(
                "no eligible failover server candidates available".into(),
            ));
        }

        let mut restarted_for_network = false;
        for cand in candidates {
            if !net_guard.is_current(pool, pass_seq, pass_epoch) {
                restarted_for_network = true;
                break;
            }
            tracing::info!(
                server_id = %cand.id,
                label = %cand.label,
                transport = transport_label(pref),
                "dialing failover candidate"
            );
            let (dial_seq, dial_epoch) = (pass_seq, pass_epoch);
            let dial_start = Instant::now();
            let outcome = tokio::time::timeout(
                dial_timeout,
                capture_deferred_dial(transport.dial(&cand.uri, pref)),
            )
            .await;
            match outcome {
                Ok((Ok(dialed), deferred_commit)) => {
                    let seed: Arc<dyn Tunnel> = Arc::from(dialed);
                    let kind = seed
                        .transport_kind()
                        .unwrap_or_else(|| default_transport_kind(pref));
                    let rtt_ms_f64 = seed
                        .rtt_micros()
                        .map(|us| (us as f64) / 1000.0)
                        .unwrap_or_else(|| dial_start.elapsed().as_secs_f64() * 1000.0);
                    let rtt_ms_u64 = seed
                        .rtt_micros()
                        .map(|us| us.saturating_add(500) / 1000)
                        .unwrap_or_else(|| {
                            dial_start.elapsed().as_millis().min(u64::MAX as u128) as u64
                        });

                    let committed = {
                        let _sync = net_guard
                            .network_sync
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if !net_guard.is_current(pool, dial_seq, dial_epoch) {
                            if let Some(commit) = deferred_commit {
                                commit.discard();
                            }
                            None
                        } else {
                            let dial_gen = match deferred_commit {
                                Some(commit) => commit.apply_if_epoch_current().ok(),
                                None => Some(None),
                            };
                            match dial_gen {
                                None => None,
                                Some(gen_id) => {
                                    pool.report_dial_success(&cand.id, rtt_ms_f64, kind);
                                    Some(gen_id)
                                }
                            }
                        }
                    };
                    match committed {
                        Some(dial_generation) => {
                            return Ok(InitialDialOutcome {
                                candidate: cand,
                                tunnel: seed,
                                rtt_ms: rtt_ms_u64,
                                kind,
                                dial_seq,
                                dial_epoch,
                                dial_generation,
                            });
                        }
                        None => {
                            drop(seed);
                            restarted_for_network = true;
                            break;
                        }
                    }
                }
                Ok((Err(err), deferred_commit)) => {
                    let failure = classify_client_error(&err);
                    let stale = {
                        let _sync = net_guard
                            .network_sync
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if !net_guard.is_current(pool, dial_seq, dial_epoch) {
                            if let Some(commit) = deferred_commit {
                                commit.discard();
                            }
                            true
                        } else if let Some(commit) = deferred_commit
                            && commit.apply_if_epoch_current().is_err()
                        {
                            true
                        } else {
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
                    };
                    if stale {
                        restarted_for_network = true;
                        break;
                    }
                    tracing::warn!(
                        server_id = %cand.id,
                        label = %cand.label,
                        ?failure,
                        %err,
                        "candidate dial failed"
                    );
                    last_err = format!("dial failed ({}): {err}", cand.label);
                    if net_guard.is_current(pool, dial_seq, dial_epoch) {
                        let tail = decision_log_summaries(pool);
                        telemetry.update_if_changed(|t| {
                            t.decision_log_tail = tail;
                        });
                    }
                }
                Err(_) => {
                    let stale = {
                        let _sync = net_guard
                            .network_sync
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if !net_guard.is_current(pool, dial_seq, dial_epoch) {
                            true
                        } else {
                            if pref == TransportPref::Auto {
                                pool.report_dial_failure_all_transports(
                                    &cand.id,
                                    ConnectionFailure::Timeout,
                                );
                            } else {
                                pool.report_dial_failure(
                                    &cand.id,
                                    ConnectionFailure::Timeout,
                                    default_transport_kind(pref),
                                );
                            }
                            false
                        }
                    };
                    if stale {
                        restarted_for_network = true;
                        break;
                    }
                    tracing::warn!(
                        server_id = %cand.id,
                        label = %cand.label,
                        "candidate dial timed out"
                    );
                    last_err = format!("dial timed out ({})", cand.label);
                    if net_guard.is_current(pool, dial_seq, dial_epoch) {
                        let tail = decision_log_summaries(pool);
                        telemetry.update_if_changed(|t| {
                            t.decision_log_tail = tail;
                        });
                    }
                }
            }
        }
        if !restarted_for_network {
            break;
        }
    }

    Err(HelperError::Engine(last_err))
}

#[cfg(test)]
async fn dial_initial_candidate<T: Transport>(
    transport: &T,
    pool: &FailoverPool,
    pref: TransportPref,
    dial_timeout: Duration,
    telemetry: &TelemetryUpdater,
) -> Result<(FailoverCandidate, Arc<dyn Tunnel>, u64, TransportKind), HelperError> {
    let guard = NetworkEpochGuard::standalone();
    let res =
        dial_initial_candidate_guarded(transport, pool, pref, dial_timeout, telemetry, &guard)
            .await?;
    Ok((res.candidate, res.tunnel, res.rtt_ms, res.kind))
}

/// Extract the REAL connected upstream server IP from [`Tunnel::remote_addr`], falling back to
/// DNS resolution of `active_uri`'s `server_addr` ONLY when the transport reports `None`.
async fn resolve_connected_server_ip(
    seed: &dyn Tunnel,
    active_uri: &str,
) -> Result<IpAddr, HelperError> {
    if let Some(ip) = seed.remote_addr().map(|a| a.ip()) {
        return Ok(ip);
    }
    let parsed =
        RealityUri::parse(active_uri).map_err(|e| HelperError::Engine(format!("bad uri: {e}")))?;
    tokio::net::lookup_host(&parsed.server_addr)
        .await
        .map_err(|e| HelperError::Engine(format!("resolve server addr: {e}")))?
        .next()
        .ok_or_else(|| HelperError::Engine("no address for server".into()))
        .map(|addr| addr.ip())
}

/// Zeroed rates — the resting value published before connecting and after disconnect.
fn zero_rates() -> Rates {
    Rates {
        up_bps: 0,
        down_bps: 0,
        total_up: 0,
        total_down: 0,
    }
}

/// Validate `StartParams` and construct a [`TunConfig`] with clamped MTU and full policy wiring.
fn build_tun_config(
    params: &StartParams,
    dns_ip: IpAddr,
    server_ip: IpAddr,
    extra_server_ips: Vec<IpAddr>,
    orig_gateway: IpAddr,
    orig_gateway6: Option<IpAddr>,
) -> TunConfig {
    let clamped_mtu = clamp_tun_mtu(params.mtu);
    if clamped_mtu != params.mtu {
        tracing::warn!(
            requested_mtu = params.mtu,
            clamped_mtu,
            "TUN MTU clamped to safe range [{MIN_TUN_MTU}..={MAX_TUN_MTU}]"
        );
    }
    let ipv6_policy = params.effective_ipv6_policy();
    let tun_addr6 = match ipv6_policy {
        leshiy_tun::Ipv6Policy::DualStackVpn => Some(TunConfig::default_tun_addr6()),
        leshiy_tun::Ipv6Policy::Auto => {
            let has_v6_gw = orig_gateway.is_ipv6() || orig_gateway6.is_some();
            has_v6_gw.then(TunConfig::default_tun_addr6)
        }
        leshiy_tun::Ipv6Policy::Ipv4Only | leshiy_tun::Ipv6Policy::BlockIpv6 => None,
    };
    let deduped_extras: Vec<IpAddr> = extra_server_ips
        .into_iter()
        .filter(|ip| *ip != server_ip)
        .collect();
    TunConfig {
        tun_name: params.tun_name.clone(),
        mtu: clamped_mtu,
        server_ip,
        extra_server_ips: deduped_extras,
        orig_gateway,
        orig_gateway6,
        dns: vec![dns_ip],
        split: params.split_tunnel.clone(),
        tun_addr6,
        suppress_aaaa_when_v4_only: params.suppress_aaaa,
        kill_switch: params.kill_switch,
        ipv6_policy,
        ..TunConfig::default()
    }
}

/// Sample the engine's byte counters once per second and publish per-second rates for the GUI.
/// Runs until aborted (the engine task aborts it on exit). Kept separate so the timing loop is
/// easy to reason about; the rate math itself lives in (and is tested by) `Throughput`.
async fn sample_throughput(counters: Arc<ByteCounters>, stats_tx: watch::Sender<Rates>) {
    let mut tput = Throughput::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.tick().await; // the first tick completes immediately — skip it so the first delta is real
    loop {
        tick.tick().await;
        let (up, down) = counters.totals();
        stats_tx.send_replace(tput.sample(up, down, Duration::from_secs(1)));
    }
}

/// Live runtime handles attached to an active [`EngineRunner`] session for 1 Hz telemetry
/// sampling and out-of-band `NotifyNetworkChange` handling.
#[derive(Clone)]
struct ActiveRuntime {
    tunnel: Arc<ReconnectingTunnel>,
    pool: Arc<FailoverPool>,
    pref: TransportPref,
    /// Exact `network_change_seq` validated when `prepare()` constructed `tunnel` (`None` in
    /// direct unit-test harnesses that fall back to `start_net_seq`).
    prepared_net_seq: Option<u64>,
}

/// RAII guard ensuring `active_runtime` is cleared on every exit path (normal stop, error, panic).
struct ClearActiveRuntimeOnDrop(Arc<Mutex<Option<ActiveRuntime>>>);

impl Drop for ClearActiveRuntimeOnDrop {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

struct TransportTelemetrySnapshot {
    requested_transport: Option<String>,
    active_transport_tier: Option<String>,
    dial_generation: Option<u64>,
    transport_decision_reason: Option<String>,
    backup_state: Option<String>,
    udp_mark_kind: Option<String>,
    udp_mark_expires_in_secs: Option<u64>,
    transport_history_samples: Option<u32>,
    transport_history_age_secs: Option<u64>,
}

fn active_route_key(
    cache: &NetworkProfileCache,
    active_uri: Option<&str>,
    fallback_id: Option<&str>,
) -> Option<String> {
    if let Some(uri) = active_uri
        && let Ok(parsed) = RealityUri::parse(uri.trim())
    {
        return Some(cache.scoped_route_key_for_uri(&parsed).as_key());
    }
    fallback_id.map(|id| cache.scoped_route_key(id))
}

fn is_transport_decision_reason_code(code: &str) -> bool {
    matches!(
        code,
        "udp_marked_dead"
            | "udp_marked_uncertain"
            | "udp_failure_non_blackhole"
            | "transport_selected"
            | "staggered_fallback"
            | "immediate_fallback"
            | "fatal_transport_failure"
            | "dial_budget_exhausted"
            | "all_transports_failed"
    )
}

fn tier_from_decision_token(token: &str) -> Option<AegisTier> {
    match token.trim() {
        "l1_quic_v2" | "quic" => Some(AegisTier::L1QuicV2),
        "l2_reality" | "reality" => Some(AegisTier::L2Reality),
        "l3_micro_pool" | "micropool" => Some(AegisTier::L3MicroPool),
        "l4_dns_emergency" | "dns" => Some(AegisTier::L4DnsEmergency),
        _ => None,
    }
}

fn sanitize_decision_reason_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains("leshiy://") {
        return trimmed.to_string();
    }
    // Never leak URI credentials/keys/short_ids/SNIs in telemetry or debug logs.
    trimmed
        .split_whitespace()
        .map(|tok| {
            if let Some(start) = tok.find("leshiy://") {
                let prefix = &tok[..start];
                let rest = &tok[start..];
                let end = rest
                    .find([')', ']', '}', ',', ';', '"', '\''])
                    .unwrap_or(rest.len());
                let (uri_part, suffix) = rest.split_at(end);
                let redacted = redact_uri(uri_part);
                // Strip query/fragment parameters (such as sni/sid/qcert/dnsk) so neither
                // destination/SNI domains nor URI secrets can ever leak into telemetry/debug logs.
                let stripped = redacted
                    .split_once('?')
                    .map_or(redacted.as_str(), |(base, _)| base);
                format!("{prefix}{stripped}{suffix}")
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn infer_active_tier(
    pref: TransportPref,
    parsed_uri: Option<&RealityUri>,
    actual_kind: Option<TransportKind>,
    cache: &NetworkProfileCache,
    route_key: Option<&str>,
) -> Option<AegisTier> {
    match pref {
        TransportPref::Quic => Some(AegisTier::L1QuicV2),
        TransportPref::Tcp => Some(AegisTier::L2Reality),
        TransportPref::MicroPool => Some(AegisTier::L3MicroPool),
        TransportPref::Dns => Some(AegisTier::L4DnsEmergency),
        TransportPref::Auto => match actual_kind {
            Some(TransportKind::Udp) => {
                let has_pinned_quic = parsed_uri
                    .is_some_and(|u| u.quic.as_ref().is_some_and(|q| q.cert_sha256.is_some()));
                let has_dns = parsed_uri.is_some_and(|u| u.dns.is_some());
                if !has_pinned_quic && has_dns {
                    Some(AegisTier::L4DnsEmergency)
                } else {
                    Some(AegisTier::L1QuicV2)
                }
            }
            Some(TransportKind::Tcp) => {
                if route_key.is_some_and(|rk| cache.is_16kb_cut(rk)) {
                    Some(AegisTier::L3MicroPool)
                } else {
                    Some(AegisTier::L2Reality)
                }
            }
            None => None,
        },
    }
}

fn event_matches_active_connection(
    ev: &leshiy_client::DecisionEvent,
    active_tier: Option<AegisTier>,
    active_server_addr: Option<&str>,
    active_server_id: Option<&str>,
    min_event_unix_secs: Option<u64>,
) -> bool {
    if !is_transport_decision_reason_code(&ev.reason_code) {
        return false;
    }
    if let Some(min_ts) = min_event_unix_secs
        && ev.timestamp_unix < min_ts
    {
        return false;
    }
    if let Some(ref srv) = ev.server_id {
        if let Some(ev_tier) = tier_from_decision_token(srv) {
            if let Some(cur_tier) = active_tier {
                // Reject stale explanations that contradict the currently active tier
                // (e.g., an older "L1 cancelled after l2_reality won" once L1 is active!).
                match ev.reason_code.as_str() {
                    "transport_selected"
                    | "staggered_fallback"
                    | "immediate_fallback"
                    | "udp_marked_dead"
                    | "udp_marked_uncertain" => {
                        if ev_tier != cur_tier {
                            return false;
                        }
                    }
                    "udp_failure_non_blackhole" if cur_tier == AegisTier::L1QuicV2 => {
                        return false;
                    }
                    _ => {}
                }
            }
        } else {
            // Non-tier `server_id` identifies an endpoint: require it matches the active endpoint.
            let matches_active = active_server_id.is_some_and(|id| id == srv)
                || active_server_addr.is_some_and(|addr| addr == srv);
            if !matches_active {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn latest_transport_decision_reason(
    pool: &FailoverPool,
    pref: TransportPref,
    active_tier: Option<AegisTier>,
    actual_kind: Option<TransportKind>,
    has_pinned_quic: bool,
    matched_dial_reason: Option<&str>,
    active_server_addr: Option<&str>,
    active_server_id: Option<&str>,
    min_event_unix_secs: Option<u64>,
) -> Option<String> {
    if pref != TransportPref::Auto {
        return Some(format!(
            "Ручной выбор транспорта: {}",
            transport_label(pref)
        ));
    }
    if let Some(reason) = matched_dial_reason {
        return Some(sanitize_decision_reason_text(reason));
    }
    if let Some(ev) = pool.decision_log_snapshot(20).into_iter().find(|ev| {
        event_matches_active_connection(
            ev,
            active_tier,
            active_server_addr,
            active_server_id,
            min_event_unix_secs,
        )
    }) {
        return Some(sanitize_decision_reason_text(&ev.summary));
    }
    match active_tier {
        Some(AegisTier::L1QuicV2) => Some("Авто: активен основной QUIC (L1)".into()),
        Some(AegisTier::L2Reality) if has_pinned_quic => {
            Some("Авто: активен резервный REALITY TCP (L2)".into())
        }
        Some(AegisTier::L2Reality) => Some("Авто: активен REALITY TCP (L2)".into()),
        Some(AegisTier::L3MicroPool) => Some("Авто: активен резервный Micro-Pool (L3)".into()),
        Some(AegisTier::L4DnsEmergency) => Some("Авто: активен аварийный DNS-туннель (L4)".into()),
        None => match actual_kind {
            Some(TransportKind::Udp) => Some("Авто: активен основной UDP-транспорт".into()),
            Some(TransportKind::Tcp) if has_pinned_quic => {
                Some("Авто: активен резервный TCP/REALITY".into())
            }
            Some(TransportKind::Tcp) => Some("Авто: активен TCP/REALITY".into()),
            None => None,
        },
    }
}

fn compute_backup_state(
    pref: TransportPref,
    active_uri: Option<&str>,
    actual_tier: Option<AegisTier>,
    actual_kind: Option<TransportKind>,
    udp_mark_kind: Option<&str>,
    cache: &NetworkProfileCache,
    route_key: Option<&str>,
) -> String {
    compute_backup_state_at(
        pref,
        active_uri,
        actual_tier,
        actual_kind,
        udp_mark_kind,
        cache,
        route_key,
        Instant::now(),
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_backup_state_at(
    pref: TransportPref,
    active_uri: Option<&str>,
    actual_tier: Option<AegisTier>,
    actual_kind: Option<TransportKind>,
    udp_mark_kind: Option<&str>,
    cache: &NetworkProfileCache,
    route_key: Option<&str>,
    now: Instant,
) -> String {
    if pref != TransportPref::Auto {
        return "manual".to_string();
    }
    let parsed = active_uri.and_then(|u| RealityUri::parse(u.trim()).ok());
    let has_pinned_quic = parsed
        .as_ref()
        .is_some_and(|u| u.quic.as_ref().is_some_and(|q| q.cert_sha256.is_some()));
    let has_dns = parsed.as_ref().is_some_and(|u| u.dns.is_some());

    let any_verified = |tiers: &[AegisTier]| -> bool {
        route_key.is_some_and(|rk| {
            tiers
                .iter()
                .any(|&t| cache.has_verified_live_tier_at(rk, t, now))
        })
    };

    // Exact tier takes precedence over coarse TransportKind so L3 MicroPool and L4 DNS always
    // report "active" fallback rather than pretending to be primary L2/L1.
    if let Some(tier) = actual_tier {
        return match tier {
            AegisTier::L1QuicV2 => {
                let mut backups = vec![AegisTier::L2Reality, AegisTier::L3MicroPool];
                if has_dns {
                    backups.push(AegisTier::L4DnsEmergency);
                }
                if any_verified(&backups) {
                    "verified".to_string()
                } else {
                    "configured".to_string()
                }
            }
            AegisTier::L2Reality => {
                if has_pinned_quic || udp_mark_kind.is_some() {
                    "active".to_string()
                } else if has_dns {
                    if any_verified(&[AegisTier::L4DnsEmergency]) {
                        "verified".to_string()
                    } else {
                        "configured".to_string()
                    }
                } else {
                    "unavailable".to_string()
                }
            }
            AegisTier::L3MicroPool | AegisTier::L4DnsEmergency => "active".to_string(),
        };
    }

    match actual_kind {
        Some(TransportKind::Udp) => {
            if has_pinned_quic || parsed.is_none() {
                let mut backups = vec![AegisTier::L2Reality, AegisTier::L3MicroPool];
                if has_dns {
                    backups.push(AegisTier::L4DnsEmergency);
                }
                if any_verified(&backups) {
                    "verified".to_string()
                } else {
                    "configured".to_string()
                }
            } else if has_dns {
                "active".to_string()
            } else {
                "configured".to_string()
            }
        }
        Some(TransportKind::Tcp) => {
            if has_pinned_quic || udp_mark_kind.is_some() {
                "active".to_string()
            } else if has_dns {
                if any_verified(&[AegisTier::L4DnsEmergency]) {
                    "verified".to_string()
                } else {
                    "configured".to_string()
                }
            } else {
                "unavailable".to_string()
            }
        }
        None => {
            if udp_mark_kind == Some("dead") {
                "active".to_string()
            } else if has_pinned_quic || has_dns {
                "configured".to_string()
            } else {
                "unavailable".to_string()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_transport_telemetry_for_generation(
    pool: Option<&FailoverPool>,
    cache: &NetworkProfileCache,
    pref: TransportPref,
    active_uri: Option<&str>,
    fallback_server_id: Option<&str>,
    actual_kind: Option<TransportKind>,
    expected_dial_generation: Option<u64>,
    min_event_unix_secs: Option<u64>,
) -> TransportTelemetrySnapshot {
    let parsed_uri = active_uri.and_then(|u| RealityUri::parse(u.trim()).ok());
    let active_server_addr = parsed_uri.as_ref().map(|u| u.server_addr.as_str());
    let route_key = active_route_key(cache, active_uri, fallback_server_id);
    let current_net = cache.current_network();

    // Match the recorded ActiveDialInfo ONLY if it belongs to the active network scope and
    // current epoch (enforced by `cache.active_dial_info()`), satisfies an EXACT generation match
    // (NOT merely `>=`), matches the active registered connection generation for its route, and
    // agrees with the live transport kind/pref and endpoint so stale OR newer mismatched
    // generations never leak into telemetry.
    let matched_dial = cache.active_dial_info().filter(|info| {
        if info.network_scope != current_net {
            return false;
        }
        if let Some(expected_gen) = expected_dial_generation {
            if info.dial_generation != expected_gen {
                return false;
            }
            // When validating against an explicit active tunnel generation, require the route's
            // active registered connection generation to also match `expected_gen` exactly
            // (rejecting routes with no active generation or a newer/older mismatched generation).
            if cache.active_connection_generation(&info.route_key) != Some(expected_gen) {
                return false;
            }
        } else if let Some(active_gen) = cache.active_connection_generation(&info.route_key)
            && active_gen != info.dial_generation
        {
            return false;
        }
        if let Some(kind) = actual_kind
            && info.transport_kind != kind
        {
            return false;
        }
        let pref_matches = match pref {
            TransportPref::Auto => true,
            TransportPref::Quic => info.tier == AegisTier::L1QuicV2,
            TransportPref::Tcp => info.tier == AegisTier::L2Reality,
            TransportPref::MicroPool => info.tier == AegisTier::L3MicroPool,
            TransportPref::Dns => info.tier == AegisTier::L4DnsEmergency,
        };
        if !pref_matches {
            return false;
        }
        if let Some(ref rk) = route_key
            && rk.contains("|q=")
            && info.route_key.contains("|q=")
        {
            return info.route_key == *rk;
        }
        if let Some(addr) = active_server_addr {
            info.server_addr == addr
        } else if let Some(id) = fallback_server_id {
            info.server_addr == id
        } else {
            true
        }
    });

    let active_tier = matched_dial.as_ref().map(|d| d.tier).or_else(|| {
        infer_active_tier(
            pref,
            parsed_uri.as_ref(),
            actual_kind,
            cache,
            route_key.as_deref(),
        )
    });

    let dial_generation = matched_dial
        .as_ref()
        .map(|d| d.dial_generation)
        .or(expected_dial_generation);

    let (udp_mark_kind, udp_mark_expires_in_secs) = route_key
        .as_deref()
        .and_then(|rk| cache.udp_mark_remaining(rk))
        .map(|(kind, rem)| {
            let secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
            (Some(kind.to_string()), Some(secs))
        })
        .unwrap_or((None, None));
    let has_pinned_quic = parsed_uri
        .as_ref()
        .is_some_and(|u| u.quic.as_ref().is_some_and(|q| q.cert_sha256.is_some()));
    let backup_state = Some(compute_backup_state(
        pref,
        active_uri,
        active_tier,
        actual_kind,
        udp_mark_kind.as_deref(),
        cache,
        route_key.as_deref(),
    ));
    let transport_decision_reason = match pool {
        Some(p) => latest_transport_decision_reason(
            p,
            pref,
            active_tier,
            actual_kind,
            has_pinned_quic,
            matched_dial
                .as_ref()
                .and_then(|d| d.decision_reason.as_deref()),
            active_server_addr,
            fallback_server_id,
            min_event_unix_secs,
        ),
        None if pref != TransportPref::Auto => Some(format!(
            "Ручной выбор транспорта: {}",
            transport_label(pref)
        )),
        None => matched_dial
            .as_ref()
            .and_then(|d| d.decision_reason.as_deref())
            .map(sanitize_decision_reason_text),
    };

    let (transport_history_samples, transport_history_age_secs) =
        match (route_key.as_deref(), active_tier) {
            (Some(rk), Some(tier)) => {
                let samples = cache
                    .transport_history_summary(rk, tier)
                    .map(|s| s.goodput_sample_count as u32);
                let age = cache.transport_history_age(rk, tier).map(|d| d.as_secs());
                (samples, age)
            }
            _ => (None, None),
        };

    // Structured debug trace exposing tier, dial generation, history sample count/age, backup
    // state, and sanitized decision reason WITHOUT logging destination domains or URI secrets.
    tracing::debug!(
        requested_transport = transport_label(pref),
        active_transport_tier = active_tier.map(AegisTier::short_tier_str),
        transport_kind = actual_kind.map(TransportKind::as_str),
        dial_generation,
        backup_state = backup_state.as_deref(),
        history_samples = transport_history_samples,
        history_age_secs = transport_history_age_secs,
        decision_reason = transport_decision_reason.as_deref(),
        "transport telemetry snapshot"
    );

    TransportTelemetrySnapshot {
        requested_transport: Some(transport_label(pref).to_string()),
        active_transport_tier: active_tier.map(|t| t.short_tier_str().to_string()),
        dial_generation,
        transport_decision_reason,
        backup_state,
        udp_mark_kind,
        udp_mark_expires_in_secs,
        transport_history_samples,
        transport_history_age_secs,
    }
}

fn collect_transport_telemetry(
    pool: Option<&FailoverPool>,
    cache: &NetworkProfileCache,
    pref: TransportPref,
    active_uri: Option<&str>,
    fallback_server_id: Option<&str>,
    actual_kind: Option<TransportKind>,
) -> TransportTelemetrySnapshot {
    collect_transport_telemetry_for_generation(
        pool,
        cache,
        pref,
        active_uri,
        fallback_server_id,
        actual_kind,
        None,
        None,
    )
}

fn apply_transport_telemetry(t: &mut StatusTelemetry, snap: TransportTelemetrySnapshot) {
    t.requested_transport = snap.requested_transport;
    t.active_transport_tier = snap.active_transport_tier;
    t.dial_generation = snap.dial_generation;
    t.transport_decision_reason = snap.transport_decision_reason;
    t.backup_state = snap.backup_state;
    t.udp_mark_kind = snap.udp_mark_kind;
    t.udp_mark_expires_in_secs = snap.udp_mark_expires_in_secs;
    t.transport_history_samples = snap.transport_history_samples;
    t.transport_history_age_secs = snap.transport_history_age_secs;
}

fn clear_transient_transport_telemetry(t: &mut StatusTelemetry, clear_requested: bool) {
    if clear_requested {
        t.requested_transport = None;
    }
    t.active_transport_tier = None;
    t.dial_generation = None;
    t.transport_decision_reason = None;
    t.backup_state = None;
    t.udp_mark_kind = None;
    t.udp_mark_expires_in_secs = None;
    t.transport_history_samples = None;
    t.transport_history_age_secs = None;
}

/// 1 Hz live telemetry sampler: reads `tunnel.rtt_micros()`, `tunnel.remote_addr()`,
/// `pool.active_candidate()` label, `pool.decision_log_snapshot(10)`, and active per-route
/// `NetworkProfileCache` UDP marks, feeds live RTT samples back into `pool.report_live_rtt(...)`,
/// tracks live reconnect transitions, and publishes updated [`StatusTelemetry`] snapshots whenever
/// any live metric changes.
async fn sample_live_telemetry(
    runtime: ActiveRuntime,
    state_tx: watch::Sender<State>,
    telemetry: TelemetryUpdater,
    cancelled: Arc<AtomicBool>,
    interval: Duration,
) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut was_reconnecting = false;
    let mut fallback_dial_generation: u64 = 1;
    let mut last_observed_dial_generation: Option<u64> = None;
    let mut last_server_id: Option<String> = None;
    let mut last_network_epoch: u64 = runtime.tunnel.network_epoch();
    let mut generation_started_unix: Option<u64> = None;

    loop {
        tick.tick().await;
        if cancelled.load(Ordering::SeqCst) {
            break;
        }

        let live = runtime.tunnel.live_telemetry_snapshot();
        let reconnecting = live.reconnecting;
        let live_ip = live.remote_addr.map(|a| a.ip().to_string());
        let active_cand = live
            .active_server_id
            .as_deref()
            .and_then(|id| runtime.pool.candidate_by_id(id))
            .or_else(|| runtime.pool.active_candidate());
        let active_server_id = active_cand
            .as_ref()
            .map(|c| c.id.clone())
            .or(live.active_server_id.clone());
        let active_server_label = active_cand.as_ref().map(|c| c.label.clone());
        let live_transport_kind = live.transport_kind;

        let live_rtt_ms = if !reconnecting && let Some(us) = live.rtt_micros {
            let rtt_ms_f64 = (us as f64) / 1000.0;
            if let Some(ref server_id) = active_server_id {
                let kind =
                    live_transport_kind.unwrap_or_else(|| default_transport_kind(runtime.pref));
                let _ = runtime
                    .tunnel
                    .report_live_rtt_for_snapshot(&live, server_id, rtt_ms_f64, kind);
            }
            Some(us.saturating_add(500) / 1000)
        } else {
            None
        };

        let mut entered_reconnect = false;
        let mut generation_bumped = false;
        if live.network_epoch != last_network_epoch {
            last_network_epoch = live.network_epoch;
            generation_bumped = true;
        }
        if reconnecting && !was_reconnecting {
            was_reconnecting = true;
            entered_reconnect = true;
            state_tx.send_replace(State::Reconnecting);
        } else if !reconnecting && was_reconnecting {
            was_reconnecting = false;
            generation_bumped = true;
            state_tx.send_replace(State::Connected);
        }
        if active_server_id.is_some()
            && last_server_id.is_some()
            && active_server_id != last_server_id
        {
            generation_bumped = true;
        }
        if active_server_id.is_some() {
            last_server_id = active_server_id.clone();
        }
        if generation_bumped {
            let prev = last_observed_dial_generation
                .unwrap_or(fallback_dial_generation)
                .max(fallback_dial_generation);
            fallback_dial_generation = prev.saturating_add(1);
            generation_started_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs());
        }

        let log_tail = decision_log_summaries(&runtime.pool);
        let cache = runtime.pool.cache();
        // Enforce exact generation match against the tunnel's committed dial generation when
        // available; while reconnecting, use a sentinel `Some(0)` so no stale ActiveDialInfo matches.
        let expected_gen = if reconnecting {
            Some(0)
        } else {
            live.active_dial_generation
                .or(Some(fallback_dial_generation))
        };
        let mut transport_snap = collect_transport_telemetry_for_generation(
            Some(&runtime.pool),
            &cache,
            runtime.pref,
            active_cand.as_ref().map(|c| c.uri.as_str()),
            active_server_id.as_deref(),
            live_transport_kind,
            expected_gen,
            generation_started_unix,
        );
        if reconnecting {
            transport_snap.dial_generation = None;
        }
        if let Some(gen_id) = transport_snap.dial_generation {
            last_observed_dial_generation =
                Some(last_observed_dial_generation.map_or(gen_id, |prev| prev.max(gen_id)));
        }

        if cancelled.load(Ordering::SeqCst) {
            break;
        }

        telemetry.update_if_changed(|t| {
            if entered_reconnect {
                t.reconnect_count = t.reconnect_count.saturating_add(1);
                t.phase = HelperPhase::Reconnecting;
            } else if !reconnecting && t.phase == HelperPhase::Reconnecting {
                t.phase = HelperPhase::Connected;
                t.last_reason = None;
            }
            if let Some(rtt) = live_rtt_ms {
                t.rtt_ms = Some(rtt);
            }
            if let Some(ref ip) = live_ip {
                t.active_server_ip = Some(ip.clone());
            }
            if let Some(ref label) = active_server_label {
                t.active_server_label = Some(label.clone());
            }
            if runtime.pref == TransportPref::Auto
                && let Some(kind) = live_transport_kind
            {
                t.active_transport = Some(kind.as_str().to_string());
            }
            apply_transport_telemetry(t, transport_snap);
            t.decision_log_tail = log_tail;
        });
    }
}

/// Abstracts a running (or idle) VPN session. `start` returns only once the tunnel is dialed
/// AND the TUN engine reports interface/route/DNS readiness; ongoing state/stats/telemetry are
/// published on the `watch` (and optional ordered `broadcast`) channels.
#[async_trait::async_trait]
pub trait VpnRunner: Send + Sync {
    async fn start(&self, params: &StartParams) -> Result<(), HelperError>;
    async fn stop(&self);
    /// Notify the runner that the host OS network changed (anonymized fingerprint only).
    async fn notify_network_change(&self, fp: NetworkFingerprint) -> Result<(), HelperError> {
        let _ = fp;
        Ok(())
    }
    /// Emergency recovery: clean up stale OS kill-switch firewall rules and policy routes.
    async fn restore_network(&self) -> Result<(), HelperError> {
        tokio::task::spawn_blocking(leshiy_tun::emergency_restore_network)
            .await
            .map_err(|e| HelperError::Engine(format!("restore network task failed: {e}")))?
            .map_err(|e| HelperError::Engine(format!("emergency network restore failed: {e}")))
    }
    fn state(&self) -> State;
    fn telemetry(&self) -> StatusTelemetry {
        StatusTelemetry::default()
    }
    fn subscribe_state(&self) -> watch::Receiver<State>;
    fn subscribe_stats(&self) -> watch::Receiver<Rates>;
    fn subscribe_telemetry(&self) -> watch::Receiver<StatusTelemetry>;
    /// Optional lossless ordered stream of telemetry/phase updates (prevents `watch` coalescing
    /// of rapid startup phase transitions on `Subscribe`).
    fn subscribe_telemetry_events(&self) -> Option<broadcast::Receiver<StatusTelemetry>> {
        None
    }
}

/// Internal updater keeping the latest `watch` telemetry snapshot and ordered `broadcast` stream
/// strictly synchronized.
#[derive(Clone)]
struct TelemetryUpdater {
    watch_tx: watch::Sender<StatusTelemetry>,
    events_tx: broadcast::Sender<StatusTelemetry>,
}

impl TelemetryUpdater {
    fn update(&self, f: impl FnOnce(&mut StatusTelemetry)) {
        let mut next = self.watch_tx.borrow().clone();
        f(&mut next);
        self.watch_tx.send_replace(next.clone());
        let _ = self.events_tx.send(next);
    }

    fn update_if_changed(&self, f: impl FnOnce(&mut StatusTelemetry)) {
        let current = self.watch_tx.borrow().clone();
        let mut next = current.clone();
        f(&mut next);
        if next != current {
            self.watch_tx.send_replace(next.clone());
            let _ = self.events_tx.send(next);
        }
    }

    fn set_phase(&self, phase: HelperPhase) {
        self.update(|t| {
            t.phase = phase;
        });
    }
}

/// A running engine session: the spawned task plus the `Notify` + cancellation flag used to ask
/// it to stop gracefully (see [`EngineRunner::stop`] — we cancel cooperatively, never `abort`,
/// so the Wintun adapter is released cleanly on Windows).
struct Session {
    task: JoinHandle<()>,
    cancel: Arc<tokio::sync::Notify>,
    cancelled: Arc<AtomicBool>,
}

/// Production runner: dials through [`FailoverPool`] via [`RealTransport`] (which races
/// transports through `ConnectionManager::race_transports()`), wraps the seed tunnel in
/// [`ReconnectingTunnel::spawn_with_failover`], runs [`TunEngine::run_with_ready_and_server_ip`]
/// with live server-IP route & kill-switch sync, and samples live RTT/peer/decision telemetry at
/// 1 Hz. Publishes `State::Connected` and `HelperPhase::Connected` ONLY AFTER the tunnel dial
/// succeeds AND `TunEngine` signals interface/route/DNS readiness.
pub struct EngineRunner {
    state_tx: watch::Sender<State>,
    stats_tx: watch::Sender<Rates>,
    telemetry_tx: watch::Sender<StatusTelemetry>,
    telemetry_events_tx: broadcast::Sender<StatusTelemetry>,
    session: tokio::sync::Mutex<Option<Session>>,
    active_runtime: Arc<Mutex<Option<ActiveRuntime>>>,
    /// Serializes `current_network` / `profile_cache` updates against `active_runtime` installation
    /// and `ReconnectingTunnel::notify_network_change` so network-fingerprint switches never race
    /// ahead of supervisor epoch invalidation (M4).
    network_sync: Arc<Mutex<()>>,
    /// Monotonic counter incremented under `network_sync` on every `notify_network_change` call
    /// (including same-fingerprint OS flaps) so startup detects changes arriving mid-`prepare`.
    network_change_seq: Arc<AtomicU64>,
    profile_cache: Arc<NetworkProfileCache>,
    handshake_pacer: Arc<HandshakePacer>,
    current_network: Arc<Mutex<Option<NetworkFingerprint>>>,
    health_path: Option<PathBuf>,
    telemetry_sample_interval: Duration,
}

impl Default for EngineRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineRunner {
    pub fn new() -> Self {
        let (state_tx, _) = watch::channel(State::Disconnected);
        let (stats_tx, _) = watch::channel(zero_rates());
        let (telemetry_tx, _) = watch::channel(StatusTelemetry::default());
        let (telemetry_events_tx, _) = broadcast::channel(TELEMETRY_EVENT_CAPACITY);
        #[cfg(not(test))]
        let health_path = default_health_snapshot_path();
        #[cfg(test)]
        let health_path = None;
        EngineRunner {
            state_tx,
            stats_tx,
            telemetry_tx,
            telemetry_events_tx,
            session: tokio::sync::Mutex::new(None),
            active_runtime: Arc::new(Mutex::new(None)),
            network_sync: Arc::new(Mutex::new(())),
            network_change_seq: Arc::new(AtomicU64::new(0)),
            profile_cache: Arc::new(NetworkProfileCache::new()),
            handshake_pacer: Arc::new(HandshakePacer::new()),
            current_network: Arc::new(Mutex::new(None)),
            health_path,
            telemetry_sample_interval: TELEMETRY_SAMPLE_INTERVAL,
        }
    }

    /// Override the on-disk persistence path for [`FailoverPool`] health history (`health.json`).
    pub fn with_health_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.health_path = Some(path.into());
        self
    }

    #[cfg(test)]
    fn with_telemetry_sample_interval(mut self, interval: Duration) -> Self {
        self.telemetry_sample_interval = interval;
        self
    }

    fn telemetry_updater(&self) -> TelemetryUpdater {
        TelemetryUpdater {
            watch_tx: self.telemetry_tx.clone(),
            events_tx: self.telemetry_events_tx.clone(),
        }
    }

    /// The full-tunnel VPN carries UDP via tunnel **datagrams**. Both transports now provide them
    /// — REALITY via mux datagrams and QUIC via CONNECT-UDP (RFC 9298) — so the user's transport
    /// preference is honored as-is (no longer forced to REALITY/TCP).
    fn pref(t: TransportPref) -> TransportPref {
        t
    }

    /// Preparation has no TUN/route mutations and may be cancelled by Stop.
    /// Advances phases through `ValidatingConfig` -> `ResolvingServer` -> `Connecting`.
    #[allow(clippy::too_many_arguments)]
    async fn prepare(
        params: &StartParams,
        cache: Arc<NetworkProfileCache>,
        pacer: Arc<HandshakePacer>,
        current_network: Option<NetworkFingerprint>,
        health_path: Option<PathBuf>,
        net_guard: NetworkEpochGuard,
        telemetry: &TelemetryUpdater,
    ) -> Result<((Arc<ReconnectingTunnel>, TunConfig), Option<ActiveRuntime>), HelperError> {
        // Phase 1: ValidatingConfig
        let applied_mtu = clamp_tun_mtu(params.mtu);
        let effective_ipv6_policy = params.effective_ipv6_policy();
        let pref = Self::pref(params.transport);
        let initial_transport_snap =
            collect_transport_telemetry(None, &cache, pref, Some(&params.uri), None, None);
        telemetry.update(|t| {
            *t = StatusTelemetry {
                phase: HelperPhase::ValidatingConfig,
                applied_mtu: Some(applied_mtu),
                dns_servers: vec![params.dns.clone()],
                ipv6_policy: effective_ipv6_policy,
                kill_switch: params.kill_switch,
                suppress_aaaa: params.suppress_aaaa,
                active_transport: Some(transport_label(pref).to_string()),
                ..StatusTelemetry::default()
            };
            apply_transport_telemetry(t, initial_transport_snap);
        });

        // Validate the client-supplied interface name before it can reach any
        // privileged command construction (H5).
        validate_tun_name(&params.tun_name)?;
        let dns_ip: IpAddr = params
            .dns
            .parse()
            .map_err(|_| HelperError::Engine("invalid dns address".into()))?;
        let pool = build_failover_pool(
            params,
            Arc::clone(&cache),
            current_network.as_ref(),
            health_path.as_ref(),
        )?;
        let transport = RealTransport::with_cache(Arc::clone(&cache), Arc::clone(&pacer))
            .with_decision_log(pool.decision_log());

        // Phase 2: ResolvingServer
        let initial_tail = decision_log_summaries(&pool);
        telemetry.update(|t| {
            t.phase = HelperPhase::ResolvingServer;
            t.decision_log_tail = initial_tail;
        });

        // Phase 3: Connecting — iterate FailoverPool candidates via RealTransport (which races
        // transports through ConnectionManager::race_transports() in Auto mode), retrying cleanly
        // if an OS network change invalidates the dial, server IP, or discovered gateway before
        // supervisor publication (M4).
        telemetry.set_phase(HelperPhase::Connecting);
        for _prepare_attempt in 0..6 {
            let dial = dial_initial_candidate_guarded(
                &transport,
                &pool,
                pref,
                DIAL_TIMEOUT,
                telemetry,
                &net_guard,
            )
            .await?;

            // Extract the REAL connected upstream IP from `Tunnel::remote_addr()`, falling back to
            // DNS resolution ONLY when the transport does not expose `remote_addr()`.
            let server_ip =
                resolve_connected_server_ip(dial.tunnel.as_ref(), &dial.candidate.uri).await?;
            if !net_guard.is_current(&pool, dial.dial_seq, dial.dial_epoch) {
                if let Some(gen_id) = dial.dial_generation {
                    cache.invalidate_active_connection_generation_id(gen_id);
                }
                drop(dial.tunnel);
                continue;
            }

            // Gateway matching the server's family (so a v6-reached server gets a v6 exception).
            let orig_gateway = if server_ip.is_ipv4() {
                leshiy_tun::discover::default_gateway_v4().await
            } else {
                leshiy_tun::discover::default_gateway_v6().await
            }
            .map_err(|e| HelperError::Engine(format!("discover default gateway: {e}")))?;
            // Best-effort v6 gateway for IPv6 split-tunnel excludes (v4-reached server).
            let orig_gateway6 = if server_ip.is_ipv6() {
                None
            } else {
                leshiy_tun::discover::default_gateway_v6().await.ok()
            };
            if !net_guard.is_current(&pool, dial.dial_seq, dial.dial_epoch) {
                if let Some(gen_id) = dial.dial_generation {
                    cache.invalidate_active_connection_generation_id(gen_id);
                }
                drop(dial.tunnel);
                continue;
            }

            // Pre-resolve every configured failover candidate IP before TunEngine installs routes
            // and OS firewall kill-switch rules, so backup servers are immediately reachable if the
            // active server dies under `KillSwitchMode::Strict` / `AlwaysOn`.
            let extra_server_ips = pool.resolve_all_candidate_ips().await;

            // Atomically verify `(dial_seq, dial_epoch)` under `network_sync` before publishing
            // post-dial telemetry and wrapping `seed` in `ReconnectingTunnel::spawn_with_failover`.
            let finalized = {
                let _sync = net_guard
                    .network_sync
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !net_guard.is_current(&pool, dial.dial_seq, dial.dial_epoch) {
                    None
                } else {
                    let active_transport = if pref == TransportPref::Auto {
                        dial.kind.as_str().to_string()
                    } else {
                        transport_label(pref).to_string()
                    };
                    let post_dial_tail = decision_log_summaries(&pool);
                    let post_dial_gen = dial
                        .dial_generation
                        .or_else(|| cache.active_dial_info().map(|d| d.dial_generation));
                    let post_dial_transport_snap = collect_transport_telemetry_for_generation(
                        Some(&pool),
                        &cache,
                        pref,
                        Some(&dial.candidate.uri),
                        Some(&dial.candidate.id),
                        Some(dial.kind),
                        post_dial_gen,
                        None,
                    );
                    telemetry.update(|t| {
                        t.active_server_ip = Some(server_ip.to_string());
                        t.active_server_label = Some(dial.candidate.label.clone());
                        t.active_transport = Some(active_transport);
                        t.rtt_ms = Some(dial.rtt_ms);
                        t.decision_log_tail = post_dial_tail;
                        apply_transport_telemetry(t, post_dial_transport_snap);
                    });

                    tracing::info!(
                        server_id = %dial.candidate.id,
                        label = %dial.candidate.label,
                        %server_ip,
                        %orig_gateway,
                        rtt_ms = dial.rtt_ms,
                        "tunnel dialed; wrapping in ReconnectingTunnel::spawn_with_failover"
                    );

                    let kick = Arc::new(tokio::sync::Notify::new());
                    let tunnel = ReconnectingTunnel::spawn_with_failover(
                        transport.clone(),
                        Arc::clone(&pool),
                        pref,
                        dial.candidate.id.clone(),
                        dial.tunnel.clone(),
                        ReconnectParams::default(),
                        kick,
                    );
                    let runtime = ActiveRuntime {
                        tunnel: Arc::clone(&tunnel),
                        pool: Arc::clone(&pool),
                        pref,
                        prepared_net_seq: Some(dial.dial_seq),
                    };
                    let cfg = build_tun_config(
                        params,
                        dns_ip,
                        server_ip,
                        extra_server_ips,
                        orig_gateway,
                        orig_gateway6,
                    );
                    Some(((tunnel, cfg), Some(runtime)))
                }
            };
            if let Some(ready) = finalized {
                return Ok(ready);
            }
            if let Some(gen_id) = dial.dial_generation {
                cache.invalidate_active_connection_generation_id(gen_id);
            }
            drop(dial.tunnel);
        }

        Err(HelperError::Engine(
            "network changed repeatedly during initial tunnel setup".into(),
        ))
    }

    /// Own the worker before polling preparation, and gate `State::Connected` strictly on the
    /// engine signalling [`TunReadyInfo`]. The same seam drives hermetic lifecycle tests.
    #[cfg(test)]
    async fn start_prepared<P, PFut, T, R, RFut>(
        &self,
        prepare: P,
        run: R,
    ) -> Result<(), HelperError>
    where
        P: FnOnce(TelemetryUpdater) -> PFut + Send + 'static,
        PFut: std::future::Future<Output = Result<T, HelperError>> + Send + 'static,
        T: Send + 'static,
        R: FnOnce(T, Arc<tokio::sync::Notify>, oneshot::Sender<TunReadyInfo>) -> RFut
            + Send
            + 'static,
        RFut: std::future::Future<Output = Result<(), HelperError>> + Send + 'static,
    {
        self.start_prepared_with_runtime(
            move |telemetry| async move { prepare(telemetry).await.map(|v| (v, None)) },
            run,
        )
        .await
    }

    /// Core lifecycle orchestrator shared by production [`VpnRunner::start`] and hermetic
    /// failover/telemetry unit tests. When `prepare` returns `Some(ActiveRuntime)`, registers
    /// it for `NotifyNetworkChange` handling and spawns the 1 Hz live telemetry sampler upon
    /// entering `HelperPhase::Connected` (aborting & awaiting it cleanly on shutdown).
    async fn start_prepared_with_runtime<P, PFut, T, R, RFut>(
        &self,
        prepare: P,
        run: R,
    ) -> Result<(), HelperError>
    where
        P: FnOnce(TelemetryUpdater) -> PFut + Send + 'static,
        PFut: std::future::Future<Output = Result<(T, Option<ActiveRuntime>), HelperError>>
            + Send
            + 'static,
        T: Send + 'static,
        R: FnOnce(T, Arc<tokio::sync::Notify>, oneshot::Sender<TunReadyInfo>) -> RFut
            + Send
            + 'static,
        RFut: std::future::Future<Output = Result<(), HelperError>> + Send + 'static,
    {
        let mut slot = self
            .session
            .try_lock()
            .map_err(|_| HelperError::AlreadyRunning)?;
        if slot.as_ref().is_some_and(|s| !s.task.is_finished()) {
            return Err(HelperError::AlreadyRunning);
        }
        let cancel = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let worker_cancelled = cancelled.clone();
        let state = self.state_tx.clone();
        let stats = self.stats_tx.clone();
        let telemetry = self.telemetry_updater();
        let active_runtime_slot = Arc::clone(&self.active_runtime);
        let network_sync = Arc::clone(&self.network_sync);
        let network_change_seq = Arc::clone(&self.network_change_seq);
        let start_net_seq = network_change_seq.load(Ordering::Acquire);
        let current_network_slot = Arc::clone(&self.current_network);
        let sample_interval = self.telemetry_sample_interval;
        let (start_reply_tx, start_reply_rx) = oneshot::channel();

        state.send_replace(State::Connecting);
        let task = tokio::spawn(async move {
            let _clear_runtime_guard = ClearActiveRuntimeOnDrop(Arc::clone(&active_runtime_slot));

            let prepared = tokio::select! {
                biased;
                () = worker_cancel.notified() => Err(HelperError::Engine("startup cancelled".into())),
                result = prepare(telemetry.clone()) => result,
            };

            let (prepared, maybe_runtime) = match prepared {
                Ok(p) => p,
                Err(e) => {
                    let reason = e.to_string();
                    stats.send_replace(zero_rates());
                    if worker_cancelled.load(Ordering::SeqCst) {
                        telemetry.update(|t| {
                            t.phase = HelperPhase::Disconnected;
                            t.last_reason = None;
                            t.tun_ip = None;
                            t.active_server_ip = None;
                            t.active_server_label = None;
                            t.rtt_ms = None;
                            clear_transient_transport_telemetry(t, true);
                        });
                    } else {
                        telemetry.update(|t| {
                            t.phase = HelperPhase::Error;
                            t.last_reason = Some(reason);
                            t.tun_ip = None;
                            clear_transient_transport_telemetry(t, false);
                        });
                    }
                    state.send_replace(State::Disconnected);
                    let _ = start_reply_tx.send(Err(e));
                    return;
                }
            };

            if let Some(ref rt) = maybe_runtime {
                let _net_guard = network_sync.lock().unwrap_or_else(|e| e.into_inner());
                *active_runtime_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(rt.clone());
                // If an OS network change arrived while `prepare` was running (before
                // `active_runtime` was installed), forward it synchronously now so the newly
                // spawned supervisor never stays bound to the pre-change network.
                let latest_fp = current_network_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(fp) = latest_fp {
                    let expected_seq = rt.prepared_net_seq.unwrap_or(start_net_seq);
                    let net_changed_during_prepare =
                        network_change_seq.load(Ordering::Acquire) != expected_seq;
                    let selector_differs = rt
                        .pool
                        .selector()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .network()
                        != &fp;
                    let cache_differs = rt.pool.cache().current_network() != fp.as_str();
                    if net_changed_during_prepare || selector_differs || cache_differs {
                        rt.tunnel.notify_network_change(fp);
                    }
                }
            }

            // Phase 4: ConfiguringInterface — launch the TUN engine and wait for its readiness
            // signal before ever transitioning to `Connected`. Never abort `engine_task`: it
            // owns OS route/DNS cleanup on teardown.
            telemetry.set_phase(HelperPhase::ConfiguringInterface);
            let (engine_ready_tx, engine_ready_rx) = oneshot::channel::<TunReadyInfo>();
            let engine_cancel = worker_cancel.clone();
            let mut engine_task = tokio::spawn(run(prepared, engine_cancel, engine_ready_tx));

            let ready_result: Result<TunReadyInfo, HelperError> = tokio::select! {
                ready = engine_ready_rx => match ready {
                    Ok(info) => Ok(info),
                    Err(_) => match (&mut engine_task).await {
                        Ok(Err(e)) => Err(e),
                        Ok(Ok(())) => Err(HelperError::Engine(
                            "tun engine exited before interface became ready".into(),
                        )),
                        Err(join_err) => Err(HelperError::Engine(format!(
                            "tun engine task failed: {join_err}"
                        ))),
                    },
                },
                finished = &mut engine_task => match finished {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Err(HelperError::Engine(
                        "tun engine exited before interface became ready".into(),
                    )),
                    Err(join_err) => Err(HelperError::Engine(format!(
                        "tun engine task failed: {join_err}"
                    ))),
                },
            };

            let ready_info = match ready_result {
                Ok(info) => info,
                Err(e) => {
                    let reason = e.to_string();
                    stats.send_replace(zero_rates());
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Error;
                        t.last_reason = Some(reason);
                        t.tun_ip = None;
                        clear_transient_transport_telemetry(t, false);
                    });
                    state.send_replace(State::Disconnected);
                    let _ = start_reply_tx.send(Err(e));
                    return;
                }
            };

            // If Stop raced with readiness, do NOT publish Connected — drain teardown cleanly.
            if worker_cancelled.load(Ordering::SeqCst) {
                telemetry.set_phase(HelperPhase::RestoringNetwork);
                let _ = engine_task.await;
                stats.send_replace(zero_rates());
                telemetry.update(|t| {
                    t.phase = HelperPhase::Disconnected;
                    t.last_reason = None;
                    t.tun_ip = None;
                    t.active_server_ip = None;
                    t.active_server_label = None;
                    t.rtt_ms = None;
                    clear_transient_transport_telemetry(t, true);
                });
                state.send_replace(State::Disconnected);
                let _ = start_reply_tx.send(Err(HelperError::Engine("startup cancelled".into())));
                return;
            }

            // Phase 5: ConfiguringDns — populate real interface/DNS/policy telemetry from the
            // engine's readiness snapshot.
            telemetry.update(|t| {
                t.phase = HelperPhase::ConfiguringDns;
                t.tun_ip = Some(ready_info.tun_addr.to_string());
                t.applied_mtu = Some(ready_info.applied_mtu);
                t.dns_servers = ready_info
                    .dns_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                t.ipv6_policy = ready_info.ipv6_policy;
                t.kill_switch = ready_info.kill_switch;
                t.suppress_aaaa = ready_info.suppress_aaaa;
                t.active_server_ip = Some(ready_info.server_ip.to_string());
                t.last_reason = None;
            });

            // Phase 6: VerifyingConnection — confirm MTU invariants and that the engine task
            // did not immediately die after signalling ready.
            telemetry.set_phase(HelperPhase::VerifyingConnection);
            if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&ready_info.applied_mtu) {
                worker_cancel.notify_one();
                let _ = engine_task.await;
                let err = HelperError::Engine(format!(
                    "applied MTU {} outside safe bounds [{MIN_TUN_MTU}..={MAX_TUN_MTU}]",
                    ready_info.applied_mtu
                ));
                stats.send_replace(zero_rates());
                telemetry.update(|t| {
                    t.phase = HelperPhase::Error;
                    t.last_reason = Some(err.to_string());
                    t.tun_ip = None;
                    clear_transient_transport_telemetry(t, false);
                });
                state.send_replace(State::Disconnected);
                let _ = start_reply_tx.send(Err(err));
                return;
            }
            if engine_task.is_finished() {
                let err = match engine_task.await {
                    Ok(Err(e)) => e,
                    Ok(Ok(())) => HelperError::Engine(
                        "tun engine stopped during connection verification".into(),
                    ),
                    Err(join_err) => HelperError::Engine(format!(
                        "tun engine panicked during connection verification: {join_err}"
                    )),
                };
                stats.send_replace(zero_rates());
                telemetry.update(|t| {
                    t.phase = HelperPhase::Error;
                    t.last_reason = Some(err.to_string());
                    t.tun_ip = None;
                    clear_transient_transport_telemetry(t, false);
                });
                state.send_replace(State::Disconnected);
                let _ = start_reply_tx.send(Err(err));
                return;
            }

            // Phase 7: Connected — ONLY published after tunnel dial + TUN/route/DNS readiness.
            telemetry.update(|t| {
                t.phase = HelperPhase::Connected;
                t.last_reason = None;
            });
            state.send_replace(State::Connected);
            let _ = start_reply_tx.send(Ok(()));

            // Spawn the 1 Hz live telemetry sampler (aborted & awaited cleanly on shutdown).
            let telemetry_sampler = maybe_runtime.map(|rt| {
                tokio::spawn(sample_live_telemetry(
                    rt,
                    state.clone(),
                    telemetry.clone(),
                    worker_cancelled.clone(),
                    sample_interval,
                ))
            });

            // Keep driving the engine until graceful stop or unexpected exit.
            let run_result = engine_task.await;
            if let Some(sampler) = telemetry_sampler {
                sampler.abort();
                let _ = sampler.await;
            }
            stats.send_replace(zero_rates());
            match run_result {
                Ok(Ok(())) => {
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Disconnected;
                        t.tun_ip = None;
                        t.active_server_ip = None;
                        t.active_server_label = None;
                        t.rtt_ms = None;
                        t.last_reason = None;
                        clear_transient_transport_telemetry(t, true);
                    });
                }
                Ok(Err(e)) => {
                    tracing::warn!("tun engine exited with error: {e}");
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Error;
                        t.tun_ip = None;
                        t.last_reason = Some(e.to_string());
                        clear_transient_transport_telemetry(t, false);
                    });
                }
                Err(join_err) => {
                    tracing::warn!("tun engine task panicked: {join_err}");
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Error;
                        t.tun_ip = None;
                        t.last_reason = Some(format!("tun engine panicked: {join_err}"));
                        clear_transient_transport_telemetry(t, false);
                    });
                }
            }
            state.send_replace(State::Disconnected);
        });
        *slot = Some(Session {
            task,
            cancel,
            cancelled,
        });
        drop(slot);
        start_reply_rx
            .await
            .unwrap_or_else(|_| Err(HelperError::Engine("startup worker exited".into())))
    }
}

#[async_trait::async_trait]
impl VpnRunner for EngineRunner {
    async fn start(&self, params: &StartParams) -> Result<(), HelperError> {
        let params = params.clone();
        let stats = self.stats_tx.clone();
        let cache = Arc::clone(&self.profile_cache);
        let pacer = Arc::clone(&self.handshake_pacer);
        let current_network = self
            .current_network
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let health_path = self.health_path.clone();
        let net_guard = NetworkEpochGuard {
            network_sync: Arc::clone(&self.network_sync),
            network_change_seq: Arc::clone(&self.network_change_seq),
            current_network: Arc::clone(&self.current_network),
        };

        self.start_prepared_with_runtime(
            move |telemetry| async move {
                Self::prepare(
                    &params,
                    cache,
                    pacer,
                    current_network,
                    health_path,
                    net_guard,
                    &telemetry,
                )
                .await
            },
            move |(tunnel, cfg), cancel, ready_tx| async move {
                let counters = Arc::new(ByteCounters::new());
                let server_ip_rx = tunnel.subscribe_server_ip();
                let tunnel_dyn: Arc<dyn Tunnel> = tunnel;
                let sampler = tokio::spawn(sample_throughput(counters.clone(), stats));
                let res = TunEngine::run_with_ready_and_server_ip(
                    tunnel_dyn,
                    cfg,
                    counters,
                    cancel,
                    Some(ready_tx),
                    Some(server_ip_rx),
                )
                .await;
                sampler.abort();
                let _ = sampler.await;
                res.map_err(|e| HelperError::Engine(format!("tun engine failed: {e}")))
            },
        )
        .await
    }

    async fn stop(&self) {
        // Keep the handle in the slot even if this stop future is cancelled. Holding the lock
        // serializes concurrent stops; start uses try_lock and rejects while we drain.
        let mut slot = self.session.lock().await;
        if let Some(Session {
            task,
            cancel,
            cancelled,
        }) = slot.as_mut()
        {
            if !task.is_finished() {
                self.telemetry_updater()
                    .set_phase(HelperPhase::RestoringNetwork);
            }
            cancelled.store(true, Ordering::SeqCst);
            cancel.notify_one();
            if tokio::time::timeout(STOP_TIMEOUT, &mut *task)
                .await
                .is_err()
            {
                tracing::warn!("stop: engine teardown is slow; awaiting route/DNS restoration");
                let _ = task.await;
            }
        }
        *slot = None;
        *self
            .active_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.stats_tx.send_replace(zero_rates());
        if let Some(info) = self.profile_cache.active_dial_info() {
            self.profile_cache
                .invalidate_active_connection_generation_id(info.dial_generation);
        }
        self.profile_cache.clear_active_dial();
        self.telemetry_updater().update(|t| {
            t.phase = HelperPhase::Disconnected;
            t.tun_ip = None;
            t.active_server_ip = None;
            t.active_server_label = None;
            t.rtt_ms = None;
            clear_transient_transport_telemetry(t, true);
        });
        self.state_tx.send_replace(State::Disconnected);
    }

    async fn notify_network_change(&self, fp: NetworkFingerprint) -> Result<(), HelperError> {
        let short_id = fp.short_id().to_string();
        // Synchronize fingerprint update with supervisor notification so `profile_cache` is NEVER
        // advanced ahead of `ReconnectingTunnel`'s `publish_guard` / `network_epoch` invalidation.
        let (runtime, notify_seq) = {
            let _net_guard = self.network_sync.lock().unwrap_or_else(|e| e.into_inner());
            let notify_seq = self.network_change_seq.fetch_add(1, Ordering::AcqRel) + 1;
            *self
                .current_network
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(fp.clone());
            let runtime = self
                .active_runtime
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(ref rt) = runtime {
                tracing::info!(network = %short_id, "network change notified; updating failover pool and kicking reconnect");
                rt.tunnel.notify_network_change(fp.clone());
                if !Arc::ptr_eq(&self.profile_cache, &rt.pool.cache()) {
                    let before = self.profile_cache.network_epoch();
                    self.profile_cache.set_network_fingerprint(&fp);
                    if self.profile_cache.network_epoch() == before {
                        self.profile_cache.bump_network_epoch();
                    }
                }
            } else {
                let before = self.profile_cache.network_epoch();
                self.profile_cache.set_network_fingerprint(&fp);
                if self.profile_cache.network_epoch() == before {
                    self.profile_cache.bump_network_epoch();
                }
            }
            (runtime, notify_seq)
        };

        if let Some(rt) = runtime {
            if self.network_change_seq.load(Ordering::Acquire) != notify_seq {
                return Ok(());
            }
            let tail = decision_log_summaries(&rt.pool);
            let active_cand = rt.pool.active_candidate().or_else(|| {
                rt.tunnel
                    .active_server_id()
                    .and_then(|id| rt.pool.candidate_by_id(&id))
            });
            let active_server_id = active_cand
                .as_ref()
                .map(|c| c.id.clone())
                .or_else(|| rt.tunnel.active_server_id());
            let cache = rt.pool.cache();
            let transport_snap = collect_transport_telemetry_for_generation(
                Some(&rt.pool),
                &cache,
                rt.pref,
                active_cand.as_ref().map(|c| c.uri.as_str()),
                active_server_id.as_deref(),
                rt.tunnel.transport_kind(),
                Some(0),
                None,
            );
            if self.network_change_seq.load(Ordering::Acquire) != notify_seq {
                return Ok(());
            }
            let was_degraded_or_waiting = matches!(
                self.telemetry().phase,
                HelperPhase::Degraded | HelperPhase::WaitingForNetwork
            );
            if was_degraded_or_waiting {
                self.state_tx.send_replace(State::Reconnecting);
            }
            self.telemetry_updater().update_if_changed(|t| {
                t.decision_log_tail = tail;
                apply_transport_telemetry(t, transport_snap);
                t.dial_generation = None;
                if matches!(
                    t.phase,
                    HelperPhase::Degraded | HelperPhase::WaitingForNetwork
                ) {
                    t.phase = HelperPhase::Reconnecting;
                }
            });
        } else {
            tracing::info!(network = %short_id, "network change recorded while idle");
        }
        Ok(())
    }

    async fn restore_network(&self) -> Result<(), HelperError> {
        self.stop().await;
        self.telemetry_updater()
            .set_phase(HelperPhase::RestoringNetwork);
        let res = tokio::task::spawn_blocking(leshiy_tun::emergency_restore_network)
            .await
            .map_err(|e| HelperError::Engine(format!("restore network task failed: {e}")))?
            .map_err(|e| HelperError::Engine(format!("emergency network restore failed: {e}")));
        match &res {
            Ok(()) => {
                self.telemetry_updater().update(|t| {
                    t.phase = HelperPhase::Disconnected;
                    t.tun_ip = None;
                    t.active_server_ip = None;
                    t.active_server_label = None;
                    t.rtt_ms = None;
                    t.last_reason = None;
                    clear_transient_transport_telemetry(t, true);
                });
            }
            Err(e) => {
                self.telemetry_updater().update(|t| {
                    t.phase = HelperPhase::Error;
                    t.last_reason = Some(e.to_string());
                    clear_transient_transport_telemetry(t, false);
                });
            }
        }
        self.state_tx.send_replace(State::Disconnected);
        res
    }

    fn state(&self) -> State {
        *self.state_tx.borrow()
    }

    fn telemetry(&self) -> StatusTelemetry {
        self.telemetry_tx.borrow().clone()
    }

    fn subscribe_state(&self) -> watch::Receiver<State> {
        self.state_tx.subscribe()
    }

    fn subscribe_stats(&self) -> watch::Receiver<Rates> {
        self.stats_tx.subscribe()
    }

    fn subscribe_telemetry(&self) -> watch::Receiver<StatusTelemetry> {
        self.telemetry_tx.subscribe()
    }

    fn subscribe_telemetry_events(&self) -> Option<broadcast::Receiver<StatusTelemetry>> {
        Some(self.telemetry_events_tx.subscribe())
    }
}

/// Privilege-free `VpnRunner` fake used by unit tests AND the `duplex_dispatch` integration
/// test (which can only see the crate's public API). `#[doc(hidden)]` — not a stable surface.
#[doc(hidden)]
pub mod test_support {
    use super::*;

    /// A privilege-free runner used by the runner + control-server tests.
    pub struct FakeRunner {
        pub state_tx: watch::Sender<State>,
        pub stats_tx: watch::Sender<Rates>,
        pub telemetry_tx: watch::Sender<StatusTelemetry>,
        pub started: Arc<Mutex<Vec<StartParams>>>,
        pub network_changes: Arc<Mutex<Vec<NetworkFingerprint>>>,
        pub restore_calls: Arc<AtomicUsize>,
    }

    impl FakeRunner {
        pub fn new() -> Self {
            let (state_tx, _) = watch::channel(State::Disconnected);
            let (stats_tx, _) = watch::channel(zero_rates());
            let (telemetry_tx, _) = watch::channel(StatusTelemetry::default());
            FakeRunner {
                state_tx,
                stats_tx,
                telemetry_tx,
                started: Arc::new(Mutex::new(Vec::new())),
                network_changes: Arc::new(Mutex::new(Vec::new())),
                restore_calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl Default for FakeRunner {
        fn default() -> Self {
            Self::new()
        }
    }

    #[async_trait::async_trait]
    impl VpnRunner for FakeRunner {
        async fn start(&self, params: &StartParams) -> Result<(), HelperError> {
            self.started.lock().unwrap().push(params.clone());
            self.telemetry_tx.send_replace(StatusTelemetry {
                phase: HelperPhase::Connected,
                tun_ip: Some("10.71.0.2".into()),
                applied_mtu: Some(clamp_tun_mtu(params.mtu)),
                dns_servers: vec![params.dns.clone()],
                ipv6_policy: params.effective_ipv6_policy(),
                kill_switch: params.kill_switch,
                suppress_aaaa: params.suppress_aaaa,
                active_server_ip: Some("1.2.3.4".into()),
                active_transport: Some(transport_label(params.transport).to_string()),
                rtt_ms: Some(1),
                reconnect_count: 0,
                last_reason: None,
                active_server_label: Some("1.2.3.4:443".into()),
                decision_log_tail: Vec::new(),
                requested_transport: Some(transport_label(params.transport).to_string()),
                transport_decision_reason: Some(if params.transport == TransportPref::Auto {
                    "Авто: активен транспорт".into()
                } else {
                    format!(
                        "Ручной выбор транспорта: {}",
                        transport_label(params.transport)
                    )
                }),
                backup_state: Some(if params.transport == TransportPref::Auto {
                    "configured".into()
                } else {
                    "manual".into()
                }),
                udp_mark_kind: None,
                udp_mark_expires_in_secs: None,
                active_transport_tier: Some(match params.transport {
                    TransportPref::Quic => "quic".into(),
                    TransportPref::Tcp | TransportPref::Auto => "reality".into(),
                    TransportPref::MicroPool => "micropool".into(),
                    TransportPref::Dns => "dns".into(),
                }),
                dial_generation: Some(1),
                transport_history_samples: None,
                transport_history_age_secs: None,
            });
            self.state_tx.send_replace(State::Connected);
            Ok(())
        }
        async fn stop(&self) {
            self.telemetry_tx.send_replace(StatusTelemetry::default());
            self.state_tx.send_replace(State::Disconnected);
        }
        async fn notify_network_change(&self, fp: NetworkFingerprint) -> Result<(), HelperError> {
            self.network_changes.lock().unwrap().push(fp);
            Ok(())
        }
        async fn restore_network(&self) -> Result<(), HelperError> {
            self.restore_calls.fetch_add(1, Ordering::SeqCst);
            self.telemetry_tx.send_replace(StatusTelemetry::default());
            self.state_tx.send_replace(State::Disconnected);
            Ok(())
        }
        fn state(&self) -> State {
            *self.state_tx.borrow()
        }
        fn telemetry(&self) -> StatusTelemetry {
            self.telemetry_tx.borrow().clone()
        }
        fn subscribe_state(&self) -> watch::Receiver<State> {
            self.state_tx.subscribe()
        }
        fn subscribe_stats(&self) -> watch::Receiver<Rates> {
            self.stats_tx.subscribe()
        }
        fn subscribe_telemetry(&self) -> watch::Receiver<StatusTelemetry> {
            self.telemetry_tx.subscribe()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeRunner;
    use super::*;
    use leshiy_client::settings::TransportPref;
    use leshiy_tun::{AEGIS_SAFE_MTU, Ipv6Policy, KillSwitchMode};

    fn params() -> StartParams {
        StartParams {
            uri: "leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000".into(),
            transport: TransportPref::Tcp,
            mtu: AEGIS_SAFE_MTU,
            tun_name: "leshiy0".into(),
            dns: "1.1.1.1".into(),
            split_tunnel: Default::default(),
            ipv6: false,
            kill_switch: KillSwitchMode::default(),
            ipv6_policy: Ipv6Policy::default(),
            suppress_aaaa: false,
            failover_uris: Vec::new(),
            selector_mode: None,
            usage_profile: None,
        }
    }

    fn ready_info() -> TunReadyInfo {
        TunReadyInfo {
            tun_name: "leshiy0".into(),
            tun_addr: "10.71.0.2".parse().unwrap(),
            tun_addr6: None,
            applied_mtu: AEGIS_SAFE_MTU,
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            ipv6_policy: Ipv6Policy::BlockIpv6,
            kill_switch: KillSwitchMode::Strict,
            suppress_aaaa: true,
            server_ip: "203.0.113.7".parse().unwrap(),
        }
    }

    #[test]
    fn build_tun_config_wires_aegis_policies_and_clamps_mtu() {
        let mut p = params();
        p.mtu = 1500; // above MAX_TUN_MTU (1420)
        p.suppress_aaaa = true;
        p.kill_switch = KillSwitchMode::Strict;
        p.ipv6_policy = Ipv6Policy::BlockIpv6;

        let backup_ip: IpAddr = "198.51.100.20".parse().unwrap();
        let primary_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let cfg = build_tun_config(
            &p,
            "1.1.1.1".parse().unwrap(),
            primary_ip,
            vec![primary_ip, backup_ip],
            "192.168.1.1".parse().unwrap(),
            Some("fe80::1".parse().unwrap()),
        );
        assert_eq!(cfg.mtu, MAX_TUN_MTU);
        assert!(cfg.suppress_aaaa_when_v4_only);
        assert_eq!(cfg.kill_switch, KillSwitchMode::Strict);
        assert_eq!(cfg.ipv6_policy, Ipv6Policy::BlockIpv6);
        assert_eq!(cfg.tun_addr6, None);
        assert_eq!(cfg.extra_server_ips, vec![backup_ip]);

        // Low MTU clamps up to MIN_TUN_MTU (1280) and legacy ipv6=true enables DualStackVpn.
        let mut p_low = params();
        p_low.mtu = 900;
        p_low.ipv6 = true;
        let cfg_v6 = build_tun_config(
            &p_low,
            "1.1.1.1".parse().unwrap(),
            primary_ip,
            Vec::new(),
            "192.168.1.1".parse().unwrap(),
            None,
        );
        assert_eq!(cfg_v6.mtu, MIN_TUN_MTU);
        assert_eq!(cfg_v6.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert_eq!(cfg_v6.tun_addr6, Some(TunConfig::default_tun_addr6()));
        assert!(cfg_v6.extra_server_ips.is_empty());
    }

    #[tokio::test]
    async fn failing_engine_startup_never_emits_connected_and_populates_error_phase() {
        let runner = Arc::new(EngineRunner::new());
        let mut state_rx = runner.subscribe_state();
        let mut telemetry_events = runner.subscribe_telemetry_events().unwrap();

        let states_seen = Arc::new(Mutex::new(Vec::<State>::new()));
        let states_collector = states_seen.clone();
        let watcher = tokio::spawn(async move {
            while state_rx.changed().await.is_ok() {
                states_collector.lock().unwrap().push(*state_rx.borrow());
            }
        });

        let err = runner
            .start_prepared(
                |telemetry| async move {
                    telemetry.update(|t| {
                        t.phase = HelperPhase::ValidatingConfig;
                        t.applied_mtu = Some(AEGIS_SAFE_MTU);
                        t.active_transport = Some("tcp".into());
                    });
                    telemetry.set_phase(HelperPhase::ResolvingServer);
                    telemetry.set_phase(HelperPhase::Connecting);
                    Ok(())
                },
                |(), _cancel, _ready_tx| async move {
                    // Simulate TUN open / route install / DNS write failing BEFORE ready_tx fires.
                    Err(HelperError::Engine(
                        "failed to bind TUN device: permission denied".into(),
                    ))
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("permission denied"));

        // Allow watcher task a tick to drain state updates.
        tokio::task::yield_now().await;
        watcher.abort();

        // State::Connected MUST NEVER be emitted on engine startup failure.
        let states = states_seen.lock().unwrap().clone();
        assert!(
            !states.contains(&State::Connected),
            "failing engine startup must NEVER emit State::Connected, saw {states:?}"
        );
        assert_eq!(runner.state(), State::Disconnected);

        // Telemetry must reflect HelperPhase::Error and preserve the explicit failure reason.
        let t = runner.telemetry();
        assert_eq!(t.phase, HelperPhase::Error);
        assert!(
            t.last_reason
                .as_deref()
                .is_some_and(|r| r.contains("permission denied")),
            "expected error reason in telemetry, got {:?}",
            t.last_reason
        );
        assert_eq!(t.tun_ip, None);

        // Drain ordered telemetry events and confirm Connected never appeared and Error did.
        let mut phases = Vec::new();
        while let Ok(evt) = telemetry_events.try_recv() {
            phases.push(evt.phase);
        }
        assert_eq!(
            phases,
            vec![
                HelperPhase::ValidatingConfig,
                HelperPhase::ResolvingServer,
                HelperPhase::Connecting,
                HelperPhase::ConfiguringInterface,
                HelperPhase::Error,
            ]
        );
    }

    #[tokio::test]
    async fn successful_engine_readiness_emits_ordered_phases_and_accurate_telemetry() {
        let runner = Arc::new(EngineRunner::new());
        let mut telemetry_events = runner.subscribe_telemetry_events().unwrap();
        let (entered_engine_tx, entered_engine_rx) = oneshot::channel();
        let (release_ready_tx, release_ready_rx) = oneshot::channel();

        let r = runner.clone();
        let start_handle = tokio::spawn(async move {
            r.start_prepared(
                |telemetry| async move {
                    telemetry.update(|t| {
                        t.phase = HelperPhase::ValidatingConfig;
                        t.applied_mtu = Some(AEGIS_SAFE_MTU);
                        t.active_transport = Some("tcp".into());
                    });
                    telemetry.set_phase(HelperPhase::ResolvingServer);
                    telemetry.set_phase(HelperPhase::Connecting);
                    Ok(())
                },
                move |(), cancel, ready_tx| async move {
                    let _ = entered_engine_tx.send(());
                    let _ = release_ready_rx.await;
                    let _ = ready_tx.send(ready_info());
                    cancel.notified().await;
                    Ok(())
                },
            )
            .await
        });

        // Wait until the engine task is running ConfiguringInterface (BEFORE readiness fires).
        entered_engine_rx.await.unwrap();
        assert_eq!(
            runner.state(),
            State::Connecting,
            "state must stay Connecting until TunEngine signals readiness"
        );
        assert_eq!(runner.telemetry().phase, HelperPhase::ConfiguringInterface);

        // Now release engine readiness -> transitions ConfiguringDns -> VerifyingConnection -> Connected.
        release_ready_tx.send(()).unwrap();
        start_handle.await.unwrap().unwrap();

        assert_eq!(runner.state(), State::Connected);
        let t = runner.telemetry();
        assert_eq!(t.phase, HelperPhase::Connected);
        assert_eq!(t.tun_ip.as_deref(), Some("10.71.0.2"));
        assert_eq!(t.applied_mtu, Some(AEGIS_SAFE_MTU));
        assert_eq!(t.dns_servers, vec!["1.1.1.1".to_string()]);
        assert_eq!(t.ipv6_policy, Ipv6Policy::BlockIpv6);
        assert_eq!(t.kill_switch, KillSwitchMode::Strict);
        assert!(t.suppress_aaaa);
        assert_eq!(t.active_server_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(t.active_transport.as_deref(), Some("tcp"));
        assert_eq!(t.last_reason, None);

        let mut phases = Vec::new();
        while let Ok(evt) = telemetry_events.try_recv() {
            phases.push(evt.phase);
        }
        assert_eq!(
            phases,
            vec![
                HelperPhase::ValidatingConfig,
                HelperPhase::ResolvingServer,
                HelperPhase::Connecting,
                HelperPhase::ConfiguringInterface,
                HelperPhase::ConfiguringDns,
                HelperPhase::VerifyingConnection,
                HelperPhase::Connected,
            ]
        );

        runner.stop().await;
        assert_eq!(runner.state(), State::Disconnected);
        assert_eq!(runner.telemetry().phase, HelperPhase::Disconnected);
        let mut stop_phases = Vec::new();
        while let Ok(evt) = telemetry_events.try_recv() {
            stop_phases.push(evt.phase);
        }
        assert!(stop_phases.contains(&HelperPhase::RestoringNetwork));
        assert_eq!(stop_phases.last(), Some(&HelperPhase::Disconnected));
    }

    #[tokio::test]
    async fn stop_cancels_pending_startup_before_engine_install() {
        let runner = Arc::new(EngineRunner::new());
        let (entered_tx, entered_rx) = oneshot::channel();
        let (_release_tx, release_rx) = oneshot::channel::<()>();
        let installed = Arc::new(AtomicBool::new(false));
        let installed_worker = installed.clone();
        let r = runner.clone();
        let start = tokio::spawn(async move {
            r.start_prepared(
                |_| async move {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                    Ok(())
                },
                move |(), _, _| async move {
                    installed_worker.store(true, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
        });
        entered_rx.await.unwrap();
        runner.stop().await;
        assert!(start.await.unwrap().is_err());
        assert!(!installed.load(Ordering::SeqCst));
        assert_eq!(runner.state(), State::Disconnected);
    }

    #[tokio::test]
    async fn stop_timeout_and_cancelled_wait_keep_draining_owned() {
        let runner = Arc::new(EngineRunner::new());
        let (stopping_tx, stopping_rx) = oneshot::channel();
        let (cleanup_tx, cleanup_rx) = oneshot::channel();
        runner
            .start_prepared(
                |_| async { Ok(()) },
                move |(), cancel, ready_tx| async move {
                    let _ = ready_tx.send(ready_info());
                    cancel.notified().await;
                    let _ = stopping_tx.send(());
                    let _ = cleanup_rx.await;
                    Ok(())
                },
            )
            .await
            .unwrap();
        let r = runner.clone();
        let stop = tokio::spawn(async move { r.stop().await });
        stopping_rx.await.unwrap();
        tokio::time::sleep(STOP_TIMEOUT + Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert!(
            !stop.is_finished(),
            "stop must not acknowledge incomplete cleanup"
        );
        assert_ne!(runner.state(), State::Disconnected);
        assert!(matches!(
            runner
                .start_prepared(
                    |_| async { Ok(()) },
                    |(), cancel, ready_tx| async move {
                        let _ = ready_tx.send(ready_info());
                        cancel.notified().await;
                        Ok(())
                    }
                )
                .await,
            Err(HelperError::AlreadyRunning)
        ));
        stop.abort(); // cancel the waiter, never the engine
        assert!(stop.await.unwrap_err().is_cancelled());
        assert!(
            runner
                .session
                .lock()
                .await
                .as_ref()
                .is_some_and(|s| !s.task.is_finished())
        );
        assert!(matches!(
            runner
                .start_prepared(
                    |_| async { Ok(()) },
                    |(), cancel, ready_tx| async move {
                        let _ = ready_tx.send(ready_info());
                        cancel.notified().await;
                        Ok(())
                    }
                )
                .await,
            Err(HelperError::AlreadyRunning)
        ));
        let r = runner.clone();
        let final_stop = tokio::spawn(async move { r.stop().await });
        cleanup_tx.send(()).unwrap();
        final_stop.await.unwrap();
        assert_eq!(runner.state(), State::Disconnected);
        assert!(runner.session.lock().await.is_none());
        runner
            .start_prepared(
                |_| async { Ok(()) },
                |(), cancel, ready_tx| async move {
                    let _ = ready_tx.send(ready_info());
                    cancel.notified().await;
                    Ok(())
                },
            )
            .await
            .unwrap();
        runner.stop().await;
    }

    #[tokio::test]
    async fn startup_failure_allows_retry() {
        let runner = EngineRunner::new();
        assert!(
            runner
                .start_prepared(
                    |_| async { Err::<(), _>(HelperError::Engine("test failure".into())) },
                    |(), _, _| async { Ok(()) }
                )
                .await
                .is_err()
        );
        assert_eq!(runner.state(), State::Disconnected);
        assert_eq!(runner.telemetry().phase, HelperPhase::Error);
        runner
            .start_prepared(
                |_| async { Ok(()) },
                |(), cancel, ready_tx| async move {
                    let _ = ready_tx.send(ready_info());
                    cancel.notified().await;
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(runner.state(), State::Connected);
        assert_eq!(runner.telemetry().phase, HelperPhase::Connected);
        runner.stop().await;
    }

    #[test]
    fn validate_tun_name_accepts_valid() {
        assert!(validate_tun_name("leshiy0").is_ok());
        assert!(validate_tun_name("utun5").is_ok());
        assert!(validate_tun_name("tun_1").is_ok());
    }

    #[test]
    fn validate_tun_name_rejects_injection_and_bad_length() {
        assert!(validate_tun_name("").is_err());
        assert!(validate_tun_name("waytoolonginterface").is_err()); // >15
        assert!(validate_tun_name("leshiy0\nroute add 0.0.0.0/0").is_err()); // newline → ip -batch injection
        assert!(validate_tun_name("-rf").is_err()); // leading dash → option injection
        assert!(validate_tun_name("name=x").is_err()); // '=' → netsh option confusion
        assert!(validate_tun_name("a b").is_err()); // space
        assert!(validate_tun_name("a;b").is_err()); // metachar
    }

    #[tokio::test]
    async fn fake_runner_tracks_state_and_records_start() {
        let r = FakeRunner::new();
        assert_eq!(r.state(), State::Disconnected);
        r.start(&params()).await.unwrap();
        assert_eq!(r.state(), State::Connected);
        assert_eq!(r.telemetry().phase, HelperPhase::Connected);
        assert_eq!(r.telemetry().applied_mtu, Some(AEGIS_SAFE_MTU));
        assert_eq!(r.started.lock().unwrap().len(), 1);
        r.stop().await;
        assert_eq!(r.state(), State::Disconnected);
        assert_eq!(r.telemetry().phase, HelperPhase::Disconnected);
    }

    #[test]
    fn selector_mode_and_usage_profile_parsing() {
        assert_eq!(parse_selector_mode(None, "srv-1"), SelectorMode::Auto);
        assert_eq!(
            parse_selector_mode(Some("auto"), "srv-1"),
            SelectorMode::Auto
        );
        assert_eq!(
            parse_selector_mode(Some("manual"), "srv-1"),
            SelectorMode::ManualPinned("srv-1".into())
        );
        assert_eq!(
            parse_selector_mode(Some("manual:srv-2"), "srv-1"),
            SelectorMode::ManualPinned("srv-2".into())
        );
        assert_eq!(
            parse_selector_mode(Some("country:jp"), "srv-1"),
            SelectorMode::CountryLocked("JP".into())
        );
        assert_eq!(
            parse_selector_mode(Some("disabled"), "srv-1"),
            SelectorMode::Disabled
        );
        assert_eq!(
            parse_selector_mode(Some("unknown-mode"), "srv-1"),
            SelectorMode::Auto
        );

        assert_eq!(parse_usage_profile(None), UsageProfile::Auto);
        assert_eq!(parse_usage_profile(Some("auto")), UsageProfile::Auto);
        assert_eq!(parse_usage_profile(Some("gaming")), UsageProfile::Gaming);
        assert_eq!(parse_usage_profile(Some("video")), UsageProfile::Video);
        assert_eq!(parse_usage_profile(Some("work")), UsageProfile::Work);
        assert_eq!(
            parse_usage_profile(Some("battery-saver")),
            UsageProfile::BatterySaver
        );
        assert_eq!(
            parse_usage_profile(Some("battery_saver")),
            UsageProfile::BatterySaver
        );
        assert_eq!(parse_usage_profile(Some("bogus")), UsageProfile::Auto);
    }

    fn test_reality_uri(
        pk_byte: u8,
        addr: &str,
        sni: &str,
        sid_byte: u8,
        label: Option<&str>,
    ) -> String {
        let mut uri = leshiy_reality::config::format_reality_uri(
            &[pk_byte; 32],
            addr,
            sni,
            &[sid_byte, 2, 3, 4, 0, 0, 0, 0],
        );
        if let Some(lbl) = label {
            uri.push('#');
            uri.push_str(lbl);
        }
        uri
    }

    #[test]
    fn build_failover_candidates_deduplicates_extracts_labels_and_redacts_secrets() {
        let mut p = params();
        let uri1 = test_reality_uri(0x11, "198.51.100.1:443", "a.example", 0xaa, Some("Tokyo"));
        let uri2 = test_reality_uri(
            0x22,
            "198.51.100.2:443",
            "b.example",
            0xbb,
            Some("Frankfurt"),
        );
        let uri3 = test_reality_uri(0x33, "198.51.100.2:443", "c.example", 0xcc, None);
        let pk1_fragment = uri1
            .strip_prefix("leshiy://")
            .unwrap()
            .split('@')
            .next()
            .unwrap()
            .to_string();

        p.uri = uri1.clone();
        p.failover_uris = vec![
            // Duplicate of primary — must be deduplicated.
            uri1,
            // Malformed backup — ignored safely without failing startup.
            "not-a-valid-uri".into(),
            // Valid backup with label.
            uri2.clone(),
            // Duplicate of backup — ignored.
            uri2,
            // Distinct URI on same host:port -> disambiguated ID.
            uri3,
        ];

        let cands = build_failover_candidates(&p).unwrap();
        assert_eq!(cands.len(), 3);
        assert_eq!(cands[0].id, "198.51.100.1:443");
        assert_eq!(cands[0].label, "Tokyo");
        assert_eq!(cands[1].id, "198.51.100.2:443");
        assert_eq!(cands[1].label, "Frankfurt");
        assert_eq!(cands[2].id, "198.51.100.2:443#2");
        assert_eq!(cands[2].label, "198.51.100.2:443");

        for c in &cands {
            assert!(!c.id.contains(&pk1_fragment));
            assert!(!c.id.contains("aa020304"));
            assert!(!c.label.contains(&pk1_fragment));
        }
    }

    #[test]
    fn build_network_fingerprint_anonymizes_inputs() {
        let fp = build_network_fingerprint("wifi", "MyHomeSSID-192.168.1.1", true, true);
        let direct =
            NetworkFingerprint::from_components("wifi", "MyHomeSSID-192.168.1.1", "dual_stack");
        assert_eq!(fp, direct);
        assert!(!fp.as_str().contains("MyHomeSSID"));
        assert!(!fp.as_str().contains("192.168.1.1"));

        let v4_only = build_network_fingerprint("cellular", "gw-1", true, false);
        assert_eq!(
            v4_only,
            NetworkFingerprint::from_components("cellular", "gw-1", "ipv4")
        );
        let v6_only = build_network_fingerprint("ethernet", "gw-1", false, true);
        assert_eq!(
            v6_only,
            NetworkFingerprint::from_components("ethernet", "gw-1", "ipv6")
        );
        let unknown = build_network_fingerprint("", "gw-1", false, false);
        assert_eq!(
            unknown,
            NetworkFingerprint::from_components("other", "gw-1", "unknown")
        );
    }

    struct MockTelemetryTunnel {
        rtt_us: Arc<std::sync::atomic::AtomicU64>,
        remote: std::net::SocketAddr,
        kind: TransportKind,
        drop_signal: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl Tunnel for MockTelemetryTunnel {
        async fn open(
            &self,
            _target: &str,
        ) -> leshiy_client::Result<Box<dyn leshiy_client::ProxyStream>> {
            Err(leshiy_client::ClientError::ConnectFailed)
        }
        async fn closed(&self) {
            self.drop_signal.notified().await;
        }
        fn rtt_micros(&self) -> Option<u64> {
            let v = self.rtt_us.load(Ordering::SeqCst);
            (v > 0).then_some(v)
        }
        fn remote_addr(&self) -> Option<std::net::SocketAddr> {
            Some(self.remote)
        }
        fn transport_kind(&self) -> Option<TransportKind> {
            Some(self.kind)
        }
    }

    #[derive(Clone)]
    struct ScriptedRoute {
        remote: std::net::SocketAddr,
        rtt_us: Arc<std::sync::atomic::AtomicU64>,
        kind: TransportKind,
        drop_signal: Arc<tokio::sync::Notify>,
    }

    type ScriptedRoutes = Vec<(String, Option<ScriptedRoute>)>;

    struct ScriptedFailoverTransport {
        /// Map of URI substring -> scripted outcome (`Some(ScriptedRoute)` or fail).
        routes: Arc<Mutex<ScriptedRoutes>>,
        dials: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl Transport for ScriptedFailoverTransport {
        async fn dial(
            &self,
            uri: &str,
            _pref: TransportPref,
        ) -> leshiy_client::Result<Box<dyn Tunnel>> {
            self.dials.lock().unwrap().push(uri.to_string());
            let entry = {
                let routes = self.routes.lock().unwrap();
                routes
                    .iter()
                    .find(|(needle, _)| uri.contains(needle))
                    .and_then(|(_, outcome)| outcome.clone())
            };
            match entry {
                Some(route) => Ok(Box::new(MockTelemetryTunnel {
                    rtt_us: route.rtt_us,
                    remote: route.remote,
                    kind: route.kind,
                    drop_signal: route.drop_signal,
                })),
                None => Err(leshiy_client::ClientError::ConnectFailed),
            }
        }
    }

    #[tokio::test]
    async fn initial_dial_fails_over_records_selector_and_extracts_real_remote_ip() {
        let mut p = params();
        p.uri = test_reality_uri(0x11, "198.51.100.1:443", "x.example", 0x01, Some("Tokyo"));
        p.failover_uris = vec![test_reality_uri(
            0x22,
            "198.51.100.2:443",
            "y.example",
            0x02,
            Some("Frankfurt"),
        )];
        p.selector_mode = Some("auto".into());
        p.usage_profile = Some("gaming".into());

        let cache = Arc::new(NetworkProfileCache::new());
        let pool = build_failover_pool(&p, cache, None, None).unwrap();
        let (watch_tx, _) = watch::channel(StatusTelemetry::default());
        let (events_tx, _) = broadcast::channel(16);
        let updater = TelemetryUpdater {
            watch_tx,
            events_tx,
        };

        // Primary (198.51.100.1) fails; backup (198.51.100.2) connects to REAL peer IP 203.0.113.99.
        let real_connected_addr: std::net::SocketAddr = "203.0.113.99:443".parse().unwrap();
        let transport = ScriptedFailoverTransport {
            routes: Arc::new(Mutex::new(vec![
                ("198.51.100.1".into(), None),
                (
                    "198.51.100.2".into(),
                    Some(ScriptedRoute {
                        remote: real_connected_addr,
                        rtt_us: Arc::new(std::sync::atomic::AtomicU64::new(28_400)),
                        kind: TransportKind::Udp,
                        drop_signal: Arc::new(tokio::sync::Notify::new()),
                    }),
                ),
            ])),
            dials: Arc::new(Mutex::new(Vec::new())),
        };

        let (active_cand, seed, rtt_ms, kind) = dial_initial_candidate(
            &transport,
            &pool,
            TransportPref::Auto,
            Duration::from_secs(2),
            &updater,
        )
        .await
        .expect("should fail over to Frankfurt");

        assert_eq!(active_cand.label, "Frankfurt");
        assert_eq!(rtt_ms, 28);
        assert_eq!(kind, TransportKind::Udp);
        assert_eq!(pool.active_candidate().unwrap().label, "Frankfurt");

        // Real connected server IP must come from `Tunnel::remote_addr()`, NOT the URI host.
        let resolved_ip = resolve_connected_server_ip(seed.as_ref(), &active_cand.uri)
            .await
            .unwrap();
        assert_eq!(resolved_ip, IpAddr::from([203, 0, 113, 99]));

        // DecisionLog must capture both the primary failure and the successful failover dial.
        let summaries = decision_log_summaries(&pool);
        assert!(
            summaries.len() >= 2,
            "expected failure + success decisions, got {summaries:?}"
        );

        // Under SelectorMode::ManualPinned ("manual"), initial dial must NOT fail over to backup.
        let mut p_manual = p.clone();
        p_manual.selector_mode = Some("manual".into());
        let manual_pool =
            build_failover_pool(&p_manual, Arc::new(NetworkProfileCache::new()), None, None)
                .unwrap();
        let manual_res = dial_initial_candidate(
            &transport,
            &manual_pool,
            TransportPref::Auto,
            Duration::from_secs(2),
            &updater,
        )
        .await;
        assert!(
            manual_res.is_err(),
            "manual selector_mode must not silently fail over to backup"
        );
    }

    #[tokio::test]
    async fn live_telemetry_sampler_publishes_rtt_server_ip_label_decision_log_and_handles_network_change()
     {
        let runner =
            Arc::new(EngineRunner::new().with_telemetry_sample_interval(Duration::from_millis(25)));
        let mut p = params();
        p.uri = test_reality_uri(0x11, "198.51.100.1:443", "x.example", 0x01, Some("Tokyo"));
        p.failover_uris = vec![test_reality_uri(
            0x22,
            "198.51.100.2:443",
            "y.example",
            0x02,
            Some("Frankfurt"),
        )];
        p.selector_mode = Some("auto".into());
        p.usage_profile = Some("auto".into());

        let cache = Arc::clone(&runner.profile_cache);
        let pool = build_failover_pool(&p, Arc::clone(&cache), None, None).unwrap();

        let seed_rtt = Arc::new(std::sync::atomic::AtomicU64::new(42_000));
        let seed_drop = Arc::new(tokio::sync::Notify::new());
        let seed_addr: std::net::SocketAddr = "203.0.113.10:443".parse().unwrap();
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(MockTelemetryTunnel {
            rtt_us: Arc::clone(&seed_rtt),
            remote: seed_addr,
            kind: TransportKind::Udp,
            drop_signal: Arc::clone(&seed_drop),
        });
        pool.report_dial_success("198.51.100.1:443", 42.0, TransportKind::Udp);

        // On reconnect/failover, fail primary (Tokyo) and succeed on Frankfurt (198.51.100.20, 15ms).
        let backup_rtt = Arc::new(std::sync::atomic::AtomicU64::new(15_000));
        let backup_drop = Arc::new(tokio::sync::Notify::new());
        let backup_addr: std::net::SocketAddr = "198.51.100.20:443".parse().unwrap();
        let dials = Arc::new(Mutex::new(Vec::new()));
        let reconnect_transport = ScriptedFailoverTransport {
            routes: Arc::new(Mutex::new(vec![
                ("198.51.100.1".into(), None),
                (
                    "198.51.100.2".into(),
                    Some(ScriptedRoute {
                        remote: backup_addr,
                        rtt_us: Arc::clone(&backup_rtt),
                        kind: TransportKind::Tcp,
                        drop_signal: Arc::clone(&backup_drop),
                    }),
                ),
            ])),
            dials: Arc::clone(&dials),
        };

        let reconnecting = ReconnectingTunnel::spawn_with_failover(
            reconnect_transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            "198.51.100.1:443",
            seed_tunnel,
            ReconnectParams {
                base: Duration::from_millis(10),
                max: Duration::from_millis(50),
                hold: Duration::from_millis(200),
            },
            Arc::new(tokio::sync::Notify::new()),
        );
        let mut server_ip_rx = reconnecting.subscribe_server_ip();
        assert_eq!(*server_ip_rx.borrow(), Some(seed_addr.ip()));

        let runtime = ActiveRuntime {
            tunnel: Arc::clone(&reconnecting),
            pool: Arc::clone(&pool),
            pref: TransportPref::Auto,
            prepared_net_seq: None,
        };
        let mut telemetry_rx = runner.subscribe_telemetry();

        runner
            .start_prepared_with_runtime(
                move |_| async move { Ok(((), Some(runtime))) },
                move |(), cancel, ready_tx| async move {
                    let mut info = ready_info();
                    info.server_ip = seed_addr.ip();
                    let _ = ready_tx.send(info);
                    cancel.notified().await;
                    Ok(())
                },
            )
            .await
            .unwrap();

        // Wait for live telemetry sampler to publish initial live RTT, server IP, label & decision log.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let t = runner.telemetry();
                if t.rtt_ms == Some(42)
                    && t.active_server_ip.as_deref() == Some("203.0.113.10")
                    && t.active_server_label.as_deref() == Some("Tokyo")
                    && !t.decision_log_tail.is_empty()
                {
                    break;
                }
                telemetry_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("live sampler must publish rtt_ms, server IP, server label, and decision_log_tail");

        // Update live RTT on the active tunnel -> sampler must update StatusTelemetry AND report_live_rtt.
        seed_rtt.store(19_000, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if runner.telemetry().rtt_ms == Some(19) {
                    break;
                }
                telemetry_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("live sampler must reflect updated rtt_ms");

        // Verify EndpointSelector received live RTT feedback from report_live_rtt.
        {
            let states = pool.selector().lock().unwrap().candidate_states(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            );
            let tokyo = states
                .iter()
                .find(|s| s.server_id == "198.51.100.1:443")
                .unwrap();
            assert!(
                tokyo.metrics.rtt_ms.is_some_and(|r| r < 42.0),
                "report_live_rtt must pull EWMA down toward 19 ms, got {:?}",
                tokyo.metrics.rtt_ms
            );
        }

        // Notify network change -> updates BOTH NetworkProfileCache and EndpointSelector, kicks
        // ReconnectingTunnel, fails over from Tokyo to Frankfurt, and pushes live server_ip_rx update!
        let new_fp = build_network_fingerprint("cellular", "lte-gw-42", true, true);
        runner.notify_network_change(new_fp.clone()).await.unwrap();
        assert_eq!(cache.current_network(), new_fp.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &new_fp);

        // `server_ip_rx` (fed into TunEngine::run_with_ready_and_server_ip) must receive backup IP.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if *server_ip_rx.borrow() == Some(backup_addr.ip()) {
                    break;
                }
                server_ip_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("server_ip_rx must publish failover server IP");

        // Live telemetry sampler must now report Frankfurt's IP, label, live RTT (15 ms), and log tail!
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let t = runner.telemetry();
                if t.active_server_ip.as_deref() == Some("198.51.100.20")
                    && t.active_server_label.as_deref() == Some("Frankfurt")
                    && t.rtt_ms == Some(15)
                    && t.decision_log_tail.len() <= DECISION_LOG_TAIL_LIMIT
                    && t.decision_log_tail.iter().any(|s| s.contains("Frankfurt"))
                {
                    break;
                }
                telemetry_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("live sampler must publish failover IP, label, RTT, and decision log");

        // Stop cleanly aborts sampler and clears active telemetry fields.
        runner.stop().await;
        assert_eq!(runner.state(), State::Disconnected);
        let final_t = runner.telemetry();
        assert_eq!(final_t.phase, HelperPhase::Disconnected);
        assert_eq!(final_t.active_server_ip, None);
        assert_eq!(final_t.active_server_label, None);
        assert_eq!(final_t.rtt_ms, None);
        assert_eq!(final_t.requested_transport, None);
        assert_eq!(final_t.transport_decision_reason, None);
        assert_eq!(final_t.backup_state, None);
        assert_eq!(final_t.udp_mark_kind, None);
        assert_eq!(final_t.udp_mark_expires_in_secs, None);
        assert!(runner.active_runtime.lock().unwrap().is_none());
    }

    #[test]
    fn phase09_backup_state_covers_ready_active_manual_and_unavailable() {
        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.1:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x33u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.1:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let tcp_only_uri = test_reality_uri(0x22, "198.51.100.2:443", "b.example.com", 0x02, None);
        let cache = NetworkProfileCache::new();
        let aegis_parsed = RealityUri::parse(&aegis_uri).unwrap();
        let aegis_rk = cache.scoped_route_key_for_uri(&aegis_parsed).as_key();

        // Manual transport preferences always report "manual".
        for manual in [
            TransportPref::Quic,
            TransportPref::Tcp,
            TransportPref::MicroPool,
            TransportPref::Dns,
        ] {
            assert_eq!(
                compute_backup_state(
                    manual,
                    Some(&aegis_uri),
                    None,
                    Some(TransportKind::Tcp),
                    None,
                    &cache,
                    Some(&aegis_rk),
                ),
                "manual"
            );
        }

        // Auto on pinned QUIC URI: UDP primary with UNVERIFIED backup -> "configured";
        // handshake alone leaves it "configured", and first verified stream promotes it -> "verified"!
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&aegis_rk),
            ),
            "configured"
        );
        cache.record_transport_connect(
            &aegis_rk,
            AegisTier::L2Reality,
            true,
            Some(Duration::from_millis(35)),
        );
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&aegis_rk),
            ),
            "configured"
        );
        cache.record_transport_verified_stream(&aegis_rk, AegisTier::L2Reality);
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&aegis_rk),
            ),
            "verified"
        );

        // TCP/L2 fallback (or L3 MicroPool / L4 DNS) while pinned QUIC configured -> "active".
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L2Reality),
                Some(TransportKind::Tcp),
                None,
                &cache,
                Some(&aegis_rk),
            ),
            "active"
        );
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L3MicroPool),
                Some(TransportKind::Tcp),
                None,
                &cache,
                Some(&aegis_rk),
            ),
            "active"
        );
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L4DnsEmergency),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&aegis_rk),
            ),
            "active"
        );

        // Auto on TCP-only URI without UDP mark or DNS fallback -> "unavailable".
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&tcp_only_uri),
                Some(AegisTier::L2Reality),
                Some(TransportKind::Tcp),
                None,
                &cache,
                None,
            ),
            "unavailable"
        );
    }

    #[tokio::test]
    async fn phase09_live_sampler_publishes_transport_telemetry_udp_marks_and_clears_on_stop() {
        let runner =
            Arc::new(EngineRunner::new().with_telemetry_sample_interval(Duration::from_millis(20)));
        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.50:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x44u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.50:443",
            "quic.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let mut p = params();
        p.uri = aegis_uri;
        p.transport = TransportPref::Auto;

        let cache = Arc::clone(&runner.profile_cache);
        let pool = build_failover_pool(&p, Arc::clone(&cache), None, None).unwrap();
        let parsed_uri = RealityUri::parse(&p.uri).unwrap();
        let route_key = cache.scoped_route_key_for_uri(&parsed_uri).as_key();

        // Record a transport decision and a 45s udp_uncertain mark on the active route.
        pool.decision_log().lock().unwrap().record(
            "udp_marked_uncertain",
            "L1 QUICv2 отменён после победы l2_reality (650 мс); UDP помечен неопределённым на 45 с",
            Some("l2_reality".into()),
            Some("l1_quic_v2".into()),
        );
        cache.mark_udp_uncertain(&route_key);
        pool.report_dial_success("198.51.100.50:443", 30.0, TransportKind::Tcp);

        let seed_addr: std::net::SocketAddr = "198.51.100.50:443".parse().unwrap();
        let seed_tunnel: Arc<dyn Tunnel> = Arc::new(MockTelemetryTunnel {
            rtt_us: Arc::new(std::sync::atomic::AtomicU64::new(30_000)),
            remote: seed_addr,
            kind: TransportKind::Tcp,
            drop_signal: Arc::new(tokio::sync::Notify::new()),
        });
        let dummy_transport = ScriptedFailoverTransport {
            routes: Arc::new(Mutex::new(vec![])),
            dials: Arc::new(Mutex::new(Vec::new())),
        };
        let reconnecting = ReconnectingTunnel::spawn_with_failover(
            dummy_transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            "198.51.100.50:443",
            seed_tunnel,
            ReconnectParams::default(),
            Arc::new(tokio::sync::Notify::new()),
        );
        let runtime = ActiveRuntime {
            tunnel: reconnecting,
            pool: Arc::clone(&pool),
            pref: TransportPref::Auto,
            prepared_net_seq: None,
        };
        let mut telemetry_rx = runner.subscribe_telemetry();

        runner
            .start_prepared_with_runtime(
                move |_| async move { Ok(((), Some(runtime))) },
                move |(), cancel, ready_tx| async move {
                    let mut info = ready_info();
                    info.server_ip = seed_addr.ip();
                    let _ = ready_tx.send(info);
                    cancel.notified().await;
                    Ok(())
                },
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let t = runner.telemetry();
                if t.requested_transport.as_deref() == Some("auto")
                    && t.active_transport.as_deref() == Some("tcp")
                    && t.backup_state.as_deref() == Some("active")
                    && t.udp_mark_kind.as_deref() == Some("uncertain")
                    && t.udp_mark_expires_in_secs.is_some_and(|s| s > 0 && s <= 45)
                    && t.transport_decision_reason
                        .as_deref()
                        .is_some_and(|r| r.contains("неопределённым"))
                {
                    break;
                }
                telemetry_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("live sampler must publish all 5 Phase 09 transport telemetry fields");

        // Escalate to confirmed udp_dead -> telemetry must switch to "dead" with ~600s TTL.
        cache.mark_udp_dead(&route_key);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let t = runner.telemetry();
                if t.udp_mark_kind.as_deref() == Some("dead")
                    && t.udp_mark_expires_in_secs
                        .is_some_and(|s| s > 500 && s <= 600)
                {
                    break;
                }
                telemetry_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("live sampler must reflect udp_dead escalation and TTL");

        // Stop must clear all transient transport telemetry cleanly.
        runner.stop().await;
        let stopped = runner.telemetry();
        assert_eq!(stopped.phase, HelperPhase::Disconnected);
        assert_eq!(stopped.requested_transport, None);
        assert_eq!(stopped.transport_decision_reason, None);
        assert_eq!(stopped.backup_state, None);
        assert_eq!(stopped.udp_mark_kind, None);
        assert_eq!(stopped.udp_mark_expires_in_secs, None);
        assert_eq!(stopped.active_transport_tier, None);
        assert_eq!(stopped.dial_generation, None);
        assert_eq!(stopped.transport_history_samples, None);
        assert_eq!(stopped.transport_history_age_secs, None);
    }

    #[test]
    fn m13_low02_backup_state_distinguishes_configured_vs_verified_and_filters_stale_reason() {
        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.60:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x55u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.60:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed_aegis = RealityUri::parse(&aegis_uri).unwrap();
        let cache = Arc::new(NetworkProfileCache::new());
        let rk = cache.scoped_route_key_for_uri(&parsed_aegis).as_key();
        let mut p = params();
        p.uri = aegis_uri.clone();
        p.transport = TransportPref::Auto;
        let pool = build_failover_pool(&p, Arc::clone(&cache), None, None).unwrap();

        // Low 02: Backup is only configured in profile (never connected live on this network) ->
        // must report "configured", NOT "ready" or "verified"!
        let snap_before = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.60:443"),
            Some(TransportKind::Udp),
        );
        assert_eq!(
            snap_before.backup_state.as_deref(),
            Some("configured"),
            "unverified configured backup must report 'configured', not 'ready'/'verified'"
        );
        assert_eq!(snap_before.active_transport_tier.as_deref(), Some("quic"));

        // Handshake alone on backup L2 keeps it "configured"; once first verified stream opens ->
        // promotes to "verified"!
        cache.record_transport_connect(
            &rk,
            AegisTier::L2Reality,
            true,
            Some(Duration::from_millis(25)),
        );
        let snap_after_hs = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.60:443"),
            Some(TransportKind::Udp),
        );
        assert_eq!(snap_after_hs.backup_state.as_deref(), Some("configured"));
        cache.record_transport_verified_stream(&rk, AegisTier::L2Reality);
        let snap_verified = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.60:443"),
            Some(TransportKind::Udp),
        );
        assert_eq!(snap_verified.backup_state.as_deref(), Some("verified"));

        // M13: A stale fallback reason from an earlier L2 fallback MUST NOT be shown once L1 UDP
        // is active on the current connection!
        pool.decision_log().lock().unwrap().record(
            "udp_marked_uncertain",
            "L1 QUICv2 отменён после победы l2_reality (650 мс); UDP помечен неопределённым на 45 с",
            Some("l2_reality".into()),
            Some("l1_quic_v2".into()),
        );
        let snap_after = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.60:443"),
            Some(TransportKind::Udp),
        );
        assert!(
            !snap_after
                .transport_decision_reason
                .as_deref()
                .unwrap_or_default()
                .contains("отменён после победы l2_reality"),
            "stale L2 fallback reason must be filtered out when L1 UDP is now active: {:?}",
            snap_after.transport_decision_reason
        );

        // M13: Exact tier (L3 MicroPool vs L2 Reality — both Tcp!) + dial generation + history
        // samples/age are carried accurately from ActiveDialInfo and scoped by active endpoint!
        cache.record_transport_goodput(
            &rk,
            AegisTier::L3MicroPool,
            512 * 1024,
            Duration::from_secs(1),
        );
        cache.set_active_dial(leshiy_client::ladder::ActiveDialInfo {
            dial_generation: 4,
            tier: AegisTier::L3MicroPool,
            transport_kind: TransportKind::Tcp,
            route_key: rk.clone(),
            server_addr: "198.51.100.60:443".into(),
            network_scope: cache.current_network(),
            decision_reason: Some("Транспорт l3_micro_pool подключён за 48 мс".into()),
            established_at: Instant::now(),
        });
        let snap_l3 = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.60:443"),
            Some(TransportKind::Tcp),
        );
        assert_eq!(snap_l3.active_transport_tier.as_deref(), Some("micropool"));
        assert_eq!(snap_l3.dial_generation, Some(4));
        assert_eq!(snap_l3.backup_state.as_deref(), Some("active"));
        assert_eq!(snap_l3.transport_history_samples, Some(1));
        assert!(snap_l3.transport_history_age_secs.is_some());
        assert_eq!(
            snap_l3.transport_decision_reason.as_deref(),
            Some("Транспорт l3_micro_pool подключён за 48 мс")
        );

        // Switching to a different endpoint MUST NOT inherit the previous endpoint's ActiveDialInfo
        // or stale decision reason!
        let other_uri = test_reality_uri(0x99, "198.51.100.99:443", "other.example", 0x99, None);
        let snap_other = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&other_uri),
            Some("198.51.100.99:443"),
            Some(TransportKind::Tcp),
        );
        assert_eq!(snap_other.active_transport_tier.as_deref(), Some("reality"));
        assert_eq!(snap_other.dial_generation, None);
        assert!(
            !snap_other
                .transport_decision_reason
                .as_deref()
                .unwrap_or_default()
                .contains("l3_micro_pool"),
            "different endpoint must not inherit previous endpoint's decision reason: {:?}",
            snap_other.transport_decision_reason
        );

        // Sanitizer never leaks URI secrets/short_id/SNI in telemetry decision reasons.
        let redacted = sanitize_decision_reason_text(
            "Fallback (leshiy://supersecretkey@198.51.100.60:443?sni=private.dest.example&sid=deadbeef01020304), ok",
        );
        assert!(!redacted.contains("supersecretkey"));
        assert!(!redacted.contains("deadbeef01020304"));
        assert!(!redacted.contains("private.dest.example"));
        assert!(redacted.contains("198.51.100.60:443"));
    }

    #[test]
    fn r2_m13_handshake_keeps_backup_configured_and_stale_dial_generation_rejected() {
        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.65:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x66u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.65:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed = RealityUri::parse(&aegis_uri).unwrap();
        let cache = Arc::new(NetworkProfileCache::new());
        let rk = cache.scoped_route_key_for_uri(&parsed).as_key();
        let mut p = params();
        p.uri = aegis_uri.clone();
        p.transport = TransportPref::Auto;
        let pool = build_failover_pool(&p, Arc::clone(&cache), None, None).unwrap();

        // 1. Handshake alone on backup L2 MUST leave backup_state as "configured", NOT "verified"!
        cache.record_transport_connect(
            &rk,
            AegisTier::L2Reality,
            true,
            Some(Duration::from_millis(20)),
        );
        let snap_handshake = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.65:443"),
            Some(TransportKind::Udp),
        );
        assert_eq!(
            snap_handshake.backup_state.as_deref(),
            Some("configured"),
            "handshake alone on L2 backup must keep backup_state='configured'"
        );

        // First verified stream open on L2 promotes backup_state to "verified"!
        cache.record_transport_verified_stream(&rk, AegisTier::L2Reality);
        let snap_verified = collect_transport_telemetry(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.65:443"),
            Some(TransportKind::Udp),
        );
        assert_eq!(
            snap_verified.backup_state.as_deref(),
            Some("verified"),
            "first verified stream on L2 backup must promote backup_state='verified'"
        );

        // 2. Stale ActiveDialInfo from an earlier dial_generation (gen 2) MUST be rejected when
        //    runner queries telemetry for a newer generation (gen 3)!
        cache.set_active_dial(leshiy_client::ladder::ActiveDialInfo {
            dial_generation: 2,
            tier: AegisTier::L3MicroPool,
            transport_kind: TransportKind::Tcp,
            route_key: rk,
            server_addr: "198.51.100.65:443".into(),
            network_scope: cache.current_network(),
            decision_reason: Some("Транспорт l3_micro_pool подключён за 40 мс".into()),
            established_at: Instant::now(),
        });
        let snap_gen3 = collect_transport_telemetry_for_generation(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.65:443"),
            Some(TransportKind::Tcp),
            Some(3),
            None,
        );
        assert_eq!(
            snap_gen3.dial_generation,
            Some(3),
            "stale gen-2 ActiveDialInfo must not override newer gen-3 generation"
        );
        assert!(
            !snap_gen3
                .transport_decision_reason
                .as_deref()
                .unwrap_or_default()
                .contains("l3_micro_pool"),
            "stale gen-2 decision_reason must not leak into gen-3 telemetry: {:?}",
            snap_gen3.transport_decision_reason
        );
    }

    #[tokio::test]
    async fn r3_m4_exact_generation_match_and_synchronized_network_change_during_prepare() {
        use leshiy_client::health::InterfaceType;
        use leshiy_client::ladder::PassiveGoodputTracker;

        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.66:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x77u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.66:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed = RealityUri::parse(&aegis_uri).unwrap();
        let cache = Arc::new(NetworkProfileCache::new());
        let rk = cache.scoped_route_key_for_uri(&parsed).as_key();
        let mut p = params();
        p.uri = aegis_uri.clone();
        p.transport = TransportPref::Auto;
        let pool = build_failover_pool(&p, Arc::clone(&cache), None, None).unwrap();

        // 1. Exact generation enforcement (NOT merely `>=`):
        //    Bind ActiveDialInfo AND active_connection_generation to gen 4.
        let _gen4_tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L3MicroPool, 4);
        cache.set_active_dial(leshiy_client::ladder::ActiveDialInfo {
            dial_generation: 4,
            tier: AegisTier::L3MicroPool,
            transport_kind: TransportKind::Tcp,
            route_key: rk.clone(),
            server_addr: "198.51.100.66:443".into(),
            network_scope: cache.current_network(),
            decision_reason: Some("Транспорт l3_micro_pool подключён за 33 мс".into()),
            established_at: Instant::now(),
        });

        // Exact match (expected = 4) -> accepts gen-4 ActiveDialInfo.
        let snap_exact = collect_transport_telemetry_for_generation(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.66:443"),
            Some(TransportKind::Tcp),
            Some(4),
            None,
        );
        assert_eq!(
            snap_exact.active_transport_tier.as_deref(),
            Some("micropool")
        );
        assert_eq!(snap_exact.dial_generation, Some(4));

        // Older expected generation (expected = 3) MUST reject newer gen-4 ActiveDialInfo!
        let snap_older = collect_transport_telemetry_for_generation(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.66:443"),
            Some(TransportKind::Tcp),
            Some(3),
            None,
        );
        assert_eq!(
            snap_older.active_transport_tier.as_deref(),
            Some("reality"),
            "expected gen 3 must NOT match newer gen-4 ActiveDialInfo (exact match required)"
        );
        assert_eq!(snap_older.dial_generation, Some(3));

        // Newer expected generation (expected = 5) MUST reject older gen-4 ActiveDialInfo!
        let snap_newer = collect_transport_telemetry_for_generation(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.66:443"),
            Some(TransportKind::Tcp),
            Some(5),
            None,
        );
        assert_eq!(snap_newer.active_transport_tier.as_deref(), Some("reality"));
        assert_eq!(snap_newer.dial_generation, Some(5));

        // If active_connection_generation advanced to 5 while ActiveDialInfo is still 4 -> rejected!
        let _gen5_tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L3MicroPool, 5);
        let snap_mismatch = collect_transport_telemetry_for_generation(
            Some(&pool),
            &cache,
            TransportPref::Auto,
            Some(&aegis_uri),
            Some("198.51.100.66:443"),
            Some(TransportKind::Tcp),
            Some(4),
            None,
        );
        assert_eq!(
            snap_mismatch.active_transport_tier.as_deref(),
            Some("reality"),
            "mismatched active_connection_generation must reject stale ActiveDialInfo"
        );

        // 2. EngineRunner::notify_network_change arriving DURING `prepare()` (even on a
        //    same-fingerprint flap!) must synchronize `profile_cache` and forward immediately once
        //    `active_runtime` is installed.
        let runner =
            Arc::new(EngineRunner::new().with_telemetry_sample_interval(Duration::from_millis(20)));
        let net_a = NetworkFingerprint::from_typed(InterfaceType::Wifi, "wifi-m4", IpFamily::Ipv4);
        runner.notify_network_change(net_a.clone()).await.unwrap();
        let epoch_before_prepare = runner.profile_cache.network_epoch();

        let prepare_entered = Arc::new(tokio::sync::Notify::new());
        let release_prepare = Arc::new(tokio::sync::Notify::new());
        let seed_addr: std::net::SocketAddr = "198.51.100.66:443".parse().unwrap();

        let runner_c = Arc::clone(&runner);
        let p_c = p.clone();
        let net_a_c = net_a.clone();
        let pe = Arc::clone(&prepare_entered);
        let rp = Arc::clone(&release_prepare);
        let start_handle = tokio::spawn(async move {
            let cache_c = Arc::clone(&runner_c.profile_cache);
            let pool_c =
                build_failover_pool(&p_c, Arc::clone(&cache_c), Some(&net_a_c), None).unwrap();
            let seed_tunnel: Arc<dyn Tunnel> = Arc::new(MockTelemetryTunnel {
                rtt_us: Arc::new(AtomicU64::new(25_000)),
                remote: seed_addr,
                kind: TransportKind::Tcp,
                drop_signal: Arc::new(tokio::sync::Notify::new()),
            });
            let transport = ScriptedFailoverTransport {
                routes: Arc::new(Mutex::new(vec![(
                    "198.51.100.66:443".into(),
                    Some(ScriptedRoute {
                        rtt_us: Arc::new(AtomicU64::new(18_000)),
                        remote: seed_addr,
                        kind: TransportKind::Tcp,
                        drop_signal: Arc::new(tokio::sync::Notify::new()),
                    }),
                )])),
                dials: Arc::new(Mutex::new(Vec::new())),
            };
            let rt_tunnel = ReconnectingTunnel::spawn_with_failover(
                transport,
                Arc::clone(&pool_c),
                TransportPref::Auto,
                "198.51.100.66:443",
                seed_tunnel,
                ReconnectParams::default(),
                Arc::new(tokio::sync::Notify::new()),
            );
            let rt_for_check = Arc::clone(&rt_tunnel);
            let runtime = ActiveRuntime {
                tunnel: rt_tunnel,
                pool: pool_c,
                pref: TransportPref::Auto,
                prepared_net_seq: None,
            };
            runner_c
                .start_prepared_with_runtime(
                    move |_| async move {
                        pe.notify_one();
                        rp.notified().await;
                        Ok(((), Some(runtime)))
                    },
                    move |(), cancel, ready_tx| async move {
                        let mut info = ready_info();
                        info.server_ip = seed_addr.ip();
                        let _ = ready_tx.send(info);
                        cancel.notified().await;
                        Ok(())
                    },
                )
                .await
                .unwrap();
            rt_for_check
        });

        tokio::time::timeout(Duration::from_secs(2), prepare_entered.notified())
            .await
            .expect("prepare must start");
        // Fire a SAME-FINGERPRINT flap mid-prepare!
        runner.notify_network_change(net_a.clone()).await.unwrap();
        assert!(
            runner.profile_cache.network_epoch() > epoch_before_prepare,
            "same-fingerprint notify_network_change during prepare must bump cache network_epoch"
        );
        release_prepare.notify_one();

        let installed_tunnel = tokio::time::timeout(Duration::from_secs(2), start_handle)
            .await
            .expect("start_prepared_with_runtime must complete")
            .unwrap();
        assert!(
            installed_tunnel.network_epoch() >= 1,
            "mid-prepare network flap must be forwarded immediately upon installing ActiveRuntime"
        );
        runner.stop().await;
    }

    #[test]
    fn r3_m10_backup_state_reflects_verification_retraction_and_ttl_expiry() {
        use leshiy_client::ladder::PassiveGoodputTracker;

        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.67:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x88u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.67:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed = RealityUri::parse(&aegis_uri).unwrap();
        let cache = Arc::new(NetworkProfileCache::new());
        let rk = cache.scoped_route_key_for_uri(&parsed).as_key();
        let gen_id = cache.next_connection_generation();
        let tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L2Reality, gen_id);
        let stream_id = tracker.next_stream_obs_id();

        // Dial success alone keeps backup_state == "configured".
        cache.record_transport_connect(
            &rk,
            AegisTier::L2Reality,
            true,
            Some(Duration::from_millis(20)),
        );
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&rk),
            ),
            "configured"
        );

        // Peer-confirmed response promotes backup_state to "verified".
        assert!(tracker.record_verified_stream_for_id(stream_id, Instant::now()));
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&rk),
            ),
            "verified"
        );

        // Late reset retraction reverts backup_state cleanly back to "configured"!
        tracker.discard_stream_sample(stream_id);
        assert_eq!(
            compute_backup_state(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&rk),
            ),
            "configured"
        );
    }

    #[test]
    fn r4_n6_helper_backup_state_stays_configured_after_large_ul_only_and_expires_after_ttl() {
        use leshiy_client::ladder::{
            PassiveGoodputTracker, TRANSPORT_HISTORY_TTL, TransferDirection,
        };

        let qep = leshiy_reality::config::QuicEndpoint {
            addr: "198.51.100.68:8443".into(),
            sni: "quic.example.com".into(),
            cert_sha256: Some([0x99u8; 32]),
        };
        let aegis_uri = leshiy_reality::config::format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.68:443",
            "a.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &leshiy_reality::config::AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        let parsed = RealityUri::parse(&aegis_uri).unwrap();
        let cache = Arc::new(NetworkProfileCache::new());
        let rk = cache.scoped_route_key_for_uri(&parsed).as_key();
        let gen_id = cache.next_connection_generation();
        let tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L2Reality, gen_id);
        let t0 = Instant::now();

        // Large UL (>= 256 KiB) finalized with ZERO inbound peer reply MUST NOT verify backup_state!
        let sid_ul = tracker.next_stream_obs_id();
        assert!(tracker.finalize_stream_sample(
            TransferDirection::Upload,
            sid_ul,
            Some((512 * 1024, Duration::from_millis(200))),
            t0,
        ));
        let sum = cache
            .transport_history_summary_at(&rk, AegisTier::L2Reality, t0)
            .expect("UL speed must still be tracked");
        assert_eq!(sum.upload_goodput_sample_count, 1);
        assert!(sum.median_upload_goodput_mbps.is_some());
        assert_eq!(
            compute_backup_state_at(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&rk),
                t0,
            ),
            "configured",
            "UL-only completion without peer confirmation MUST keep helper backup_state='configured' (N6)"
        );

        // Genuine peer confirmation at t_confirm promotes backup_state to "verified".
        let t_confirm = t0 + Duration::from_secs(5);
        let sid_peer = tracker.next_stream_obs_id();
        assert!(tracker.record_verified_stream_for_id(sid_peer, t_confirm));
        assert_eq!(
            compute_backup_state_at(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&rk),
                t_confirm,
            ),
            "verified"
        );

        // Fresh UL-only near TTL boundary MUST NOT extend backup_state past peer-confirm TTL!
        let t_late_ul = t_confirm + TRANSPORT_HISTORY_TTL - Duration::from_secs(10);
        let sid_ul2 = tracker.next_stream_obs_id();
        assert!(tracker.finalize_stream_sample(
            TransferDirection::Upload,
            sid_ul2,
            Some((512 * 1024, Duration::from_millis(200))),
            t_late_ul,
        ));
        let t_expired = t_confirm + TRANSPORT_HISTORY_TTL + Duration::from_secs(1);
        assert_eq!(
            compute_backup_state_at(
                TransportPref::Auto,
                Some(&aegis_uri),
                Some(AegisTier::L1QuicV2),
                Some(TransportKind::Udp),
                None,
                &cache,
                Some(&rk),
                t_expired,
            ),
            "configured",
            "expired peer confirmation must revert helper backup_state to 'configured' despite fresh UL-only traffic"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_m4_initial_dial_concurrent_network_change_discards_stale_health_and_retries_on_new_network()
     {
        use leshiy_client::health::InterfaceType;

        let runner = Arc::new(EngineRunner::new());
        let net_a =
            NetworkFingerprint::from_typed(InterfaceType::Wifi, "wifi-init-a", IpFamily::Ipv4);
        let net_b =
            NetworkFingerprint::from_typed(InterfaceType::Cellular, "lte-init-b", IpFamily::Ipv4);
        runner.notify_network_change(net_a.clone()).await.unwrap();

        let mut p = params();
        p.uri = test_reality_uri(0x11, "198.51.100.71:443", "a.example", 0x01, Some("Tokyo"));
        p.transport = TransportPref::Auto;
        let pool =
            build_failover_pool(&p, Arc::clone(&runner.profile_cache), Some(&net_a), None).unwrap();

        let net_guard = NetworkEpochGuard {
            network_sync: Arc::clone(&runner.network_sync),
            network_change_seq: Arc::clone(&runner.network_change_seq),
            current_network: Arc::clone(&runner.current_network),
        };
        let updater = runner.telemetry_updater();

        let dial1_paused = Arc::new(tokio::sync::Notify::new());
        let release_dial1 = Arc::new(tokio::sync::Notify::new());
        let dial_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stale_addr: std::net::SocketAddr = "198.51.100.71:443".parse().unwrap();
        let fresh_addr: std::net::SocketAddr = "198.51.100.72:443".parse().unwrap();

        struct BarrierInitialTransport {
            calls: Arc<std::sync::atomic::AtomicUsize>,
            dial1_paused: Arc<tokio::sync::Notify>,
            release_dial1: Arc<tokio::sync::Notify>,
            stale_addr: std::net::SocketAddr,
            fresh_addr: std::net::SocketAddr,
        }

        #[async_trait::async_trait]
        impl Transport for BarrierInitialTransport {
            async fn dial(
                &self,
                _uri: &str,
                _pref: TransportPref,
            ) -> leshiy_client::error::Result<Box<dyn Tunnel>> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    self.dial1_paused.notify_one();
                    self.release_dial1.notified().await;
                    // Return a slow RTT (888ms) on Network A that MUST be discarded after switch to B!
                    return Ok(Box::new(MockTelemetryTunnel {
                        rtt_us: Arc::new(AtomicU64::new(888_000)),
                        remote: self.stale_addr,
                        kind: TransportKind::Tcp,
                        drop_signal: Arc::new(tokio::sync::Notify::new()),
                    }));
                }
                // Fresh dial on Network B succeeds with 21ms RTT!
                Ok(Box::new(MockTelemetryTunnel {
                    rtt_us: Arc::new(AtomicU64::new(21_000)),
                    remote: self.fresh_addr,
                    kind: TransportKind::Udp,
                    drop_signal: Arc::new(tokio::sync::Notify::new()),
                }))
            }
        }

        let transport = BarrierInitialTransport {
            calls: Arc::clone(&dial_calls),
            dial1_paused: Arc::clone(&dial1_paused),
            release_dial1: Arc::clone(&release_dial1),
            stale_addr,
            fresh_addr,
        };

        let pool_c = Arc::clone(&pool);
        let ng_c = net_guard.clone();
        let dial_task = tokio::spawn(async move {
            dial_initial_candidate_guarded(
                &transport,
                &pool_c,
                TransportPref::Auto,
                Duration::from_secs(3),
                &updater,
                &ng_c,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(2), dial1_paused.notified())
            .await
            .expect("first initial dial must reach barrier");

        // Trigger concurrent OS network change A -> B mid-initial-dial!
        runner.notify_network_change(net_b.clone()).await.unwrap();
        release_dial1.notify_one();

        let outcome = tokio::time::timeout(Duration::from_secs(2), dial_task)
            .await
            .expect("initial dial must retry cleanly on Network B")
            .unwrap()
            .expect("initial dial on Network B must succeed");

        assert_eq!(dial_calls.load(Ordering::SeqCst), 2);
        assert_eq!(outcome.tunnel.remote_addr(), Some(fresh_addr));
        assert_eq!(outcome.kind, TransportKind::Udp);
        assert_eq!(outcome.rtt_ms, 21);

        // Verify EndpointSelector synced to Network B, NEVER received stale 888ms Network A health,
        // and recorded ONLY Network B's 21ms UDP success!
        let selector = pool.selector();
        let sel = selector.lock().unwrap();
        assert_eq!(sel.network(), &net_b);
        assert!(
            sel.history().get(&net_a, "198.51.100.71:443").is_none(),
            "stale Network A dial result must NOT be written into EndpointSelector after switch to B"
        );
        let b_metrics = sel
            .history()
            .get(&net_b, "198.51.100.71:443")
            .expect("fresh Network B UDP dial must record health");
        assert_eq!(
            b_metrics.transport_stats(TransportKind::Tcp).success_count,
            0,
            "stale Network A TCP dial must NOT leak into Network B selector history"
        );
        assert!(
            b_metrics.transport_stats(TransportKind::Udp).success_count >= 1,
            "fresh Network B UDP dial must record UDP success"
        );
        assert!(
            b_metrics
                .transport_stats(TransportKind::Udp)
                .rtt_ms
                .is_some_and(|ms| ms < 50.0),
            "Network B RTT must reflect 21ms fresh dial, not 888ms stale dial: {:?}",
            b_metrics.transport_stats(TransportKind::Udp).rtt_ms
        );
    }

    #[tokio::test]
    async fn r5_r406_stop_invalidates_active_generation_blocking_late_16kb_freeze_poisoning() {
        use leshiy_client::adapter::FreezeDetectingTunnel;
        use leshiy_client::ladder::{
            ActiveDialInfo, AegisTier, DEFAULT_FREEZE_MAX_BYTES, DEFAULT_FREEZE_MIN_BYTES,
        };
        use leshiy_client::stream::Bytes;
        use leshiy_client::{ProxyStream, Tunnel};

        struct StallingHelperStream;
        #[async_trait::async_trait]
        impl ProxyStream for StallingHelperStream {
            async fn send(&self, _data: Bytes) -> leshiy_client::error::Result<()> {
                Ok(())
            }
            async fn recv(&self) -> leshiy_client::error::Result<Bytes> {
                std::future::pending().await
            }
            async fn close(&self) -> leshiy_client::error::Result<()> {
                Ok(())
            }
        }

        struct StallingHelperTunnel;
        #[async_trait::async_trait]
        impl Tunnel for StallingHelperTunnel {
            async fn open(
                &self,
                _target: &str,
            ) -> leshiy_client::error::Result<Box<dyn ProxyStream>> {
                Ok(Box::new(StallingHelperStream))
            }
            async fn closed(&self) {
                std::future::pending().await
            }
        }

        let runner = EngineRunner::new();
        let cache = Arc::clone(&runner.profile_cache);
        let rk = cache.scoped_route_key("198.51.100.245:443");
        let epoch = cache.network_epoch();

        let tun = FreezeDetectingTunnel::with_thresholds_for_epoch(
            Box::new(StallingHelperTunnel),
            Arc::clone(&cache),
            &rk,
            epoch,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            Duration::from_millis(60),
        );
        let gen_id = tun.connection_generation();
        cache.set_active_dial(ActiveDialInfo {
            dial_generation: gen_id,
            tier: AegisTier::L2Reality,
            transport_kind: TransportKind::Tcp,
            route_key: rk.clone(),
            server_addr: "198.51.100.245:443".into(),
            network_scope: cache.current_network(),
            decision_reason: Some("helper-l2".into()),
            established_at: Instant::now(),
        });
        assert_eq!(cache.active_connection_generation(&rk), Some(gen_id));

        let stream = tun.open("stopped-session.example:443").await.unwrap();
        stream
            .send(Bytes::from(vec![0x55; 16 * 1024]))
            .await
            .unwrap();

        // Stopping the helper session must immediately invalidate the active generation even if
        // an old stream/tunnel handle lingers!
        runner.stop().await;
        assert_eq!(cache.active_connection_generation(&rk), None);

        let err = tokio::time::timeout(Duration::from_secs(2), stream.recv())
            .await
            .expect("lingering stream must abort on freeze timeout")
            .expect_err("stalled stream must return TimedOut");
        assert!(
            matches!(err, leshiy_client::ClientError::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut)
        );
        assert!(
            !cache.is_16kb_cut(&rk),
            "lingering stream after EngineRunner::stop() MUST NOT mark cut_16kb"
        );
        assert!(
            cache
                .transport_history_summary(&rk, AegisTier::L2Reality)
                .is_none(),
            "lingering stream after EngineRunner::stop() MUST NOT record stall"
        );
    }
}
