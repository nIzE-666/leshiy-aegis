//! Owns the tunnel-engine driver: parse the URI, dial via `RealTransport` (`ConnectionManager::race_transports`)
//! and `FailoverPool`, wrap in `ReconnectingTunnel::spawn_with_failover`, feed live RTT back into
//! `FailoverPool`, and run `TunEngine` over the (android-injected) TUN fd until cancelled.
use crate::error::BridgeError;
use crate::status::{ConnState, next_on_dial_result};
use leshiy_client::{
    ByteCounters, DecisionLog, FailoverCandidate, FailoverPool, HandshakePacer, InterfaceType,
    IpFamily, NetworkFingerprint, NetworkProfileCache, RealTransport, ReconnectParams,
    ReconnectingTunnel, SelectorMode, Transport, TransportKind, TransportPref, Tunnel as _,
    UsageProfile, classify_client_error,
};
use leshiy_reality::config::RealityUri;
use leshiy_tun::{TunConfig, TunEngine};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, watch};

/// Parse + validate a `leshiy://` URI without performing any network I/O.
pub fn validate_uri(uri: &str) -> Result<RealityUri, BridgeError> {
    RealityUri::parse(uri).map_err(|e| BridgeError::BadUri {
        reason: e.to_string(),
    })
}

/// Compute an anonymized SHA-256 [`NetworkFingerprint`] from coarse OS transport classification,
/// a locally-hashed gateway digest, and active IPv4/IPv6 flags.
///
/// Never expects or stores raw Wi-Fi SSIDs, BSSIDs, or gateway IP addresses.
pub(crate) fn compute_network_fingerprint(
    interface_type: &str,
    gateway_hash: &str,
    has_v4: bool,
    has_v6: bool,
) -> NetworkFingerprint {
    let iface = match interface_type.trim().to_ascii_lowercase().as_str() {
        "wifi" | "wi-fi" => InterfaceType::Wifi,
        "cellular" | "mobile" | "lte" | "5g" => InterfaceType::Cellular,
        "ethernet" | "eth" => InterfaceType::Ethernet,
        "vpn" => InterfaceType::Vpn,
        "loopback" => InterfaceType::Loopback,
        _ => InterfaceType::Other,
    };
    let ip_family = match (has_v4, has_v6) {
        (true, true) => IpFamily::DualStack,
        (true, false) => IpFamily::Ipv4,
        (false, true) => IpFamily::Ipv6,
        (false, false) => IpFamily::Unknown,
    };
    NetworkFingerprint::from_hashed_gateway(iface, gateway_hash, ip_family)
}

/// Build an ordered list of validated [`FailoverCandidate`]s seeded with `primary_uri` first,
/// followed by unique, valid additional `failover_uris`. Labels use only `host:port` (never URI
/// secrets).
pub(crate) fn build_failover_candidates(
    primary_uri: &str,
    failover_uris: &[String],
) -> Result<Vec<FailoverCandidate>, BridgeError> {
    let primary_parsed = validate_uri(primary_uri)?;
    let mut seen = HashSet::new();
    seen.insert(primary_uri.to_string());

    let mut candidates = vec![FailoverCandidate::new(
        "srv-0",
        primary_parsed.server_addr,
        primary_uri.to_string(),
    )];

    for extra in failover_uris {
        let trimmed = extra.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
            continue;
        }
        if let Ok(parsed) = RealityUri::parse(trimmed) {
            let id = format!("srv-{}", candidates.len());
            candidates.push(FailoverCandidate::new(
                id,
                parsed.server_addr,
                trimmed.to_string(),
            ));
        }
    }

    Ok(candidates)
}

/// Build a [`FailoverPool`] seeded with `primary_uri` + `failover_uris`, attached to the shared
/// `cache` and `decision_log`, and initialized to `initial_network` without emitting a spurious
/// startup network-change event.
pub(crate) fn build_failover_pool(
    primary_uri: &str,
    failover_uris: &[String],
    initial_network: &NetworkFingerprint,
    cache: Arc<NetworkProfileCache>,
    decision_log: Arc<Mutex<DecisionLog>>,
) -> Result<Arc<FailoverPool>, BridgeError> {
    let candidates = build_failover_candidates(primary_uri, failover_uris)?;
    let primary_id = candidates[0].id.clone();
    cache.set_network_fingerprint(initial_network);
    let pool = FailoverPool::new(candidates, SelectorMode::Auto, UsageProfile::Auto, cache)
        .with_decision_log(decision_log)
        .with_preferred_server(Some(primary_id));
    pool.selector()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_network(initial_network.clone());
    Ok(Arc::new(pool))
}

/// Build the `TunConfig` for a mobile session with MTU clamped to the safe operational range
/// (`[leshiy_tun::MIN_TUN_MTU..=leshiy_tun::MAX_TUN_MTU]`, default [`leshiy_tun::AEGIS_SAFE_MTU`]).
pub(crate) fn build_tun_config(server_ip: IpAddr, mtu: u16) -> TunConfig {
    TunConfig {
        mtu: leshiy_tun::clamp_tun_mtu(mtu),
        server_ip,
        ..TunConfig::default()
    }
}

/// All handles owned by a single running mobile engine session.
pub(crate) struct EngineContext {
    pub uri: String,
    pub mtu: u16,
    pub counters: Arc<ByteCounters>,
    pub cancel: Arc<Notify>,
    pub reattach: Arc<Notify>,
    pub kick: Arc<Notify>,
    pub state_tx: watch::Sender<ConnState>,
    pub rtt_ms: Arc<AtomicU64>,
    pub tunnel_slot: crate::bridge::TunnelSlot,
    pub reconnecting_slot: crate::bridge::ReconnectingSlot,
    pub pool: Arc<FailoverPool>,
    pub cache: Arc<NetworkProfileCache>,
    pub pacer: Arc<HandshakePacer>,
    pub decision_log: Arc<Mutex<DecisionLog>>,
}

/// Sample the tunnel's live keepalive RTT into `rtt_cell` (ms) and feed it back into
/// [`FailoverPool::report_live_rtt`] for the active server.
pub(crate) fn record_live_rtt_sample(
    tunnel: &ReconnectingTunnel,
    pool: &FailoverPool,
    rtt_cell: &AtomicU64,
) {
    if let Some(us) = tunnel.rtt_micros() {
        let ms_u64 = ((us + 500) / 1000).max(1);
        rtt_cell.store(ms_u64, Ordering::Relaxed);
        if let Some(active_id) = tunnel.active_server_id() {
            let kind = tunnel.transport_kind().unwrap_or(TransportKind::Tcp);
            pool.report_live_rtt(&active_id, (us as f64) / 1000.0, kind);
        }
    } else {
        rtt_cell.store(0, Ordering::Relaxed);
    }
}

/// Perform one failover-ordered initial dial pass over `pool` using `transport`.
///
/// Tries every candidate returned by [`FailoverPool::select_ordered_candidates`] in priority
/// order, recording failures/successes into the pool and deriving the connected server IP from
/// `Tunnel::remote_addr()` (with DNS lookup fallback).
async fn dial_initial_from_pool<T: Transport>(
    transport: &T,
    pool: &FailoverPool,
    pref: TransportPref,
) -> Option<(IpAddr, String, Arc<dyn leshiy_client::Tunnel>)> {
    let candidates = pool.select_ordered_candidates();
    for cand in candidates {
        let started = std::time::Instant::now();
        match transport.dial(&cand.uri, pref).await {
            Ok(tunnel) => {
                let tunnel: Arc<dyn leshiy_client::Tunnel> = Arc::from(tunnel);
                let server_ip = match tunnel.remote_addr().map(|addr| addr.ip()) {
                    Some(ip) => ip,
                    None => {
                        let resolved = match RealityUri::parse(&cand.uri) {
                            Ok(parsed) => tokio::net::lookup_host(&parsed.server_addr)
                                .await
                                .ok()
                                .and_then(|mut addrs| addrs.next())
                                .map(|addr| addr.ip()),
                            Err(_) => None,
                        };
                        resolved.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                    }
                };
                let kind = tunnel.transport_kind().unwrap_or(TransportKind::Tcp);
                let rtt_ms = tunnel
                    .rtt_micros()
                    .map(|us| (us as f64) / 1000.0)
                    .unwrap_or_else(|| started.elapsed().as_secs_f64() * 1000.0);
                pool.report_dial_success(&cand.id, rtt_ms, kind);
                return Some((server_ip, cand.id, tunnel));
            }
            Err(err) => {
                let failure = classify_client_error(&err);
                pool.report_dial_failure_all_transports(&cand.id, failure);
            }
        }
    }
    None
}

/// Resolve the server IP, build a failover-enabled reconnecting tunnel, and run the engine until
/// `cancel`.
///
/// The TUN fd must already be injected (android) via `leshiy_tun::sys::android::set_tun_fd`
/// before this is called.
pub(crate) async fn run_engine(ctx: EngineContext) -> std::io::Result<()> {
    let _ = ctx.state_tx.send(ConnState::Connecting);
    validate_uri(&ctx.uri).map_err(|e| {
        let _ = ctx.state_tx.send(ConnState::Failed);
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
    })?;

    let pref = TransportPref::Auto;
    // Leave `network_id` unpinned on `RealTransport` so every dial dynamically reads
    // `cache.current_network()`, which is updated immediately on OS network switches.
    let transport = RealTransport::with_cache(Arc::clone(&ctx.cache), Arc::clone(&ctx.pacer))
        .with_decision_log(Arc::clone(&ctx.decision_log));

    // The host has already routed traffic into the interface, so giving up here would blackhole
    // the device until someone noticed. Keep trying instead — the server may be briefly down, or
    // the phone not yet online (a boot-time connect) — publishing Failed once so the UI can say
    // so, and dialing again at once when the host reports a network change.
    let (server_ip, seed_id, seed) = retry_until(
        || dial_initial_from_pool(&transport, &ctx.pool, pref),
        ReconnectParams::default(),
        &ctx.kick,
        || {
            let _ = ctx.state_tx.send(next_on_dial_result(false));
        },
    )
    .await;
    let _ = ctx.state_tx.send(next_on_dial_result(true));

    // `spawn_with_failover`: drives staggered multi-transport races (`ConnectionManager`) AND
    // multi-server failover (`EndpointSelector` + per-network isolated `NetworkProfileCache`),
    // kicking immediately when Android's `NetworkCallback` reports a network change.
    let tunnel = ReconnectingTunnel::spawn_with_failover(
        transport,
        Arc::clone(&ctx.pool),
        pref,
        seed_id,
        seed,
        ReconnectParams::default(),
        ctx.kick,
    );
    let engine_tunnel: Arc<dyn leshiy_client::Tunnel> = tunnel.clone();
    *ctx.tunnel_slot.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(Arc::downgrade(&engine_tunnel));
    *ctx.reconnecting_slot
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(&tunnel));

    // Sample the tunnel's keepalive RTT (~1 Hz) into the shared cell the status poller reads AND
    // feed live RTT samples into `FailoverPool::report_live_rtt(...)`.
    let status_task = {
        let rtt_tunnel = tunnel.clone();
        let rtt_pool = Arc::clone(&ctx.pool);
        let rtt_cancel = ctx.cancel.clone();
        let rtt_cell = ctx.rtt_ms.clone();
        let live_state_tx = ctx.state_tx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = rtt_cancel.notified() => break,
                    _ = tick.tick() => {
                        record_live_rtt_sample(&rtt_tunnel, &rtt_pool, &rtt_cell);
                        publish_live_state(&live_state_tx, rtt_tunnel.is_reconnecting());
                    }
                }
            }
        })
    };

    // On Android the VpnService owns routing/DNS; `server_ip` is still excepted from the
    // tunnel to avoid a routing loop. `orig_gateway` is unused by the android backend.
    let cfg = build_tun_config(server_ip, ctx.mtu);
    // `run_with_reattach`, not `run`: on Android a split-tunnel route change means the service
    // establishes a fresh interface and hands us its fd, and the engine must pick it up without
    // re-dialing (see `LeshiyBridge::reattach_tun`).
    let result =
        TunEngine::run_with_reattach(engine_tunnel, cfg, ctx.counters, ctx.cancel, ctx.reattach)
            .await;
    status_task.abort();
    // The engine ended (device closed / fatal). A clean stop() teardown is reflected by the
    // Kotlin side; publishing Failed here covers unexpected exits so the UI never sticks on
    // Connected after the tunnel is gone.
    let _ = ctx.state_tx.send(ConnState::Failed);
    result
}

fn publish_live_state(state_tx: &watch::Sender<ConnState>, reconnecting: bool) {
    state_tx.send_if_modified(|state| {
        // Check and update under the same lock so a late tick cannot overwrite a fatal exit.
        if !matches!(*state, ConnState::Connected | ConnState::Reconnecting) {
            return false;
        }
        let next = if reconnecting {
            ConnState::Reconnecting
        } else {
            ConnState::Connected
        };
        if *state == next {
            return false;
        }
        *state = next;
        true
    });
}

/// Run `attempt` until it yields a value, sleeping with capped exponential backoff between
/// failures (`on_fail` runs after each). A `kick` cancels the current dial or backoff. Never gives up:
/// the caller is torn down from outside (runtime shutdown) when the user stops the tunnel.
async fn retry_until<T, F, Fut>(
    mut attempt: F,
    params: ReconnectParams,
    kick: &Notify,
    mut on_fail: impl FnMut(),
) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let mut failures = 0u32;
    loop {
        let result = tokio::select! {
            biased;
            () = kick.notified() => {
                failures = 0;
                continue;
            }
            result = attempt() => result,
        };
        if let Some(value) = result {
            return value;
        }
        on_fail();
        let delay = leshiy_client::backoff_delay(failures, params.base, params.max);
        failures = failures.saturating_add(1);
        tokio::select! {
            biased;
            () = kick.notified() => failures = 0,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

#[cfg(test)]
pub fn sample_uri_for_test() -> String {
    leshiy_reality::config::format_reality_uri(
        &[7u8; 32],
        "vps.example.com:443",
        "www.microsoft.com",
        &[1u8, 2, 3, 4, 0, 0, 0, 0],
    )
}

#[cfg(test)]
pub fn sample_backup_uri_for_test() -> String {
    leshiy_reality::config::format_reality_uri(
        &[9u8; 32],
        "backup.example.com:443",
        "www.example.com",
        &[5u8, 6, 7, 8, 0, 0, 0, 0],
    )
}

#[cfg(test)]
mod tests {
    use super::{
        build_failover_candidates, build_failover_pool, compute_network_fingerprint,
        dial_initial_from_pool, record_live_rtt_sample, retry_until, sample_backup_uri_for_test,
        sample_uri_for_test,
    };
    use async_trait::async_trait;
    use leshiy_client::{
        ClientError, DecisionLog, NetworkFingerprint, NetworkProfileCache, ProxyStream,
        ReconnectParams, ReconnectingTunnel, Transport, TransportKind, TransportPref, Tunnel,
    };
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::time::Instant;

    fn params() -> ReconnectParams {
        ReconnectParams {
            base: Duration::from_millis(500),
            max: Duration::from_secs(30),
            hold: Duration::from_secs(5),
        }
    }

    struct MockTunnel {
        remote: SocketAddr,
        rtt_us: Option<u64>,
        kind: TransportKind,
    }

    #[async_trait]
    impl Tunnel for MockTunnel {
        async fn open(&self, _target: &str) -> leshiy_client::Result<Box<dyn ProxyStream>> {
            Err(ClientError::ConnectFailed)
        }

        async fn closed(&self) {
            std::future::pending::<()>().await;
        }

        fn rtt_micros(&self) -> Option<u64> {
            self.rtt_us
        }

        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.remote)
        }

        fn transport_kind(&self) -> Option<TransportKind> {
            Some(self.kind)
        }
    }

    struct FailPrimaryTransport {
        primary_uri: String,
        backup_addr: SocketAddr,
    }

    #[async_trait]
    impl Transport for FailPrimaryTransport {
        async fn dial(
            &self,
            uri: &str,
            _pref: TransportPref,
        ) -> leshiy_client::Result<Box<dyn Tunnel>> {
            if uri == self.primary_uri {
                return Err(ClientError::ConnectFailed);
            }
            Ok(Box::new(MockTunnel {
                remote: self.backup_addr,
                rtt_us: Some(42_000),
                kind: TransportKind::Udp,
            }))
        }
    }

    /// A failed first dial used to end the engine, leaving the VPN interface up with nothing
    /// reading it: every packet blackholed until the user noticed and disconnected.
    #[tokio::test(start_paused = true)]
    async fn keeps_retrying_with_backoff_until_it_connects() {
        let attempts = Cell::new(0);
        let failures = Cell::new(0);
        let started = Instant::now();
        let got = retry_until(
            || {
                attempts.set(attempts.get() + 1);
                let n = attempts.get();
                async move { (n == 4).then_some(n) }
            },
            params(),
            &Notify::new(),
            || failures.set(failures.get() + 1),
        )
        .await;
        assert_eq!((got, failures.get()), (4, 3));
        // 0.5 + 1 + 2 s of exponential backoff between the four attempts.
        assert_eq!(started.elapsed(), Duration::from_millis(3500));
    }

    #[tokio::test(start_paused = true)]
    async fn network_change_cancels_initial_dial_without_leaving_a_stale_kick() {
        let kick = Notify::new();
        let started = Notify::new();
        let attempts = Cell::new(0);
        let dial = retry_until(
            || {
                attempts.set(attempts.get() + 1);
                let n = attempts.get();
                let started = &started;
                async move {
                    if n == 1 {
                        started.notify_one();
                        return std::future::pending().await;
                    }
                    Some(n)
                }
            },
            params(),
            &kick,
            || panic!("cancelled dial is not a failed dial"),
        );
        let change = async {
            started.notified().await;
            kick.notify_one();
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(dial, change) })
                .await
                .expect("kick must cancel an in-flight initial dial");
        assert_eq!(result, 2);
        assert!(
            tokio::time::timeout(Duration::ZERO, kick.notified())
                .await
                .is_err()
        );
    }

    #[test]
    fn live_status_tracks_reconnect_without_overwriting_terminal_state() {
        use crate::status::ConnState;
        let (tx, rx) = tokio::sync::watch::channel(ConnState::Connected);
        super::publish_live_state(&tx, true);
        assert_eq!(*rx.borrow(), ConnState::Reconnecting);
        super::publish_live_state(&tx, false);
        assert_eq!(*rx.borrow(), ConnState::Connected);
        for terminal in [ConnState::Failed, ConnState::Disconnected] {
            tx.send(terminal).unwrap();
            super::publish_live_state(&tx, true);
            super::publish_live_state(&tx, false);
            assert_eq!(*rx.borrow(), terminal);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_change_retries_at_once() {
        let kick = Notify::new();
        let attempts = Cell::new(0);
        let started = Instant::now();
        retry_until(
            || {
                attempts.set(attempts.get() + 1);
                let n = attempts.get();
                async move { (n == 2).then_some(()) }
            },
            ReconnectParams {
                base: Duration::from_secs(60),
                ..params()
            },
            &kick,
            || kick.notify_one(), // the host reports a network change as backoff starts
        )
        .await;
        assert_eq!(attempts.get(), 2);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[test]
    fn build_tun_config_clamps_mtu_around_aegis_safe_mtu() {
        let ip: std::net::IpAddr = "203.0.113.10".parse().unwrap();

        let default_cfg = super::build_tun_config(ip, leshiy_tun::AEGIS_SAFE_MTU);
        assert_eq!(default_cfg.mtu, 1340);
        assert_eq!(default_cfg.server_ip, ip);

        assert_eq!(
            super::build_tun_config(ip, 576).mtu,
            leshiy_tun::MIN_TUN_MTU
        );
        assert_eq!(super::build_tun_config(ip, 1280).mtu, 1280);
        assert_eq!(super::build_tun_config(ip, 1400).mtu, 1400);
        assert_eq!(
            super::build_tun_config(ip, 1500).mtu,
            leshiy_tun::MAX_TUN_MTU
        );
    }

    #[test]
    fn compute_network_fingerprint_is_anonymized_and_sensitive_to_all_inputs() {
        let wifi_v4 = compute_network_fingerprint("wifi", "gw-hash-a", true, false);
        let wifi_dual = compute_network_fingerprint("WIFI", "gw-hash-a", true, true);
        let cell_v4 = compute_network_fingerprint("cellular", "gw-hash-a", true, false);
        let wifi_other_gw = compute_network_fingerprint("wifi", "gw-hash-b", true, false);

        assert_eq!(wifi_v4.as_str().len(), 64);
        assert!(wifi_v4.as_str().chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!wifi_v4.as_str().contains("gw-hash-a"));
        assert!(!wifi_v4.as_str().contains("wifi"));
        assert_ne!(wifi_v4, wifi_dual);
        assert_ne!(wifi_v4, cell_v4);
        assert_ne!(wifi_v4, wifi_other_gw);
    }

    #[test]
    fn build_failover_candidates_deduplicates_and_skips_invalid_uris() {
        let primary = sample_uri_for_test();
        let backup = sample_backup_uri_for_test();
        let cands = build_failover_candidates(
            &primary,
            &[
                primary.clone(),
                "not-a-valid-uri".into(),
                backup.clone(),
                backup.clone(),
            ],
        )
        .unwrap();
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].id, "srv-0");
        assert_eq!(cands[0].label, "vps.example.com:443");
        assert_eq!(cands[1].id, "srv-1");
        assert_eq!(cands[1].label, "backup.example.com:443");
    }

    #[tokio::test]
    async fn initial_dial_fails_over_to_backup_uses_remote_addr_and_feeds_live_rtt() {
        let primary = sample_uri_for_test();
        let backup = sample_backup_uri_for_test();
        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let fp = compute_network_fingerprint("cellular", "cell-gw-hash", true, true);
        let pool = build_failover_pool(
            &primary,
            std::slice::from_ref(&backup),
            &fp,
            Arc::clone(&cache),
            Arc::clone(&log),
        )
        .unwrap();

        let backup_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 443);
        let transport = FailPrimaryTransport {
            primary_uri: primary,
            backup_addr,
        };

        let (ip, seed_id, seed_tunnel) =
            dial_initial_from_pool(&transport, &pool, TransportPref::Auto)
                .await
                .expect("backup candidate must succeed when primary fails");
        assert_eq!(ip, backup_addr.ip());
        assert_eq!(seed_id, "srv-1");
        assert_eq!(pool.active_candidate().unwrap().id, "srv-1");

        // Wrap in ReconnectingTunnel::spawn_with_failover and verify live RTT sampling feeds pool.
        let kick = Arc::new(Notify::new());
        let rt_tunnel = ReconnectingTunnel::spawn_with_failover(
            transport,
            Arc::clone(&pool),
            TransportPref::Auto,
            seed_id,
            seed_tunnel,
            params(),
            kick,
        );
        let rtt_cell = AtomicU64::new(0);
        record_live_rtt_sample(&rt_tunnel, &pool, &rtt_cell);
        assert_eq!(rtt_cell.load(Ordering::Relaxed), 42);

        let decisions = log.lock().unwrap().recent(10);
        assert!(
            decisions.len() >= 2,
            "decision log must capture primary failure and backup connection"
        );
        assert!(
            decisions
                .iter()
                .any(|d| d.server_id.as_deref() == Some("srv-1"))
        );

        // Switching network updates both cache and selector cleanly.
        let wifi_fp = NetworkFingerprint::from_hashed_gateway(
            leshiy_client::InterfaceType::Wifi,
            "wifi-gw-hash",
            leshiy_client::IpFamily::Ipv4,
        );
        rt_tunnel.notify_network_change(wifi_fp.clone());
        assert_eq!(cache.current_network(), wifi_fp.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &wifi_fp);
    }
}
