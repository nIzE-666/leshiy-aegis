//! UniFFI-exposed control object: `start(fd, uri, listener)` / `stop()`, plus multi-server
//! failover URI configuration, anonymized network-change notifications, and decision telemetry.
use crate::error::BridgeError;
use crate::status::{ConnState, Status};
use leshiy_client::{
    ByteCounters, DecisionLog, FailoverPool, HandshakePacer, NetworkFingerprint,
    NetworkProfileCache, ReconnectingTunnel, Tunnel,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::runtime::Runtime;
use tokio::sync::Notify;

/// Callback the host (Kotlin/Swift) implements to receive ~1 Hz status pushes.
#[uniffi::export(callback_interface)]
pub trait StatusListener: Send + Sync {
    fn on_status(&self, status: Status);
}

/// How long [`LeshiyBridge::stop`] waits for the runtime's work to wind down. Async tasks are
/// dropped at their next yield almost immediately; this only bounds the wait on blocking-pool
/// work, which a plain runtime drop would wait on forever.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Maximum number of recent decisions returned by [`LeshiyBridge::recent_decisions`].
const MAX_RECENT_DECISIONS: usize = 100;

struct Running {
    cancel: Arc<Notify>,
    /// Signalled by [`LeshiyBridge::reattach_tun`] when the host establishes a new TUN to change
    /// routes; the engine picks the injected fd up without re-dialing.
    reattach: Arc<Notify>,
    /// Signalled by [`LeshiyBridge::notify_network_change`]; forces reconnect on the new network.
    kick: Arc<Notify>,
    // Keeping the runtime alive keeps the engine + poller tasks running; [`LeshiyBridge::stop`]
    // shuts it down.
    rt: Runtime,
    // Held so the state channel outlives the session (the poller clones its own receiver).
    _state_rx: tokio::sync::watch::Receiver<ConnState>,
    /// The engine's tunnel once dialed, for [`LeshiyBridge::resolve_via_tunnel`]. Weak, so it
    /// never keeps a reconnect supervisor alive past the engine that owns it.
    tunnel: TunnelSlot,
    /// Weak handle to the active [`ReconnectingTunnel`] once spawned, so network switches update
    /// both `FailoverPool` and `ReconnectingTunnel` atomically before kicking.
    reconnecting: ReconnectingSlot,
    /// Active session's multi-server failover pool (shared with the engine and initial dialer).
    failover_pool: Arc<FailoverPool>,
}

pub(crate) type TunnelSlot = Arc<Mutex<Option<Weak<dyn Tunnel>>>>;
pub(crate) type ReconnectingSlot = Arc<Mutex<Option<Weak<ReconnectingTunnel>>>>;

/// Control handle for a single VPN session (one per process).
#[derive(uniffi::Object)]
pub struct LeshiyBridge {
    inner: Mutex<Option<Running>>,
    /// Configured TUN MTU (always clamped to `[MIN_TUN_MTU..=MAX_TUN_MTU]`, default `AEGIS_SAFE_MTU` = 1340).
    tun_mtu: AtomicU16,
    /// Additional validated failover URIs seeded into [`FailoverPool`] on [`start`](Self::start).
    failover_uris: Mutex<Vec<String>>,
    /// Shared per-network isolated AEGIS route health cache across dials and sessions.
    cache: Arc<NetworkProfileCache>,
    /// Shared anti-burst ClientHello handshake pacer for [`leshiy_client::RealTransport`].
    pacer: Arc<HandshakePacer>,
    /// Shared human-readable automatic routing/failover decision ring buffer.
    decision_log: Arc<Mutex<DecisionLog>>,
    /// Latest anonymized [`NetworkFingerprint`] reported by the host OS.
    current_network: Mutex<NetworkFingerprint>,
}

#[uniffi::export]
impl LeshiyBridge {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        let initial_fp = NetworkFingerprint::unknown();
        let cache = Arc::new(NetworkProfileCache::new());
        cache.set_network_fingerprint(&initial_fp);
        Arc::new(Self {
            inner: Mutex::new(None),
            tun_mtu: AtomicU16::new(leshiy_tun::AEGIS_SAFE_MTU),
            failover_uris: Mutex::new(Vec::new()),
            cache,
            pacer: Arc::new(HandshakePacer::new()),
            decision_log: Arc::new(Mutex::new(DecisionLog::new())),
            current_network: Mutex::new(initial_fp),
        })
    }

    /// Configure the TUN MTU used by the Rust netstack, clamped to
    /// `[leshiy_tun::MIN_TUN_MTU..=leshiy_tun::MAX_TUN_MTU]` (`1280..=1420`).
    /// Defaults to [`leshiy_tun::AEGIS_SAFE_MTU`] (`1340`). Call before [`start`](Self::start)
    /// so the engine MTU matches Android's `VpnService.Builder.setMtu(...)`.
    pub fn set_tun_mtu(&self, mtu: u16) -> u16 {
        let clamped = leshiy_tun::clamp_tun_mtu(mtu);
        self.tun_mtu.store(clamped, Ordering::Relaxed);
        clamped
    }

    /// Return the currently configured (clamped) TUN MTU.
    pub fn tun_mtu(&self) -> u16 {
        self.tun_mtu.load(Ordering::Relaxed)
    }

    /// Configure additional backup server URIs to seed into [`FailoverPool`] alongside the
    /// primary URI passed to [`start`](Self::start). Invalid or duplicate entries are ignored.
    pub fn set_failover_uris(&self, uris: Vec<String>) {
        let mut seen = HashSet::new();
        let mut valid = Vec::with_capacity(uris.len());
        for raw in uris {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
                continue;
            }
            if crate::runtime::validate_uri(trimmed).is_ok() {
                valid.push(trimmed.to_string());
            }
        }
        *self.failover_uris.lock().unwrap_or_else(|e| e.into_inner()) = valid;
    }

    /// Return human-readable recent automatic routing, transport-race, network-isolation, and
    /// server-failover decisions (newest first) for Android UI/diagnostics.
    pub fn recent_decisions(&self) -> Vec<String> {
        self.decision_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent(MAX_RECENT_DECISIONS)
            .into_iter()
            .map(|ev| format!("[{}] {}", ev.reason_code, ev.summary))
            .collect()
    }

    /// Start the tunnel over `tun_fd` (from `VpnService.establish().detachFd()`), dialing `uri`
    /// through `RealTransport` (`ConnectionManager::race_transports`) + `FailoverPool` (seeded
    /// from `uri` plus any backup URIs passed via [`set_failover_uris`](Self::set_failover_uris)).
    /// Pushes `Status` to `listener` ~once per second until [`stop`](Self::stop).
    /// On Android, takes ownership of `tun_fd` even on error; the caller must not close it again.
    pub fn start(
        &self,
        tun_fd: i32,
        uri: String,
        listener: Box<dyn StatusListener>,
    ) -> Result<(), BridgeError> {
        #[cfg(target_os = "android")]
        let pending_fd = leshiy_tun::sys::PendingTunFd::new(tun_fd);
        let mut guard = self.inner.lock().unwrap();
        if guard.is_some() {
            return Err(BridgeError::AlreadyRunning);
        }
        // Reject a bad URI up front (no runtime/fd churn on failure).
        crate::runtime::validate_uri(&uri)?;

        let extra_uris = self
            .failover_uris
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let initial_fp = self
            .current_network
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let failover_pool = crate::runtime::build_failover_pool(
            &uri,
            &extra_uris,
            &initial_fp,
            Arc::clone(&self.cache),
            Arc::clone(&self.decision_log),
        )?;

        #[cfg(not(target_os = "android"))]
        let _ = tun_fd; // fd injection is android-only; host builds validate the plumbing.

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| BridgeError::BadUri {
                reason: format!("runtime: {e}"),
            })?;
        #[cfg(target_os = "android")]
        leshiy_tun::sys::set_tun_fd(pending_fd.into_raw());
        let counters = Arc::new(ByteCounters::new());
        let cancel = Arc::new(Notify::new());
        let reattach = Arc::new(Notify::new());
        let kick = Arc::new(Notify::new());
        // Shared cell holding the latest keepalive RTT (ms); the engine updates it, poller reads it.
        let rtt_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (state_tx, state_rx) = tokio::sync::watch::channel(ConnState::Disconnected);
        let tunnel: TunnelSlot = Arc::new(Mutex::new(None));
        let reconnecting: ReconnectingSlot = Arc::new(Mutex::new(None));

        // Engine driver task.
        let engine_ctx = crate::runtime::EngineContext {
            uri: uri.clone(),
            mtu: leshiy_tun::clamp_tun_mtu(self.tun_mtu.load(Ordering::Relaxed)),
            counters: counters.clone(),
            cancel: cancel.clone(),
            reattach: reattach.clone(),
            kick: kick.clone(),
            state_tx,
            rtt_ms: rtt_ms.clone(),
            tunnel_slot: tunnel.clone(),
            reconnecting_slot: reconnecting.clone(),
            pool: Arc::clone(&failover_pool),
            cache: Arc::clone(&self.cache),
            pacer: Arc::clone(&self.pacer),
            decision_log: Arc::clone(&self.decision_log),
        };
        rt.spawn(async move {
            if let Err(e) = crate::runtime::run_engine(engine_ctx).await {
                tracing::warn!("engine stopped: {e}");
            }
        });

        // Status poller (~1 Hz): read live state + counters and notify the host.
        let poll_counters = counters.clone();
        let poll_cancel = cancel.clone();
        let poll_state_rx = state_rx.clone();
        let poll_rtt = rtt_ms.clone();
        rt.spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = poll_cancel.notified() => break,
                    _ = tick.tick() => {
                        let (up, down) = poll_counters.totals();
                        listener.on_status(Status {
                            state: *poll_state_rx.borrow(),
                            up_bytes: up,
                            down_bytes: down,
                            rtt_ms: poll_rtt.load(std::sync::atomic::Ordering::Relaxed) as u32,
                        });
                    }
                }
            }
        });

        *guard = Some(Running {
            cancel,
            reattach,
            kick,
            rt,
            _state_rx: state_rx,
            tunnel,
            reconnecting,
            failover_pool,
        });
        Ok(())
    }

    /// Resolve `hosts` (A + AAAA, at most `max_per_host` addresses each) **through the tunnel**,
    /// returning IP literals. The host app is excluded from its own VPN, so resolving split-tunnel
    /// domain rules with the system resolver would leak the rule list to the censor in plaintext
    /// and accept its poisoned answers. Blocking, bounded to a few tens of seconds — call off the
    /// UI thread. Empty when the tunnel is not up yet or nothing resolved.
    pub fn resolve_via_tunnel(&self, hosts: Vec<String>, max_per_host: u32) -> Vec<String> {
        let (handle, tunnel) = {
            let guard = self.inner.lock().unwrap();
            let Some(running) = guard.as_ref() else {
                return Vec::new();
            };
            let tunnel = running
                .tunnel
                .lock()
                .unwrap()
                .as_ref()
                .and_then(Weak::upgrade);
            (running.rt.handle().clone(), tunnel)
        };
        let Some(tunnel) = tunnel else {
            return Vec::new();
        };
        // Spawned rather than `block_on`: if `stop()` shuts the runtime down mid-resolve, the task
        // is dropped, the sender with it, and this returns instead of touching a dead driver.
        let (tx, rx) = std::sync::mpsc::channel();
        handle.spawn(async move {
            let addrs = crate::dns::resolve_all(tunnel, hosts, max_per_host as usize).await;
            let _ = tx.send(addrs);
        });
        rx.recv_timeout(crate::dns::OVERALL_TIMEOUT + std::time::Duration::from_secs(1))
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Notify the bridge of an OS network change using ONLY anonymized network characteristics:
    /// coarse `interface_type` (`"wifi"`, `"cellular"`, `"ethernet"`, `"other"`), locally-hashed
    /// `gateway_hash` (NEVER raw Wi-Fi SSID), and `has_v4` / `has_v6` flags.
    ///
    /// Computes an anonymized SHA-256 [`NetworkFingerprint`], updates the shared
    /// [`NetworkProfileCache`] and active [`FailoverPool`] / [`ReconnectingTunnel`] **before**
    /// notifying `kick` so the reconnect immediately dials under the new network's isolated cache
    /// and `EndpointSelector` profile.
    pub fn notify_network_change(
        &self,
        interface_type: String,
        gateway_hash: String,
        has_v4: bool,
        has_v6: bool,
    ) {
        let fp = crate::runtime::compute_network_fingerprint(
            &interface_type,
            &gateway_hash,
            has_v4,
            has_v6,
        );
        {
            let mut cur = self
                .current_network
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cur = fp.clone();
        }

        let active = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(|running| {
                let reconnecting = running
                    .reconnecting
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .and_then(Weak::upgrade);
                (
                    reconnecting,
                    Arc::clone(&running.failover_pool),
                    Arc::clone(&running.kick),
                )
            })
        };

        if let Some((reconnecting, pool, kick)) = active {
            if let Some(tunnel) = reconnecting {
                // `ReconnectingTunnel::notify_network_change` updates `pool.on_network_changed(fp)`
                // (isolating both `NetworkProfileCache` and `EndpointSelector`) BEFORE calling
                // `kick.notify_one()`.
                tunnel.notify_network_change(fp);
            } else {
                // Still inside initial dial before `ReconnectingTunnel` was spawned: update pool
                // & cache first, then kick the initial retry loop.
                pool.on_network_changed(fp);
                kick.notify_one();
            }
        } else {
            let short_id = fp.short_id().to_string();
            self.cache.set_network_fingerprint(&fp);
            self.decision_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record(
                    "network_changed",
                    format!("Сеть изменилась (контекст {short_id}); кэш маршрутов изолирован"),
                    None,
                    None,
                );
        }
    }

    /// Legacy zero-arg alias forwarding to [`Self::notify_network_change`] with safe defaults.
    pub fn on_network_change(&self) {
        self.notify_network_change("other".into(), String::new(), false, false);
    }

    /// Legacy backward-compatible network-change trigger. Returns `NotRunning` when stopped,
    /// otherwise forwards to [`Self::notify_network_change`] with safe anonymized defaults.
    pub fn network_changed(&self) -> Result<(), BridgeError> {
        {
            let guard = self.inner.lock().unwrap();
            if guard.is_none() {
                return Err(BridgeError::NotRunning);
            }
        }
        self.notify_network_change("other".into(), String::new(), false, false);
        Ok(())
    }

    /// Hand the engine a TUN fd from a fresh `VpnService.Builder.establish()`, so a route change
    /// takes effect **without re-dialing the tunnel**.
    ///
    /// Android's VPN routes are immutable once established, so changing them means establishing a
    /// new interface; the platform keeps the old fd valid until it is dropped and routes outgoing
    /// packets to the new one. Re-dialing instead would burn a REALITY handshake on every route
    /// change — the last thing worth repeating on a censored path.
    ///
    /// The netstack's per-flow state does not survive, so in-flight connections break: call this
    /// only when the route set actually changed, never on an unchanged refresh.
    /// On Android, takes ownership of `tun_fd` even on error; the caller must not close it again.
    pub fn reattach_tun(&self, tun_fd: i32) -> Result<(), BridgeError> {
        #[cfg(target_os = "android")]
        let pending_fd = leshiy_tun::sys::PendingTunFd::new(tun_fd);
        let guard = self.inner.lock().unwrap();
        let running = guard.as_ref().ok_or(BridgeError::NotRunning)?;

        #[cfg(target_os = "android")]
        leshiy_tun::sys::set_tun_fd(pending_fd.into_raw());
        #[cfg(not(target_os = "android"))]
        let _ = tun_fd; // fd injection is android-only; host builds validate the plumbing.

        // `notify_one` latches a permit, so this is not lost if the engine happens to be between
        // `select!`s — which would otherwise strand the new fd and leave the old routes live.
        running.reattach.notify_one();
        Ok(())
    }

    /// Stop the tunnel and tear down the engine + poller. Idempotent. Returns within
    /// [`STOP_GRACE`] even if blocking work (a re-dial's `getaddrinfo`) is still in flight — that
    /// work is left to finish on its own thread rather than holding the caller hostage.
    pub fn stop(&self) {
        // Serialize shutdown with start/reattach so clearing the pending fd cannot close
        // a newer session's interface.
        let mut guard = self.inner.lock().unwrap();
        if let Some(running) = guard.take() {
            running.cancel.notify_waiters();
            running.rt.shutdown_timeout(STOP_GRACE);
        }
        #[cfg(target_os = "android")]
        leshiy_tun::sys::clear_tun_fd();
    }
}

#[cfg(test)]
mod tests {
    use super::{LeshiyBridge, Running};
    use crate::error::BridgeError;
    use leshiy_client::{
        DecisionLog, FailoverPool, HandshakePacer, NetworkFingerprint, NetworkProfileCache,
    };
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::sync::Notify;

    #[test]
    fn bad_uri_is_rejected() {
        // `RealityUri` is not `Debug`, so match instead of `unwrap_err()`.
        assert!(matches!(
            crate::runtime::validate_uri("not-a-leshiy-uri"),
            Err(BridgeError::BadUri { .. })
        ));
    }

    #[test]
    fn good_uri_parses() {
        let uri = crate::runtime::sample_uri_for_test();
        assert!(crate::runtime::validate_uri(&uri).is_ok());
    }

    /// `stop()` must not wait on in-flight blocking work. A re-dial's `getaddrinfo` runs on the
    /// blocking pool and can take the whole DNS timeout; a plain runtime drop waits for it forever,
    /// which froze the app when the host called `stop()` from its UI thread.
    #[test]
    fn stop_does_not_wait_for_blocking_work() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        rt.spawn_blocking(move || {
            started_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(10)); // a stalled getaddrinfo
        });
        started_rx.recv().unwrap();
        let (_state_tx, state_rx) =
            tokio::sync::watch::channel(crate::status::ConnState::Connected);
        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let fp = NetworkFingerprint::unknown();
        let pool = crate::runtime::build_failover_pool(
            &crate::runtime::sample_uri_for_test(),
            &[],
            &fp,
            Arc::clone(&cache),
            Arc::clone(&log),
        )
        .unwrap();
        let bridge = LeshiyBridge {
            inner: Mutex::new(Some(Running {
                cancel: Arc::new(Notify::new()),
                reattach: Arc::new(Notify::new()),
                kick: Arc::new(Notify::new()),
                rt,
                _state_rx: state_rx,
                tunnel: Arc::new(Mutex::new(None)),
                reconnecting: Arc::new(Mutex::new(None)),
                failover_pool: pool,
            })),
            tun_mtu: super::AtomicU16::new(leshiy_tun::AEGIS_SAFE_MTU),
            failover_uris: Mutex::new(Vec::new()),
            cache,
            pacer: Arc::new(HandshakePacer::new()),
            decision_log: log,
            current_network: Mutex::new(fp),
        };

        let started = Instant::now();
        bridge.stop();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "stop() blocked for {:?}",
            started.elapsed()
        );
        assert!(bridge.inner.lock().unwrap().is_none());
    }

    #[test]
    fn tun_mtu_defaults_to_aegis_safe_mtu_and_clamps_bounds() {
        let bridge = LeshiyBridge::new();
        assert_eq!(bridge.tun_mtu(), leshiy_tun::AEGIS_SAFE_MTU);
        assert_eq!(bridge.tun_mtu(), 1340);

        assert_eq!(bridge.set_tun_mtu(0), leshiy_tun::MIN_TUN_MTU);
        assert_eq!(bridge.tun_mtu(), leshiy_tun::MIN_TUN_MTU);

        assert_eq!(bridge.set_tun_mtu(1279), leshiy_tun::MIN_TUN_MTU);
        assert_eq!(bridge.set_tun_mtu(1280), 1280);
        assert_eq!(bridge.set_tun_mtu(1340), 1340);
        assert_eq!(bridge.set_tun_mtu(1380), 1380);
        assert_eq!(bridge.tun_mtu(), 1380);

        assert_eq!(bridge.set_tun_mtu(1420), 1420);
        assert_eq!(bridge.set_tun_mtu(1500), leshiy_tun::MAX_TUN_MTU);
        assert_eq!(bridge.set_tun_mtu(9000), leshiy_tun::MAX_TUN_MTU);
        assert_eq!(bridge.tun_mtu(), leshiy_tun::MAX_TUN_MTU);
    }

    #[test]
    fn notify_network_change_updates_fingerprint_isolates_cache_and_logs_decision() {
        let bridge = LeshiyBridge::new();
        let initial_net = bridge.cache.current_network();

        bridge.notify_network_change("wifi".into(), "sha256-home-gw".into(), true, false);
        let wifi_fp = bridge.current_network.lock().unwrap().clone();
        assert_ne!(wifi_fp.as_str(), initial_net);
        assert_eq!(bridge.cache.current_network(), wifi_fp.as_str());
        assert!(!wifi_fp.as_str().contains("sha256-home-gw"));

        // Mark UDP dead on Wi-Fi.
        bridge.cache.mark_udp_dead("198.51.100.10:443");
        assert!(bridge.cache.is_udp_dead("198.51.100.10:443"));

        // Roaming to cellular updates NetworkFingerprint and isolates cache state.
        bridge.notify_network_change("cellular".into(), "sha256-lte-gw".into(), true, true);
        let cell_fp = bridge.current_network.lock().unwrap().clone();
        assert_ne!(cell_fp, wifi_fp);
        assert_eq!(bridge.cache.current_network(), cell_fp.as_str());
        assert!(
            !bridge.cache.is_udp_dead("198.51.100.10:443"),
            "cellular network must not inherit Wi-Fi UDP-dead mark"
        );

        let decisions = bridge.recent_decisions();
        assert!(decisions.len() >= 2);
        assert!(decisions[0].contains("network_changed"));
        assert!(decisions[0].contains(cell_fp.short_id()));
    }

    #[test]
    fn set_failover_uris_validates_deduplicates_and_pool_records_decisions() {
        let bridge = LeshiyBridge::new();
        let primary = crate::runtime::sample_uri_for_test();
        let backup = crate::runtime::sample_backup_uri_for_test();

        bridge.set_failover_uris(vec![
            "garbage-uri".into(),
            backup.clone(),
            backup.clone(),
            "   ".into(),
        ]);
        let stored = bridge.failover_uris.lock().unwrap().clone();
        assert_eq!(stored, vec![backup.clone()]);

        let fp = bridge.current_network.lock().unwrap().clone();
        let pool: Arc<FailoverPool> = crate::runtime::build_failover_pool(
            &primary,
            &stored,
            &fp,
            Arc::clone(&bridge.cache),
            Arc::clone(&bridge.decision_log),
        )
        .unwrap();
        assert_eq!(pool.candidates().len(), 2);

        // Recording a failover dial success into the shared DecisionLog shows up via recent_decisions().
        pool.report_dial_success("srv-1", 31.0, leshiy_client::TransportKind::Udp);
        let decisions = bridge.recent_decisions();
        assert!(!decisions.is_empty());
        assert!(decisions[0].contains("backup.example.com:443"));
    }

    #[test]
    fn notify_network_change_while_running_updates_pool_and_kicks() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        let (_state_tx, state_rx) =
            tokio::sync::watch::channel(crate::status::ConnState::Connecting);
        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let initial_fp = NetworkFingerprint::unknown();
        let pool = crate::runtime::build_failover_pool(
            &crate::runtime::sample_uri_for_test(),
            &[crate::runtime::sample_backup_uri_for_test()],
            &initial_fp,
            Arc::clone(&cache),
            Arc::clone(&log),
        )
        .unwrap();
        let kick = Arc::new(Notify::new());
        let bridge = LeshiyBridge {
            inner: Mutex::new(Some(Running {
                cancel: Arc::new(Notify::new()),
                reattach: Arc::new(Notify::new()),
                kick: Arc::clone(&kick),
                rt,
                _state_rx: state_rx,
                tunnel: Arc::new(Mutex::new(None)),
                reconnecting: Arc::new(Mutex::new(None)),
                failover_pool: Arc::clone(&pool),
            })),
            tun_mtu: super::AtomicU16::new(leshiy_tun::AEGIS_SAFE_MTU),
            failover_uris: Mutex::new(Vec::new()),
            cache: Arc::clone(&cache),
            pacer: Arc::new(HandshakePacer::new()),
            decision_log: Arc::clone(&log),
            current_network: Mutex::new(initial_fp),
        };

        bridge.notify_network_change("wifi".into(), "gw-deadbeef".into(), true, true);
        let updated_fp = bridge.current_network.lock().unwrap().clone();
        assert_eq!(cache.current_network(), updated_fp.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &updated_fp);
        // Kick permit must already be latched immediately after notify_network_change.
        let kicked = handle.block_on(async {
            tokio::time::timeout(Duration::from_millis(50), kick.notified())
                .await
                .is_ok()
        });
        assert!(kicked, "notify_network_change must kick the running bridge");

        // Legacy network_changed() delegates cleanly while running and errs once stopped.
        bridge.network_changed().unwrap();
        bridge.on_network_change();
        bridge.stop();
        assert!(matches!(
            bridge.network_changed(),
            Err(BridgeError::NotRunning)
        ));
    }
}
