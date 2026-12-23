//! The `VpnRunner` seam: "start/stop a VPN + observe state/stats". The control server is
//! generic over it, so unit tests drive a privilege-free fake while production uses
//! `EngineRunner` (builds the tunnel + runs `TunEngine` in a managed task).
use crate::error::HelperError;
use crate::proto::{HelperPhase, StartParams, StatusTelemetry};
use leshiy_client::settings::TransportPref;
use leshiy_client::{
    ByteCounters, Rates, RealTransport, ReconnectParams, ReconnectingTunnel, State, Throughput,
    Transport, Tunnel,
};
use leshiy_reality::config::RealityUri;
use leshiy_tun::{MAX_TUN_MTU, MIN_TUN_MTU, TunConfig, TunEngine, TunReadyInfo, clamp_tun_mtu};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, watch};
use tokio::task::JoinHandle;

/// How long to wait for the REALITY dial/handshake before giving up. A stuck dial must fail so
/// `start` can reset the state to `Disconnected` rather than leave the GUI spinning forever.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Warn when graceful teardown takes this long, but keep owning and awaiting cleanup.
/// Process exit or a new session before route/DNS restoration is unsafe.
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// Capacity for the ordered telemetry event broadcast channel (phase transitions + updates).
const TELEMETRY_EVENT_CAPACITY: usize = 64;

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
    TunConfig {
        tun_name: params.tun_name.clone(),
        mtu: clamped_mtu,
        server_ip,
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

/// Abstracts a running (or idle) VPN session. `start` returns only once the tunnel is dialed
/// AND the TUN engine reports interface/route/DNS readiness; ongoing state/stats/telemetry are
/// published on the `watch` (and optional ordered `broadcast`) channels.
#[async_trait::async_trait]
pub trait VpnRunner: Send + Sync {
    async fn start(&self, params: &StartParams) -> Result<(), HelperError>;
    async fn stop(&self);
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

/// Production runner: dials the URI to a `Tunnel`, resolves the server IP + original
/// gateway, and runs `TunEngine::run_with_ready` in a managed task. Publishes `State::Connected`
/// and `HelperPhase::Connected` ONLY AFTER the tunnel dial succeeds AND `TunEngine` signals
/// interface/route/DNS readiness.
pub struct EngineRunner {
    state_tx: watch::Sender<State>,
    stats_tx: watch::Sender<Rates>,
    telemetry_tx: watch::Sender<StatusTelemetry>,
    telemetry_events_tx: broadcast::Sender<StatusTelemetry>,
    session: tokio::sync::Mutex<Option<Session>>,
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
        EngineRunner {
            state_tx,
            stats_tx,
            telemetry_tx,
            telemetry_events_tx,
            session: tokio::sync::Mutex::new(None),
        }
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
    async fn prepare(
        params: &StartParams,
        telemetry: &TelemetryUpdater,
    ) -> Result<(Arc<dyn Tunnel>, TunConfig), HelperError> {
        // Phase 1: ValidatingConfig
        let applied_mtu = clamp_tun_mtu(params.mtu);
        let effective_ipv6_policy = params.effective_ipv6_policy();
        telemetry.update(|t| {
            *t = StatusTelemetry {
                phase: HelperPhase::ValidatingConfig,
                applied_mtu: Some(applied_mtu),
                dns_servers: vec![params.dns.clone()],
                ipv6_policy: effective_ipv6_policy,
                kill_switch: params.kill_switch,
                suppress_aaaa: params.suppress_aaaa,
                active_transport: Some(transport_label(params.transport).to_string()),
                ..StatusTelemetry::default()
            };
        });

        // Validate the client-supplied interface name before it can reach any
        // privileged command construction (H5).
        validate_tun_name(&params.tun_name)?;
        let parsed = RealityUri::parse(&params.uri)
            .map_err(|e| HelperError::Engine(format!("bad uri: {e}")))?;
        let dns_ip: IpAddr = params
            .dns
            .parse()
            .map_err(|_| HelperError::Engine("invalid dns address".into()))?;

        // Phase 2: ResolvingServer
        telemetry.set_phase(HelperPhase::ResolvingServer);
        let server_ip = tokio::net::lookup_host(&parsed.server_addr)
            .await
            .map_err(|e| HelperError::Engine(format!("resolve server addr: {e}")))?
            .next()
            .ok_or_else(|| HelperError::Engine("no address for server".into()))?
            .ip();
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
        telemetry.update(|t| {
            t.active_server_ip = Some(server_ip.to_string());
        });

        // Phase 3: Connecting
        telemetry.set_phase(HelperPhase::Connecting);
        tracing::info!(server = %parsed.server_addr, %server_ip, %orig_gateway, "dialing server");
        let dial_start = Instant::now();
        // Bound the dial so a stuck handshake fails (and resets state) instead of pinning the GUI
        // on "Connecting" indefinitely.
        let dialed = tokio::time::timeout(
            DIAL_TIMEOUT,
            RealTransport.dial(&params.uri, Self::pref(params.transport)),
        )
        .await
        .map_err(|_| HelperError::Engine("dial timed out".into()))?
        // Surface the real dial error (don't swallow it) so failures are diagnosable.
        .map_err(|e| HelperError::Engine(format!("dial failed: {e}")))?;
        let dial_rtt_ms = dial_start.elapsed().as_millis().min(u64::MAX as u128) as u64;
        telemetry.update(|t| {
            t.rtt_ms = Some(dial_rtt_ms);
        });

        let seed: Arc<dyn Tunnel> = Arc::from(dialed);
        // Auto-reconnect the full-tunnel session if the upstream drops (WSL2 NAT reset,
        // sleep/resume, idle eviction). Without this the engine keeps running over a dead tunnel:
        // new flows fail with "connection refused" while the GUI still shows Connected. The TUN
        // device, routes, and DNS stay in place across reconnects.
        let tunnel: Arc<dyn Tunnel> = ReconnectingTunnel::spawn(
            RealTransport,
            params.uri.clone(),
            Self::pref(params.transport),
            seed,
            ReconnectParams::default(),
        );
        tracing::info!("tunnel dialed; bringing up the TUN engine");

        let cfg = build_tun_config(params, dns_ip, server_ip, orig_gateway, orig_gateway6);
        Ok((tunnel, cfg))
    }

    /// Own the worker before polling preparation, and gate `State::Connected` strictly on the
    /// engine signalling [`TunReadyInfo`]. The same seam drives hermetic lifecycle tests.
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
        let (start_reply_tx, start_reply_rx) = oneshot::channel();

        state.send_replace(State::Connecting);
        let task = tokio::spawn(async move {
            let prepared = tokio::select! {
                biased;
                () = worker_cancel.notified() => Err(HelperError::Engine("startup cancelled".into())),
                result = prepare(telemetry.clone()) => result,
            };

            let prepared = match prepared {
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
                            t.rtt_ms = None;
                        });
                    } else {
                        telemetry.update(|t| {
                            t.phase = HelperPhase::Error;
                            t.last_reason = Some(reason);
                            t.tun_ip = None;
                        });
                    }
                    state.send_replace(State::Disconnected);
                    let _ = start_reply_tx.send(Err(e));
                    return;
                }
            };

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
                    t.rtt_ms = None;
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

            // Keep driving the engine until graceful stop or unexpected exit.
            let run_result = engine_task.await;
            stats.send_replace(zero_rates());
            match run_result {
                Ok(Ok(())) => {
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Disconnected;
                        t.tun_ip = None;
                        t.active_server_ip = None;
                        t.rtt_ms = None;
                        t.last_reason = None;
                    });
                }
                Ok(Err(e)) => {
                    tracing::warn!("tun engine exited with error: {e}");
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Error;
                        t.tun_ip = None;
                        t.last_reason = Some(e.to_string());
                    });
                }
                Err(join_err) => {
                    tracing::warn!("tun engine task panicked: {join_err}");
                    telemetry.update(|t| {
                        t.phase = HelperPhase::Error;
                        t.tun_ip = None;
                        t.last_reason = Some(format!("tun engine panicked: {join_err}"));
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
        self.start_prepared(
            move |telemetry| async move { Self::prepare(&params, &telemetry).await },
            move |(tunnel, cfg), cancel, ready_tx| async move {
                let counters = Arc::new(ByteCounters::new());
                let sampler = tokio::spawn(sample_throughput(counters.clone(), stats));
                let res = TunEngine::run_with_ready(tunnel, cfg, counters, cancel, ready_tx).await;
                sampler.abort();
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
        self.stats_tx.send_replace(zero_rates());
        self.telemetry_updater().update(|t| {
            t.phase = HelperPhase::Disconnected;
            t.tun_ip = None;
            t.active_server_ip = None;
            t.rtt_ms = None;
        });
        self.state_tx.send_replace(State::Disconnected);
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
            });
            self.state_tx.send_replace(State::Connected);
            Ok(())
        }
        async fn stop(&self) {
            self.telemetry_tx.send_replace(StatusTelemetry::default());
            self.state_tx.send_replace(State::Disconnected);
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

        let cfg = build_tun_config(
            &p,
            "1.1.1.1".parse().unwrap(),
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            Some("fe80::1".parse().unwrap()),
        );
        assert_eq!(cfg.mtu, MAX_TUN_MTU);
        assert!(cfg.suppress_aaaa_when_v4_only);
        assert_eq!(cfg.kill_switch, KillSwitchMode::Strict);
        assert_eq!(cfg.ipv6_policy, Ipv6Policy::BlockIpv6);
        assert_eq!(cfg.tun_addr6, None);

        // Low MTU clamps up to MIN_TUN_MTU (1280) and legacy ipv6=true enables DualStackVpn.
        let mut p_low = params();
        p_low.mtu = 900;
        p_low.ipv6 = true;
        let cfg_v6 = build_tun_config(
            &p_low,
            "1.1.1.1".parse().unwrap(),
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            None,
        );
        assert_eq!(cfg_v6.mtu, MIN_TUN_MTU);
        assert_eq!(cfg_v6.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert_eq!(cfg_v6.tun_addr6, Some(TunConfig::default_tun_addr6()));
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
}
