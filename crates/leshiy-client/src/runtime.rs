//! Async supervisor shell: drives the pure `supervisor::Machine` against a real
//! `Transport` + `SystemProxy` + the metered SOCKS5 listener, exposing connection
//! state and live throughput to the UI over `watch` channels.
use crate::failover::FailoverPool;
use crate::failure::classify_client_error;
use crate::health::{NetworkFingerprint, TransportKind};
use crate::listener::serve_socks5_on_with_auth;
use crate::settings::{SocksAuth, TransportPref};
use crate::stats::{ByteCounters, Rates, Throughput};
use crate::supervisor::{Action, Input, Machine, State};
use crate::sysproxy::SystemProxy;
use crate::transport::{Transport, Tunnel};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const STATS_PERIOD: Duration = Duration::from_secs(1);
const LIVE_RTT_REPORT_EVERY_TICKS: u32 = 15;

/// Runtime configuration for the supervisor.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub socks_addr: SocketAddr,
    pub socks_auth: Option<SocksAuth>,
    pub pref: TransportPref,
    pub kill_switch: bool,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            socks_addr: "127.0.0.1:1080".parse().unwrap(),
            socks_auth: None,
            pref: TransportPref::Auto,
            kill_switch: true,
            backoff_base: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
        }
    }
}

enum Command {
    Connect {
        uri: String,
    },
    ConnectPool {
        pool: Option<Arc<FailoverPool>>,
    },
    SetFailoverPool(Option<Arc<FailoverPool>>),
    Disconnect,
    /// Network connectivity changed (`true` = online).
    Connectivity(bool),
    /// Active OS network fingerprint changed (e.g. Wi-Fi <-> cellular handoff).
    NetworkChanged(NetworkFingerprint),
}

/// Handle to a running supervisor: send commands, observe state, throughput, live RTT,
/// active server identity, and server IP changes.
#[derive(Clone)]
pub struct SupervisorHandle {
    cmd_tx: mpsc::Sender<Command>,
    state_rx: watch::Receiver<State>,
    stats_rx: watch::Receiver<Rates>,
    server_ip_rx: watch::Receiver<Option<IpAddr>>,
    live_tunnel: Arc<Mutex<Option<Arc<dyn Tunnel>>>>,
    active_server: Arc<Mutex<Option<String>>>,
    failover: Arc<Mutex<Option<Arc<FailoverPool>>>>,
}

impl SupervisorHandle {
    /// Request connecting the given `leshiy://` profile URI.
    pub fn connect(&self, uri: String) {
        let _ = self.cmd_tx.try_send(Command::Connect { uri });
    }
    /// Attach `pool` and request connecting via multi-server failover.
    pub fn connect_failover(&self, pool: Arc<FailoverPool>) {
        *self.failover.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&pool));
        let _ = self
            .cmd_tx
            .try_send(Command::ConnectPool { pool: Some(pool) });
    }
    /// Request connecting using the currently attached [`FailoverPool`].
    pub fn connect_pool(&self) {
        let _ = self.cmd_tx.try_send(Command::ConnectPool { pool: None });
    }
    /// Attach, replace, or clear the optional [`FailoverPool`].
    pub fn set_failover_pool(&self, pool: Option<Arc<FailoverPool>>) {
        *self.failover.lock().unwrap_or_else(|e| e.into_inner()) = pool.clone();
        let _ = self.cmd_tx.try_send(Command::SetFailoverPool(pool));
    }
    /// Request disconnecting.
    pub fn disconnect(&self) {
        let _ = self.cmd_tx.try_send(Command::Disconnect);
    }
    /// Report a network connectivity change (`true` = online). While offline the
    /// supervisor parks its reconnect backoff instead of spinning failing dials.
    pub fn set_online(&self, online: bool) {
        let _ = self.cmd_tx.try_send(Command::Connectivity(online));
    }
    /// Notify the supervisor that the active OS network changed to `fp`.
    ///
    /// Updates the attached [`FailoverPool`] (both [`crate::NetworkProfileCache`] and
    /// [`crate::EndpointSelector`]) synchronously and instructs the supervisor to reconnect
    /// cleanly on the new network if currently connected or reconnecting.
    pub fn notify_network_change(&self, fp: NetworkFingerprint) {
        if let Some(pool) = self
            .failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            pool.on_network_changed(fp.clone());
        }
        let _ = self.cmd_tx.try_send(Command::NetworkChanged(fp));
    }
    /// The current observable state.
    pub fn state(&self) -> State {
        *self.state_rx.borrow()
    }
    /// Live round-trip latency of the currently connected tunnel in microseconds, if known.
    pub fn rtt_micros(&self) -> Option<u64> {
        self.live_tunnel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|t| t.rtt_micros())
    }
    /// Remote peer [`SocketAddr`] of the currently connected tunnel, if known.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.live_tunnel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|t| t.remote_addr())
    }
    /// Active failover server ID, if connected through a [`FailoverPool`].
    pub fn active_server_id(&self) -> Option<String> {
        self.active_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    /// Return the attached [`FailoverPool`], if any.
    pub fn failover_pool(&self) -> Option<Arc<FailoverPool>> {
        self.failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    /// A receiver for state transitions.
    pub fn subscribe_state(&self) -> watch::Receiver<State> {
        self.state_rx.clone()
    }
    /// A receiver for throughput samples (~1 Hz).
    pub fn subscribe_stats(&self) -> watch::Receiver<Rates> {
        self.stats_rx.clone()
    }
    /// A receiver for live upstream server [`IpAddr`] updates across reconnects/failover.
    pub fn subscribe_server_ip(&self) -> watch::Receiver<Option<IpAddr>> {
        self.server_ip_rx.clone()
    }
}

/// Start a supervisor actor; returns a handle for control + observation.
pub fn spawn_supervisor<T, P>(transport: T, proxy: P, cfg: SupervisorConfig) -> SupervisorHandle
where
    T: Transport + 'static,
    P: SystemProxy + 'static,
{
    spawn_supervisor_with_failover(transport, proxy, cfg, None)
}

/// Start a supervisor actor with an optional [`FailoverPool`] for multi-server automatic
/// failover, per-network health tracking, and live RTT feedback.
pub fn spawn_supervisor_with_failover<T, P>(
    transport: T,
    proxy: P,
    cfg: SupervisorConfig,
    failover: Option<Arc<FailoverPool>>,
) -> SupervisorHandle
where
    T: Transport + 'static,
    P: SystemProxy + 'static,
{
    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(16);
    let (state_tx, state_rx) = watch::channel(State::Disconnected);
    let (stats_tx, stats_rx) = watch::channel(Rates {
        up_bps: 0,
        down_bps: 0,
        total_up: 0,
        total_down: 0,
    });
    let (server_ip_tx, server_ip_rx) = watch::channel(None);
    let (dial_tx, dial_rx) = mpsc::channel(1);
    let (backoff_tx, backoff_rx) = mpsc::channel(8);
    let (dropped_tx, dropped_rx) = mpsc::channel(8);

    let live_tunnel = Arc::new(Mutex::new(None));
    let active_server = Arc::new(Mutex::new(None));
    let failover_slot = Arc::new(Mutex::new(failover.clone()));

    let inner = Inner {
        machine: Machine::new(cfg.kill_switch, cfg.backoff_base, cfg.backoff_max),
        transport: Arc::new(transport),
        proxy,
        socks_addr: cfg.socks_addr,
        socks_auth: cfg.socks_auth,
        pref: cfg.pref,
        current_uri: String::new(),
        use_failover: failover.is_some(),
        failover,
        current: None,
        live_tunnel: Arc::clone(&live_tunnel),
        active_server: Arc::clone(&active_server),
        counters: Arc::new(ByteCounters::new()),
        throughput: Throughput::new(),
        listener: None,
        closed_monitor: None,
        generation: 0,
        dial: None,
        dial_tx,
        backoff_tx,
        dropped_tx,
        state_tx,
        stats_tx,
        server_ip_tx,
        rtt_ticks: 0,
    };

    tokio::spawn(run(inner, cmd_rx, dial_rx, backoff_rx, dropped_rx));
    SupervisorHandle {
        cmd_tx,
        state_rx,
        stats_rx,
        server_ip_rx,
        live_tunnel,
        active_server,
        failover: failover_slot,
    }
}

type DialResult = std::result::Result<(Box<dyn Tunnel>, Option<String>), ()>;

fn default_transport_kind(pref: TransportPref) -> TransportKind {
    match pref {
        TransportPref::Quic | TransportPref::Dns => TransportKind::Udp,
        TransportPref::Tcp | TransportPref::MicroPool | TransportPref::Auto => TransportKind::Tcp,
    }
}

struct Inner<T, P> {
    machine: Machine,
    transport: Arc<T>,
    proxy: P,
    socks_addr: SocketAddr,
    socks_auth: Option<SocksAuth>,
    pref: TransportPref,
    current_uri: String,
    use_failover: bool,
    failover: Option<Arc<FailoverPool>>,
    current: Option<Arc<dyn Tunnel>>,
    live_tunnel: Arc<Mutex<Option<Arc<dyn Tunnel>>>>,
    active_server: Arc<Mutex<Option<String>>>,
    counters: Arc<ByteCounters>,
    throughput: Throughput,
    listener: Option<JoinHandle<crate::error::Result<()>>>,
    closed_monitor: Option<JoinHandle<()>>,
    generation: u64,
    dial: Option<JoinHandle<()>>,
    dial_tx: mpsc::Sender<(u64, DialResult)>,
    backoff_tx: mpsc::Sender<u64>,
    dropped_tx: mpsc::Sender<u64>,
    state_tx: watch::Sender<State>,
    stats_tx: watch::Sender<Rates>,
    server_ip_tx: watch::Sender<Option<IpAddr>>,
    rtt_ticks: u32,
}

impl<T: Transport + 'static, P: SystemProxy + 'static> Inner<T, P> {
    fn feed(&mut self, input: Input) {
        let actions = self.machine.handle(input);
        self.apply(actions);
    }

    fn publish_live_ip(&self, tunnel: &dyn Tunnel) {
        if let Some(ip) = tunnel.remote_addr().map(|a| a.ip()) {
            self.server_ip_tx.send_if_modified(|cur| {
                let next = Some(ip);
                if *cur != next {
                    *cur = next;
                    true
                } else {
                    false
                }
            });
        }
    }

    fn apply(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Dial => {
                    if self.dial.is_some() {
                        continue;
                    }
                    self.generation += 1;
                    let generation = self.generation;
                    let transport = self.transport.clone();
                    let pref = self.pref;
                    let tx = self.dial_tx.clone();

                    if self.use_failover
                        && let Some(pool) = self.failover.clone()
                    {
                        self.dial = Some(tokio::spawn(async move {
                            let candidates = pool.select_ordered_candidates();
                            for cand in candidates {
                                let started = std::time::Instant::now();
                                match transport.dial(&cand.uri, pref).await {
                                    Ok(tunnel) => {
                                        let kind = tunnel
                                            .transport_kind()
                                            .unwrap_or_else(|| default_transport_kind(pref));
                                        let rtt_ms = tunnel
                                            .rtt_micros()
                                            .map(|us| (us as f64) / 1000.0)
                                            .unwrap_or_else(|| {
                                                started.elapsed().as_secs_f64() * 1000.0
                                            });
                                        pool.report_dial_success(&cand.id, rtt_ms, kind);
                                        let _ = tx
                                            .send((generation, Ok((tunnel, Some(cand.id)))))
                                            .await;
                                        return;
                                    }
                                    Err(err) => {
                                        let failure = classify_client_error(&err);
                                        if pref == TransportPref::Auto {
                                            pool.report_dial_failure_all_transports(
                                                &cand.id, failure,
                                            );
                                        } else {
                                            pool.report_dial_failure(
                                                &cand.id,
                                                failure,
                                                default_transport_kind(pref),
                                            );
                                        }
                                    }
                                }
                            }
                            let _ = tx.send((generation, Err(()))).await;
                        }));
                    } else {
                        let uri = self.current_uri.clone();
                        self.dial = Some(tokio::spawn(async move {
                            let res = transport
                                .dial(&uri, pref)
                                .await
                                .map(|t| (t, None))
                                .map_err(|_| ());
                            let _ = tx.send((generation, res)).await;
                        }));
                    }
                }
                Action::SetProxy => {
                    if self.proxy.set(self.socks_addr).is_err() {
                        let _ = self.proxy.clear();
                        self.feed(Input::ServiceFailed);
                        return;
                    }
                }
                Action::ClearProxy => {
                    if self.proxy.clear().is_err() {
                        self.feed(Input::ServiceFailed);
                        return;
                    }
                }
                Action::StartServing => {
                    if let Some(tunnel) = self.current.clone() {
                        self.counters = Arc::new(ByteCounters::new());
                        self.throughput = Throughput::new();
                        self.rtt_ticks = 0;
                        // Bind synchronously before publishing Connected or setting the proxy.
                        let listener =
                            std::net::TcpListener::bind(self.socks_addr).and_then(|listener| {
                                listener.set_nonblocking(true)?;
                                tokio::net::TcpListener::from_std(listener)
                            });
                        let listener = match listener {
                            Ok(listener) => listener,
                            Err(_) => {
                                self.feed(Input::ServiceFailed);
                                return;
                            }
                        };
                        self.socks_addr = listener.local_addr().expect("bound listener address");
                        let counters = self.counters.clone();
                        let serving = tunnel.clone();
                        let socks_auth = self.socks_auth.clone();
                        let tx = self.dropped_tx.clone();
                        let generation = self.generation;
                        self.listener = Some(tokio::spawn(async move {
                            let result =
                                serve_socks5_on_with_auth(serving, listener, counters, socks_auth)
                                    .await;
                            let _ = tx.send(generation).await;
                            result
                        }));
                        let dropped_tx = self.dropped_tx.clone();
                        let generation = self.generation;
                        let watched = tunnel.clone();
                        self.closed_monitor = Some(tokio::spawn(async move {
                            watched.closed().await;
                            let _ = dropped_tx.send(generation).await;
                        }));
                    }
                }
                Action::StopServing => {
                    if let Some(h) = self.listener.take() {
                        h.abort();
                    }
                    if let Some(h) = self.closed_monitor.take() {
                        h.abort();
                    }
                    self.current = None;
                    *self.live_tunnel.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    *self.active_server.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                Action::ScheduleBackoff(d) => {
                    let tx = self.backoff_tx.clone();
                    let generation = self.generation;
                    tokio::spawn(async move {
                        tokio::time::sleep(d).await;
                        let _ = tx.send(generation).await;
                    });
                }
                Action::Emit(state) => {
                    let _ = self.state_tx.send(state);
                }
            }
        }
    }

    fn on_command(&mut self, cmd: Command) {
        match cmd {
            Command::Connect { uri } => {
                if matches!(self.machine.state, State::Disconnected | State::Error) {
                    self.use_failover = uri.is_empty() && self.failover.is_some();
                    self.current_uri = uri;
                    self.feed(Input::Connect);
                }
            }
            Command::ConnectPool { pool } => {
                if let Some(p) = pool {
                    self.failover = Some(p);
                }
                if self.failover.is_some()
                    && matches!(self.machine.state, State::Disconnected | State::Error)
                {
                    self.use_failover = true;
                    self.feed(Input::Connect);
                }
            }
            Command::SetFailoverPool(pool) => {
                self.failover = pool;
                if self.failover.is_none() {
                    self.use_failover = false;
                }
            }
            Command::Disconnect => {
                self.generation += 1;
                if let Some(dial) = self.dial.take() {
                    dial.abort();
                }
                self.feed(Input::Disconnect);
            }
            Command::Connectivity(online) => self.feed(Input::Connectivity(online)),
            Command::NetworkChanged(_fp) => match self.machine.state {
                State::Connected => {
                    self.feed(Input::TunnelDropped);
                }
                State::Reconnecting => {
                    self.generation += 1;
                    if let Some(dial) = self.dial.take() {
                        dial.abort();
                    }
                    self.feed(Input::BackoffElapsed);
                }
                _ => {}
            },
        }
    }

    fn on_dial_result(&mut self, res: DialResult) {
        match res {
            Ok((tunnel, server_id)) => {
                let tunnel: Arc<dyn Tunnel> = Arc::from(tunnel);
                // `StartServing` clones `current`, so set it before feeding the event.
                self.current = Some(Arc::clone(&tunnel));
                self.feed(Input::DialSucceeded);
                // If the machine didn't adopt the tunnel — the user disconnected while
                // the dial was in flight, so `DialSucceeded` was a no-op — drop it now so
                // the live connection is closed instead of leaked until the next connect.
                if self.machine.state != State::Connected {
                    self.current = None;
                    *self.live_tunnel.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    *self.active_server.lock().unwrap_or_else(|e| e.into_inner()) = None;
                } else {
                    self.publish_live_ip(tunnel.as_ref());
                    *self.live_tunnel.lock().unwrap_or_else(|e| e.into_inner()) = Some(tunnel);
                    *self.active_server.lock().unwrap_or_else(|e| e.into_inner()) = server_id;
                }
            }
            Err(()) => self.feed(Input::DialFailed),
        }
    }

    fn emit_stats(&mut self) {
        let (up, down) = self.counters.totals();
        let rates = self.throughput.sample(up, down, STATS_PERIOD);
        let _ = self.stats_tx.send(rates);

        if let Some(ref tunnel) = self.current {
            self.publish_live_ip(tunnel.as_ref());
            self.rtt_ticks = self.rtt_ticks.wrapping_add(1);
            if self.rtt_ticks.is_multiple_of(LIVE_RTT_REPORT_EVERY_TICKS)
                && let Some(ref pool) = self.failover
                && let Some(server_id) = self
                    .active_server
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                && let Some(us) = tunnel.rtt_micros()
            {
                let kind = tunnel
                    .transport_kind()
                    .unwrap_or_else(|| default_transport_kind(self.pref));
                pool.report_live_rtt(&server_id, (us as f64) / 1000.0, kind);
            }
        }
    }
}

async fn run<T: Transport + 'static, P: SystemProxy + 'static>(
    mut inner: Inner<T, P>,
    mut cmd_rx: mpsc::Receiver<Command>,
    mut dial_rx: mpsc::Receiver<(u64, DialResult)>,
    mut backoff_rx: mpsc::Receiver<u64>,
    mut dropped_rx: mpsc::Receiver<u64>,
) {
    let mut stats = tokio::time::interval(STATS_PERIOD);
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(c) => inner.on_command(c),
                None => break,
            },
            Some((generation, res)) = dial_rx.recv() => {
                if generation == inner.generation {
                    inner.dial = None;
                    inner.on_dial_result(res);
                }
            },
            Some(generation) = backoff_rx.recv() => {
                if generation == inner.generation { inner.feed(Input::BackoffElapsed); }
            },
            Some(generation) = dropped_rx.recv() => {
                if generation == inner.generation { inner.feed(Input::TunnelDropped); }
            },
            _ = stats.tick() => inner.emit_stats(),
        }
    }
    inner.on_command(Command::Disconnect);
}

impl<T, P> Drop for Inner<T, P> {
    fn drop(&mut self) {
        for task in [&mut self.dial, &mut self.closed_monitor] {
            if let Some(task) = task.take() {
                task.abort();
            }
        }
        if let Some(task) = self.listener.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::{DatagramFlow, ProxyStream};
    use crate::transport::Tunnel;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    /// A tunnel that never reports closed and flips a flag when dropped, so a test can
    /// observe whether the supervisor released it.
    struct TrackedTunnel {
        dropped: Arc<AtomicBool>,
    }
    impl Drop for TrackedTunnel {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }
    #[async_trait]
    impl Tunnel for TrackedTunnel {
        async fn open(&self, _target: &str) -> crate::error::Result<Box<dyn ProxyStream>> {
            Err(crate::error::ClientError::ConnectFailed)
        }
        async fn open_datagram(
            &self,
            _target: &str,
        ) -> crate::error::Result<Box<dyn DatagramFlow>> {
            Err(crate::error::ClientError::ConnectFailed)
        }
        async fn closed(&self) {
            std::future::pending::<()>().await; // a live tunnel: never closes on its own
        }
    }

    /// A transport whose dial blocks until `gate` is notified, then returns a
    /// `TrackedTunnel`. Lets a test interleave a `Disconnect` before the dial resolves.
    struct GatedTransport {
        gate: Arc<Notify>,
        dropped: Arc<AtomicBool>,
    }
    #[async_trait]
    impl Transport for GatedTransport {
        async fn dial(
            &self,
            _uri: &str,
            _pref: TransportPref,
        ) -> crate::error::Result<Box<dyn Tunnel>> {
            let tunnel = Box::new(TrackedTunnel {
                dropped: self.dropped.clone(),
            });
            self.gate.notified().await;
            Ok(tunnel)
        }
    }

    /// If the user disconnects while a dial is still in flight, a tunnel that completes
    /// afterwards must be dropped (closed), not retained — otherwise it leaks a live
    /// connection the supervisor will never serve or tear down.
    #[tokio::test]
    async fn dial_completing_after_disconnect_does_not_leak_the_tunnel() {
        let gate = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let transport = GatedTransport {
            gate: gate.clone(),
            dropped: dropped.clone(),
        };
        let handle = spawn_supervisor(
            transport,
            crate::sysproxy::NoopProxy,
            SupervisorConfig::default(),
        );

        handle.connect("leshiy://x".into());
        // Let the Connect command be processed and the dial task spawn (now blocked on gate).
        tokio::time::sleep(Duration::from_millis(50)).await;
        // User disconnects while the dial is still in flight.
        handle.disconnect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Now let the dial complete — its tunnel arrives after Disconnect.
        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(handle.state(), State::Disconnected);
        assert!(
            dropped.load(Ordering::SeqCst),
            "tunnel from a post-disconnect dial must be dropped, not leaked"
        );
    }

    #[tokio::test]
    async fn supervisor_with_failover_exposes_live_rtt_remote_addr_and_network_change() {
        use crate::failover::FailoverCandidate;
        use crate::health::{InterfaceType, IpFamily, SelectorMode, UsageProfile};
        use crate::ladder::NetworkProfileCache;

        struct LiveFakeTunnel {
            addr: SocketAddr,
            rtt_us: u64,
        }

        #[async_trait]
        impl Tunnel for LiveFakeTunnel {
            async fn open(&self, _target: &str) -> crate::error::Result<Box<dyn ProxyStream>> {
                Err(crate::error::ClientError::ConnectFailed)
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
            fn rtt_micros(&self) -> Option<u64> {
                Some(self.rtt_us)
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some(self.addr)
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(TransportKind::Udp)
            }
        }

        struct FailoverTestTransport {
            addr_b: SocketAddr,
        }

        #[async_trait]
        impl Transport for FailoverTestTransport {
            async fn dial(
                &self,
                uri: &str,
                _pref: TransportPref,
            ) -> crate::error::Result<Box<dyn Tunnel>> {
                if uri.contains("dead-a") {
                    Err(crate::error::ClientError::ConnectFailed)
                } else {
                    Ok(Box::new(LiveFakeTunnel {
                        addr: self.addr_b,
                        rtt_us: 33_500,
                    }))
                }
            }
        }

        let addr_b: SocketAddr = "198.51.100.55:443".parse().unwrap();
        let cache = Arc::new(NetworkProfileCache::new());
        let pool = Arc::new(FailoverPool::new(
            vec![
                FailoverCandidate::new("srv-a", "Dead A", "leshiy://k@dead-a:443"),
                FailoverCandidate::new("srv-b", "Live B", "leshiy://k@live-b:443"),
            ],
            SelectorMode::Auto,
            UsageProfile::Auto,
            Arc::clone(&cache),
        ));

        let handle = spawn_supervisor_with_failover(
            FailoverTestTransport { addr_b },
            crate::sysproxy::NoopProxy,
            SupervisorConfig {
                socks_addr: "127.0.0.1:0".parse().unwrap(),
                backoff_base: Duration::from_millis(10),
                backoff_max: Duration::from_millis(50),
                ..SupervisorConfig::default()
            },
            Some(Arc::clone(&pool)),
        );

        let mut state_rx = handle.subscribe_state();
        let mut ip_rx = handle.subscribe_server_ip();
        handle.connect_pool();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow_and_update() == State::Connected {
                    break;
                }
                state_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("supervisor must connect via failover to srv-b");

        assert_eq!(handle.active_server_id().as_deref(), Some("srv-b"));
        assert_eq!(handle.rtt_micros(), Some(33_500));
        assert_eq!(handle.remote_addr(), Some(addr_b));
        assert_eq!(*ip_rx.borrow_and_update(), Some(addr_b.ip()));

        let lte = NetworkFingerprint::from_typed(InterfaceType::Cellular, "gw-lte", IpFamily::Ipv4);
        handle.notify_network_change(lte.clone());
        assert_eq!(cache.current_network(), lte.as_str());
        assert_eq!(pool.selector().lock().unwrap().network(), &lte);

        handle.disconnect();
    }
}
