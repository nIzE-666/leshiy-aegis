//! Configurable localhost network impairment proxy engine for reliability,
//! latency/jitter integrity, unidirectional blackhole, and scripted timed outage
//! testing (Stages 15.1 & 4.2).
//!
//! Runs completely in-process on loopback sockets with zero root privileges,
//! zero `unsafe` code, and deterministic (PRNG-free) jitter and loss schedules
//! so E2E reliability suites remain reproducible and flake-free.

use crate::rules::should_drop_deterministic;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

/// TCP relay read chunk size (4 KiB keeps latency/jitter granularity crisp).
const TCP_IMPAIR_CHUNK: usize = 4096;

/// Maximum UDP datagram buffer size.
const UDP_MAX_DATAGRAM: usize = 65_535;

/// Cap on concurrent per-client UDP session sockets kept open per proxy instance.
const MAX_UDP_SESSIONS: usize = 1024;

/// Cap on concurrently delayed in-flight UDP datagram tasks to bound memory.
const MAX_INFLIGHT_DELAYED_UDP: usize = 2048;

/// Scripted blackout window relative to proxy start time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutageWindow {
    /// Offset from proxy start when the blackout begins.
    pub start_after: Duration,
    /// Duration of the blackout before forwarding automatically resumes.
    pub duration: Duration,
}

impl OutageWindow {
    /// Create a scripted outage window starting after `start_after` and lasting `duration`.
    pub const fn new(start_after: Duration, duration: Duration) -> Self {
        Self {
            start_after,
            duration,
        }
    }

    /// Returns `true` when `elapsed` falls within `[start_after, start_after + duration)`.
    #[inline]
    pub fn is_active_at(&self, elapsed: Duration) -> bool {
        !self.duration.is_zero()
            && elapsed >= self.start_after
            && elapsed < self.start_after.saturating_add(self.duration)
    }
}

/// How [`ImpairmentTcpProxy`] behaves while an outage window is active.
///
/// [`ImpairmentUdpProxy`] always drops UDP datagrams silently during outages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutageBehavior {
    /// Tear down active TCP connections immediately upon entering an outage window and
    /// close newly accepted connections until the window ends (models server restarts,
    /// NAT resets, and hard carrier drops).
    #[default]
    Disconnect,
    /// Keep TCP sockets open and silently discard chunks in both directions during the
    /// outage window without closing, then resume forwarding once the window ends.
    SilentDrop,
}

/// Configurable network impairment policy for [`ImpairmentTcpProxy`] and [`ImpairmentUdpProxy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpairmentProfile {
    /// Base one-way latency applied to each forwarded packet/chunk (milliseconds).
    #[serde(default)]
    pub delay_ms: u64,
    /// Deterministic symmetric jitter envelope (`±jitter_ms` around `delay_ms`, clamped to `>= 0`).
    #[serde(default)]
    pub jitter_ms: u64,
    /// Deterministic packet/chunk drop percentage (`0..=100`, Bresenham error-diffusion).
    #[serde(default)]
    pub loss_pct: u8,
    /// Drop 100% of client-to-server packets/chunks (asymmetric uplink blackhole).
    #[serde(default)]
    pub drop_client_to_server: bool,
    /// Drop 100% of server-to-client packets/chunks (asymmetric downlink blackhole).
    #[serde(default)]
    pub drop_server_to_client: bool,
    /// Scripted timed blackout windows relative to proxy start (e.g. 1s / 3s blackout + recovery).
    #[serde(default)]
    pub outage_windows: Vec<OutageWindow>,
    /// TCP outage handling behavior (`Disconnect` by default).
    #[serde(default)]
    pub outage_behavior: OutageBehavior,
}

impl ImpairmentProfile {
    /// Clean passthrough profile with zero latency, jitter, loss, or outages.
    pub fn clean() -> Self {
        Self::default()
    }

    /// Set base one-way latency in milliseconds.
    pub fn with_delay_ms(mut self, delay_ms: u64) -> Self {
        self.delay_ms = delay_ms;
        self
    }

    /// Set deterministic symmetric jitter envelope (`±jitter_ms`).
    pub fn with_jitter_ms(mut self, jitter_ms: u64) -> Self {
        self.jitter_ms = jitter_ms;
        self
    }

    /// Set deterministic packet/chunk loss percentage (`0..=100`).
    pub fn with_loss_pct(mut self, loss_pct: u8) -> Self {
        self.loss_pct = loss_pct.min(100);
        self
    }

    /// Enable or disable 100% client-to-server unidirectional drop.
    pub fn with_drop_client_to_server(mut self, drop: bool) -> Self {
        self.drop_client_to_server = drop;
        self
    }

    /// Enable or disable 100% server-to-client unidirectional drop.
    pub fn with_drop_server_to_client(mut self, drop: bool) -> Self {
        self.drop_server_to_client = drop;
        self
    }

    /// Append a scripted timed outage window starting after `start_after` and lasting `duration`.
    pub fn with_outage(mut self, start_after: Duration, duration: Duration) -> Self {
        self.outage_windows
            .push(OutageWindow::new(start_after, duration));
        self
    }

    /// Configure how TCP handles active outage windows.
    pub fn with_outage_behavior(mut self, behavior: OutageBehavior) -> Self {
        self.outage_behavior = behavior;
        self
    }

    /// Compute a deterministic one-way delay for packet/chunk sequence `seq` and direction salt,
    /// strictly within `[delay_ms.saturating_sub(jitter_ms), delay_ms.saturating_add(jitter_ms)]`.
    #[inline]
    pub fn compute_delay(&self, seq: u64, dir_salt: u64) -> Duration {
        if self.delay_ms == 0 && self.jitter_ms == 0 {
            return Duration::ZERO;
        }
        if self.jitter_ms == 0 {
            return Duration::from_millis(self.delay_ms);
        }
        let mixed = splitmix64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ dir_salt);
        let span = self.jitter_ms.saturating_mul(2).saturating_add(1);
        let offset = mixed % span;
        let ms = self
            .delay_ms
            .saturating_add(offset)
            .saturating_sub(self.jitter_ms);
        Duration::from_millis(ms)
    }

    /// Returns `true` if `elapsed` falls within any configured [`OutageWindow`].
    #[inline]
    pub fn is_scripted_outage_at(&self, elapsed: Duration) -> bool {
        self.outage_windows.iter().any(|w| w.is_active_at(elapsed))
    }

    /// Duration until the next scripted outage window starts relative to `elapsed`, if any.
    pub fn next_scripted_outage_in(&self, elapsed: Duration) -> Option<Duration> {
        self.outage_windows
            .iter()
            .filter(|w| !w.duration.is_zero() && elapsed < w.start_after)
            .map(|w| w.start_after.saturating_sub(elapsed))
            .min()
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Lock-free atomic telemetry counters collected by [`ImpairmentTcpProxy`] and [`ImpairmentUdpProxy`].
#[derive(Debug, Default)]
pub struct ImpairmentStats {
    pub total_conns: AtomicU64,
    pub total_packets: AtomicU64,
    pub c2s_forwarded: AtomicU64,
    pub s2c_forwarded: AtomicU64,
    pub c2s_bytes_forwarded: AtomicU64,
    pub s2c_bytes_forwarded: AtomicU64,
    pub c2s_dropped: AtomicU64,
    pub s2c_dropped: AtomicU64,
    pub loss_dropped: AtomicU64,
    pub outage_dropped: AtomicU64,
    pub outage_disconnects: AtomicU64,
    pub total_delay_ms_applied: AtomicU64,
}

/// Serializable point-in-time snapshot of [`ImpairmentStats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpairmentStatsSnapshot {
    pub total_conns: u64,
    pub total_packets: u64,
    pub c2s_forwarded: u64,
    pub s2c_forwarded: u64,
    pub c2s_bytes_forwarded: u64,
    pub s2c_bytes_forwarded: u64,
    pub c2s_dropped: u64,
    pub s2c_dropped: u64,
    pub loss_dropped: u64,
    pub outage_dropped: u64,
    pub outage_disconnects: u64,
    pub total_delay_ms_applied: u64,
}

impl ImpairmentStats {
    /// Create a zeroed statistics collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take a point-in-time serializable snapshot of all counters.
    pub fn snapshot(&self) -> ImpairmentStatsSnapshot {
        ImpairmentStatsSnapshot {
            total_conns: self.total_conns.load(Ordering::Relaxed),
            total_packets: self.total_packets.load(Ordering::Relaxed),
            c2s_forwarded: self.c2s_forwarded.load(Ordering::Relaxed),
            s2c_forwarded: self.s2c_forwarded.load(Ordering::Relaxed),
            c2s_bytes_forwarded: self.c2s_bytes_forwarded.load(Ordering::Relaxed),
            s2c_bytes_forwarded: self.s2c_bytes_forwarded.load(Ordering::Relaxed),
            c2s_dropped: self.c2s_dropped.load(Ordering::Relaxed),
            s2c_dropped: self.s2c_dropped.load(Ordering::Relaxed),
            loss_dropped: self.loss_dropped.load(Ordering::Relaxed),
            outage_dropped: self.outage_dropped.load(Ordering::Relaxed),
            outage_disconnects: self.outage_disconnects.load(Ordering::Relaxed),
            total_delay_ms_applied: self.total_delay_ms_applied.load(Ordering::Relaxed),
        }
    }

    /// Reset all counters back to zero.
    pub fn reset(&self) {
        self.total_conns.store(0, Ordering::Relaxed);
        self.total_packets.store(0, Ordering::Relaxed);
        self.c2s_forwarded.store(0, Ordering::Relaxed);
        self.s2c_forwarded.store(0, Ordering::Relaxed);
        self.c2s_bytes_forwarded.store(0, Ordering::Relaxed);
        self.s2c_bytes_forwarded.store(0, Ordering::Relaxed);
        self.c2s_dropped.store(0, Ordering::Relaxed);
        self.s2c_dropped.store(0, Ordering::Relaxed);
        self.loss_dropped.store(0, Ordering::Relaxed);
        self.outage_dropped.store(0, Ordering::Relaxed);
        self.outage_disconnects.store(0, Ordering::Relaxed);
        self.total_delay_ms_applied.store(0, Ordering::Relaxed);
    }
}

struct SharedImpairmentState {
    started_at: Instant,
    upstream: RwLock<SocketAddr>,
    profile: RwLock<ImpairmentProfile>,
    manual_outage_until: Mutex<Option<Instant>>,
    outage_notify: Notify,
    upstream_epoch: AtomicU64,
    c2s_seq: AtomicU64,
    s2c_seq: AtomicU64,
    stats: Arc<ImpairmentStats>,
}

impl SharedImpairmentState {
    fn new(upstream: SocketAddr, profile: ImpairmentProfile) -> Self {
        Self {
            started_at: Instant::now(),
            upstream: RwLock::new(upstream),
            profile: RwLock::new(profile),
            manual_outage_until: Mutex::new(None),
            outage_notify: Notify::new(),
            upstream_epoch: AtomicU64::new(0),
            c2s_seq: AtomicU64::new(0),
            s2c_seq: AtomicU64::new(0),
            stats: Arc::new(ImpairmentStats::new()),
        }
    }

    fn current_upstream(&self) -> SocketAddr {
        *self.upstream.read().unwrap_or_else(|e| e.into_inner())
    }

    fn set_upstream(&self, addr: SocketAddr) {
        *self.upstream.write().unwrap_or_else(|e| e.into_inner()) = addr;
        self.upstream_epoch.fetch_add(1, Ordering::Release);
    }

    fn current_profile(&self) -> ImpairmentProfile {
        self.profile
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_profile(&self, profile: ImpairmentProfile) {
        *self.profile.write().unwrap_or_else(|e| e.into_inner()) = profile;
        self.outage_notify.notify_waiters();
    }

    fn trigger_outage(&self, duration: Duration) {
        if duration.is_zero() {
            return;
        }
        let target = Instant::now() + duration;
        {
            let mut guard = self
                .manual_outage_until
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *guard {
                Some(prev) if prev >= target => {}
                _ => *guard = Some(target),
            }
        }
        self.outage_notify.notify_waiters();
    }

    fn is_in_outage(&self) -> bool {
        let now = Instant::now();
        {
            let mut guard = self
                .manual_outage_until
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(until) = *guard {
                if now < until {
                    return true;
                }
                *guard = None;
            }
        }
        let elapsed = now.saturating_duration_since(self.started_at);
        self.current_profile().is_scripted_outage_at(elapsed)
    }

    fn next_outage_start_delay(&self) -> Option<Duration> {
        if self.is_in_outage() {
            return Some(Duration::ZERO);
        }
        let elapsed = self.started_at.elapsed();
        self.current_profile().next_scripted_outage_in(elapsed)
    }
}

// ============================================================================
// ImpairmentTcpProxy
// ============================================================================

/// Localhost TCP proxy injecting deterministic latency, jitter, chunk drop,
/// unidirectional drop, and scripted or runtime-triggered timed outage windows.
pub struct ImpairmentTcpProxy {
    local_addr: SocketAddr,
    state: Arc<SharedImpairmentState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl ImpairmentTcpProxy {
    /// Start an impairment TCP proxy on an ephemeral `127.0.0.1:0` loopback port.
    pub async fn start(upstream: SocketAddr, profile: ImpairmentProfile) -> io::Result<Self> {
        let listen: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        Self::start_on(listen, upstream, profile).await
    }

    /// Start an impairment TCP proxy bound to an explicit `listen` address.
    pub async fn start_on(
        listen: SocketAddr,
        upstream: SocketAddr,
        profile: ImpairmentProfile,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let local_addr = listener.local_addr()?;
        let state = Arc::new(SharedImpairmentState::new(upstream, profile));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            run_impair_tcp_accept_loop(listener, task_state, shutdown_rx).await;
        });

        Ok(Self {
            local_addr,
            state,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Local listening address of this proxy.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Currently configured upstream address.
    pub fn upstream(&self) -> SocketAddr {
        self.state.current_upstream()
    }

    /// Hot-swap the upstream destination address (e.g. to simulate a live server restart
    /// on a fresh loopback port while keeping the client's server URI unchanged).
    pub fn set_upstream(&self, upstream: SocketAddr) {
        self.state.set_upstream(upstream);
    }

    /// Current [`ImpairmentProfile`].
    pub fn profile(&self) -> ImpairmentProfile {
        self.state.current_profile()
    }

    /// Hot-swap the active [`ImpairmentProfile`] at runtime.
    pub fn set_profile(&self, profile: ImpairmentProfile) {
        self.state.set_profile(profile);
    }

    /// Trigger an immediate timed blackout lasting `duration`, waking active streams
    /// immediately so `OutageBehavior::Disconnect` severs live carriers without waiting.
    pub fn trigger_outage(&self, duration: Duration) {
        self.state.trigger_outage(duration);
    }

    /// Returns `true` if either a scripted [`OutageWindow`] or runtime outage is currently active.
    pub fn is_in_outage(&self) -> bool {
        self.state.is_in_outage()
    }

    /// Shared atomic telemetry counters.
    pub fn stats(&self) -> Arc<ImpairmentStats> {
        Arc::clone(&self.state.stats)
    }

    /// Gracefully shut down the proxy and release all sockets.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ImpairmentTcpProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

async fn run_impair_tcp_accept_loop(
    listener: TcpListener,
    state: Arc<SharedImpairmentState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((client, _peer)) => {
                        let _ = client.set_nodelay(true);
                        state.stats.total_conns.fetch_add(1, Ordering::Relaxed);
                        let conn_state = Arc::clone(&state);
                        let conn_shutdown = shutdown_rx.clone();
                        conns.spawn(async move {
                            handle_impair_tcp_conn(client, conn_state, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "impairment TCP accept error");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

async fn handle_impair_tcp_conn(
    client: TcpStream,
    state: Arc<SharedImpairmentState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let profile = state.current_profile();
    if state.is_in_outage() && profile.outage_behavior == OutageBehavior::Disconnect {
        state
            .stats
            .outage_disconnects
            .fetch_add(1, Ordering::Relaxed);
        let _ = socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO));
        drop(client);
        return;
    }

    let upstream_addr = state.current_upstream();
    let upstream_stream = match TcpStream::connect(upstream_addr).await {
        Ok(s) => s,
        Err(err) => {
            debug!(upstream = %upstream_addr, error = %err, "impairment TCP upstream connect failed");
            return;
        }
    };
    let _ = upstream_stream.set_nodelay(true);

    let (cli_r, cli_w) = client.into_split();
    let (up_r, up_w) = upstream_stream.into_split();
    let disconnect_recorded = Arc::new(AtomicBool::new(false));
    let conn_abort = Arc::new(Notify::new());

    let c2s = relay_impair_tcp_dir(
        cli_r,
        up_w,
        true,
        Arc::clone(&state),
        Arc::clone(&disconnect_recorded),
        Arc::clone(&conn_abort),
        shutdown_rx.clone(),
    );
    let s2c = relay_impair_tcp_dir(
        up_r,
        cli_w,
        false,
        state,
        disconnect_recorded,
        conn_abort,
        shutdown_rx,
    );
    let _ = tokio::join!(c2s, s2c);
}

#[allow(clippy::too_many_arguments)]
async fn relay_impair_tcp_dir(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    is_c2s: bool,
    state: Arc<SharedImpairmentState>,
    disconnect_recorded: Arc<AtomicBool>,
    conn_abort: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; TCP_IMPAIR_CHUNK];
    let dir_salt: u64 = if is_c2s {
        0xC250_0001_5A5A_1111
    } else {
        0x52C0_0002_A5A5_2222
    };

    loop {
        let profile = state.current_profile();
        if state.is_in_outage() && profile.outage_behavior == OutageBehavior::Disconnect {
            record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
            return;
        }

        let outage_timer = if profile.outage_behavior == OutageBehavior::Disconnect {
            state.next_outage_start_delay()
        } else {
            None
        };

        let read_res = match outage_timer {
            Some(wait) => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    _ = conn_abort.notified() => return,
                    _ = state.outage_notify.notified() => {
                        if state.is_in_outage()
                            && state.current_profile().outage_behavior == OutageBehavior::Disconnect
                        {
                            record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
                            return;
                        }
                        continue;
                    }
                    () = tokio::time::sleep(wait) => {
                        if state.is_in_outage()
                            && state.current_profile().outage_behavior == OutageBehavior::Disconnect
                        {
                            record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
                            return;
                        }
                        continue;
                    }
                    res = reader.read(&mut buf) => res,
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    _ = conn_abort.notified() => return,
                    _ = state.outage_notify.notified() => {
                        if state.is_in_outage()
                            && state.current_profile().outage_behavior == OutageBehavior::Disconnect
                        {
                            record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
                            return;
                        }
                        continue;
                    }
                    res = reader.read(&mut buf) => res,
                }
            }
        };

        let n = match read_res {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return;
            }
            Ok(n) => n,
            Err(_) => return,
        };

        state.stats.total_packets.fetch_add(1, Ordering::Relaxed);
        let profile = state.current_profile();

        if state.is_in_outage() {
            match profile.outage_behavior {
                OutageBehavior::Disconnect => {
                    record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
                    return;
                }
                OutageBehavior::SilentDrop => {
                    state.stats.outage_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
        }

        if is_c2s && profile.drop_client_to_server {
            state.stats.c2s_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if !is_c2s && profile.drop_server_to_client {
            state.stats.s2c_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let seq = if is_c2s {
            state.c2s_seq.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            state.s2c_seq.fetch_add(1, Ordering::Relaxed) + 1
        };

        if profile.loss_pct > 0 && should_drop_deterministic(seq, profile.loss_pct) {
            state.stats.loss_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let delay = profile.compute_delay(seq, dir_salt);
        if !delay.is_zero() {
            state
                .stats
                .total_delay_ms_applied
                .fetch_add(delay.as_millis() as u64, Ordering::Relaxed);
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = conn_abort.notified() => return,
                _ = state.outage_notify.notified() => {
                    if state.is_in_outage()
                        && state.current_profile().outage_behavior == OutageBehavior::Disconnect
                    {
                        record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
                        return;
                    }
                }
                () = tokio::time::sleep(delay) => {}
            }
            if state.is_in_outage() {
                match state.current_profile().outage_behavior {
                    OutageBehavior::Disconnect => {
                        record_outage_disconnect(&state.stats, &disconnect_recorded, &conn_abort);
                        return;
                    }
                    OutageBehavior::SilentDrop => {
                        state.stats.outage_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
            }
        }

        if writer.write_all(&buf[..n]).await.is_err() {
            return;
        }
        if is_c2s {
            state.stats.c2s_forwarded.fetch_add(1, Ordering::Relaxed);
            state
                .stats
                .c2s_bytes_forwarded
                .fetch_add(n as u64, Ordering::Relaxed);
        } else {
            state.stats.s2c_forwarded.fetch_add(1, Ordering::Relaxed);
            state
                .stats
                .s2c_bytes_forwarded
                .fetch_add(n as u64, Ordering::Relaxed);
        }
    }
}

fn record_outage_disconnect(stats: &ImpairmentStats, recorded: &AtomicBool, conn_abort: &Notify) {
    if !recorded.swap(true, Ordering::AcqRel) {
        stats.outage_disconnects.fetch_add(1, Ordering::Relaxed);
        conn_abort.notify_waiters();
    }
}

// ============================================================================
// ImpairmentUdpProxy
// ============================================================================

struct UdpSession {
    upstream_sock: Arc<UdpSocket>,
    reply_task: JoinHandle<()>,
    last_seen: Instant,
    epoch: u64,
}

/// Localhost multi-client UDP proxy injecting deterministic latency, jitter, packet drop,
/// unidirectional blackhole, and scripted or runtime-triggered timed outage windows.
pub struct ImpairmentUdpProxy {
    local_addr: SocketAddr,
    state: Arc<SharedImpairmentState>,
    shutdown_tx: watch::Sender<bool>,
    driver_task: Option<JoinHandle<()>>,
}

impl ImpairmentUdpProxy {
    /// Start an impairment UDP proxy on `127.0.0.1:0` forwarding to `upstream`.
    pub async fn start(upstream: SocketAddr, profile: ImpairmentProfile) -> io::Result<Self> {
        let listen: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        Self::start_on(listen, upstream, profile).await
    }

    /// Start an impairment UDP proxy bound to an explicit `listen` address.
    pub async fn start_on(
        listen: SocketAddr,
        upstream: SocketAddr,
        profile: ImpairmentProfile,
    ) -> io::Result<Self> {
        let front = Arc::new(UdpSocket::bind(listen).await?);
        let local_addr = front.local_addr()?;
        let state = Arc::new(SharedImpairmentState::new(upstream, profile));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let driver_task = tokio::spawn(async move {
            run_impair_udp_loop(front, task_state, shutdown_rx).await;
        });

        Ok(Self {
            local_addr,
            state,
            shutdown_tx,
            driver_task: Some(driver_task),
        })
    }

    /// Local listening address of this proxy.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Currently configured upstream address.
    pub fn upstream(&self) -> SocketAddr {
        self.state.current_upstream()
    }

    /// Hot-swap the upstream UDP destination address.
    pub fn set_upstream(&self, upstream: SocketAddr) {
        self.state.set_upstream(upstream);
    }

    /// Current [`ImpairmentProfile`].
    pub fn profile(&self) -> ImpairmentProfile {
        self.state.current_profile()
    }

    /// Hot-swap the active [`ImpairmentProfile`] at runtime.
    pub fn set_profile(&self, profile: ImpairmentProfile) {
        self.state.set_profile(profile);
    }

    /// Trigger an immediate timed UDP blackout lasting `duration`.
    pub fn trigger_outage(&self, duration: Duration) {
        self.state.trigger_outage(duration);
    }

    /// Returns `true` if either a scripted [`OutageWindow`] or runtime outage is currently active.
    pub fn is_in_outage(&self) -> bool {
        self.state.is_in_outage()
    }

    /// Shared atomic telemetry counters.
    pub fn stats(&self) -> Arc<ImpairmentStats> {
        Arc::clone(&self.state.stats)
    }

    /// Gracefully stop the UDP proxy and close all per-client sessions.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.driver_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ImpairmentUdpProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.driver_task.take() {
            handle.abort();
        }
    }
}

async fn run_impair_udp_loop(
    front: Arc<UdpSocket>,
    state: Arc<SharedImpairmentState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut sessions: HashMap<SocketAddr, UdpSession> = HashMap::new();
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_DELAYED_UDP));
    let mut buf = vec![0u8; UDP_MAX_DATAGRAM];

    loop {
        let (n, client_addr) = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = front.recv_from(&mut buf) => match res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "impairment UDP recv_from error");
                    continue;
                }
            }
        };

        state.stats.total_packets.fetch_add(1, Ordering::Relaxed);
        let profile = state.current_profile();

        if state.is_in_outage() {
            state.stats.outage_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if profile.drop_client_to_server {
            state.stats.c2s_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let seq = state.c2s_seq.fetch_add(1, Ordering::Relaxed) + 1;
        if profile.loss_pct > 0 && should_drop_deterministic(seq, profile.loss_pct) {
            state.stats.loss_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let epoch = state.upstream_epoch.load(Ordering::Acquire);
        let needs_new = sessions.get(&client_addr).is_none_or(|s| s.epoch != epoch);

        let now = Instant::now();
        if needs_new {
            if let Some(old) = sessions.remove(&client_addr) {
                old.reply_task.abort();
            }
            if sessions.len() >= MAX_UDP_SESSIONS
                && let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_seen)
                    .map(|(k, _)| *k)
                && let Some(evicted) = sessions.remove(&oldest_key)
            {
                evicted.reply_task.abort();
            }

            let upstream = state.current_upstream();
            let bind_addr: SocketAddr = if upstream.is_ipv6() {
                "[::1]:0".parse().expect("valid ipv6 loopback")
            } else {
                "127.0.0.1:0".parse().expect("valid ipv4 loopback")
            };
            let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
                continue;
            };
            if up_sock.connect(upstream).await.is_err() {
                continue;
            }
            let up_sock = Arc::new(up_sock);
            let reply_task = spawn_impair_udp_reply_task(
                Arc::clone(&up_sock),
                Arc::clone(&front),
                client_addr,
                Arc::clone(&state),
                Arc::clone(&inflight),
                shutdown_rx.clone(),
            );
            state.stats.total_conns.fetch_add(1, Ordering::Relaxed);
            sessions.insert(
                client_addr,
                UdpSession {
                    upstream_sock: up_sock,
                    reply_task,
                    last_seen: now,
                    epoch,
                },
            );
        }

        let Some(sess) = sessions.get_mut(&client_addr) else {
            continue;
        };
        sess.last_seen = now;

        let delay = profile.compute_delay(seq, 0x0D0C_2500_0001_AA01);
        if delay.is_zero() {
            if sess.upstream_sock.send(&buf[..n]).await.is_ok() {
                state.stats.c2s_forwarded.fetch_add(1, Ordering::Relaxed);
                state
                    .stats
                    .c2s_bytes_forwarded
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        } else if let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() {
            state
                .stats
                .total_delay_ms_applied
                .fetch_add(delay.as_millis() as u64, Ordering::Relaxed);
            let pkt = buf[..n].to_vec();
            let sock = Arc::clone(&sess.upstream_sock);
            let st = Arc::clone(&state);
            let mut rx = shutdown_rx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                tokio::select! {
                    biased;
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(delay) => {}
                }
                if st.is_in_outage() {
                    st.stats.outage_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if sock.send(&pkt).await.is_ok() {
                    st.stats.c2s_forwarded.fetch_add(1, Ordering::Relaxed);
                    st.stats
                        .c2s_bytes_forwarded
                        .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                }
            });
        } else {
            state.stats.loss_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    for (_, sess) in sessions.drain() {
        sess.reply_task.abort();
    }
}

fn spawn_impair_udp_reply_task(
    up_sock: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client_addr: SocketAddr,
    state: Arc<SharedImpairmentState>,
    inflight: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; UDP_MAX_DATAGRAM];
        loop {
            let n = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = up_sock.recv(&mut rbuf) => match res {
                    Ok(n) => n,
                    Err(_) => break,
                }
            };

            state.stats.total_packets.fetch_add(1, Ordering::Relaxed);
            let profile = state.current_profile();

            if state.is_in_outage() {
                state.stats.outage_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if profile.drop_server_to_client {
                state.stats.s2c_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let seq = state.s2c_seq.fetch_add(1, Ordering::Relaxed) + 1;
            if profile.loss_pct > 0 && should_drop_deterministic(seq, profile.loss_pct) {
                state.stats.loss_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let delay = profile.compute_delay(seq, 0x0D05_2C00_0002_BB02);
            if delay.is_zero() {
                if front.send_to(&rbuf[..n], client_addr).await.is_ok() {
                    state.stats.s2c_forwarded.fetch_add(1, Ordering::Relaxed);
                    state
                        .stats
                        .s2c_bytes_forwarded
                        .fetch_add(n as u64, Ordering::Relaxed);
                }
            } else if let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() {
                state
                    .stats
                    .total_delay_ms_applied
                    .fetch_add(delay.as_millis() as u64, Ordering::Relaxed);
                let pkt = rbuf[..n].to_vec();
                let front_sock = Arc::clone(&front);
                let st = Arc::clone(&state);
                let mut rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        biased;
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                return;
                            }
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                    if st.is_in_outage() {
                        st.stats.outage_dropped.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    if front_sock.send_to(&pkt, client_addr).await.is_ok() {
                        st.stats.s2c_forwarded.fetch_add(1, Ordering::Relaxed);
                        st.stats
                            .s2c_bytes_forwarded
                            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    }
                });
            } else {
                state.stats.loss_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_tcp_echo() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.set_nodelay(true);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    async fn spawn_udp_echo() -> (SocketAddr, JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        (addr, task)
    }

    #[test]
    fn deterministic_jitter_stays_within_bounds_and_varies() {
        let p = ImpairmentProfile::clean()
            .with_delay_ms(40)
            .with_jitter_ms(15);
        let mut min_ms = u64::MAX;
        let mut max_ms = 0u64;
        for seq in 1..=200 {
            let ms = p.compute_delay(seq, 0x1234).as_millis() as u64;
            assert!((25..=55).contains(&ms), "out of bounds delay {ms}ms");
            min_ms = min_ms.min(ms);
            max_ms = max_ms.max(ms);
        }
        assert!(
            max_ms > min_ms,
            "jitter must produce deterministic variation"
        );
    }

    #[test]
    fn outage_window_boundary_semantics() {
        let p = ImpairmentProfile::clean()
            .with_outage(Duration::from_millis(500), Duration::from_secs(1));
        assert!(!p.is_scripted_outage_at(Duration::from_millis(499)));
        assert!(p.is_scripted_outage_at(Duration::from_millis(500)));
        assert!(p.is_scripted_outage_at(Duration::from_millis(1499)));
        assert!(!p.is_scripted_outage_at(Duration::from_millis(1500)));
        assert_eq!(
            p.next_scripted_outage_in(Duration::from_millis(200)),
            Some(Duration::from_millis(300))
        );
        assert_eq!(p.next_scripted_outage_in(Duration::from_millis(1600)), None);
    }

    #[tokio::test]
    async fn tcp_proxy_applies_latency_jitter_and_unidirectional_drops() {
        let (echo_addr, echo_task) = spawn_tcp_echo().await;
        let proxy = ImpairmentTcpProxy::start(
            echo_addr,
            ImpairmentProfile::clean()
                .with_delay_ms(30)
                .with_jitter_ms(5),
        )
        .await
        .unwrap();

        let started = Instant::now();
        let mut cli = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let _ = cli.set_nodelay(true);
        cli.write_all(b"latency-check").await.unwrap();
        let mut got = [0u8; 13];
        cli.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"latency-check");
        // Two one-way legs (c2s + s2c), each >= 25ms => >= 45ms RTT.
        assert!(
            started.elapsed() >= Duration::from_millis(45),
            "expected >=45ms RTT under 30±5ms one-way latency, got {:?}",
            started.elapsed()
        );
        assert!(proxy.stats().snapshot().total_delay_ms_applied >= 50);

        // Enable unidirectional server-to-client drop -> client sees silence while c2s still forwards.
        proxy.set_profile(ImpairmentProfile::clean().with_drop_server_to_client(true));
        cli.write_all(b"dropped-reply").await.unwrap();
        let mut probe = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(120), cli.read(&mut probe))
                .await
                .is_err(),
            "drop_server_to_client must drop replies"
        );
        assert!(proxy.stats().snapshot().s2c_dropped >= 1);

        // Enable unidirectional client-to-server drop -> client writes are dropped.
        proxy.set_profile(ImpairmentProfile::clean().with_drop_client_to_server(true));
        cli.write_all(b"dropped-request").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), cli.read(&mut probe))
                .await
                .is_err(),
            "drop_client_to_server must drop requests"
        );
        assert!(proxy.stats().snapshot().c2s_dropped >= 1);

        proxy.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn udp_proxy_enforces_deterministic_loss_and_scripted_outage_recovery() {
        let (echo_addr, echo_task) = spawn_udp_echo().await;
        // 50% deterministic loss on c2s + scripted 220ms outage starting at 180ms.
        let proxy = ImpairmentUdpProxy::start(
            echo_addr,
            ImpairmentProfile::clean()
                .with_loss_pct(50)
                .with_outage(Duration::from_millis(180), Duration::from_millis(220)),
        )
        .await
        .unwrap();

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut received = 0usize;
        let mut buf = [0u8; 64];
        for i in 0..10u8 {
            cli.send_to(&[0xAA, i], proxy.local_addr()).await.unwrap();
            if tokio::time::timeout(Duration::from_millis(12), cli.recv_from(&mut buf))
                .await
                .is_ok()
            {
                received += 1;
            }
        }
        assert!(
            (1..=9).contains(&received),
            "expected partial delivery under 50% loss, got {received}/10"
        );
        assert!(proxy.stats().snapshot().loss_dropped >= 4);

        // Wait into the scripted outage window (t ~ 220ms), switch loss to 0% so only outage drops.
        proxy.set_profile(
            ImpairmentProfile::clean()
                .with_outage(Duration::from_millis(180), Duration::from_millis(220)),
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            proxy.is_in_outage(),
            "must be inside scripted outage window"
        );
        cli.send_to(b"during-outage", proxy.local_addr())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), cli.recv_from(&mut buf))
                .await
                .is_err(),
            "packets during scripted outage must be dropped"
        );
        assert!(proxy.stats().snapshot().outage_dropped >= 1);

        // Wait past outage recovery (t > 400ms) -> traffic flows again cleanly!
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(!proxy.is_in_outage(), "scripted outage must have recovered");
        cli.send_to(b"after-recovery", proxy.local_addr())
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_millis(200), cli.recv_from(&mut buf))
            .await
            .expect("UDP must recover cleanly after scripted outage window")
            .unwrap();
        assert_eq!(&buf[..n], b"after-recovery");

        proxy.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn tcp_proxy_disconnects_on_outage_and_recovers_after_window() {
        let (echo_addr, echo_task) = spawn_tcp_echo().await;
        let proxy = ImpairmentTcpProxy::start(echo_addr, ImpairmentProfile::clean())
            .await
            .unwrap();

        let mut cli = TcpStream::connect(proxy.local_addr()).await.unwrap();
        cli.write_all(b"before").await.unwrap();
        let mut buf = [0u8; 6];
        cli.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"before");

        // Trigger a 200ms outage -> active connection must immediately close.
        proxy.trigger_outage(Duration::from_millis(200));
        let mut eof = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_millis(150), cli.read(&mut eof))
            .await
            .expect("active TCP stream must close promptly on Disconnect outage");
        assert!(matches!(res, Ok(0) | Err(_)));
        assert!(proxy.stats().snapshot().outage_disconnects >= 1);

        // After outage expires, new TCP connections succeed normally.
        tokio::time::sleep(Duration::from_millis(230)).await;
        let mut cli2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        cli2.write_all(b"after!").await.unwrap();
        cli2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after!");

        proxy.shutdown().await;
        echo_task.abort();
    }
}
