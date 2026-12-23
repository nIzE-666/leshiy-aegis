//! Asynchronous in-process TCP, UDP, and DNS adversarial TSPU censor proxies.
//!
//! All proxies bind loopback sockets without root privileges and support live
//! runtime policy switching via [`TspuTcpProxy::set_rule`] / [`TspuUdpProxy::set_rule`].

use crate::rules::{
    CensorRule, QUIC_VERSION_V1, QUIC_VERSION_V2, TspuStats, parse_quic_long_header_version,
    should_drop_deterministic, sni_found_intact_in_single_record,
};
use leshiy_dns::codec::{DnsMessage, RCODE_NOERROR, read_tcp_dns_message, write_tcp_dns_message};
use leshiy_tls::ja::{ClientHelloView, extract_client_hello_fields, ja4};
use leshiy_tls::record::read_client_hello_message;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, trace, warn};

/// Read buffer size per TCP relay iteration (4 KiB keeps single 12 KiB transfers under LTE
/// 8-packet limits while preserving fine-grained packet counting and byte-exact 16 KiB slicing).
const TCP_RELAY_CHUNK: usize = 4096;

/// Maximum UDP datagram buffer size.
const UDP_MAX_DATAGRAM: usize = 65_535;

/// Cap on concurrent per-client UDP session sockets kept open per proxy instance.
const MAX_UDP_SESSIONS: usize = 1024;

// ============================================================================
// Siberian Burst-Freeze Stateful Tracker (May–June 2026 wave model)
// ============================================================================

#[derive(Debug, Default)]
struct IpBurstState {
    recent_hellos: VecDeque<Instant>,
    frozen_until: Option<Instant>,
    last_ja4: Option<String>,
}

#[derive(Debug, Default)]
struct SiberianBurstTracker {
    per_ip: HashMap<IpAddr, IpBurstState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BurstDecision {
    Allow,
    BurstFreeze,
    FrozenDrop,
    PenaltyEscalated,
}

impl SiberianBurstTracker {
    fn clear(&mut self) {
        self.per_ip.clear();
    }

    fn evaluate(
        &mut self,
        ip: IpAddr,
        ja4_fp: String,
        max_hellos: usize,
        window: Duration,
        freeze_duration: Duration,
        penalty_duration: Duration,
    ) -> BurstDecision {
        let now = Instant::now();
        let entry = self.per_ip.entry(ip).or_default();

        if let Some(until) = entry.frozen_until {
            if now < until {
                let flapped = entry.last_ja4.as_deref().is_some_and(|prev| prev != ja4_fp);
                if flapped {
                    entry.frozen_until = Some(now + penalty_duration);
                    entry.last_ja4 = Some(ja4_fp);
                    return BurstDecision::PenaltyEscalated;
                }
                return BurstDecision::FrozenDrop;
            }
            // Freeze expired cleanly — start a fresh sliding window.
            entry.frozen_until = None;
            entry.recent_hellos.clear();
        }

        while let Some(&oldest) = entry.recent_hellos.front() {
            if now.saturating_duration_since(oldest) > window {
                entry.recent_hellos.pop_front();
            } else {
                break;
            }
        }

        entry.recent_hellos.push_back(now);
        entry.last_ja4 = Some(ja4_fp);

        if entry.recent_hellos.len() > max_hellos {
            entry.frozen_until = Some(now + freeze_duration);
            return BurstDecision::BurstFreeze;
        }

        BurstDecision::Allow
    }
}

// ============================================================================
// TspuTcpProxy
// ============================================================================

struct TcpProxyState {
    rule: RwLock<CensorRule>,
    stats: Arc<TspuStats>,
    burst: Mutex<SiberianBurstTracker>,
}

impl TcpProxyState {
    fn current_rule(&self) -> CensorRule {
        self.rule
            .read()
            .expect("tcp rule lock not poisoned")
            .clone()
    }
}

/// Asynchronous TCP censor proxy modeling TSPU 16 KiB silent freeze (`L4-25`/`L4-8`),
/// Siberian burst-freeze + JA4 flap escalation, stateless SNI RST injection,
/// post-quantum two-segment ClientHello drops, and mobile whitelist blocking.
pub struct TspuTcpProxy {
    local_addr: SocketAddr,
    upstream: SocketAddr,
    state: Arc<TcpProxyState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl TspuTcpProxy {
    /// Start a TCP censor proxy on an ephemeral `127.0.0.1:0` loopback port forwarding to `upstream`.
    pub async fn start(upstream: SocketAddr, rule: CensorRule) -> io::Result<Self> {
        let listen: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        Self::start_on(listen, upstream, rule).await
    }

    /// Start a TCP censor proxy bound to an explicit `listen` socket address.
    pub async fn start_on(
        listen: SocketAddr,
        upstream: SocketAddr,
        rule: CensorRule,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let local_addr = listener.local_addr()?;
        let state = Arc::new(TcpProxyState {
            rule: RwLock::new(rule),
            stats: Arc::new(TspuStats::new()),
            burst: Mutex::new(SiberianBurstTracker::default()),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            run_tcp_accept_loop(listener, upstream, task_state, shutdown_rx).await;
        });

        Ok(Self {
            local_addr,
            upstream,
            state,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Local listening address of this proxy.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Configured upstream destination address.
    pub fn upstream(&self) -> SocketAddr {
        self.upstream
    }

    /// Shared atomic telemetry counters.
    pub fn stats(&self) -> Arc<TspuStats> {
        Arc::clone(&self.state.stats)
    }

    /// Currently active [`CensorRule`].
    pub fn rule(&self) -> CensorRule {
        self.state.current_rule()
    }

    /// Hot-swap the active [`CensorRule`] at runtime (takes effect immediately for both new
    /// connections and already-open relay streams).
    pub fn set_rule(&self, new_rule: CensorRule) {
        *self.state.rule.write().expect("tcp rule lock not poisoned") = new_rule;
        self.state
            .burst
            .lock()
            .expect("burst lock not poisoned")
            .clear();
    }

    /// Gracefully stop the proxy and release all sockets (including silently frozen ones).
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for TspuTcpProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

async fn run_tcp_accept_loop(
    listener: TcpListener,
    upstream: SocketAddr,
    state: Arc<TcpProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns = JoinSet::new();

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((client, peer_addr)) => {
                        let _ = client.set_nodelay(true);
                        state.stats.total_tcp_conns.fetch_add(1, Ordering::Relaxed);
                        let conn_state = Arc::clone(&state);
                        let conn_shutdown = shutdown_rx.clone();
                        conns.spawn(async move {
                            handle_tcp_conn(client, peer_addr, upstream, conn_state, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "TSPU TCP accept error");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            // Reap finished connection tasks continuously to avoid unbounded memory growth.
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }

    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

/// Tear down a TCP connection with a genuine kernel TCP RST (`SO_LINGER = 0`).
fn inject_tcp_rst(stream: TcpStream) {
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    drop(stream);
}

/// Hold socket(s) open silently with NO FIN and NO RST until proxy shutdown is signaled.
async fn hold_silently_until_shutdown(mut shutdown_rx: watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

async fn handle_tcp_conn(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    upstream: SocketAddr,
    state: Arc<TcpProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let initial_rule = state.current_rule();

    let prebuffered: Vec<u8> = match initial_rule {
        CensorRule::MobileWhitelistDnsOnly {
            allowed_dns_tcp, ..
        } => {
            if allowed_dns_tcp == Some(upstream) {
                relay_dns_tcp_stream(client, upstream, Arc::clone(&state.stats), shutdown_rx).await;
                return;
            }
            state
                .stats
                .blocked_tcp_conns
                .fetch_add(1, Ordering::Relaxed);
            let _keep_open = client;
            hold_silently_until_shutdown(shutdown_rx).await;
            return;
        }

        CensorRule::SniUnfragmentedRst { blocked_sni } => {
            let mut first_seg = vec![0u8; 16_384];
            let n = match client.read(&mut first_seg).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            first_seg.truncate(n);

            if sni_found_intact_in_single_record(&first_seg, &blocked_sni) {
                debug!(
                    peer = %peer_addr,
                    sni = %blocked_sni,
                    "TSPU SniUnfragmentedRst matched single TLS record -> injecting TCP RST"
                );
                state.stats.sni_rst_injected.fetch_add(1, Ordering::Relaxed);
                state
                    .stats
                    .blocked_tcp_conns
                    .fetch_add(1, Ordering::Relaxed);
                inject_tcp_rst(client);
                return;
            }
            first_seg
        }

        CensorRule::PqTwoSegmentDrop {
            max_client_hello_bytes,
        } => {
            let (ch_payload, raw_wire) = match read_client_hello_message(&mut client).await {
                Ok(pair) => pair,
                Err(err) => {
                    trace!(peer = %peer_addr, error = %err, "PqTwoSegmentDrop: non-ClientHello or early EOF");
                    return;
                }
            };
            if !ch_payload.is_empty()
                && ch_payload[0] == 0x01
                && ch_payload.len() > max_client_hello_bytes
            {
                debug!(
                    peer = %peer_addr,
                    ch_bytes = ch_payload.len(),
                    limit = max_client_hello_bytes,
                    "TSPU PqTwoSegmentDrop silently dropping oversized ClientHello"
                );
                state
                    .stats
                    .pq_oversize_dropped
                    .fetch_add(1, Ordering::Relaxed);
                state
                    .stats
                    .blocked_tcp_conns
                    .fetch_add(1, Ordering::Relaxed);
                let _keep_open = client;
                hold_silently_until_shutdown(shutdown_rx).await;
                return;
            }
            raw_wire
        }

        CensorRule::SiberianBurstFreeze {
            max_hellos,
            window,
            freeze_duration,
            penalty_duration,
        } => {
            let (ch_payload, raw_wire) = match read_client_hello_message(&mut client).await {
                Ok(pair) => pair,
                Err(err) => {
                    trace!(peer = %peer_addr, error = %err, "SiberianBurstFreeze: non-ClientHello or early EOF");
                    return;
                }
            };
            if !ch_payload.is_empty()
                && ch_payload[0] == 0x01
                && let Ok(fields) = extract_client_hello_fields(&ch_payload)
            {
                let ja4_fp = ClientHelloView::parse(&ch_payload)
                    .map(|view| ja4(&view))
                    .unwrap_or_else(|_| "unknown".to_string());
                trace!(
                    peer = %peer_addr,
                    sni = ?fields.sni,
                    ja4 = %ja4_fp,
                    "SiberianBurstFreeze inspected ClientHello"
                );
                let decision = state
                    .burst
                    .lock()
                    .expect("burst lock not poisoned")
                    .evaluate(
                        peer_addr.ip(),
                        ja4_fp,
                        max_hellos,
                        window,
                        freeze_duration,
                        penalty_duration,
                    );
                match decision {
                    BurstDecision::Allow => {}
                    BurstDecision::BurstFreeze => {
                        state.stats.burst_freezes.fetch_add(1, Ordering::Relaxed);
                        state
                            .stats
                            .blocked_tcp_conns
                            .fetch_add(1, Ordering::Relaxed);
                        let _keep_open = client;
                        hold_silently_until_shutdown(shutdown_rx).await;
                        return;
                    }
                    BurstDecision::FrozenDrop => {
                        state
                            .stats
                            .blocked_tcp_conns
                            .fetch_add(1, Ordering::Relaxed);
                        let _keep_open = client;
                        hold_silently_until_shutdown(shutdown_rx).await;
                        return;
                    }
                    BurstDecision::PenaltyEscalated => {
                        state
                            .stats
                            .penalty_escalations
                            .fetch_add(1, Ordering::Relaxed);
                        state
                            .stats
                            .blocked_tcp_conns
                            .fetch_add(1, Ordering::Relaxed);
                        let _keep_open = client;
                        hold_silently_until_shutdown(shutdown_rx).await;
                        return;
                    }
                }
            }
            raw_wire
        }

        CensorRule::Passthrough
        | CensorRule::UdpBlackout
        | CensorRule::QuicV1SniBlock { .. }
        | CensorRule::Tcp16KbSilentFreeze { .. } => Vec::new(),
    };

    let mut upstream_stream = match TcpStream::connect(upstream).await {
        Ok(s) => s,
        Err(err) => {
            debug!(upstream = %upstream, error = %err, "TSPU TCP upstream connect failed");
            return;
        }
    };
    let _ = upstream_stream.set_nodelay(true);

    if !prebuffered.is_empty() && upstream_stream.write_all(&prebuffered).await.is_err() {
        return;
    }

    relay_tcp_bidirectional(
        client,
        upstream_stream,
        upstream,
        prebuffered.len(),
        usize::from(!prebuffered.is_empty()),
        state,
        shutdown_rx,
    )
    .await;
}

async fn relay_tcp_bidirectional(
    client: TcpStream,
    upstream_stream: TcpStream,
    upstream_addr: SocketAddr,
    initial_c2s_bytes: usize,
    initial_c2s_pkts: usize,
    state: Arc<TcpProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let (cli_r, cli_w) = client.into_split();
    let (up_r, up_w) = upstream_stream.into_split();

    let frozen = Arc::new(AtomicBool::new(false));
    let freeze_notify = Arc::new(Notify::new());

    let c2s = relay_one_direction(
        cli_r,
        up_w,
        upstream_addr,
        initial_c2s_bytes,
        initial_c2s_pkts,
        Arc::clone(&state),
        Arc::clone(&frozen),
        Arc::clone(&freeze_notify),
        shutdown_rx.clone(),
    );
    let s2c = relay_one_direction(
        up_r,
        cli_w,
        upstream_addr,
        0,
        0,
        state,
        frozen,
        freeze_notify,
        shutdown_rx,
    );

    let _ = tokio::join!(c2s, s2c);
}

#[allow(clippy::too_many_arguments)]
async fn relay_one_direction(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    upstream_addr: SocketAddr,
    mut dir_bytes: usize,
    mut dir_pkts: usize,
    state: Arc<TcpProxyState>,
    frozen: Arc<AtomicBool>,
    freeze_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; TCP_RELAY_CHUNK];

    loop {
        if frozen.load(Ordering::Acquire) {
            hold_silently_until_shutdown(shutdown_rx).await;
            return;
        }

        let read_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            _ = freeze_notify.notified() => {
                hold_silently_until_shutdown(shutdown_rx).await;
                return;
            }
            res = reader.read(&mut buf) => res,
        };

        let n = match read_res {
            Ok(0) => {
                if !frozen.load(Ordering::Acquire) {
                    let _ = writer.shutdown().await;
                }
                return;
            }
            Ok(n) => n,
            Err(_) => return,
        };

        // Re-read active rule on every chunk to support hot runtime rule switching.
        match state.current_rule() {
            CensorRule::Tcp16KbSilentFreeze {
                byte_limit,
                packet_limit,
            } => {
                if frozen.load(Ordering::Acquire) {
                    hold_silently_until_shutdown(shutdown_rx).await;
                    return;
                }

                let next_pkts = dir_pkts.saturating_add(1);
                let byte_exceeded = byte_limit > 0 && dir_bytes.saturating_add(n) > byte_limit;
                let pkt_exceeded = packet_limit > 0 && next_pkts > packet_limit;

                if byte_exceeded {
                    let allow = byte_limit.saturating_sub(dir_bytes);
                    if allow > 0 {
                        let _ = writer.write_all(&buf[..allow]).await;
                    }
                    trigger_silent_freeze(&state.stats, &frozen, &freeze_notify, true);
                    hold_silently_until_shutdown(shutdown_rx).await;
                    return;
                }

                if pkt_exceeded {
                    trigger_silent_freeze(&state.stats, &frozen, &freeze_notify, true);
                    hold_silently_until_shutdown(shutdown_rx).await;
                    return;
                }

                dir_bytes = dir_bytes.saturating_add(n);
                dir_pkts = next_pkts;
                if writer.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }

            CensorRule::MobileWhitelistDnsOnly {
                allowed_dns_tcp, ..
            } if allowed_dns_tcp != Some(upstream_addr) => {
                trigger_silent_freeze(&state.stats, &frozen, &freeze_notify, false);
                hold_silently_until_shutdown(shutdown_rx).await;
                return;
            }

            _ => {
                dir_bytes = dir_bytes.saturating_add(n);
                dir_pkts = dir_pkts.saturating_add(1);
                if writer.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

fn trigger_silent_freeze(
    stats: &TspuStats,
    frozen: &AtomicBool,
    freeze_notify: &Notify,
    is_16kb_freeze: bool,
) {
    if !frozen.swap(true, Ordering::AcqRel) {
        if is_16kb_freeze {
            stats.frozen_16kb_conns.fetch_add(1, Ordering::Relaxed);
        }
        stats.blocked_tcp_conns.fetch_add(1, Ordering::Relaxed);
        freeze_notify.notify_waiters();
    }
}

async fn relay_dns_tcp_stream(
    client: TcpStream,
    upstream: SocketAddr,
    stats: Arc<TspuStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(upstream_stream) = TcpStream::connect(upstream).await else {
        return;
    };
    let _ = upstream_stream.set_nodelay(true);

    let (mut cli_r, mut cli_w) = client.into_split();
    let (mut up_r, mut up_w) = upstream_stream.into_split();

    let c2s_stats = Arc::clone(&stats);
    let mut c2s_shutdown = shutdown_rx.clone();
    let c2s = async move {
        loop {
            let msg = tokio::select! {
                _ = c2s_shutdown.changed() => {
                    if *c2s_shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = read_tcp_dns_message(&mut cli_r) => match res {
                    Ok(m) => m,
                    Err(_) => break,
                }
            };
            c2s_stats
                .dns_queries_forwarded
                .fetch_add(1, Ordering::Relaxed);
            if write_tcp_dns_message(&mut up_w, &msg).await.is_err() {
                break;
            }
        }
        let _ = up_w.shutdown().await;
    };

    let s2c = async move {
        loop {
            let msg = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = read_tcp_dns_message(&mut up_r) => match res {
                    Ok(m) => m,
                    Err(_) => break,
                }
            };
            if write_tcp_dns_message(&mut cli_w, &msg).await.is_err() {
                break;
            }
        }
        let _ = cli_w.shutdown().await;
    };

    let _ = tokio::join!(c2s, s2c);
}

// ============================================================================
// TspuUdpProxy
// ============================================================================

struct UdpProxyState {
    rule: RwLock<CensorRule>,
    stats: Arc<TspuStats>,
    quic_bans: Mutex<HashMap<SocketAddr, Instant>>,
    dns_seq: AtomicU64,
}

impl UdpProxyState {
    fn current_rule(&self) -> CensorRule {
        self.rule
            .read()
            .expect("udp rule lock not poisoned")
            .clone()
    }

    fn is_client_banned(&self, client: SocketAddr) -> bool {
        let now = Instant::now();
        let mut bans = self.quic_bans.lock().expect("quic_bans lock not poisoned");
        match bans.get(&client).copied() {
            Some(until) if now < until => true,
            Some(_) => {
                bans.remove(&client);
                false
            }
            None => false,
        }
    }
}

struct UdpClientSession {
    upstream_sock: Arc<UdpSocket>,
    reply_task: JoinHandle<()>,
    last_seen: Instant,
}

/// Asynchronous multi-client UDP censor proxy modeling UDP Blackout, QUICv1 SNI blocking with
/// FOCI 2026 4-tuple residual ban + timer refresh (while letting QUICv2 `0x6b33_43cf` pass),
/// and mobile whitelist DNS-only enforcement.
pub struct TspuUdpProxy {
    local_addr: SocketAddr,
    upstream: SocketAddr,
    state: Arc<UdpProxyState>,
    shutdown_tx: watch::Sender<bool>,
    driver_task: Option<JoinHandle<()>>,
}

impl TspuUdpProxy {
    /// Start a UDP censor proxy on `127.0.0.1:0` forwarding to `upstream`.
    pub async fn start(upstream: SocketAddr, rule: CensorRule) -> io::Result<Self> {
        let listen: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        Self::start_on(listen, upstream, rule).await
    }

    /// Start a UDP censor proxy bound to an explicit `listen` socket address.
    pub async fn start_on(
        listen: SocketAddr,
        upstream: SocketAddr,
        rule: CensorRule,
    ) -> io::Result<Self> {
        let front = Arc::new(UdpSocket::bind(listen).await?);
        let local_addr = front.local_addr()?;
        let state = Arc::new(UdpProxyState {
            rule: RwLock::new(rule),
            stats: Arc::new(TspuStats::new()),
            quic_bans: Mutex::new(HashMap::new()),
            dns_seq: AtomicU64::new(0),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let driver_task = tokio::spawn(async move {
            run_udp_proxy_loop(front, upstream, task_state, shutdown_rx).await;
        });

        Ok(Self {
            local_addr,
            upstream,
            state,
            shutdown_tx,
            driver_task: Some(driver_task),
        })
    }

    /// Local listening address of this proxy.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Configured upstream destination address.
    pub fn upstream(&self) -> SocketAddr {
        self.upstream
    }

    /// Shared atomic telemetry counters.
    pub fn stats(&self) -> Arc<TspuStats> {
        Arc::clone(&self.state.stats)
    }

    /// Currently active [`CensorRule`].
    pub fn rule(&self) -> CensorRule {
        self.state.current_rule()
    }

    /// Hot-swap the active [`CensorRule`] at runtime and clear stale 4-tuple bans.
    pub fn set_rule(&self, new_rule: CensorRule) {
        *self.state.rule.write().expect("udp rule lock not poisoned") = new_rule;
        self.state
            .quic_bans
            .lock()
            .expect("quic_bans lock not poisoned")
            .clear();
    }

    /// Number of currently active (non-expired) QUICv1 4-tuple residual bans.
    pub fn active_quic_bans(&self) -> usize {
        let now = Instant::now();
        let mut bans = self
            .state
            .quic_bans
            .lock()
            .expect("quic_bans lock not poisoned");
        bans.retain(|_, until| now < *until);
        bans.len()
    }

    /// Gracefully stop the UDP proxy and close all per-client sessions.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.driver_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for TspuUdpProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.driver_task.take() {
            handle.abort();
        }
    }
}

async fn run_udp_proxy_loop(
    front: Arc<UdpSocket>,
    upstream: SocketAddr,
    state: Arc<UdpProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut sessions: HashMap<SocketAddr, UdpClientSession> = HashMap::new();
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
                    warn!(error = %err, "TSPU UDP recv_from error");
                    continue;
                }
            }
        };

        state
            .stats
            .total_udp_packets
            .fetch_add(1, Ordering::Relaxed);
        let pkt = &buf[..n];
        let rule = state.current_rule();

        match rule {
            CensorRule::UdpBlackout => {
                // Drop 100% of UDP packets silently.
                continue;
            }

            CensorRule::QuicV1SniBlock { residual_ban } => {
                let now = Instant::now();
                let should_drop = {
                    let mut bans = state.quic_bans.lock().expect("quic_bans lock not poisoned");
                    if let Some(until) = bans.get_mut(&client_addr) {
                        if now < *until {
                            // Exact FOCI 2026 residual ban model: retries refresh the ban timer.
                            *until = now + residual_ban;
                            true
                        } else {
                            bans.remove(&client_addr);
                            false
                        }
                    } else {
                        false
                    }
                };

                if should_drop {
                    state.stats.quicv1_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                if let Some(version) = parse_quic_long_header_version(pkt) {
                    if version == QUIC_VERSION_V1 {
                        state
                            .quic_bans
                            .lock()
                            .expect("quic_bans lock not poisoned")
                            .insert(client_addr, now + residual_ban);
                        state.stats.quicv1_dropped.fetch_add(1, Ordering::Relaxed);
                        debug!(
                            client = %client_addr,
                            ban_ms = residual_ban.as_millis(),
                            "TSPU QuicV1SniBlock dropped QUICv1 packet and banned 4-tuple"
                        );
                        continue;
                    } else if version == QUIC_VERSION_V2 {
                        state.stats.quicv2_passed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            CensorRule::MobileWhitelistDnsOnly {
                allowed_dns_udp,
                udp_loss_pct,
                force_udp_tc1,
                ..
            } => {
                if allowed_dns_udp != Some(upstream) {
                    // Direct VPN UDP blocked 100% under mobile whitelist.
                    continue;
                }
                let seq = state.dns_seq.fetch_add(1, Ordering::Relaxed) + 1;
                if should_drop_deterministic(seq, udp_loss_pct) {
                    state
                        .stats
                        .dns_queries_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if force_udp_tc1 {
                    if let Some(tc_reply) = build_forced_tc1_reply(pkt) {
                        let _ = front.send_to(&tc_reply, client_addr).await;
                    }
                    state
                        .stats
                        .dns_queries_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                state
                    .stats
                    .dns_queries_forwarded
                    .fetch_add(1, Ordering::Relaxed);
            }

            CensorRule::Passthrough
            | CensorRule::Tcp16KbSilentFreeze { .. }
            | CensorRule::SiberianBurstFreeze { .. }
            | CensorRule::SniUnfragmentedRst { .. }
            | CensorRule::PqTwoSegmentDrop { .. } => {}
        }

        // Ensure a dedicated per-client upstream socket exists (preserves 4-tuple isolation for QUIC).
        let now = Instant::now();
        if !sessions.contains_key(&client_addr) {
            if sessions.len() >= MAX_UDP_SESSIONS
                && let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_seen)
                    .map(|(k, _)| *k)
                && let Some(evicted) = sessions.remove(&oldest_key)
            {
                evicted.reply_task.abort();
            }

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
            let reply_task = spawn_udp_reply_task(
                Arc::clone(&up_sock),
                Arc::clone(&front),
                client_addr,
                upstream,
                Arc::clone(&state),
                shutdown_rx.clone(),
            );
            sessions.insert(
                client_addr,
                UdpClientSession {
                    upstream_sock: up_sock,
                    reply_task,
                    last_seen: now,
                },
            );
        }

        if let Some(sess) = sessions.get_mut(&client_addr) {
            sess.last_seen = now;
            let _ = sess.upstream_sock.send(pkt).await;
        }
    }

    for (_, sess) in sessions.drain() {
        sess.reply_task.abort();
    }
}

fn spawn_udp_reply_task(
    up_sock: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client_addr: SocketAddr,
    upstream: SocketAddr,
    state: Arc<UdpProxyState>,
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

            match state.current_rule() {
                CensorRule::UdpBlackout => continue,
                CensorRule::QuicV1SniBlock { .. } if state.is_client_banned(client_addr) => {
                    continue;
                }
                CensorRule::MobileWhitelistDnsOnly {
                    allowed_dns_udp, ..
                } if allowed_dns_udp != Some(upstream) => continue,
                _ => {}
            }

            let _ = front.send_to(&rbuf[..n], client_addr).await;
        }
    })
}

fn build_forced_tc1_reply(query_bytes: &[u8]) -> Option<Vec<u8>> {
    let query = DnsMessage::decode(query_bytes).ok()?;
    let tc_resp = DnsMessage::new_response(
        &query,
        RCODE_NOERROR,
        Vec::new(),
        true,
        query.edns0_payload_size(),
    );
    tc_resp.encode().ok()
}

// ============================================================================
// TspuDnsProxy
// ============================================================================

struct DnsProxyState {
    stats: Arc<TspuStats>,
    loss_pct: AtomicU8,
    force_tc1: AtomicBool,
    udp_seq: AtomicU64,
}

/// Dedicated adversarial DNS censor proxy for testing `leshiy-dns` (UDP/53 with deterministic
/// packet loss and/or forced `TC=1` truncation + RFC 7766 TCP/53 fallback).
pub struct TspuDnsProxy {
    udp_local_addr: Option<SocketAddr>,
    tcp_local_addr: Option<SocketAddr>,
    state: Arc<DnsProxyState>,
    shutdown_tx: watch::Sender<bool>,
    udp_task: Option<JoinHandle<()>>,
    tcp_task: Option<JoinHandle<()>>,
}

impl TspuDnsProxy {
    /// Start an adversarial DNS proxy on ephemeral loopback ports (`127.0.0.1:0`) fronting the
    /// supplied optional UDP and/or TCP upstream DNS resolvers.
    pub async fn start(
        upstream_udp: Option<SocketAddr>,
        upstream_tcp: Option<SocketAddr>,
        loss_pct: u8,
        force_tc1: bool,
    ) -> io::Result<Self> {
        let ephem: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        Self::start_on(
            upstream_udp.map(|_| ephem),
            upstream_udp,
            upstream_tcp.map(|_| ephem),
            upstream_tcp,
            loss_pct,
            force_tc1,
        )
        .await
    }

    /// Start an adversarial DNS proxy bound to explicit UDP and/or TCP listen addresses.
    pub async fn start_on(
        listen_udp: Option<SocketAddr>,
        upstream_udp: Option<SocketAddr>,
        listen_tcp: Option<SocketAddr>,
        upstream_tcp: Option<SocketAddr>,
        loss_pct: u8,
        force_tc1: bool,
    ) -> io::Result<Self> {
        let state = Arc::new(DnsProxyState {
            stats: Arc::new(TspuStats::new()),
            loss_pct: AtomicU8::new(loss_pct.min(100)),
            force_tc1: AtomicBool::new(force_tc1),
            udp_seq: AtomicU64::new(0),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (udp_local_addr, udp_task) = match (listen_udp, upstream_udp) {
            (Some(bind), Some(up)) => {
                let front = Arc::new(UdpSocket::bind(bind).await?);
                let addr = front.local_addr()?;
                let st = Arc::clone(&state);
                let rx = shutdown_rx.clone();
                let handle = tokio::spawn(async move {
                    run_dns_udp_loop(front, up, st, rx).await;
                });
                (Some(addr), Some(handle))
            }
            _ => (None, None),
        };

        let (tcp_local_addr, tcp_task) = match (listen_tcp, upstream_tcp) {
            (Some(bind), Some(up)) => {
                let listener = TcpListener::bind(bind).await?;
                let addr = listener.local_addr()?;
                let st = Arc::clone(&state);
                let rx = shutdown_rx;
                let handle = tokio::spawn(async move {
                    run_dns_tcp_loop(listener, up, st, rx).await;
                });
                (Some(addr), Some(handle))
            }
            _ => (None, None),
        };

        Ok(Self {
            udp_local_addr,
            tcp_local_addr,
            state,
            shutdown_tx,
            udp_task,
            tcp_task,
        })
    }

    /// Local UDP/53 proxy address if UDP proxying was enabled.
    pub fn udp_local_addr(&self) -> Option<SocketAddr> {
        self.udp_local_addr
    }

    /// Local TCP/53 (RFC 7766) proxy address if TCP proxying was enabled.
    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_local_addr
    }

    /// Shared atomic telemetry counters.
    pub fn stats(&self) -> Arc<TspuStats> {
        Arc::clone(&self.state.stats)
    }

    /// Current deterministic UDP packet loss percentage (`0..=100`).
    pub fn loss_pct(&self) -> u8 {
        self.state.loss_pct.load(Ordering::Relaxed)
    }

    /// Update UDP packet loss percentage at runtime.
    pub fn set_loss_pct(&self, loss_pct: u8) {
        self.state
            .loss_pct
            .store(loss_pct.min(100), Ordering::Relaxed);
    }

    /// Whether UDP queries are answered with synthetic `TC=1` truncation.
    pub fn force_tc1(&self) -> bool {
        self.state.force_tc1.load(Ordering::Relaxed)
    }

    /// Toggle synthetic `TC=1` truncation at runtime.
    pub fn set_force_tc1(&self, force_tc1: bool) {
        self.state.force_tc1.store(force_tc1, Ordering::Relaxed);
    }

    /// Gracefully stop both UDP and TCP DNS proxy tasks.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.udp_task.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.tcp_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for TspuDnsProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.udp_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.tcp_task.take() {
            handle.abort();
        }
    }
}

async fn run_dns_udp_loop(
    front: Arc<UdpSocket>,
    upstream: SocketAddr,
    state: Arc<DnsProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut sessions: HashMap<SocketAddr, UdpClientSession> = HashMap::new();
    let mut buf = vec![0u8; 4096];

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
                Err(_) => continue,
            }
        };

        state
            .stats
            .total_udp_packets
            .fetch_add(1, Ordering::Relaxed);
        let pkt = &buf[..n];

        let seq = state.udp_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let loss = state.loss_pct.load(Ordering::Relaxed);
        if should_drop_deterministic(seq, loss) {
            state
                .stats
                .dns_queries_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        if state.force_tc1.load(Ordering::Relaxed) {
            if let Some(tc_reply) = build_forced_tc1_reply(pkt) {
                let _ = front.send_to(&tc_reply, client_addr).await;
            }
            state
                .stats
                .dns_queries_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let now = Instant::now();
        if !sessions.contains_key(&client_addr) {
            if sessions.len() >= MAX_UDP_SESSIONS
                && let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_seen)
                    .map(|(k, _)| *k)
                && let Some(evicted) = sessions.remove(&oldest_key)
            {
                evicted.reply_task.abort();
            }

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
            let reply_up = Arc::clone(&up_sock);
            let reply_front = Arc::clone(&front);
            let mut reply_shutdown = shutdown_rx.clone();
            let reply_task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    let rn = tokio::select! {
                        biased;
                        _ = reply_shutdown.changed() => {
                            if *reply_shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = reply_up.recv(&mut rbuf) => match res {
                            Ok(rn) => rn,
                            Err(_) => break,
                        }
                    };
                    let _ = reply_front.send_to(&rbuf[..rn], client_addr).await;
                }
            });
            sessions.insert(
                client_addr,
                UdpClientSession {
                    upstream_sock: up_sock,
                    reply_task,
                    last_seen: now,
                },
            );
        }

        if let Some(sess) = sessions.get_mut(&client_addr) {
            sess.last_seen = now;
            state
                .stats
                .dns_queries_forwarded
                .fetch_add(1, Ordering::Relaxed);
            let _ = sess.upstream_sock.send(pkt).await;
        }
    }

    for (_, sess) in sessions.drain() {
        sess.reply_task.abort();
    }
}

async fn run_dns_tcp_loop(
    listener: TcpListener,
    upstream: SocketAddr,
    state: Arc<DnsProxyState>,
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
                if let Ok((client, _)) = accepted {
                    let _ = client.set_nodelay(true);
                    state.stats.total_tcp_conns.fetch_add(1, Ordering::Relaxed);
                    let stats = Arc::clone(&state.stats);
                    let rx = shutdown_rx.clone();
                    conns.spawn(async move {
                        relay_dns_tcp_stream(client, upstream, stats, rx).await;
                    });
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}
