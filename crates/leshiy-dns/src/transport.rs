//! Multipath UDP/53 + TCP/53 (RFC 7766) DNS tunnel carrier implementing
//! `leshiy_core::transport::{FrameRead, FrameWrite}` so `leshiy_core::mux::Mux`
//! runs transparently over Tier-4 emergency DNS transport.

use crate::auth::DnsCredentialStore;
use crate::codec::{
    DNS_HEADER_LEN, DnsMessage, EDNS0_DEFAULT_UDP_PAYLOAD_SIZE, LEGACY_UDP_PAYLOAD_SIZE,
    RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RecordType, ResourceRecord, decode_qname,
    encode_qname, max_qname_payload_bytes, read_tcp_dns_message, write_tcp_dns_message,
};
use crate::crypto::{
    CryptoRole, DnsSessionCrypto, FLAG_ACK, FLAG_CLOSE, FLAG_DATA, FLAG_INIT, FLAG_MORE, FLAG_POLL,
    PACKET_OVERHEAD, PacketHeader,
};
use crate::error::{DnsError, Result};
use crate::fountain::{
    FountainDecoder, FountainDroplet, FountainEncoder, ServerManifest, build_fountain_query,
    parse_fountain_query_hint,
};
use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::VerifyingKey;
use leshiy_core::frame::{Frame, MAX_PLAINTEXT};
use leshiy_core::transport::{FrameRead, FrameWrite};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, trace, warn};

/// Inner reliable-segment header length inside AEAD plaintext (`seg_seq: u32`).
const SEG_HEADER_LEN: usize = 4;

/// Maximum encoded `leshiy_core::frame::Frame` length (`5B header + MAX_PLAINTEXT`).
const MAX_ENCODED_FRAME_LEN: usize = MAX_PLAINTEXT + 5;

/// Upper bound on out-of-order segments buffered per session.
const MAX_OOO_SEGMENTS: usize = 256;

/// Channel capacity for inbound/outbound `Frame` queues.
const FRAME_CHANNEL_CAPACITY: usize = 512;

/// Small RAII guard that aborts a spawned Tokio task on drop.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Shared lifetime token keeping the client driver task alive while either
/// [`DnsFrameReader`] or [`DnsFrameWriter`] exists.
struct ClientDriverGuard {
    shutdown_tx: watch::Sender<bool>,
    _driver: AbortOnDrop,
}

impl Drop for ClientDriverGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Transport protocol policy for a single [`ResolverEndpoint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolverTransport {
    /// Strict UDP/53 only.
    Udp,
    /// Strict TCP/53 (RFC 7766) — bypasses MSK-IX UDP/53 DNAT and `TC=1` truncation.
    Tcp,
    /// Prefer UDP/53, automatically escalating to TCP/53 (RFC 7766) on `TC=1`.
    UdpWithTcpFallback,
}

/// Single DNS resolver / authoritative server endpoint for client routing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverEndpoint {
    /// Primary socket address (UDP for `Udp`/`UdpWithTcpFallback`, TCP for `Tcp`).
    pub addr: SocketAddr,
    /// Optional separate TCP/53 address used when escalating from UDP on `TC=1`.
    /// Defaults to `addr` when `None`.
    pub tcp_addr: Option<SocketAddr>,
    pub transport: ResolverTransport,
}

impl ResolverEndpoint {
    pub fn udp(addr: SocketAddr) -> Self {
        Self {
            addr,
            tcp_addr: None,
            transport: ResolverTransport::Udp,
        }
    }

    pub fn tcp(addr: SocketAddr) -> Self {
        Self {
            addr,
            tcp_addr: Some(addr),
            transport: ResolverTransport::Tcp,
        }
    }

    pub fn auto(addr: SocketAddr) -> Self {
        Self {
            addr,
            tcp_addr: None,
            transport: ResolverTransport::UdpWithTcpFallback,
        }
    }

    pub fn udp_with_tcp(udp_addr: SocketAddr, tcp_addr: SocketAddr) -> Self {
        Self {
            addr: udp_addr,
            tcp_addr: Some(tcp_addr),
            transport: ResolverTransport::UdpWithTcpFallback,
        }
    }
}

/// DNS carrier transport mode for [`DnsTunnelClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsTransportMode {
    /// UDP/53 to a single resolver (with optional automatic TCP/53 fallback on `TC=1`).
    Udp(SocketAddr),
    /// RFC 7766 TCP/53 (2-byte big-endian length prefix per DNS message).
    Tcp(SocketAddr),
    /// Concurrent pool of resolvers with RTT/health scoring and automatic failover.
    Multipath(Vec<ResolverEndpoint>),
}

/// Client configuration for [`DnsTunnelClient`].
#[derive(Clone, Debug)]
pub struct DnsClientConfig {
    pub base_domain: String,
    pub psk: Vec<u8>,
    pub mode: DnsTransportMode,
    /// Explicit session ID, or `None` to draw a random non-zero `u32` via `OsRng`.
    pub session_id: Option<u32>,
    /// DNS QTYPE used for tunnel queries (default: `RecordType::Txt`).
    pub qtype: RecordType,
    /// Advertised EDNS0 UDP payload size (default: `1232`).
    pub edns0_payload_size: u16,
    /// Automatically escalate a UDP endpoint to TCP/53 (RFC 7766) when `TC=1` is received.
    pub auto_tcp_on_truncation: bool,
    /// Optional TCP/53 address override used when `mode` is `DnsTransportMode::Udp(_)`
    /// and the server's TCP listener is bound to a different port.
    pub tcp_fallback_addr: Option<SocketAddr>,
    /// Maximum concurrent DNS queries in flight (default: `4`).
    pub max_in_flight: usize,
    /// Reliable ARQ send window in segments (default: `16`).
    pub window_size: usize,
    /// Per-query network timeout (default: `800ms`).
    pub query_timeout: Duration,
    /// Overall timeout for initial session establishment during `connect()` (default: `5s`).
    pub connect_timeout: Duration,
    /// Minimum ARQ retransmission timeout (default: `120ms`).
    pub rto_min: Duration,
    /// Maximum ARQ retransmission timeout (default: `2000ms`).
    pub rto_max: Duration,
    /// Fast burst polling interval while traffic is active (default: `20ms`).
    pub fast_poll_interval: Duration,
    /// Maximum idle polling interval after smooth backoff (default: `1500ms`).
    pub max_poll_interval: Duration,
    /// Consecutive failures before placing a resolver in unhealthy cooldown (default: `2`).
    pub unhealthy_threshold: u32,
    /// Cooldown duration for an unhealthy resolver before re-probing (default: `5s`).
    pub unhealthy_cooldown: Duration,
    /// Optional cap on uplink segment payload bytes (automatically bounded by QNAME limit).
    pub max_uplink_segment: Option<usize>,
}

impl DnsClientConfig {
    pub fn new(base_domain: impl Into<String>, psk: Vec<u8>, mode: DnsTransportMode) -> Self {
        Self {
            base_domain: base_domain.into(),
            psk,
            mode,
            session_id: None,
            qtype: RecordType::Txt,
            edns0_payload_size: EDNS0_DEFAULT_UDP_PAYLOAD_SIZE,
            auto_tcp_on_truncation: true,
            tcp_fallback_addr: None,
            max_in_flight: 4,
            window_size: 16,
            query_timeout: Duration::from_millis(800),
            connect_timeout: Duration::from_secs(5),
            rto_min: Duration::from_millis(120),
            rto_max: Duration::from_millis(2000),
            fast_poll_interval: Duration::from_millis(20),
            max_poll_interval: Duration::from_millis(1500),
            unhealthy_threshold: 2,
            unhealthy_cooldown: Duration::from_secs(5),
            max_uplink_segment: None,
        }
    }
}

/// Optional Fountain Bootstrap zone served directly by [`DnsTunnelServer`].
#[derive(Clone, Debug)]
pub struct BootstrapZone {
    pub domain: String,
    pub encoder: Arc<FountainEncoder>,
}

/// Authoritative server configuration for [`DnsTunnelServer`].
#[derive(Clone, Debug)]
pub struct DnsServerConfig {
    pub base_domain: String,
    pub psk: Vec<u8>,
    pub udp_bind: Option<SocketAddr>,
    pub tcp_bind: Option<SocketAddr>,
    /// Maximum downlink segment payload per TXT response (default: `512`, fits comfortably in 1232B EDNS0).
    pub max_downlink_segment: usize,
    /// Maximum UDP DNS wire response size before returning `TC=1` (default: `1232`).
    pub max_udp_response_bytes: usize,
    /// Always set `TC=1` on UDP tunnel replies to force RFC 7766 TCP/53 fallback (useful for lab/testing).
    pub force_udp_truncation: bool,
    /// Reliable ARQ send window in segments (default: `16`).
    pub window_size: usize,
    /// Minimum ARQ retransmission timeout (default: `120ms`).
    pub rto_min: Duration,
    /// Maximum ARQ retransmission timeout (default: `2000ms`).
    pub rto_max: Duration,
    /// Idle session eviction timeout (default: `120s`).
    pub session_timeout: Duration,
    /// Maximum concurrent authenticated sessions (default: `1024`).
    pub max_sessions: usize,
    /// Optional Fountain Bootstrap zone served alongside tunnel traffic.
    pub bootstrap_zone: Option<BootstrapZone>,
}

impl DnsServerConfig {
    pub fn new(
        base_domain: impl Into<String>,
        psk: Vec<u8>,
        udp_bind: Option<SocketAddr>,
        tcp_bind: Option<SocketAddr>,
    ) -> Self {
        Self {
            base_domain: base_domain.into(),
            psk,
            udp_bind,
            tcp_bind,
            max_downlink_segment: 512,
            max_udp_response_bytes: usize::from(EDNS0_DEFAULT_UDP_PAYLOAD_SIZE),
            force_udp_truncation: false,
            window_size: 16,
            rto_min: Duration::from_millis(120),
            rto_max: Duration::from_millis(2000),
            session_timeout: Duration::from_secs(120),
            max_sessions: 1024,
            bootstrap_zone: None,
        }
    }
}

/// Snapshot of a single resolver's observed health and latency.
#[derive(Clone, Debug)]
pub struct ResolverHealthSnapshot {
    pub addr: SocketAddr,
    pub using_tcp: bool,
    pub ewma_rtt_ms: f64,
    pub consecutive_failures: u32,
    pub total_successes: u64,
    pub total_failures: u64,
    pub healthy: bool,
}

/// Live client telemetry snapshot for diagnostics and failover verification.
#[derive(Clone, Debug, Default)]
pub struct TunnelStats {
    pub tx_queries: u64,
    pub rx_responses: u64,
    pub retransmissions: u64,
    pub tcp_fallbacks: u64,
    pub timeouts: u64,
    pub resolvers: Vec<ResolverHealthSnapshot>,
}

/// Cloneable read-only handle to live client [`TunnelStats`].
#[derive(Clone, Default)]
pub struct TunnelStatsHandle(Arc<std::sync::Mutex<TunnelStats>>);

impl TunnelStatsHandle {
    pub fn snapshot(&self) -> TunnelStats {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

// ============================================================================
// Reliable Ordered Frame Segmentation + ARQ Engine
// ============================================================================

struct PendingSegment {
    payload: Bytes,
    last_sent: Option<Instant>,
    send_count: u32,
    fast_retransmit: bool,
}

/// Pure, allocation-light reliable segment & `Frame` reassembly engine shared by
/// client and server sessions.
struct ReliableEndpoint {
    max_tx_seg_len: usize,
    window_size: usize,
    dup_ack_threshold: u32,

    // TX state
    tx_staging: BytesMut,
    next_tx_seq: u32,
    tx_unacked: BTreeMap<u32, PendingSegment>,
    last_peer_ack: u32,
    dup_ack_count: u32,

    // RX state
    rx_next_seq: u32,
    rx_ooo: BTreeMap<u32, Bytes>,
    rx_buf: BytesMut,
}

impl ReliableEndpoint {
    fn new(max_tx_seg_len: usize, window_size: usize, dup_ack_threshold: u32) -> Self {
        Self {
            max_tx_seg_len: max_tx_seg_len.max(1),
            window_size: window_size.max(1),
            dup_ack_threshold: dup_ack_threshold.max(2),
            tx_staging: BytesMut::new(),
            next_tx_seq: 1,
            tx_unacked: BTreeMap::new(),
            last_peer_ack: 0,
            dup_ack_count: 0,
            rx_next_seq: 1,
            rx_ooo: BTreeMap::new(),
            rx_buf: BytesMut::new(),
        }
    }

    /// Cumulative ACK number (`rx_next_seq - 1`): all segments `1..=ack` have been delivered.
    fn local_ack(&self) -> u32 {
        self.rx_next_seq.saturating_sub(1)
    }

    /// Queue an encoded `Frame` prefixed with a 4-byte big-endian length into the TX stream.
    fn enqueue_frame(&mut self, frame: &Frame) -> Result<()> {
        let encoded = frame.encode();
        if encoded.len() > MAX_ENCODED_FRAME_LEN {
            return Err(DnsError::Core(leshiy_core::Error::FrameTooLarge(
                frame.payload.len(),
            )));
        }
        self.tx_staging.reserve(4 + encoded.len());
        self.tx_staging.put_u32(encoded.len() as u32);
        self.tx_staging.extend_from_slice(&encoded);
        Ok(())
    }

    /// Advance TX window on receipt of peer's cumulative `ack`.
    fn process_ack(&mut self, ack: u32) {
        if ack > self.last_peer_ack {
            self.last_peer_ack = ack;
            self.dup_ack_count = 0;
            self.tx_unacked.retain(|&seq, _| seq > ack);
        } else if ack == self.last_peer_ack && !self.tx_unacked.is_empty() {
            self.dup_ack_count = self.dup_ack_count.saturating_add(1);
            if self.dup_ack_count >= self.dup_ack_threshold
                && let Some((_, oldest)) = self.tx_unacked.iter_mut().next()
            {
                let eligible = oldest
                    .last_sent
                    .is_some_and(|t| t.elapsed() >= Duration::from_millis(15));
                if eligible {
                    oldest.fast_retransmit = true;
                    self.dup_ack_count = 0;
                }
            }
        }
    }

    /// Mark an in-flight segment immediately eligible for retransmission (e.g. after timeout or `TC=1`).
    fn mark_for_immediate_retry(&mut self, seg_seq: u32) {
        if let Some(seg) = self.tx_unacked.get_mut(&seg_seq) {
            seg.last_sent = None;
            seg.fast_retransmit = true;
        }
    }

    /// True if there is brand-new unsent data ready to transmit immediately.
    fn has_unsent_data(&self) -> bool {
        (!self.tx_staging.is_empty() && self.tx_unacked.len() < self.window_size)
            || self
                .tx_unacked
                .values()
                .any(|s| s.last_sent.is_none() || s.fast_retransmit)
    }

    /// True if any unacknowledged or staged TX bytes remain.
    fn has_unacked(&self) -> bool {
        !self.tx_unacked.is_empty() || !self.tx_staging.is_empty()
    }

    /// True if a segment is ready to be transmitted right now (either new or RTO-expired).
    fn has_ready_tx(&self, now: Instant, rto: Duration) -> bool {
        if self.has_unsent_data() {
            return true;
        }
        self.tx_unacked
            .values()
            .any(|s| s.fast_retransmit || s.last_sent.is_some_and(|t| now.duration_since(t) >= rto))
    }

    /// Select the next segment to transmit: prioritizes RTO/fast-retransmit segments,
    /// then unsent segments within the send window.
    /// Returns `(seg_seq, payload, is_retransmit)`.
    fn next_segment_to_send(&mut self, now: Instant, rto: Duration) -> Option<(u32, Bytes, bool)> {
        // 1. Check existing unacked segments for immediate retry or RTO expiry.
        for (&seq, seg) in &mut self.tx_unacked {
            let timed_out = seg.last_sent.is_some_and(|t| now.duration_since(t) >= rto);
            if seg.fast_retransmit || timed_out {
                let is_retx = seg.send_count > 0;
                seg.last_sent = Some(now);
                seg.send_count = seg.send_count.saturating_add(1);
                seg.fast_retransmit = false;
                return Some((seq, seg.payload.clone(), is_retx));
            }
        }

        // 2. Check for any never-sent segment already sliced in `tx_unacked`.
        for (&seq, seg) in &mut self.tx_unacked {
            if seg.last_sent.is_none() {
                let is_retx = seg.send_count > 0;
                seg.last_sent = Some(now);
                seg.send_count = seg.send_count.saturating_add(1);
                return Some((seq, seg.payload.clone(), is_retx));
            }
        }

        // 3. Slice a fresh segment from `tx_staging` if window allows.
        if !self.tx_staging.is_empty() && self.tx_unacked.len() < self.window_size {
            let take = self.tx_staging.len().min(self.max_tx_seg_len);
            let chunk = self.tx_staging.split_to(take).freeze();
            let seq = self.next_tx_seq;
            self.next_tx_seq = self.next_tx_seq.wrapping_add(1);
            if self.next_tx_seq == 0 {
                self.next_tx_seq = 1;
            }
            self.tx_unacked.insert(
                seq,
                PendingSegment {
                    payload: chunk.clone(),
                    last_sent: Some(now),
                    send_count: 1,
                    fast_retransmit: false,
                },
            );
            return Some((seq, chunk, false));
        }

        None
    }

    /// Feed a received data segment into the reorder buffer and extract any newly completed `Frame`s.
    fn on_rx_segment(&mut self, seg_seq: u32, payload: Bytes) -> Result<Vec<Frame>> {
        if seg_seq == 0 || seg_seq < self.rx_next_seq {
            return Ok(Vec::new());
        }
        if seg_seq > self.rx_next_seq {
            let gap = (seg_seq - self.rx_next_seq) as usize;
            if gap <= MAX_OOO_SEGMENTS {
                self.rx_ooo.entry(seg_seq).or_insert(payload);
            }
            return Ok(Vec::new());
        }

        // In-order segment arrived: append and drain contiguous out-of-order segments.
        self.rx_buf.extend_from_slice(&payload);
        self.rx_next_seq += 1;
        while let Some(chunk) = self.rx_ooo.remove(&self.rx_next_seq) {
            self.rx_buf.extend_from_slice(&chunk);
            self.rx_next_seq += 1;
        }

        let mut frames = Vec::new();
        while self.rx_buf.len() >= 4 {
            let len = u32::from_be_bytes([
                self.rx_buf[0],
                self.rx_buf[1],
                self.rx_buf[2],
                self.rx_buf[3],
            ]) as usize;
            if !(5..=MAX_ENCODED_FRAME_LEN).contains(&len) {
                return Err(DnsError::Protocol(format!(
                    "invalid framed length {len} in dns stream"
                )));
            }
            if self.rx_buf.len() < 4 + len {
                break;
            }
            let _ = self.rx_buf.split_to(4);
            let frame_bytes = self.rx_buf.split_to(len).freeze();
            frames.push(Frame::decode_from_bytes(frame_bytes)?);
        }

        Ok(frames)
    }
}

fn encode_segment_plaintext(seg_seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEG_HEADER_LEN + payload.len());
    out.extend_from_slice(&seg_seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_segment_plaintext(pt: &[u8]) -> Result<(u32, Bytes)> {
    if pt.len() < SEG_HEADER_LEN {
        return Err(DnsError::InvalidPacket(format!(
            "data segment shorter than 4-byte seg_seq ({} bytes)",
            pt.len()
        )));
    }
    let seg_seq = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
    Ok((seg_seq, Bytes::copy_from_slice(&pt[SEG_HEADER_LEN..])))
}

// ============================================================================
// FrameRead / FrameWrite Halves & Stream Handle
// ============================================================================

/// Read half of a `leshiy-dns` tunnel stream implementing [`FrameRead`].
pub struct DnsFrameReader {
    rx: mpsc::Receiver<leshiy_core::Result<Frame>>,
    _guard: Option<Arc<ClientDriverGuard>>,
}

impl FrameRead for DnsFrameReader {
    async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
        match self.rx.recv().await {
            Some(res) => res,
            None => Err(leshiy_core::Error::Closed),
        }
    }
}

/// Write half of a `leshiy-dns` tunnel stream implementing [`FrameWrite`].
pub struct DnsFrameWriter {
    tx: mpsc::Sender<Frame>,
    wake: Arc<Notify>,
    _guard: Option<Arc<ClientDriverGuard>>,
}

impl FrameWrite for DnsFrameWriter {
    fn write_frame(
        &mut self,
        frame: &Frame,
    ) -> impl std::future::Future<Output = leshiy_core::Result<()>> + Send {
        let len = frame.payload.len();
        let frame = frame.clone();
        async move {
            if len > MAX_PLAINTEXT {
                return Err(leshiy_core::Error::FrameTooLarge(len));
            }
            self.tx
                .send(frame)
                .await
                .map_err(|_| leshiy_core::Error::Closed)?;
            self.wake.notify_one();
            Ok(())
        }
    }
}

/// Bidirectional `leshiy-dns` session stream (produced by both [`DnsTunnelClient::connect`]
/// and [`DnsTunnelServer::accept`]). Call [`split`](Self::split) to hand `(DnsFrameReader, DnsFrameWriter)`
/// directly to `leshiy_core::mux::Mux::start`.
pub struct DnsTunnelStream {
    session_id: u32,
    reader: DnsFrameReader,
    writer: DnsFrameWriter,
    stats: Option<TunnelStatsHandle>,
}

impl DnsTunnelStream {
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    /// Optional live stats handle (populated on client-side streams).
    pub fn stats(&self) -> Option<TunnelStatsHandle> {
        self.stats.clone()
    }

    /// Split into `(DnsFrameReader, DnsFrameWriter)` for `leshiy_core::mux::Mux`.
    pub fn split(self) -> (DnsFrameReader, DnsFrameWriter) {
        (self.reader, self.writer)
    }
}

// ============================================================================
// Client Resolver Pool (UDP Demuxer + Persistent RFC 7766 TCP/53 + Health)
// ============================================================================

struct PendingIdGuard {
    dns_id: u16,
    pending: Arc<std::sync::Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>>,
}

impl Drop for PendingIdGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&self.dns_id);
        }
    }
}

/// Pipelined per-resolver UDP/53 socket demuxing concurrent responses by DNS ID.
struct UdpResolverClient {
    socket: Arc<UdpSocket>,
    pending: Arc<std::sync::Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>>,
    _recv_task: AbortOnDrop,
}

impl UdpResolverClient {
    async fn connect(target: SocketAddr) -> Result<Self> {
        let bind_addr = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        socket.connect(target).await?;

        let pending: Arc<std::sync::Mutex<HashMap<u16, oneshot::Sender<Vec<u8>>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let rx_sock = Arc::clone(&socket);
        let rx_pending = Arc::clone(&pending);

        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match rx_sock.recv(&mut buf).await {
                    Ok(n) if n >= DNS_HEADER_LEN => {
                        let id = u16::from_be_bytes([buf[0], buf[1]]);
                        let tx = rx_pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        if let Some(tx) = tx {
                            let _ = tx.send(buf[..n].to_vec());
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        trace!("udp resolver recv transient error: {e}");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
        });

        Ok(Self {
            socket,
            pending,
            _recv_task: AbortOnDrop(recv_task),
        })
    }

    async fn exchange(&self, dns_id: u16, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(dns_id, tx);
        }
        let _guard = PendingIdGuard {
            dns_id,
            pending: Arc::clone(&self.pending),
        };
        self.socket.send(query).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(DnsError::Closed),
            Err(_) => Err(DnsError::Timeout),
        }
    }
}

/// Persistent RFC 7766 TCP/53 client connection with automatic reconnect on EOF/error.
///
/// The `TcpStream` is moved out of the pool mutex during I/O so cancellation/timeout
/// drops the stream instead of leaving misaligned partial frames in the socket buffer.
struct TcpResolverClient {
    target: SocketAddr,
    conn: Mutex<Option<TcpStream>>,
}

impl TcpResolverClient {
    fn new(target: SocketAddr) -> Self {
        Self {
            target,
            conn: Mutex::new(None),
        }
    }

    async fn exchange(&self, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, async {
            let mut guard = self.conn.lock().await;
            if let Some(mut existing) = guard.take()
                && write_tcp_dns_message(&mut existing, query).await.is_ok()
                && let Ok(resp) = read_tcp_dns_message(&mut existing).await
            {
                *guard = Some(existing);
                return Ok(resp);
            }

            let mut fresh = TcpStream::connect(self.target).await?;
            let _ = fresh.set_nodelay(true);
            write_tcp_dns_message(&mut fresh, query).await?;
            let resp = read_tcp_dns_message(&mut fresh).await?;
            *guard = Some(fresh);
            Ok(resp)
        })
        .await
        .map_err(|_| DnsError::Timeout)?
    }
}

struct ResolverSlot {
    endpoint: ResolverEndpoint,
    udp: Option<Arc<UdpResolverClient>>,
    tcp: Arc<TcpResolverClient>,
    force_tcp: bool,
    ewma_rtt_ms: f64,
    consecutive_failures: u32,
    total_successes: u64,
    total_failures: u64,
    unhealthy_until: Option<Instant>,
}

struct ResolverPool {
    slots: Vec<ResolverSlot>,
    unhealthy_threshold: u32,
    unhealthy_cooldown: Duration,
    auto_tcp_on_truncation: bool,
    rr_cursor: usize,
}

impl ResolverPool {
    async fn build(
        endpoints: Vec<ResolverEndpoint>,
        unhealthy_threshold: u32,
        unhealthy_cooldown: Duration,
        auto_tcp_on_truncation: bool,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(DnsError::NoHealthyResolvers);
        }
        let mut slots = Vec::with_capacity(endpoints.len());
        for ep in endpoints {
            let udp = match ep.transport {
                ResolverTransport::Udp | ResolverTransport::UdpWithTcpFallback => {
                    Some(Arc::new(UdpResolverClient::connect(ep.addr).await?))
                }
                ResolverTransport::Tcp => None,
            };
            let tcp_target = ep.tcp_addr.unwrap_or(ep.addr);
            let tcp = Arc::new(TcpResolverClient::new(tcp_target));
            let force_tcp = ep.transport == ResolverTransport::Tcp;
            slots.push(ResolverSlot {
                endpoint: ep,
                udp,
                tcp,
                force_tcp,
                ewma_rtt_ms: 50.0,
                consecutive_failures: 0,
                total_successes: 0,
                total_failures: 0,
                unhealthy_until: None,
            });
        }
        Ok(Self {
            slots,
            unhealthy_threshold: unhealthy_threshold.max(1),
            unhealthy_cooldown,
            auto_tcp_on_truncation,
            rr_cursor: 0,
        })
    }

    /// Pick the best healthy resolver by EWMA RTT and failure penalty, avoiding `avoid_idx`
    /// when another healthy resolver exists.
    fn select(&mut self, now: Instant, avoid_idx: Option<usize>) -> (usize, bool) {
        let healthy: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.unhealthy_until.is_none_or(|until| now >= until))
            .map(|(i, _)| i)
            .collect();

        let candidates: Vec<usize> = if !healthy.is_empty() {
            healthy
        } else {
            // All resolvers are in cooldown: pick the one closest to cooldown expiry to re-probe.
            let mut best = 0;
            for i in 1..self.slots.len() {
                if self.slots[i].unhealthy_until < self.slots[best].unhealthy_until {
                    best = i;
                }
            }
            vec![best]
        };

        let filtered: Vec<usize> = if let Some(avoid) = avoid_idx {
            let without: Vec<usize> = candidates.iter().copied().filter(|&i| i != avoid).collect();
            if without.is_empty() {
                candidates
            } else {
                without
            }
        } else {
            candidates
        };

        let mut best_idx = filtered[0];
        let mut best_score = f64::MAX;
        let len = filtered.len();
        let start = self.rr_cursor % len;
        self.rr_cursor = self.rr_cursor.wrapping_add(1);

        for offset in 0..len {
            let idx = filtered[(start + offset) % len];
            let s = &self.slots[idx];
            let score = s.ewma_rtt_ms
                + f64::from(s.consecutive_failures) * 500.0
                + if s.total_successes == 0 { 1.0 } else { 0.0 };
            if score < best_score {
                best_score = score;
                best_idx = idx;
            }
        }

        let use_tcp = self.slots[best_idx].force_tcp || self.slots[best_idx].udp.is_none();
        (best_idx, use_tcp)
    }

    fn record_success(&mut self, idx: usize, rtt: Duration) {
        let s = &mut self.slots[idx];
        s.consecutive_failures = 0;
        s.unhealthy_until = None;
        s.total_successes = s.total_successes.saturating_add(1);
        let rtt_ms = (rtt.as_secs_f64() * 1000.0).max(0.1);
        if s.total_successes == 1 {
            s.ewma_rtt_ms = rtt_ms;
        } else {
            s.ewma_rtt_ms = 0.75 * s.ewma_rtt_ms + 0.25 * rtt_ms;
        }
    }

    fn record_failure(&mut self, idx: usize, now: Instant) {
        let s = &mut self.slots[idx];
        s.consecutive_failures = s.consecutive_failures.saturating_add(1);
        s.total_failures = s.total_failures.saturating_add(1);
        if s.consecutive_failures >= self.unhealthy_threshold {
            s.unhealthy_until = Some(now + self.unhealthy_cooldown);
            warn!(
                resolver = %s.endpoint.addr,
                failures = s.consecutive_failures,
                "marking dns resolver unhealthy; switching to healthy peer"
            );
        }
    }

    fn record_truncation(&mut self, idx: usize) -> bool {
        let s = &mut self.slots[idx];
        if self.auto_tcp_on_truncation && s.endpoint.transport != ResolverTransport::Udp {
            let escalated = !s.force_tcp;
            s.force_tcp = true;
            if escalated {
                debug!(
                    resolver = %s.endpoint.addr,
                    tcp_target = %s.tcp.target,
                    "received TC=1 over UDP; escalating resolver to RFC 7766 TCP/53"
                );
            }
            true
        } else {
            false
        }
    }

    fn best_ewma_rtt(&self) -> Duration {
        let min_ms = self
            .slots
            .iter()
            .filter(|s| s.total_successes > 0)
            .map(|s| s.ewma_rtt_ms)
            .fold(f64::MAX, f64::min);
        if min_ms.is_finite() {
            Duration::from_secs_f64((min_ms / 1000.0).max(0.001))
        } else {
            Duration::from_millis(50)
        }
    }

    fn snapshot(&self, now: Instant) -> Vec<ResolverHealthSnapshot> {
        self.slots
            .iter()
            .map(|s| ResolverHealthSnapshot {
                addr: s.endpoint.addr,
                using_tcp: s.force_tcp || s.udp.is_none(),
                ewma_rtt_ms: s.ewma_rtt_ms,
                consecutive_failures: s.consecutive_failures,
                total_successes: s.total_successes,
                total_failures: s.total_failures,
                healthy: s.unhealthy_until.is_none_or(|until| now >= until),
            })
            .collect()
    }
}

fn mode_to_endpoints(
    mode: &DnsTransportMode,
    auto_tcp_on_truncation: bool,
    tcp_fallback_addr: Option<SocketAddr>,
) -> Vec<ResolverEndpoint> {
    match mode {
        DnsTransportMode::Udp(addr) => vec![ResolverEndpoint {
            addr: *addr,
            tcp_addr: tcp_fallback_addr,
            transport: if auto_tcp_on_truncation {
                ResolverTransport::UdpWithTcpFallback
            } else {
                ResolverTransport::Udp
            },
        }],
        DnsTransportMode::Tcp(addr) => vec![ResolverEndpoint::tcp(*addr)],
        DnsTransportMode::Multipath(eps) => eps.clone(),
    }
}

// ============================================================================
// DnsTunnelClient
// ============================================================================

struct QueryOutcome {
    resolver_idx: usize,
    used_tcp: bool,
    sent_seg_seq: Option<u32>,
    started_at: Instant,
    result: Result<Vec<u8>>,
}

/// Client-side Tier-4 Multipath UDP/53 + TCP/53 (RFC 7766) DNS tunnel connector.
pub struct DnsTunnelClient;

impl DnsTunnelClient {
    /// Establish an authenticated encrypted DNS tunnel session and return a [`DnsTunnelStream`].
    ///
    /// Performs an initial authenticated `FLAG_INIT` probe before returning so `connect()`
    /// fails fast if the server/PSK is unreachable, while automatically surviving `TC=1`
    /// truncation and dead resolvers in Multipath mode.
    pub async fn connect(config: DnsClientConfig) -> Result<DnsTunnelStream> {
        let max_qname_raw = max_qname_payload_bytes(&config.base_domain)?;
        let min_needed = PACKET_OVERHEAD + SEG_HEADER_LEN + 1;
        if max_qname_raw < min_needed {
            return Err(DnsError::NameTooLong {
                len: config.base_domain.len(),
                max: 253,
            });
        }
        let max_uplink_from_domain = max_qname_raw - PACKET_OVERHEAD - SEG_HEADER_LEN;
        let max_uplink_seg = config
            .max_uplink_segment
            .map_or(max_uplink_from_domain, |cap| {
                cap.min(max_uplink_from_domain)
            })
            .max(1);

        let session_id = config.session_id.unwrap_or_else(|| {
            loop {
                let id = OsRng.next_u32();
                if id != 0 {
                    break id;
                }
            }
        });

        let endpoints = mode_to_endpoints(
            &config.mode,
            config.auto_tcp_on_truncation,
            config.tcp_fallback_addr,
        );
        let mut pool = ResolverPool::build(
            endpoints,
            config.unhealthy_threshold,
            config.unhealthy_cooldown,
            config.auto_tcp_on_truncation,
        )
        .await?;

        let mut crypto = DnsSessionCrypto::new(&config.psk, session_id, CryptoRole::Client)?;
        let stats_handle = TunnelStatsHandle::default();
        let mut next_dns_id: u16 = (OsRng.next_u32() as u16).max(1);

        // Step 1: Perform authenticated session handshake probe (tolerating dead resolvers / TC=1).
        let connect_deadline = Instant::now() + config.connect_timeout;
        let mut last_failed_resolver: Option<usize> = None;
        let mut established = false;
        let mut initial_error: Option<DnsError> = None;

        while Instant::now() < connect_deadline {
            let now = Instant::now();
            let (resolver_idx, use_tcp) = pool.select(now, last_failed_resolver);
            let dns_id = next_dns_id;
            next_dns_id = next_dns_id.wrapping_add(1).max(1);

            let sealed = crypto.seal(FLAG_INIT | FLAG_POLL, 0, &[])?;
            let qname = encode_qname(&sealed, &config.base_domain)?;
            let query =
                DnsMessage::new_query(dns_id, qname, config.qtype, Some(config.edns0_payload_size));
            let query_bytes = query.encode()?;

            {
                let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                st.tx_queries += 1;
            }

            let remaining = connect_deadline.saturating_duration_since(Instant::now());
            let timeout = config
                .query_timeout
                .min(remaining)
                .max(Duration::from_millis(20));

            let started = Instant::now();
            let exchange_res = if use_tcp {
                pool.slots[resolver_idx]
                    .tcp
                    .exchange(&query_bytes, timeout)
                    .await
            } else {
                pool.slots[resolver_idx]
                    .udp
                    .as_ref()
                    .expect("udp client present")
                    .exchange(dns_id, &query_bytes, timeout)
                    .await
            };

            match exchange_res {
                Ok(raw_resp) => {
                    let resp_msg = match DnsMessage::decode(&raw_resp) {
                        Ok(m) => m,
                        Err(e) => {
                            pool.record_failure(resolver_idx, Instant::now());
                            last_failed_resolver = Some(resolver_idx);
                            initial_error = Some(e);
                            continue;
                        }
                    };
                    if resp_msg.header.id != dns_id {
                        continue;
                    }
                    if resp_msg.is_truncated() && !use_tcp && pool.record_truncation(resolver_idx) {
                        let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                        st.tcp_fallbacks += 1;
                        last_failed_resolver = None;
                        continue;
                    }
                    if resp_msg.header.rcode != RCODE_NOERROR {
                        pool.record_failure(resolver_idx, Instant::now());
                        last_failed_resolver = Some(resolver_idx);
                        initial_error = Some(DnsError::Protocol(format!(
                            "server returned DNS rcode {}",
                            resp_msg.header.rcode
                        )));
                        continue;
                    }
                    let txts = match resp_msg.txt_answers() {
                        Ok(t) if !t.is_empty() => t,
                        _ => {
                            pool.record_failure(resolver_idx, Instant::now());
                            last_failed_resolver = Some(resolver_idx);
                            continue;
                        }
                    };
                    match crypto.open(&txts[0]) {
                        Ok((_hdr, _pt)) => {
                            pool.record_success(resolver_idx, started.elapsed());
                            {
                                let mut st =
                                    stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                                st.rx_responses += 1;
                                st.resolvers = pool.snapshot(Instant::now());
                            }
                            established = true;
                            break;
                        }
                        Err(e) => {
                            initial_error = Some(e);
                            pool.record_failure(resolver_idx, Instant::now());
                            last_failed_resolver = Some(resolver_idx);
                        }
                    }
                }
                Err(e) => {
                    if matches!(e, DnsError::Timeout) {
                        let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                        st.timeouts += 1;
                    }
                    pool.record_failure(resolver_idx, Instant::now());
                    last_failed_resolver = Some(resolver_idx);
                    initial_error = Some(e);
                }
            }
        }

        if !established {
            return Err(initial_error.unwrap_or(DnsError::Timeout));
        }

        // Step 2: Spawn full-duplex client carrier driver task.
        let (inbound_tx, inbound_rx) = mpsc::channel(FRAME_CHANNEL_CAPACITY);
        let (outbound_tx, outbound_rx) = mpsc::channel(FRAME_CHANNEL_CAPACITY);
        let wake = Arc::new(Notify::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let driver_wake = Arc::clone(&wake);
        let driver_stats = stats_handle.clone();
        let driver_handle = tokio::spawn(run_client_driver(
            config,
            max_uplink_seg,
            pool,
            crypto,
            next_dns_id,
            inbound_tx,
            outbound_rx,
            driver_wake,
            shutdown_rx,
            driver_stats,
        ));

        let guard = Arc::new(ClientDriverGuard {
            shutdown_tx,
            _driver: AbortOnDrop(driver_handle),
        });

        Ok(DnsTunnelStream {
            session_id,
            reader: DnsFrameReader {
                rx: inbound_rx,
                _guard: Some(Arc::clone(&guard)),
            },
            writer: DnsFrameWriter {
                tx: outbound_tx,
                wake,
                _guard: Some(guard),
            },
            stats: Some(stats_handle),
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_client_driver(
    config: DnsClientConfig,
    max_uplink_seg: usize,
    mut pool: ResolverPool,
    mut crypto: DnsSessionCrypto,
    mut next_dns_id: u16,
    inbound_tx: mpsc::Sender<leshiy_core::Result<Frame>>,
    mut outbound_rx: mpsc::Receiver<Frame>,
    wake: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    stats_handle: TunnelStatsHandle,
) {
    let max_in_flight = config.max_in_flight.max(1);
    let mut reliable = ReliableEndpoint::new(
        max_uplink_seg,
        config.window_size,
        (max_in_flight as u32).saturating_add(2),
    );
    let mut in_flight: JoinSet<QueryOutcome> = JoinSet::new();
    let mut poll_interval = config.fast_poll_interval;
    let mut next_poll_at = Instant::now() + poll_interval;
    let mut peer_has_more = false;
    let mut ack_dirty = false;
    let mut last_failed_resolver: Option<usize> = None;
    let mut outbound_closed = false;

    loop {
        if *shutdown_rx.borrow()
            || (inbound_tx.is_closed() && outbound_closed && !reliable.has_unacked())
        {
            break;
        }

        // Drain any queued outbound frames from DnsFrameWriter into reliable TX staging.
        if !outbound_closed {
            loop {
                match outbound_rx.try_recv() {
                    Ok(frame) => {
                        if let Err(e) = reliable.enqueue_frame(&frame) {
                            let _ = inbound_tx.send(Err(e.into())).await;
                            return;
                        }
                        poll_interval = config.fast_poll_interval;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        outbound_closed = true;
                        break;
                    }
                }
            }
        }

        // Dispatch as many queries as allowed while work is pending or poll timer elapsed.
        let now = Instant::now();
        let rto = (pool.best_ewma_rtt().saturating_mul(3)).clamp(config.rto_min, config.rto_max);

        while in_flight.len() < max_in_flight {
            let has_tx = reliable.has_ready_tx(now, rto);
            let need_immediate_poll = peer_has_more
                || (ack_dirty && in_flight.is_empty())
                || (in_flight.is_empty() && now >= next_poll_at);

            if !has_tx && !need_immediate_poll {
                break;
            }

            let seg_opt = reliable.next_segment_to_send(now, rto);
            let (flags, plaintext, sent_seg_seq, is_retransmit) = match seg_opt {
                Some((seg_seq, payload, is_retx)) => {
                    let mut f = FLAG_DATA | FLAG_ACK;
                    if reliable.has_unsent_data() {
                        f |= FLAG_MORE;
                    }
                    (
                        f,
                        encode_segment_plaintext(seg_seq, &payload),
                        Some(seg_seq),
                        is_retx,
                    )
                }
                None => {
                    // Pure poll/ACK query (only fire one concurrent idle/more poll at a time
                    // unless peer explicitly signaled FLAG_MORE).
                    if !peer_has_more && !in_flight.is_empty() {
                        break;
                    }
                    peer_has_more = false;
                    (FLAG_POLL | FLAG_ACK, Vec::new(), None, false)
                }
            };

            let local_ack = reliable.local_ack();
            ack_dirty = false;

            let sealed = match crypto.seal(flags, local_ack, &plaintext) {
                Ok(s) => s,
                Err(e) => {
                    let _ = inbound_tx.send(Err(e.into())).await;
                    return;
                }
            };
            let qname = match encode_qname(&sealed, &config.base_domain) {
                Ok(q) => q,
                Err(e) => {
                    let _ = inbound_tx.send(Err(e.into())).await;
                    return;
                }
            };
            let dns_id = next_dns_id;
            next_dns_id = next_dns_id.wrapping_add(1).max(1);
            let query =
                DnsMessage::new_query(dns_id, qname, config.qtype, Some(config.edns0_payload_size));
            let query_bytes = match query.encode() {
                Ok(b) => b,
                Err(e) => {
                    let _ = inbound_tx.send(Err(e.into())).await;
                    return;
                }
            };

            let avoid = if is_retransmit {
                last_failed_resolver
            } else {
                None
            };
            let (resolver_idx, use_tcp) = pool.select(now, avoid);
            let udp_opt = pool.slots[resolver_idx].udp.clone();
            let tcp = Arc::clone(&pool.slots[resolver_idx].tcp);
            let timeout = config.query_timeout;

            {
                let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                st.tx_queries += 1;
                if is_retransmit {
                    st.retransmissions += 1;
                }
            }

            let started_at = Instant::now();
            in_flight.spawn(async move {
                let result = if use_tcp {
                    tcp.exchange(&query_bytes, timeout).await
                } else if let Some(udp) = udp_opt {
                    udp.exchange(dns_id, &query_bytes, timeout).await
                } else {
                    tcp.exchange(&query_bytes, timeout).await
                };
                QueryOutcome {
                    resolver_idx,
                    used_tcp: use_tcp,
                    sent_seg_seq,
                    started_at,
                    result,
                }
            });

            next_poll_at = Instant::now() + poll_interval;
            // If we just fired a pure poll with no more data, don't flood multiple polls.
            if sent_seg_seq.is_none() && !peer_has_more {
                break;
            }
        }

        // Compute the next timer wake: either poll timer or earliest RTO retry if unacked data exists.
        let wake_at = if reliable.has_unacked() {
            next_poll_at.min(Instant::now() + config.fast_poll_interval)
        } else {
            next_poll_at
        };

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                let outcome = match joined {
                    Ok(o) => o,
                    Err(_) => continue,
                };
                let finish_now = Instant::now();
                match outcome.result {
                    Ok(raw_resp) => {
                        let resp_msg = match DnsMessage::decode(&raw_resp) {
                            Ok(m) => m,
                            Err(_) => {
                                pool.record_failure(outcome.resolver_idx, finish_now);
                                last_failed_resolver = Some(outcome.resolver_idx);
                                if let Some(seq) = outcome.sent_seg_seq {
                                    reliable.mark_for_immediate_retry(seq);
                                }
                                continue;
                            }
                        };

                        // Handle RFC 1035 TC=1 truncation -> immediate RFC 7766 TCP/53 escalation!
                        if resp_msg.is_truncated() && !outcome.used_tcp {
                            if pool.record_truncation(outcome.resolver_idx) {
                                let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                                st.tcp_fallbacks += 1;
                                st.resolvers = pool.snapshot(finish_now);
                            }
                            if let Some(seq) = outcome.sent_seg_seq {
                                reliable.mark_for_immediate_retry(seq);
                            }
                            peer_has_more = true;
                            continue;
                        }

                        if resp_msg.header.rcode != RCODE_NOERROR {
                            pool.record_failure(outcome.resolver_idx, finish_now);
                            last_failed_resolver = Some(outcome.resolver_idx);
                            if let Some(seq) = outcome.sent_seg_seq {
                                reliable.mark_for_immediate_retry(seq);
                            }
                            continue;
                        }

                        let txts = match resp_msg.txt_answers() {
                            Ok(t) if !t.is_empty() => t,
                            _ => {
                                pool.record_failure(outcome.resolver_idx, finish_now);
                                last_failed_resolver = Some(outcome.resolver_idx);
                                if let Some(seq) = outcome.sent_seg_seq {
                                    reliable.mark_for_immediate_retry(seq);
                                }
                                continue;
                            }
                        };

                        match crypto.open(&txts[0]) {
                            Ok((hdr, pt)) => {
                                pool.record_success(outcome.resolver_idx, outcome.started_at.elapsed());
                                if last_failed_resolver == Some(outcome.resolver_idx) {
                                    last_failed_resolver = None;
                                }
                                {
                                    let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                                    st.rx_responses += 1;
                                    st.resolvers = pool.snapshot(finish_now);
                                }

                                reliable.process_ack(hdr.ack);

                                if (hdr.flags & FLAG_CLOSE) != 0 {
                                    let _ = inbound_tx.send(Err(leshiy_core::Error::Closed)).await;
                                    return;
                                }

                                let got_data = (hdr.flags & FLAG_DATA) != 0;
                                let server_more = (hdr.flags & FLAG_MORE) != 0;
                                let server_pending = (hdr.flags & FLAG_POLL) != 0;

                                if got_data {
                                    match decode_segment_plaintext(&pt) {
                                        Ok((seg_seq, seg_payload)) => {
                                            let prev_ack = reliable.local_ack();
                                            match reliable.on_rx_segment(seg_seq, seg_payload) {
                                                Ok(frames) => {
                                                    if reliable.local_ack() > prev_ack {
                                                        ack_dirty = true;
                                                    }
                                                    for frame in frames {
                                                        if inbound_tx.send(Ok(frame)).await.is_err() {
                                                            return;
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    let _ = inbound_tx.send(Err(e.into())).await;
                                                    return;
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            warn!("malformed server segment: {e}");
                                        }
                                    }
                                }

                                // Adaptive poll cadence: fast 20ms burst during traffic,
                                // smooth 1.5x exponential backoff up to 1500ms in idle.
                                if got_data
                                    || server_more
                                    || server_pending
                                    || reliable.has_unacked()
                                {
                                    poll_interval = config.fast_poll_interval;
                                    if server_more {
                                        peer_has_more = true;
                                    }
                                } else {
                                    let next_ms = ((poll_interval.as_millis() as u64) * 3 / 2)
                                        .max(poll_interval.as_millis() as u64 + 1);
                                    poll_interval = Duration::from_millis(next_ms)
                                        .min(config.max_poll_interval);
                                }
                                next_poll_at = finish_now + poll_interval;
                            }
                            Err(DnsError::ReplayDetected(_)) => {
                                // Ignore duplicate network replies silently.
                            }
                            Err(e) => {
                                warn!("server response decrypt error: {e}");
                                pool.record_failure(outcome.resolver_idx, finish_now);
                                last_failed_resolver = Some(outcome.resolver_idx);
                                if let Some(seq) = outcome.sent_seg_seq {
                                    reliable.mark_for_immediate_retry(seq);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if matches!(e, DnsError::Timeout) {
                            let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                            st.timeouts += 1;
                        }
                        pool.record_failure(outcome.resolver_idx, finish_now);
                        {
                            let mut st = stats_handle.0.lock().unwrap_or_else(|e| e.into_inner());
                            st.resolvers = pool.snapshot(finish_now);
                        }
                        last_failed_resolver = Some(outcome.resolver_idx);
                        if let Some(seq) = outcome.sent_seg_seq {
                            reliable.mark_for_immediate_retry(seq);
                        }
                        // Stay responsive after timeout so failover retries right away.
                        poll_interval = config.fast_poll_interval;
                        next_poll_at = finish_now;
                    }
                }
            }
            _ = wake.notified() => {
                poll_interval = config.fast_poll_interval;
                next_poll_at = Instant::now();
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => {}
        }
    }

    // Best-effort graceful close notification.
    if let Ok(sealed) = crypto.seal(FLAG_CLOSE | FLAG_ACK, reliable.local_ack(), &[])
        && let Ok(qname) = encode_qname(&sealed, &config.base_domain)
    {
        let q = DnsMessage::new_query(
            next_dns_id,
            qname,
            config.qtype,
            Some(config.edns0_payload_size),
        );
        if let Ok(bytes) = q.encode() {
            let (idx, use_tcp) = pool.select(Instant::now(), None);
            let short = Duration::from_millis(100);
            if use_tcp {
                let _ = pool.slots[idx].tcp.exchange(&bytes, short).await;
            } else if let Some(udp) = &pool.slots[idx].udp {
                let _ = udp.exchange(next_dns_id, &bytes, short).await;
            }
        }
    }
}

// ============================================================================
// DnsTunnelServer (Authoritative UDP/53 + RFC 7766 TCP/53)
// ============================================================================

struct ServerSession {
    device_id: Option<[u8; 8]>,
    crypto: DnsSessionCrypto,
    reliable: ReliableEndpoint,
    inbound_tx: mpsc::Sender<leshiy_core::Result<Frame>>,
    outbound_rx: mpsc::Receiver<Frame>,
    last_seen: Instant,
    closed: bool,
}

struct ServerInner {
    config: DnsServerConfig,
    sessions: Mutex<HashMap<u32, Arc<Mutex<ServerSession>>>>,
    accept_tx: mpsc::Sender<DnsTunnelStream>,
    credential_store: std::sync::RwLock<Option<Arc<dyn DnsCredentialStore>>>,
}

/// Authoritative DNS server terminating both UDP/53 and RFC 7766 TCP/53 tunnel sessions
/// (and optionally serving Ed25519-signed Fountain Bootstrap manifests).
pub struct DnsTunnelServer {
    inner: Arc<ServerInner>,
    udp_local_addr: Option<SocketAddr>,
    tcp_local_addr: Option<SocketAddr>,
    accept_rx: mpsc::Receiver<DnsTunnelStream>,
    shutdown_tx: watch::Sender<bool>,
    _tasks: Vec<AbortOnDrop>,
}

impl DnsTunnelServer {
    /// Bind configured UDP/53 and/or TCP/53 listeners and start serving incoming DNS sessions.
    pub async fn bind(config: DnsServerConfig) -> Result<Self> {
        if config.udp_bind.is_none() && config.tcp_bind.is_none() {
            return Err(DnsError::Protocol(
                "DnsServerConfig requires at least one of udp_bind or tcp_bind".into(),
            ));
        }

        let udp_socket = match config.udp_bind {
            Some(addr) => Some(Arc::new(UdpSocket::bind(addr).await?)),
            None => None,
        };
        let tcp_listener = match config.tcp_bind {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };

        let udp_local_addr = udp_socket.as_ref().map(|s| s.local_addr()).transpose()?;
        let tcp_local_addr = tcp_listener.as_ref().map(|l| l.local_addr()).transpose()?;

        let (accept_tx, accept_rx) = mpsc::channel(128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let inner = Arc::new(ServerInner {
            config,
            sessions: Mutex::new(HashMap::new()),
            accept_tx,
            credential_store: std::sync::RwLock::new(None),
        });

        let mut tasks = Vec::new();

        if let Some(udp) = udp_socket {
            let inner_udp = Arc::clone(&inner);
            let mut shut = shutdown_rx.clone();
            tasks.push(AbortOnDrop(tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() {
                                break;
                            }
                        }
                        recv = udp.recv_from(&mut buf) => {
                            let (n, peer) = match recv {
                                Ok(v) => v,
                                Err(e) => {
                                    warn!("dns server udp recv error: {e}");
                                    continue;
                                }
                            };
                            let pkt = buf[..n].to_vec();
                            let inner_c = Arc::clone(&inner_udp);
                            let udp_c = Arc::clone(&udp);
                            tokio::spawn(async move {
                                if let Some(reply) = handle_dns_wire_query(&inner_c, &pkt, false).await {
                                    let _ = udp_c.send_to(&reply, peer).await;
                                }
                            });
                        }
                    }
                }
            })));
        }

        if let Some(listener) = tcp_listener {
            let inner_tcp = Arc::clone(&inner);
            let mut shut = shutdown_rx.clone();
            tasks.push(AbortOnDrop(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let (mut stream, _peer) = match accepted {
                                Ok(v) => v,
                                Err(e) => {
                                    warn!("dns server tcp accept error: {e}");
                                    continue;
                                }
                            };
                            let _ = stream.set_nodelay(true);
                            let inner_c = Arc::clone(&inner_tcp);
                            let mut conn_shut = shut.clone();
                            tokio::spawn(async move {
                                loop {
                                    let req = tokio::select! {
                                        _ = conn_shut.changed() => {
                                            if *conn_shut.borrow() {
                                                break;
                                            }
                                            continue;
                                        }
                                        res = tokio::time::timeout(
                                            Duration::from_secs(60),
                                            read_tcp_dns_message(&mut stream),
                                        ) => match res {
                                            Ok(Ok(msg)) => msg,
                                            _ => break,
                                        }
                                    };
                                    if let Some(reply) = handle_dns_wire_query(&inner_c, &req, true).await
                                        && write_tcp_dns_message(&mut stream, &reply).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
            })));
        }

        // Periodic reaper evicting idle/closed/revoked sessions so server memory stays bounded.
        {
            let inner_reap = Arc::clone(&inner);
            let mut shut = shutdown_rx.clone();
            tasks.push(AbortOnDrop(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(15));
                loop {
                    tokio::select! {
                        _ = shut.changed() => {
                            if *shut.borrow() {
                                break;
                            }
                        }
                        _ = interval.tick() => {
                            let timeout = inner_reap.config.session_timeout;
                            let cred_store = inner_reap
                                .credential_store
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            let snapshot: Vec<(u32, Arc<Mutex<ServerSession>>)> = {
                                let guard = inner_reap.sessions.lock().await;
                                guard.iter().map(|(&id, s)| (id, Arc::clone(s))).collect()
                            };
                            let mut expired = Vec::new();
                            for (id, sess) in snapshot {
                                let mut s = sess.lock().await;
                                let revoked = s.device_id.is_some_and(|dev_id| {
                                    cred_store.as_ref().is_some_and(|st| {
                                        st.is_revoked(&dev_id) || st.resolve_key(&dev_id).is_none()
                                    })
                                });
                                if revoked {
                                    s.closed = true;
                                    let _ = s.inbound_tx.try_send(Err(leshiy_core::Error::Closed));
                                }
                                if s.closed || s.last_seen.elapsed() > timeout {
                                    expired.push(id);
                                }
                            }
                            if !expired.is_empty() {
                                let mut guard = inner_reap.sessions.lock().await;
                                for id in expired {
                                    guard.remove(&id);
                                }
                            }
                        }
                    }
                }
            })));
        }

        Ok(Self {
            inner,
            udp_local_addr,
            tcp_local_addr,
            accept_rx,
            shutdown_tx,
            _tasks: tasks,
        })
    }

    /// Attach a per-device [`DnsCredentialStore`] for multi-user authentication and instant
    /// per-device revocation (takes effect immediately on the bound server listeners).
    pub fn with_credential_store(self, store: Arc<dyn DnsCredentialStore>) -> Self {
        self.set_credential_store(Some(store));
        self
    }

    /// Replace or clear the active per-device [`DnsCredentialStore`] on a running server.
    pub fn set_credential_store(&self, store: Option<Arc<dyn DnsCredentialStore>>) {
        let mut guard = self
            .inner
            .credential_store
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = store;
    }

    pub fn udp_local_addr(&self) -> Option<SocketAddr> {
        self.udp_local_addr
    }

    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_local_addr
    }

    /// Accept the next authenticated client [`DnsTunnelStream`].
    pub async fn accept(&mut self) -> Result<DnsTunnelStream> {
        self.accept_rx.recv().await.ok_or(DnsError::Closed)
    }

    /// Signal server listeners and worker tasks to shut down.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for DnsTunnelServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_dns_wire_query(inner: &ServerInner, raw: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
    let query = DnsMessage::decode(raw).ok()?;
    if query.header.qr || query.questions.is_empty() {
        return None;
    }
    let question = &query.questions[0];

    // 1. Check if the query targets the optional Fountain Bootstrap zone.
    if let Some(zone) = &inner.config.bootstrap_zone
        && let Ok((hint, nonce)) = parse_fountain_query_hint(&question.qname, &zone.domain)
    {
        let droplet_id = hint.wrapping_add(nonce);
        let droplet = zone.encoder.droplet_for_id(droplet_id);
        let resp = droplet.to_dns_response(&query, 0);
        return resp.encode().ok();
    }

    // 2. Decode tunnel QNAME payload under `base_domain`.
    let wire_pkt = match decode_qname(&question.qname, &inner.config.base_domain) {
        Ok(p) => p,
        Err(_) => {
            let resp = DnsMessage::new_response(
                &query,
                RCODE_NXDOMAIN,
                Vec::new(),
                false,
                query.edns0_payload_size(),
            );
            return resp.encode().ok();
        }
    };

    let session_id = match PacketHeader::peek_session_id(&wire_pkt) {
        Ok(id) => id,
        Err(_) => {
            let resp = DnsMessage::new_response(
                &query,
                RCODE_REFUSED,
                Vec::new(),
                false,
                query.edns0_payload_size(),
            );
            return resp.encode().ok();
        }
    };

    let cred_store = inner
        .credential_store
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    // 3. Look up existing session or authenticate a brand-new session BEFORE storing it.
    let existing = {
        let map = inner.sessions.lock().await;
        map.get(&session_id).cloned()
    };

    let (session_arc, decrypted_first) = if let Some(sess) = existing {
        (sess, None)
    } else {
        // Authenticate packet BEFORE mutating session table (prevents unauthenticated session flood).
        struct AuthSession {
            device_id: Option<[u8; 8]>,
            crypto: DnsSessionCrypto,
            opened: (PacketHeader, Vec<u8>),
        }

        let auth_res = if let Some(store) = cred_store.as_ref() {
            let mut matched = None;
            for (dev_id, psk) in store.active_device_keys() {
                if store.is_revoked(&dev_id) || store.resolve_key(&dev_id).is_none() {
                    continue;
                }
                if let Ok(mut provisional) =
                    DnsSessionCrypto::new(&psk, session_id, CryptoRole::Server)
                    && let Ok(opened) = provisional.open(&wire_pkt)
                {
                    matched = Some(AuthSession {
                        device_id: Some(dev_id),
                        crypto: provisional,
                        opened,
                    });
                    break;
                }
            }
            matched
        } else {
            let mut provisional =
                DnsSessionCrypto::new(&inner.config.psk, session_id, CryptoRole::Server).ok()?;
            provisional.open(&wire_pkt).ok().map(|opened| AuthSession {
                device_id: None,
                crypto: provisional,
                opened,
            })
        };

        let Some(AuthSession {
            device_id,
            crypto: provisional_crypto,
            opened,
        }) = auth_res
        else {
            let resp = DnsMessage::new_response(
                &query,
                RCODE_REFUSED,
                Vec::new(),
                false,
                query.edns0_payload_size(),
            );
            return resp.encode().ok();
        };

        let mut map = inner.sessions.lock().await;
        if let Some(raced) = map.get(&session_id).cloned() {
            // Another concurrent query created the session first; re-open under its state.
            (raced, None)
        } else {
            if map.len() >= inner.config.max_sessions {
                let resp = DnsMessage::new_response(
                    &query,
                    RCODE_REFUSED,
                    Vec::new(),
                    false,
                    query.edns0_payload_size(),
                );
                return resp.encode().ok();
            }

            let (inbound_tx, inbound_rx) = mpsc::channel(FRAME_CHANNEL_CAPACITY);
            let (outbound_tx, outbound_rx) = mpsc::channel(FRAME_CHANNEL_CAPACITY);
            let wake = Arc::new(Notify::new());
            let sess = Arc::new(Mutex::new(ServerSession {
                device_id,
                crypto: provisional_crypto,
                reliable: ReliableEndpoint::new(
                    inner.config.max_downlink_segment.max(64),
                    inner.config.window_size,
                    4,
                ),
                inbound_tx,
                outbound_rx,
                last_seen: Instant::now(),
                closed: false,
            }));
            map.insert(session_id, Arc::clone(&sess));
            drop(map);

            let stream = DnsTunnelStream {
                session_id,
                reader: DnsFrameReader {
                    rx: inbound_rx,
                    _guard: None,
                },
                writer: DnsFrameWriter {
                    tx: outbound_tx,
                    wake,
                    _guard: None,
                },
                stats: None,
            };
            if inner.accept_tx.send(stream).await.is_err() {
                return None;
            }
            (sess, Some(opened))
        }
    };

    // 4. Process request under per-session lock and build encrypted TXT response.
    let mut sess = session_arc.lock().await;

    // Enforce instant per-device revocation / suspension / expiry on existing sessions.
    if let Some(dev_id) = sess.device_id
        && let Some(store) = cred_store.as_ref()
        && (store.is_revoked(&dev_id) || store.resolve_key(&dev_id).is_none())
    {
        sess.closed = true;
        let _ = sess.inbound_tx.try_send(Err(leshiy_core::Error::Closed));
        drop(sess);
        inner.sessions.lock().await.remove(&session_id);
        let resp = DnsMessage::new_response(
            &query,
            RCODE_REFUSED,
            Vec::new(),
            false,
            query.edns0_payload_size(),
        );
        return resp.encode().ok();
    }

    let (hdr, pt) = match decrypted_first {
        Some(already) => already,
        None => match sess.crypto.open(&wire_pkt) {
            Ok(v) => v,
            Err(DnsError::ReplayDetected(_)) => {
                // Benign duplicate over multipath: reply with current ACK without erroring.
                let ack = sess.reliable.local_ack();
                let sealed = sess.crypto.seal(FLAG_ACK, ack, &[]).ok()?;
                return build_server_dns_reply(inner, &query, &sealed, is_tcp);
            }
            Err(_) => {
                let resp = DnsMessage::new_response(
                    &query,
                    RCODE_REFUSED,
                    Vec::new(),
                    false,
                    query.edns0_payload_size(),
                );
                return resp.encode().ok();
            }
        },
    };

    sess.last_seen = Instant::now();
    sess.reliable.process_ack(hdr.ack);

    if (hdr.flags & FLAG_CLOSE) != 0 {
        sess.closed = true;
        let _ = sess.inbound_tx.try_send(Err(leshiy_core::Error::Closed));
        let ack = sess.reliable.local_ack();
        let sealed = sess.crypto.seal(FLAG_CLOSE | FLAG_ACK, ack, &[]).ok()?;
        return build_server_dns_reply(inner, &query, &sealed, is_tcp);
    }

    if (hdr.flags & FLAG_DATA) != 0
        && let Ok((seg_seq, payload)) = decode_segment_plaintext(&pt)
    {
        match sess.reliable.on_rx_segment(seg_seq, payload) {
            Ok(frames) => {
                for frame in frames {
                    if sess.inbound_tx.send(Ok(frame)).await.is_err() {
                        sess.closed = true;
                        break;
                    }
                }
            }
            Err(e) => {
                let _ = sess.inbound_tx.send(Err(e.into())).await;
                sess.closed = true;
            }
        }
    }

    // Drain any queued outbound frames from server's DnsFrameWriter.
    loop {
        match sess.outbound_rx.try_recv() {
            Ok(frame) => {
                if let Err(e) = sess.reliable.enqueue_frame(&frame) {
                    warn!("server enqueue frame error: {e}");
                    break;
                }
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => break,
        }
    }

    // If UDP truncation is forced, reply TC=1 immediately before consuming a downlink segment.
    if !is_tcp && inner.config.force_udp_truncation {
        let tc = DnsMessage::new_response(
            &query,
            RCODE_NOERROR,
            Vec::new(),
            true,
            query.edns0_payload_size(),
        );
        return tc.encode().ok();
    }

    let now = Instant::now();
    let rto = inner.config.rto_min;
    let next_seg = sess.reliable.next_segment_to_send(now, rto);
    let (resp_flags, resp_pt, sent_seg_seq) = match next_seg {
        Some((seg_seq, payload, _)) => {
            let mut f = FLAG_DATA | FLAG_ACK;
            if sess.reliable.has_unsent_data() {
                f |= FLAG_MORE;
            }
            (
                f,
                encode_segment_plaintext(seg_seq, &payload),
                Some(seg_seq),
            )
        }
        None => {
            let mut f = FLAG_ACK;
            if sess.reliable.has_unacked() {
                // Keep client at fast 20ms poll cadence without busy-spinning while waiting for RTO.
                f |= FLAG_POLL;
            }
            (f, Vec::new(), None)
        }
    };

    let local_ack = sess.reliable.local_ack();
    let sealed = sess.crypto.seal(resp_flags, local_ack, &resp_pt).ok()?;

    // Check UDP response length against client EDNS0 / server UDP limit; return TC=1 if exceeded.
    if !is_tcp {
        let client_udp_cap = usize::from(
            query
                .edns0_payload_size()
                .unwrap_or(LEGACY_UDP_PAYLOAD_SIZE),
        );
        let udp_limit = client_udp_cap.min(inner.config.max_udp_response_bytes);
        if let Some(encoded) = build_server_dns_reply(inner, &query, &sealed, false) {
            if encoded.len() > udp_limit {
                if let Some(seq) = sent_seg_seq {
                    sess.reliable.mark_for_immediate_retry(seq);
                }
                let tc = DnsMessage::new_response(
                    &query,
                    RCODE_NOERROR,
                    Vec::new(),
                    true,
                    query.edns0_payload_size(),
                );
                return tc.encode().ok();
            }
            return Some(encoded);
        }
        return None;
    }

    build_server_dns_reply(inner, &query, &sealed, true)
}

fn build_server_dns_reply(
    _inner: &ServerInner,
    query: &DnsMessage,
    sealed: &[u8],
    _is_tcp: bool,
) -> Option<Vec<u8>> {
    let qname = query.questions.first()?.qname.clone();
    let rr = ResourceRecord::txt(qname, 0, sealed);
    let resp = DnsMessage::new_response(
        query,
        RCODE_NOERROR,
        vec![rr],
        false,
        query.edns0_payload_size(),
    );
    resp.encode().ok()
}

// ============================================================================
// Async Fountain Bootstrap Client over DNS TXT (UDP / TCP-53 / Multipath)
// ============================================================================

/// Configuration for bootstrapping a verified [`ServerManifest`] over DNS TXT fountain codes.
#[derive(Clone, Debug)]
pub struct BootstrapClientConfig {
    pub bootstrap_domain: String,
    pub mode: DnsTransportMode,
    pub verifying_key: VerifyingKey,
    pub min_seq: u64,
    pub now_secs: u64,
    pub query_timeout: Duration,
    pub max_queries: usize,
    pub auto_tcp_on_truncation: bool,
}

/// Fetch, peel-decode, and Ed25519-verify a [`ServerManifest`] over live DNS TXT queries.
///
/// Survives severe packet loss (50%+), `TC=1` truncation, and dead multipath resolvers.
pub async fn fetch_bootstrap_manifest(config: &BootstrapClientConfig) -> Result<ServerManifest> {
    let endpoints = mode_to_endpoints(&config.mode, config.auto_tcp_on_truncation, None);
    let mut pool = ResolverPool::build(
        endpoints,
        2,
        Duration::from_secs(5),
        config.auto_tcp_on_truncation,
    )
    .await?;

    let mut decoder = FountainDecoder::new();
    let mut last_failed: Option<usize> = None;

    for attempt in 0..config.max_queries {
        let now = Instant::now();
        let (idx, use_tcp) = pool.select(now, last_failed);
        let dns_id = ((attempt as u16).wrapping_add(1)).max(1);
        let nonce = OsRng.next_u32();
        let query = build_fountain_query(dns_id, attempt as u32, nonce, &config.bootstrap_domain)?;
        let query_bytes = query.encode()?;

        let started = Instant::now();
        let raw_res = if use_tcp {
            pool.slots[idx]
                .tcp
                .exchange(&query_bytes, config.query_timeout)
                .await
        } else {
            pool.slots[idx]
                .udp
                .as_ref()
                .expect("udp client present")
                .exchange(dns_id, &query_bytes, config.query_timeout)
                .await
        };

        let raw = match raw_res {
            Ok(r) => r,
            Err(_) => {
                pool.record_failure(idx, Instant::now());
                last_failed = Some(idx);
                continue;
            }
        };

        let resp = match DnsMessage::decode(&raw) {
            Ok(m) => m,
            Err(_) => {
                pool.record_failure(idx, Instant::now());
                last_failed = Some(idx);
                continue;
            }
        };

        if resp.is_truncated() && !use_tcp && pool.record_truncation(idx) {
            last_failed = None;
            continue;
        }
        if resp.header.rcode != RCODE_NOERROR {
            pool.record_failure(idx, Instant::now());
            last_failed = Some(idx);
            continue;
        }

        let droplets = match FountainDroplet::from_dns_response(&resp) {
            Ok(d) if !d.is_empty() => d,
            _ => continue,
        };

        pool.record_success(idx, started.elapsed());
        last_failed = None;

        for droplet in droplets {
            if let Some(manifest) = decoder.add_droplet_and_verify(
                droplet,
                &config.verifying_key,
                config.min_seq,
                config.now_secs,
            )? {
                return Ok(manifest);
            }
        }
    }

    Err(DnsError::Timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fountain::{DEFAULT_FOUNTAIN_BLOCK_SIZE, ManifestEntry};
    use ed25519_dalek::SigningKey;
    use leshiy_core::mux::{Mux, Role};
    use leshiy_core::version::{CAP_FLOWCONTROL, CAP_KEEPALIVE, Hello};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn test_hello() -> Hello {
        Hello::new(1, 1, CAP_KEEPALIVE | CAP_FLOWCONTROL)
    }

    /// Spawn a UDP proxy forwarding packets between client and `backend` that can be
    /// cleanly killed (`alive = false`) mid-transfer to simulate a dead/blackholed resolver!
    async fn spawn_killable_udp_resolver(
        backend: SocketAddr,
        alive: Arc<AtomicBool>,
        forwarded_count: Arc<AtomicUsize>,
    ) -> (SocketAddr, AbortOnDrop) {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let front_addr = front.local_addr().unwrap();
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        back.connect(backend).await.unwrap();

        let last_client: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let f_in = Arc::clone(&front);
        let b_out = Arc::clone(&back);
        let alive_in = Arc::clone(&alive);
        let cnt_in = Arc::clone(&forwarded_count);
        let client_slot = Arc::clone(&last_client);

        let handle = tokio::spawn(async move {
            let f_out = Arc::clone(&f_in);
            let b_in = Arc::clone(&b_out);
            let alive_out = Arc::clone(&alive_in);
            let client_slot_out = Arc::clone(&client_slot);
            let reply_task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                while let Ok(n) = b_in.recv(&mut rbuf).await {
                    if !alive_out.load(Ordering::Relaxed) {
                        continue;
                    }
                    if let Some(caddr) = *client_slot_out.lock().await {
                        let _ = f_out.send_to(&rbuf[..n], caddr).await;
                    }
                }
            });

            let mut buf = vec![0u8; 4096];
            while let Ok((n, from)) = f_in.recv_from(&mut buf).await {
                if !alive_in.load(Ordering::Relaxed) {
                    // Blackhole: silently drop all packets!
                    continue;
                }
                *client_slot.lock().await = Some(from);
                cnt_in.fetch_add(1, Ordering::Relaxed);
                let _ = b_out.send(&buf[..n]).await;
            }
            reply_task.abort();
        });

        (front_addr, AbortOnDrop(handle))
    }

    /// Run a full `leshiy_core::mux::Mux` bidirectional stream transfer (including a 16 KB
    /// multi-frame payload!) over `(DnsTunnelServer, DnsClientConfig)`.
    async fn run_mux_e2e(
        mut server: DnsTunnelServer,
        client_cfg: DnsClientConfig,
        payload_len: usize,
    ) -> TunnelStats {
        let server_task = tokio::spawn(async move {
            let stream = server.accept().await.expect("server accept");
            let (r, w) = stream.split();
            let mut mux = Mux::start(r, w, test_hello(), Role::Server)
                .await
                .expect("server mux start");
            let incoming = mux.accept().await.expect("server mux accept stream");
            assert_eq!(incoming.target, "echo.internal:443");

            let mut received = Vec::with_capacity(payload_len);
            while received.len() < payload_len {
                let chunk = incoming.recv().await.expect("server stream recv");
                received.extend_from_slice(&chunk);
            }
            // Echo inverted bytes back across the downlink!
            let echoed: Vec<u8> = received.iter().map(|b| !b).collect();
            incoming
                .send(Bytes::from(echoed))
                .await
                .expect("server stream send");
            // Keep server alive until client finishes receiving.
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(incoming);
            drop(mux);
        });

        let client_stream = DnsTunnelClient::connect(client_cfg)
            .await
            .expect("client connect");
        let stats = client_stream.stats().unwrap();
        let (r, w) = client_stream.split();
        let mut mux = Mux::start(r, w, test_hello(), Role::Client)
            .await
            .expect("client mux start");

        let stream = mux
            .open("echo.internal:443")
            .await
            .expect("client mux open");

        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 73 + 11) & 0xFF) as u8)
            .collect();
        stream
            .send(Bytes::from(payload.clone()))
            .await
            .expect("client stream send");

        let mut reply = Vec::with_capacity(payload_len);
        while reply.len() < payload_len {
            let chunk = stream.recv().await.expect("client stream recv");
            reply.extend_from_slice(&chunk);
        }

        let expected: Vec<u8> = payload.iter().map(|b| !b).collect();
        assert_eq!(reply, expected);

        let snap = stats.snapshot();
        drop(stream);
        drop(mux);
        server_task.await.expect("server task clean exit");
        snap
    }

    #[tokio::test]
    async fn e2e_udp53_mux_16kb_frame_roundtrip() {
        let psk = b"e2e-udp53-test-key-0123456789".to_vec();
        let domain = "u.leshiy.test";
        let server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            psk.clone(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap();
        let udp_addr = server.udp_local_addr().unwrap();

        let mut cfg = DnsClientConfig::new(domain, psk, DnsTransportMode::Udp(udp_addr));
        cfg.auto_tcp_on_truncation = false;
        // 16384 bytes exercises multi-segment uplink (~150 DNS queries) and multi-segment downlink!
        let stats = run_mux_e2e(server, cfg, 16 * 1024).await;
        assert!(stats.tx_queries > 100);
        assert!(stats.rx_responses > 100);
    }

    #[tokio::test]
    async fn e2e_tcp53_rfc7766_mux_16kb_frame_roundtrip() {
        let psk = b"e2e-tcp53-rfc7766-key-abcdef".to_vec();
        let domain = "t.leshiy.test";
        let server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            psk.clone(),
            None,
            Some("127.0.0.1:0".parse().unwrap()),
        ))
        .await
        .unwrap();
        let tcp_addr = server.tcp_local_addr().unwrap();

        let cfg = DnsClientConfig::new(domain, psk, DnsTransportMode::Tcp(tcp_addr));
        let stats = run_mux_e2e(server, cfg, 16 * 1024).await;
        assert!(stats.rx_responses > 100);
        assert!(stats.resolvers[0].using_tcp);
    }

    #[tokio::test]
    async fn e2e_tc1_truncation_auto_escalates_to_tcp53() {
        let psk = b"e2e-tc1-fallback-key".to_vec();
        let domain = "tc.leshiy.test";
        let mut srv_cfg = DnsServerConfig::new(
            domain,
            psk.clone(),
            Some("127.0.0.1:0".parse().unwrap()),
            Some("127.0.0.1:0".parse().unwrap()),
        );
        // Simulate MSK-IX / middlebox forcing TC=1 on UDP/53 responses.
        srv_cfg.force_udp_truncation = true;
        let server = DnsTunnelServer::bind(srv_cfg).await.unwrap();
        let udp_addr = server.udp_local_addr().unwrap();
        let tcp_addr = server.tcp_local_addr().unwrap();

        let mut cfg = DnsClientConfig::new(domain, psk, DnsTransportMode::Udp(udp_addr));
        cfg.tcp_fallback_addr = Some(tcp_addr);
        cfg.auto_tcp_on_truncation = true;

        let stats = run_mux_e2e(server, cfg, 4096).await;
        assert!(
            stats.tcp_fallbacks >= 1,
            "expected >= 1 TC=1 -> TCP/53 fallback, got {:?}",
            stats
        );
        assert!(stats.resolvers[0].using_tcp);
    }

    #[tokio::test]
    async fn e2e_multipath_failover_when_primary_resolver_dies_mid_stream() {
        let psk = b"e2e-multipath-failover-psk".to_vec();
        let domain = "mp.leshiy.test";
        let server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            psk.clone(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap();
        let backend_udp = server.udp_local_addr().unwrap();

        let alive1 = Arc::new(AtomicBool::new(true));
        let alive2 = Arc::new(AtomicBool::new(true));
        let count1 = Arc::new(AtomicUsize::new(0));
        let count2 = Arc::new(AtomicUsize::new(0));

        let (r1_addr, _p1) =
            spawn_killable_udp_resolver(backend_udp, Arc::clone(&alive1), Arc::clone(&count1))
                .await;
        let (r2_addr, _p2) =
            spawn_killable_udp_resolver(backend_udp, Arc::clone(&alive2), Arc::clone(&count2))
                .await;

        let mut cfg = DnsClientConfig::new(
            domain,
            psk,
            DnsTransportMode::Multipath(vec![
                ResolverEndpoint::udp(r1_addr),
                ResolverEndpoint::udp(r2_addr),
            ]),
        );
        cfg.query_timeout = Duration::from_millis(150);
        cfg.rto_min = Duration::from_millis(60);
        cfg.unhealthy_threshold = 2;

        // Kill resolver 1 mid-transfer once it has forwarded >= 5 packets!
        let killer_alive1 = Arc::clone(&alive1);
        let killer_count1 = Arc::clone(&count1);
        let killer = tokio::spawn(async move {
            loop {
                if killer_count1.load(Ordering::Relaxed) >= 5 {
                    killer_alive1.store(false, Ordering::Relaxed);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let stats = run_mux_e2e(server, cfg, 6 * 1024).await;
        let _ = killer.await;

        // Verify resolver 1 actually died mid-transfer AND resolver 2 seamlessly carried the rest!
        assert!(
            !alive1.load(Ordering::Relaxed),
            "resolver 1 should have been killed mid-stream"
        );
        assert!(
            count1.load(Ordering::Relaxed) >= 5,
            "resolver 1 must have carried initial traffic"
        );
        assert!(
            count2.load(Ordering::Relaxed) > 10,
            "resolver 2 must have taken over traffic after resolver 1 died (count2={})",
            count2.load(Ordering::Relaxed)
        );
        assert!(
            stats.timeouts >= 1,
            "expected timeout detection during resolver 1 death"
        );
    }

    #[tokio::test]
    async fn e2e_fountain_bootstrap_over_lossy_50pct_dns_txt() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let manifest = ServerManifest {
            seq: 77,
            expires_at: 2_500_000_000,
            entries: (0..10)
                .map(|i| ManifestEntry {
                    transport: "dns-tcp".into(),
                    endpoint: format!("203.0.113.{}:53", i + 1),
                    sni: Some(format!("boot-{i}.leshiy.example")),
                    public_key: Some(format!("{:064x}", i + 100)),
                    priority: i as u16,
                })
                .collect(),
        };
        let signed = manifest.sign(&signing_key).unwrap();
        let encoder = Arc::new(
            FountainEncoder::from_signed_manifest(&signed, DEFAULT_FOUNTAIN_BLOCK_SIZE).unwrap(),
        );

        let mut srv_cfg = DnsServerConfig::new(
            "tun.leshiy.test",
            b"unused-for-bootstrap".to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        );
        srv_cfg.bootstrap_zone = Some(BootstrapZone {
            domain: "boot.leshiy.test".into(),
            encoder,
        });
        let server = DnsTunnelServer::bind(srv_cfg).await.unwrap();
        let backend_udp = server.udp_local_addr().unwrap();

        // Spawn a hostile 50%-packet-loss UDP proxy between bootstrap client and DNS server!
        let proxy_front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy_front.local_addr().unwrap();
        let proxy_back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        proxy_back.connect(backend_udp).await.unwrap();

        let _lossy_proxy = AbortOnDrop(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut rbuf = vec![0u8; 4096];
            let mut pkt_idx: usize = 0;
            while let Ok((n, client_addr)) = proxy_front.recv_from(&mut buf).await {
                pkt_idx += 1;
                // Deterministically drop 50% of DNS queries/responses!
                if pkt_idx.is_multiple_of(2) {
                    continue;
                }
                let _ = proxy_back.send(&buf[..n]).await;
                if let Ok(Ok(rn)) =
                    tokio::time::timeout(Duration::from_millis(200), proxy_back.recv(&mut rbuf))
                        .await
                {
                    let _ = proxy_front.send_to(&rbuf[..rn], client_addr).await;
                }
            }
        }));

        let boot_cfg = BootstrapClientConfig {
            bootstrap_domain: "boot.leshiy.test".into(),
            mode: DnsTransportMode::Udp(proxy_addr),
            verifying_key,
            min_seq: 70,
            now_secs: 2_000_000_000,
            query_timeout: Duration::from_millis(60),
            max_queries: 400,
            auto_tcp_on_truncation: false,
        };

        let fetched = fetch_bootstrap_manifest(&boot_cfg)
            .await
            .expect("must bootstrap full manifest despite 50% DNS loss");
        assert_eq!(fetched, manifest);
    }

    #[test]
    fn reliable_endpoint_handles_out_of_order_duplicates_and_large_frames() {
        let mut tx = ReliableEndpoint::new(97, 32, 4);
        let mut rx = ReliableEndpoint::new(97, 32, 4);

        let f1 = Frame {
            stream_id: 1,
            ftype: 3,
            payload: Bytes::from(vec![0xAB; 16_000]),
        };
        let f2 = Frame {
            stream_id: 3,
            ftype: 4,
            payload: Bytes::from_static(b"fin"),
        };
        tx.enqueue_frame(&f1).unwrap();
        tx.enqueue_frame(&f2).unwrap();

        let now = Instant::now();
        let rto = Duration::from_secs(1);
        let mut segments = Vec::new();
        while let Some((seq, payload, _)) = tx.next_segment_to_send(now, rto) {
            segments.push((seq, payload));
            tx.process_ack(seq);
        }
        assert!(segments.len() > 150);

        // Deliver segments reversed in batches of 5 + inject duplicates!
        let mut received = Vec::new();
        for batch in segments.chunks(5) {
            for &(seq, ref payload) in batch.iter().rev() {
                received.extend(rx.on_rx_segment(seq, payload.clone()).unwrap());
                // Duplicate delivery must be ignored safely.
                assert!(rx.on_rx_segment(seq, payload.clone()).unwrap().is_empty());
            }
        }
        assert_eq!(received, vec![f1, f2]);
        assert_eq!(rx.local_ack(), segments.last().unwrap().0);
    }

    #[tokio::test]
    async fn client_wrong_psk_is_rejected_cleanly() {
        let domain = "auth.leshiy.test";
        let server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            b"server-correct-secret".to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap();
        let udp_addr = server.udp_local_addr().unwrap();

        let mut cfg = DnsClientConfig::new(
            domain,
            b"attacker-wrong-secret".to_vec(),
            DnsTransportMode::Udp(udp_addr),
        );
        cfg.connect_timeout = Duration::from_millis(250);
        cfg.query_timeout = Duration::from_millis(100);
        cfg.auto_tcp_on_truncation = false;

        let res = DnsTunnelClient::connect(cfg).await;
        assert!(res.is_err(), "wrong PSK must fail authentication");
    }

    #[tokio::test]
    async fn e2e_per_device_credentials_and_instant_revocation() {
        use crate::auth::{DnsDeviceCredential, InMemoryDnsCredentials, derive_device_psk};

        let domain = "dev.leshiy.test";
        let master = [0x99u8; 32];
        let dev_a = [0x01u8; 8];
        let dev_b = [0x02u8; 8];
        let dev_suspended = [0x03u8; 8];
        let dev_expired = [0x04u8; 8];

        let psk_a = derive_device_psk(&master, &dev_a);
        let psk_b = derive_device_psk(&master, &dev_b);
        let psk_susp = derive_device_psk(&master, &dev_suspended);
        let psk_exp = derive_device_psk(&master, &dev_expired);

        let creds = Arc::new(InMemoryDnsCredentials::new());
        creds.add_device(DnsDeviceCredential {
            device_id: dev_a,
            label: "Device A".into(),
            psk: psk_a,
            revoked: false,
            expires_at_unix: None,
        });
        creds.add_device(DnsDeviceCredential {
            device_id: dev_b,
            label: "Device B".into(),
            psk: psk_b,
            revoked: false,
            expires_at_unix: None,
        });
        creds.add_device(DnsDeviceCredential {
            device_id: dev_suspended,
            label: "Suspended Device".into(),
            psk: psk_susp,
            revoked: false,
            expires_at_unix: None,
        });
        creds.set_suspended(&dev_suspended, true);
        creds.add_device(DnsDeviceCredential {
            device_id: dev_expired,
            label: "Expired Device".into(),
            psk: psk_exp,
            revoked: false,
            expires_at_unix: Some(1),
        });

        let mut server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            b"legacy-unused-psk".to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap()
        .with_credential_store(creds.clone());
        let udp_addr = server.udp_local_addr().unwrap();

        // Suspended and expired devices must be rejected on connect.
        for bad_psk in [psk_susp, psk_exp] {
            let mut bad_cfg =
                DnsClientConfig::new(domain, bad_psk.to_vec(), DnsTransportMode::Udp(udp_addr));
            bad_cfg.connect_timeout = Duration::from_millis(200);
            bad_cfg.query_timeout = Duration::from_millis(80);
            bad_cfg.auto_tcp_on_truncation = false;
            assert!(
                DnsTunnelClient::connect(bad_cfg).await.is_err(),
                "suspended/expired device must be rejected"
            );
        }

        // Device A and Device B both authenticate with their own independent per-device PSKs.
        let mut cfg_a =
            DnsClientConfig::new(domain, psk_a.to_vec(), DnsTransportMode::Udp(udp_addr));
        cfg_a.auto_tcp_on_truncation = false;
        let stream_a = DnsTunnelClient::connect(cfg_a)
            .await
            .expect("device A connects");
        let srv_a = server.accept().await.expect("server accepts device A");

        let mut cfg_b =
            DnsClientConfig::new(domain, psk_b.to_vec(), DnsTransportMode::Udp(udp_addr));
        cfg_b.auto_tcp_on_truncation = false;
        let stream_b = DnsTunnelClient::connect(cfg_b)
            .await
            .expect("device B connects");
        let srv_b = server.accept().await.expect("server accepts device B");

        let (_ca_r, mut ca_w) = stream_a.split();
        let (mut sa_r, _sa_w) = srv_a.split();
        let (mut cb_r, mut cb_w) = stream_b.split();
        let (mut sb_r, mut sb_w) = srv_b.split();

        let f_a1 = Frame {
            stream_id: 1,
            ftype: 3,
            payload: Bytes::from_static(b"hello-from-a"),
        };
        ca_w.write_frame(&f_a1).await.unwrap();
        let got_a1 = tokio::time::timeout(Duration::from_secs(3), sa_r.read_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_a1, f_a1);

        // Revoke Device A immediately mid-session!
        assert!(creds.revoke_device(&dev_a));

        // Next traffic from Device A triggers immediate server-side session termination.
        let f_a2 = Frame {
            stream_id: 1,
            ftype: 3,
            payload: Bytes::from_static(b"after-revoke"),
        };
        let _ = ca_w.write_frame(&f_a2).await;
        let srv_a_next = tokio::time::timeout(Duration::from_secs(3), sa_r.read_frame())
            .await
            .expect("revoked session must terminate promptly");
        assert!(
            srv_a_next.is_err(),
            "revoked device A session must be closed immediately"
        );

        // Reconnect attempt by revoked Device A is rejected.
        let mut retry_a =
            DnsClientConfig::new(domain, psk_a.to_vec(), DnsTransportMode::Udp(udp_addr));
        retry_a.connect_timeout = Duration::from_millis(200);
        retry_a.query_timeout = Duration::from_millis(80);
        retry_a.auto_tcp_on_truncation = false;
        assert!(
            DnsTunnelClient::connect(retry_a).await.is_err(),
            "revoked device A must not reconnect"
        );

        // Meanwhile Device B remains completely unaffected and keeps exchanging frames!
        let f_b1 = Frame {
            stream_id: 2,
            ftype: 3,
            payload: Bytes::from_static(b"device-b-still-alive"),
        };
        cb_w.write_frame(&f_b1).await.unwrap();
        let got_b1 = tokio::time::timeout(Duration::from_secs(3), sb_r.read_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_b1, f_b1);

        let f_b2 = Frame {
            stream_id: 2,
            ftype: 3,
            payload: Bytes::from_static(b"server-reply-to-b"),
        };
        sb_w.write_frame(&f_b2).await.unwrap();
        let got_b2 = tokio::time::timeout(Duration::from_secs(3), cb_r.read_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_b2, f_b2);
    }
}
