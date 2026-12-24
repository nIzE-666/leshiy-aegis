#![forbid(unsafe_code)]
//! Lightweight QUIC connection statistics snapshots, interval deltas, tunnel wait instrumentation,
//! and OS UDP socket buffer readback (`AEGIS-FIX-PLAN-RU.md` §7.2 & §8).

use std::net::UdpSocket;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Process-wide monotonic opaque QUIC session instance counter (Low-2).
///
/// Used instead of `quinn::Connection::stable_id()` (which is pointer-derived and can collide
/// across sequential connections after drop) for exported diagnostics, events, and hooks.
/// Starts at `1` so live connections never collide with standalone test sentinel `0`.
static NEXT_QUIC_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Allocate the next process-wide monotonic opaque QUIC connection/session identifier for
/// exported diagnostics, events, and hooks (Low-2).
///
/// Privacy & cardinality note: this ID is purely an in-process monotonic counter (never an
/// address, IP, or credential) and MUST NEVER be attached as a high-cardinality Prometheus label.
pub fn next_quic_session_id() -> u64 {
    NEXT_QUIC_SESSION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Point-in-time snapshot of [`quinn::Connection::stats()`] plus `stable_id` so deltas across
/// reconnections are rejected rather than producing bogus wrap-around numbers (§7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicStatsSnapshot {
    pub stable_id: usize,
    pub rtt_us: u64,
    pub min_rtt_us: u64,
    pub cwnd: u64,
    pub congestion_events: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub current_mtu: u16,
    pub tx_stream_data_blocked: u64,
    pub rx_stream_data_blocked: u64,
    pub tx_data_blocked: u64,
    pub rx_data_blocked: u64,
    pub tx_max_stream_data: u64,
    pub rx_max_stream_data: u64,
    pub tx_max_data: u64,
    pub rx_max_data: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_bytes: u64,
    pub udp_tx_ios: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_bytes: u64,
    pub udp_rx_ios: u64,
}

/// Counter delta between two [`QuicStatsSnapshot`]s taken on the **same** QUIC connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicStatsDelta {
    pub stable_id: usize,
    /// Path RTT at the end of the measurement interval (microseconds).
    pub end_rtt_us: u64,
    /// Minimum observed path RTT at the end of the interval (microseconds).
    pub end_min_rtt_us: u64,
    /// Congestion window at the end of the interval (bytes).
    pub end_cwnd: u64,
    /// External QUIC path MTU at the end of the interval (bytes, distinct from TUN MTU).
    pub end_current_mtu: u16,
    pub congestion_events: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub tx_stream_data_blocked: u64,
    pub rx_stream_data_blocked: u64,
    pub tx_data_blocked: u64,
    pub rx_data_blocked: u64,
    pub tx_max_stream_data: u64,
    pub rx_max_stream_data: u64,
    pub tx_max_data: u64,
    pub rx_max_data: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_bytes: u64,
    pub udp_tx_ios: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_bytes: u64,
    pub udp_rx_ios: u64,
}

impl QuicStatsSnapshot {
    /// Capture every §7.2 path, flow-control frame, and UDP counter from a live Quinn connection.
    pub fn from_connection(conn: &quinn::Connection) -> Self {
        let s = conn.stats();
        Self {
            stable_id: conn.stable_id(),
            rtt_us: s.path.rtt.as_micros().min(u64::MAX as u128) as u64,
            min_rtt_us: s.path.min_rtt.as_micros().min(u64::MAX as u128) as u64,
            cwnd: s.path.cwnd,
            congestion_events: s.path.congestion_events,
            sent_packets: s.path.sent_packets,
            lost_packets: s.path.lost_packets,
            lost_bytes: s.path.lost_bytes,
            current_mtu: s.path.current_mtu,
            tx_stream_data_blocked: s.frame_tx.stream_data_blocked,
            rx_stream_data_blocked: s.frame_rx.stream_data_blocked,
            tx_data_blocked: s.frame_tx.data_blocked,
            rx_data_blocked: s.frame_rx.data_blocked,
            tx_max_stream_data: s.frame_tx.max_stream_data,
            rx_max_stream_data: s.frame_rx.max_stream_data,
            tx_max_data: s.frame_tx.max_data,
            rx_max_data: s.frame_rx.max_data,
            udp_tx_datagrams: s.udp_tx.datagrams,
            udp_tx_bytes: s.udp_tx.bytes,
            udp_tx_ios: s.udp_tx.ios,
            udp_rx_datagrams: s.udp_rx.datagrams,
            udp_rx_bytes: s.udp_rx.bytes,
            udp_rx_ios: s.udp_rx.ios,
        }
    }

    /// Compute monotonic counter deltas since `earlier`. Returns `None` if `stable_id` changed
    /// (reconnected), enforcing §7.2's rule to start a new interval on connection change.
    pub fn delta_since(&self, earlier: &Self) -> Option<QuicStatsDelta> {
        if self.stable_id != earlier.stable_id {
            return None;
        }
        Some(QuicStatsDelta {
            stable_id: self.stable_id,
            end_rtt_us: self.rtt_us,
            end_min_rtt_us: self.min_rtt_us,
            end_cwnd: self.cwnd,
            end_current_mtu: self.current_mtu,
            congestion_events: self
                .congestion_events
                .saturating_sub(earlier.congestion_events),
            sent_packets: self.sent_packets.saturating_sub(earlier.sent_packets),
            lost_packets: self.lost_packets.saturating_sub(earlier.lost_packets),
            lost_bytes: self.lost_bytes.saturating_sub(earlier.lost_bytes),
            tx_stream_data_blocked: self
                .tx_stream_data_blocked
                .saturating_sub(earlier.tx_stream_data_blocked),
            rx_stream_data_blocked: self
                .rx_stream_data_blocked
                .saturating_sub(earlier.rx_stream_data_blocked),
            tx_data_blocked: self.tx_data_blocked.saturating_sub(earlier.tx_data_blocked),
            rx_data_blocked: self.rx_data_blocked.saturating_sub(earlier.rx_data_blocked),
            tx_max_stream_data: self
                .tx_max_stream_data
                .saturating_sub(earlier.tx_max_stream_data),
            rx_max_stream_data: self
                .rx_max_stream_data
                .saturating_sub(earlier.rx_max_stream_data),
            tx_max_data: self.tx_max_data.saturating_sub(earlier.tx_max_data),
            rx_max_data: self.rx_max_data.saturating_sub(earlier.rx_max_data),
            udp_tx_datagrams: self
                .udp_tx_datagrams
                .saturating_sub(earlier.udp_tx_datagrams),
            udp_tx_bytes: self.udp_tx_bytes.saturating_sub(earlier.udp_tx_bytes),
            udp_tx_ios: self.udp_tx_ios.saturating_sub(earlier.udp_tx_ios),
            udp_rx_datagrams: self
                .udp_rx_datagrams
                .saturating_sub(earlier.udp_rx_datagrams),
            udp_rx_bytes: self.udp_rx_bytes.saturating_sub(earlier.udp_rx_bytes),
            udp_rx_ios: self.udp_rx_ios.saturating_sub(earlier.udp_rx_ios),
        })
    }
}

/// Snapshot of H3 CONNECT tunnel wait durations and bytes transferred (§7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicTunnelWaitSnapshot {
    /// Time spent awaiting `h3` `send_data()` on server->client download path (microseconds).
    pub send_data_wait_us: u64,
    /// Time spent awaiting `h3` `recv_data()` on client->server upload path (microseconds).
    pub recv_data_wait_us: u64,
    /// Time spent awaiting outbound TCP egress `read()` (microseconds).
    pub egress_read_wait_us: u64,
    /// Time spent awaiting outbound TCP egress `write_all()` (microseconds).
    pub egress_write_wait_us: u64,
    /// Total download bytes relayed from egress to QUIC stream.
    pub down_bytes: u64,
    /// Total upload bytes relayed from QUIC stream to egress.
    pub up_bytes: u64,
    /// Cleanly completed CONNECT stream count (bidirectional EOF without error/timeout/revocation).
    pub completed_streams: u64,
    /// Errored, timed-out, reset, or revoked CONNECT stream count (kept separate from
    /// [`Self::completed_streams`], M7).
    pub errored_streams: u64,
}

/// Atomically paired connection snapshot and per-stream counter delta captured from the same
/// stream completion under a single lock so concurrent completions can never interleave them (M7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LastStreamStats {
    pub snapshot: QuicStatsSnapshot,
    pub delta: Option<QuicStatsDelta>,
}

/// Direction of a QUIC HTTP/3 datagram diagnostic event (P0.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramDirection {
    /// Client -> server QUIC DATAGRAM received by `demux_loop`.
    Inbound,
    /// Server -> client QUIC DATAGRAM sent by `tunnel_udp`.
    Outbound,
}

/// Categorized reason a QUIC HTTP/3 datagram was dropped or failed to transmit (P0.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramDropKind {
    /// Failed to decode the RFC 9297 quarter-stream-id varint framing.
    DecodeError,
    /// Decoded stream ID is not present in the active `DatagramRegistry`.
    UnknownStream,
    /// Per-association bounded inbound channel was full (UDP-style drop).
    QueueFull,
    /// Per-association inbound channel receiver was already closed.
    QueueClosed,
    /// Outbound datagram exceeded peer/path max QUIC DATAGRAM payload size.
    TooLarge,
    /// Peer did not negotiate QUIC DATAGRAM support (`SendDatagramError::UnsupportedByPeer`).
    SendUnsupportedByPeer,
    /// Local transport has QUIC DATAGRAM disabled (`SendDatagramError::Disabled`).
    SendDisabled,
    /// Underlying QUIC connection closed while sending (`SendDatagramError::ConnectionLost`).
    SendConnectionLost,
}

/// Privacy-safe diagnostic event emitted on datagram decode/demux/send drops (P0.0 / Low-2).
///
/// Intentionally carries ONLY event kind, direction, monotonic opaque session ID (`conn_id` from
/// [`next_quic_session_id`], never pointer-derived and never placed in Prometheus labels),
/// optional stream ID, monotonic relative elapsed milliseconds, and updated counter value — NEVER
/// payload bytes, target addresses, user IDs, credentials, or peer IPs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramDiagEvent {
    pub kind: DatagramDropKind,
    pub direction: DatagramDirection,
    pub conn_id: u64,
    pub stream_id: Option<u64>,
    pub elapsed_ms: u64,
    pub count: u64,
}

/// Optional callback invoked when a datagram drop/error counter increments.
pub type DatagramDiagHook = Arc<dyn Fn(DatagramDiagEvent) + Send + Sync>;

/// Snapshot of atomic HTTP/3 datagram diagnostics and live task/registry gauges (P0.0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramDiagnosticsSnapshot {
    pub decode_error: u64,
    pub unknown_stream: u64,
    pub queue_full: u64,
    pub queue_closed: u64,
    pub too_large: u64,
    pub send_unsupported_by_peer: u64,
    pub send_disabled: u64,
    pub send_connection_lost: u64,
    pub active_associations: usize,
    pub active_udp_tasks: usize,
    pub active_demux_tasks: usize,
}

/// Lock-free atomic counter bank for HTTP/3 datagram demux/send diagnostics (P0.0).
pub struct DatagramDiagnostics {
    created_at: Instant,
    decode_error: AtomicU64,
    unknown_stream: AtomicU64,
    queue_full: AtomicU64,
    queue_closed: AtomicU64,
    too_large: AtomicU64,
    send_unsupported_by_peer: AtomicU64,
    send_disabled: AtomicU64,
    send_connection_lost: AtomicU64,
    active_associations: AtomicUsize,
    active_udp_tasks: AtomicUsize,
    active_demux_tasks: AtomicUsize,
    hook: Mutex<Option<DatagramDiagHook>>,
}

impl Default for DatagramDiagnostics {
    fn default() -> Self {
        Self::new()
    }
}

impl DatagramDiagnostics {
    pub fn new() -> Self {
        Self {
            created_at: Instant::now(),
            decode_error: AtomicU64::new(0),
            unknown_stream: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
            queue_closed: AtomicU64::new(0),
            too_large: AtomicU64::new(0),
            send_unsupported_by_peer: AtomicU64::new(0),
            send_disabled: AtomicU64::new(0),
            send_connection_lost: AtomicU64::new(0),
            active_associations: AtomicUsize::new(0),
            active_udp_tasks: AtomicUsize::new(0),
            active_demux_tasks: AtomicUsize::new(0),
            hook: Mutex::new(None),
        }
    }

    /// Install or replace the privacy-safe diagnostic callback.
    pub fn set_hook(&self, hook: Option<DatagramDiagHook>) {
        *self.hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    fn emit(
        &self,
        kind: DatagramDropKind,
        direction: DatagramDirection,
        conn_id: u64,
        stream_id: Option<u64>,
        count: u64,
    ) {
        let hook = self.hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = hook {
            let elapsed_ms = self.created_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
            cb(DatagramDiagEvent {
                kind,
                direction,
                conn_id,
                stream_id,
                elapsed_ms,
                count,
            });
        }
    }

    pub fn record_decode_error(&self, conn_id: u64) {
        let count = self.decode_error.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::DecodeError,
            DatagramDirection::Inbound,
            conn_id,
            None,
            count,
        );
    }

    pub fn record_unknown_stream(&self, conn_id: u64, stream_id: u64) {
        let count = self.unknown_stream.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::UnknownStream,
            DatagramDirection::Inbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub fn record_queue_full(&self, conn_id: u64, stream_id: u64) {
        let count = self.queue_full.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::QueueFull,
            DatagramDirection::Inbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub fn record_queue_closed(&self, conn_id: u64, stream_id: u64) {
        let count = self.queue_closed.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::QueueClosed,
            DatagramDirection::Inbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub fn record_too_large(&self, conn_id: u64, stream_id: u64) {
        let count = self.too_large.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::TooLarge,
            DatagramDirection::Outbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub fn record_send_unsupported_by_peer(&self, conn_id: u64, stream_id: u64) {
        let count = self
            .send_unsupported_by_peer
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        self.emit(
            DatagramDropKind::SendUnsupportedByPeer,
            DatagramDirection::Outbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub fn record_send_disabled(&self, conn_id: u64, stream_id: u64) {
        let count = self.send_disabled.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::SendDisabled,
            DatagramDirection::Outbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub fn record_send_connection_lost(&self, conn_id: u64, stream_id: u64) {
        let count = self.send_connection_lost.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(
            DatagramDropKind::SendConnectionLost,
            DatagramDirection::Outbound,
            conn_id,
            Some(stream_id),
            count,
        );
    }

    pub(crate) fn add_active_associations(&self, delta: usize) {
        self.active_associations.fetch_add(delta, Ordering::AcqRel);
    }

    pub(crate) fn sub_active_associations(&self, delta: usize) {
        self.active_associations.fetch_sub(delta, Ordering::AcqRel);
    }

    pub(crate) fn inc_udp_tasks(&self) {
        self.active_udp_tasks.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn dec_udp_tasks(&self) {
        self.active_udp_tasks.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn inc_demux_tasks(&self) {
        self.active_demux_tasks.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn dec_demux_tasks(&self) {
        self.active_demux_tasks.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DatagramDiagnosticsSnapshot {
        DatagramDiagnosticsSnapshot {
            decode_error: self.decode_error.load(Ordering::Relaxed),
            unknown_stream: self.unknown_stream.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            queue_closed: self.queue_closed.load(Ordering::Relaxed),
            too_large: self.too_large.load(Ordering::Relaxed),
            send_unsupported_by_peer: self.send_unsupported_by_peer.load(Ordering::Relaxed),
            send_disabled: self.send_disabled.load(Ordering::Relaxed),
            send_connection_lost: self.send_connection_lost.load(Ordering::Relaxed),
            active_associations: self.active_associations.load(Ordering::Acquire),
            active_udp_tasks: self.active_udp_tasks.load(Ordering::Relaxed),
            active_demux_tasks: self.active_demux_tasks.load(Ordering::Relaxed),
        }
    }
}

/// Lock-free server-side QUIC tunnel wait + connection-delta telemetry collector.
#[derive(Default)]
pub struct QuicServerTelemetry {
    send_data_wait_us: AtomicU64,
    recv_data_wait_us: AtomicU64,
    egress_read_wait_us: AtomicU64,
    egress_write_wait_us: AtomicU64,
    down_bytes: AtomicU64,
    up_bytes: AtomicU64,
    completed_streams: AtomicU64,
    errored_streams: AtomicU64,
    last_stream: Mutex<Option<LastStreamStats>>,
    server_socket_buffers: Mutex<Option<UdpSocketBuffers>>,
    datagrams: Arc<DatagramDiagnostics>,
}

impl QuicServerTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Access the shared atomic datagram diagnostics collector for this server instance.
    pub fn datagram_diagnostics(&self) -> Arc<DatagramDiagnostics> {
        self.datagrams.clone()
    }

    /// Point-in-time snapshot of HTTP/3 datagram diagnostic counters and active gauges.
    pub fn datagram_snapshot(&self) -> DatagramDiagnosticsSnapshot {
        self.datagrams.snapshot()
    }

    /// Record the server UDP socket `SO_RCVBUF`/`SO_SNDBUF` startup audit (M6).
    pub fn record_server_socket_buffers(&self, audit: UdpSocketBuffers) {
        *self
            .server_socket_buffers
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(audit);
    }

    /// Retrieve the recorded server UDP socket buffer audit, if any (M6).
    pub fn server_socket_buffers(&self) -> Option<UdpSocketBuffers> {
        self.server_socket_buffers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn record_send_data_wait(&self, us: u64) {
        self.send_data_wait_us.fetch_add(us, Ordering::Relaxed);
    }

    pub fn record_recv_data_wait(&self, us: u64) {
        self.recv_data_wait_us.fetch_add(us, Ordering::Relaxed);
    }

    pub fn record_egress_read_wait(&self, us: u64) {
        self.egress_read_wait_us.fetch_add(us, Ordering::Relaxed);
    }

    pub fn record_egress_write_wait(&self, us: u64) {
        self.egress_write_wait_us.fetch_add(us, Ordering::Relaxed);
    }

    /// Record a cleanly completed CONNECT stream.
    pub fn record_stream_finished(
        &self,
        down_bytes: u64,
        up_bytes: u64,
        before: QuicStatsSnapshot,
        after: QuicStatsSnapshot,
    ) {
        self.record_stream_outcome(true, down_bytes, up_bytes, before, after);
    }

    /// Record a CONNECT stream that terminated with an error, timeout, reset, or revocation (M7).
    pub fn record_stream_errored(
        &self,
        down_bytes: u64,
        up_bytes: u64,
        before: QuicStatsSnapshot,
        after: QuicStatsSnapshot,
    ) {
        self.record_stream_outcome(false, down_bytes, up_bytes, before, after);
    }

    /// Record a CONNECT stream outcome, separating cleanly completed streams from errored streams
    /// and updating `snapshot` + `delta` atomically under a single lock (M7).
    pub fn record_stream_outcome(
        &self,
        clean_ok: bool,
        down_bytes: u64,
        up_bytes: u64,
        before: QuicStatsSnapshot,
        after: QuicStatsSnapshot,
    ) {
        self.down_bytes.fetch_add(down_bytes, Ordering::Relaxed);
        self.up_bytes.fetch_add(up_bytes, Ordering::Relaxed);
        if clean_ok {
            self.completed_streams.fetch_add(1, Ordering::Relaxed);
        } else {
            self.errored_streams.fetch_add(1, Ordering::Relaxed);
        }
        let paired = LastStreamStats {
            snapshot: after,
            delta: after.delta_since(&before),
        };
        *self.last_stream.lock().unwrap_or_else(|e| e.into_inner()) = Some(paired);
    }

    pub fn wait_snapshot(&self) -> QuicTunnelWaitSnapshot {
        QuicTunnelWaitSnapshot {
            send_data_wait_us: self.send_data_wait_us.load(Ordering::Relaxed),
            recv_data_wait_us: self.recv_data_wait_us.load(Ordering::Relaxed),
            egress_read_wait_us: self.egress_read_wait_us.load(Ordering::Relaxed),
            egress_write_wait_us: self.egress_write_wait_us.load(Ordering::Relaxed),
            down_bytes: self.down_bytes.load(Ordering::Relaxed),
            up_bytes: self.up_bytes.load(Ordering::Relaxed),
            completed_streams: self.completed_streams.load(Ordering::Relaxed),
            errored_streams: self.errored_streams.load(Ordering::Relaxed),
        }
    }

    /// Read the last completed stream's connection snapshot and delta atomically from one lock (M7).
    pub fn last_stream_stats(&self) -> Option<LastStreamStats> {
        *self.last_stream.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn last_stream_delta(&self) -> Option<QuicStatsDelta> {
        self.last_stream_stats().and_then(|s| s.delta)
    }

    pub fn last_conn_snapshot(&self) -> Option<QuicStatsSnapshot> {
        self.last_stream_stats().map(|s| s.snapshot)
    }
}

/// Effective OS `SO_RCVBUF` / `SO_SNDBUF` readback for a QUIC UDP socket before and after
/// passing it to Quinn's async runtime (§8 step 4).
///
/// Note: on Linux, `getsockopt(SO_RCVBUF/SO_SNDBUF)` returns double the requested size to account
/// for kernel `sk_buff` bookkeeping overhead (`socket(7)`), capped at `2 * rmem_max` / `2 * wmem_max`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpSocketBuffers {
    pub is_ipv6: bool,
    pub requested_recv: Option<usize>,
    pub effective_recv_before_wrap: Option<usize>,
    pub effective_recv_after_wrap: Option<usize>,
    pub requested_send: Option<usize>,
    pub effective_send_before_wrap: Option<usize>,
    pub effective_send_after_wrap: Option<usize>,
    pub recv_set_err: Option<String>,
    pub send_set_err: Option<String>,
}

/// Apply optional `SO_RCVBUF` / `SO_SNDBUF` requests on a `socket2::Socket` and record any OS
/// error without failing endpoint creation.
pub fn configure_and_read_before_wrap(
    sock: &socket2::Socket,
    is_ipv6: bool,
    req_recv: Option<usize>,
    req_send: Option<usize>,
) -> UdpSocketBuffers {
    let recv_set_err =
        req_recv.and_then(|sz| sock.set_recv_buffer_size(sz).err().map(|e| e.to_string()));
    let send_set_err =
        req_send.and_then(|sz| sock.set_send_buffer_size(sz).err().map(|e| e.to_string()));
    UdpSocketBuffers {
        is_ipv6,
        requested_recv: req_recv,
        effective_recv_before_wrap: sock.recv_buffer_size().ok(),
        effective_recv_after_wrap: None,
        requested_send: req_send,
        effective_send_before_wrap: sock.send_buffer_size().ok(),
        effective_send_after_wrap: None,
        recv_set_err,
        send_set_err,
    }
}

/// Read effective `SO_RCVBUF` / `SO_SNDBUF` from a cloned descriptor AFTER `runtime.wrap_udp_socket`
/// to confirm whether the runtime or OS altered socket buffer sizes (§8 step 4).
pub fn read_after_wrap(probe: &UdpSocket, mut audit: UdpSocketBuffers) -> UdpSocketBuffers {
    let sref = socket2::SockRef::from(probe);
    audit.effective_recv_after_wrap = sref.recv_buffer_size().ok();
    audit.effective_send_after_wrap = sref.send_buffer_size().ok();
    audit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_rejects_connection_change_and_computes_saturating_diffs() {
        let a = QuicStatsSnapshot {
            stable_id: 7,
            rtt_us: 210_000,
            min_rtt_us: 205_000,
            cwnd: 120_000,
            congestion_events: 1,
            sent_packets: 100,
            lost_packets: 2,
            lost_bytes: 2400,
            current_mtu: 1200,
            tx_stream_data_blocked: 1,
            rx_stream_data_blocked: 0,
            tx_data_blocked: 0,
            rx_data_blocked: 0,
            tx_max_stream_data: 3,
            rx_max_stream_data: 4,
            tx_max_data: 2,
            rx_max_data: 2,
            udp_tx_datagrams: 100,
            udp_tx_bytes: 120_000,
            udp_tx_ios: 90,
            udp_rx_datagrams: 80,
            udp_rx_bytes: 60_000,
            udp_rx_ios: 80,
        };
        let mut b = a;
        b.sent_packets = 250;
        b.lost_packets = 3;
        b.tx_stream_data_blocked = 9;
        b.cwnd = 350_000;
        let d = b.delta_since(&a).expect("same stable_id must yield delta");
        assert_eq!(d.sent_packets, 150);
        assert_eq!(d.lost_packets, 1);
        assert_eq!(d.tx_stream_data_blocked, 8);
        assert_eq!(d.end_cwnd, 350_000);

        let mut c = b;
        c.stable_id = 8;
        assert!(
            c.delta_since(&a).is_none(),
            "different stable_id must return None to start a fresh interval"
        );
    }

    #[test]
    fn m7_repro_conn_change_must_not_leave_stale_delta_for_old_stable_id() {
        let tel = QuicServerTelemetry::new();
        let before1 = QuicStatsSnapshot {
            stable_id: 1,
            sent_packets: 10,
            ..Default::default()
        };
        let after1 = QuicStatsSnapshot {
            stable_id: 1,
            sent_packets: 110,
            ..Default::default()
        };
        tel.record_stream_finished(1000, 500, before1, after1);
        assert_eq!(tel.last_conn_snapshot().unwrap().stable_id, 1);
        assert_eq!(tel.last_stream_delta().unwrap().stable_id, 1);

        // Now a stream finishes with a mismatched before/after stable_id (reconnected):
        // last_conn_snapshot updates to stable_id=2, so last_stream_delta MUST become None
        // (never remain stale at stable_id=1!).
        let after2 = QuicStatsSnapshot {
            stable_id: 2,
            sent_packets: 50,
            ..Default::default()
        };
        tel.record_stream_finished(200, 100, before1, after2);
        assert_eq!(tel.last_conn_snapshot().unwrap().stable_id, 2);
        assert_eq!(
            tel.last_stream_delta(),
            None,
            "delta must not stay stale from stable_id=1 after snapshot moved to stable_id=2"
        );
        let paired = tel.last_stream_stats().unwrap();
        assert_eq!(paired.snapshot.stable_id, 2);
        assert_eq!(paired.delta, None);
    }

    #[test]
    fn telemetry_separates_completed_and_errored_streams() {
        let tel = QuicServerTelemetry::new();
        let before = QuicStatsSnapshot {
            stable_id: 11,
            sent_packets: 10,
            ..Default::default()
        };
        let after = QuicStatsSnapshot {
            stable_id: 11,
            sent_packets: 25,
            ..Default::default()
        };
        tel.record_stream_finished(100, 50, before, after);
        tel.record_stream_finished(200, 75, before, after);
        tel.record_stream_errored(40, 10, before, after);
        tel.record_stream_errored(0, 5, before, after);
        tel.record_stream_errored(12, 0, before, after);

        let snap = tel.wait_snapshot();
        assert_eq!(snap.completed_streams, 2);
        assert_eq!(snap.errored_streams, 3);
        assert_eq!(snap.down_bytes, 352);
        assert_eq!(snap.up_bytes, 140);
    }

    #[test]
    fn concurrent_stream_completions_keep_snapshot_and_delta_paired_under_one_lock() {
        let tel = Arc::new(QuicServerTelemetry::new());
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let mut handles = Vec::new();
        // Writer 1: stable_id=1, sent_packets delta = 100
        {
            let tel = tel.clone();
            handles.push(std::thread::spawn(move || {
                let b = QuicStatsSnapshot {
                    stable_id: 1,
                    sent_packets: 10,
                    ..Default::default()
                };
                let a = QuicStatsSnapshot {
                    stable_id: 1,
                    sent_packets: 110,
                    ..Default::default()
                };
                for _ in 0..2_000 {
                    tel.record_stream_outcome(true, 1, 1, b, a);
                }
            }));
        }
        // Writer 2: stable_id=2, sent_packets delta = 250
        {
            let tel = tel.clone();
            handles.push(std::thread::spawn(move || {
                let b = QuicStatsSnapshot {
                    stable_id: 2,
                    sent_packets: 200,
                    ..Default::default()
                };
                let a = QuicStatsSnapshot {
                    stable_id: 2,
                    sent_packets: 450,
                    ..Default::default()
                };
                for _ in 0..2_000 {
                    tel.record_stream_outcome(false, 2, 2, b, a);
                }
            }));
        }
        // Writer 3: cross-connection (before=3, after=4) -> delta MUST be None
        {
            let tel = tel.clone();
            handles.push(std::thread::spawn(move || {
                let b = QuicStatsSnapshot {
                    stable_id: 3,
                    sent_packets: 50,
                    ..Default::default()
                };
                let a = QuicStatsSnapshot {
                    stable_id: 4,
                    sent_packets: 99,
                    ..Default::default()
                };
                for _ in 0..2_000 {
                    tel.record_stream_outcome(false, 3, 3, b, a);
                }
            }));
        }

        // Reader continuously checks that snapshot & delta are always mutually consistent.
        let reader_tel = tel.clone();
        let reader_done = done.clone();
        let reader = std::thread::spawn(move || {
            let mut observed = 0usize;
            while !reader_done.load(Ordering::Relaxed) || observed < 100 {
                if let Some(st) = reader_tel.last_stream_stats() {
                    observed += 1;
                    match st.snapshot.stable_id {
                        1 => {
                            let d = st.delta.expect("stable_id=1 must have delta");
                            assert_eq!(d.stable_id, 1);
                            assert_eq!(d.sent_packets, 100);
                        }
                        2 => {
                            let d = st.delta.expect("stable_id=2 must have delta");
                            assert_eq!(d.stable_id, 2);
                            assert_eq!(d.sent_packets, 250);
                        }
                        4 => {
                            assert_eq!(
                                st.delta, None,
                                "stable_id=4 reconnect must have None delta"
                            );
                        }
                        other => panic!("unexpected stable_id {other}"),
                    }
                }
            }
        });

        for h in handles {
            h.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
        reader.join().unwrap();

        let snap = tel.wait_snapshot();
        assert_eq!(snap.completed_streams, 2_000);
        assert_eq!(snap.errored_streams, 4_000);
    }

    #[test]
    fn next_quic_session_id_is_nonzero_and_strictly_monotonic() {
        let a = next_quic_session_id();
        let b = next_quic_session_id();
        let c = next_quic_session_id();
        assert!(a >= 1);
        assert!(b > a);
        assert!(c > b);
    }
}
