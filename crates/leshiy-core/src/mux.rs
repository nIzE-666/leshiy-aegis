//! Stream multiplexer over one Session. OPEN carries the target as UTF-8 in its payload.
use crate::error::{Error, Result};
use crate::frame::{Frame, FrameType, MAX_FRAME_PAYLOAD, base_type, is_critical};
use crate::mux_diag::MuxDiagnostics;
use crate::resource_profile::ResourceProfile;
use crate::shaping::{
    DEFAULT_KEEPALIVE_JITTER_PCT, EarlyPaddingConfig, PaddingState, jittered_interval,
};
use crate::transport::{FrameRead, FrameWrite};
use crate::version::{
    CAP_EARLY_PADDING, CAP_EXTENDED_WINDOW, CAP_FLOWCONTROL, CAP_HALF_CLOSE, CAP_KEEPALIVE,
    CAP_QOS_VIP, Hello, Negotiated, negotiate,
};
use bytes::Bytes;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

/// Maximum consecutive VIP frames sent before yielding one slot to a pending bulk frame
/// (prevents bulk TCP starvation under heavy VIP/UDP/DNS load).
const VIP_BURST_LIMIT: u8 = 8;

/// Maximum consecutive pending `CLOSE` frames drained from [`PendingCloses`] before yielding
/// one slot to `vip_rx` (so `WindowUpdate`, `OPEN`, `Pong`, and VIP datagrams for healthy
/// neighbor streams are never starved during sustained capacity-rejection floods).
const PENDING_CLOSE_BURST_LIMIT: u8 = 4;

/// Bounded side-queue capacity for urgent `CLOSE` frames (capacity-rejected `OPEN`s, evicted
/// slow streams, and unclosed `Stream` drops) when the VIP command channel is transiently full.
/// Reader-driven rejections apply backpressure once this threshold is reached rather than
/// silently dropping any unique rejected stream ID.
const PENDING_CLOSE_QUEUE_CAP: usize = 256;

/// Strictly bounded minimum extra headroom for synchronous `StreamDropGuard::drop()` calls so a
/// peer `OPEN` flood holding the reader at [`PENDING_CLOSE_QUEUE_CAP`] can never crowd out
/// already-active stream drops. Sized dynamically per session from `max_concurrent_peer_streams`
/// (clamped to `[PENDING_CLOSE_MIN_URGENT_HEADROOM, PENDING_CLOSE_MAX_URGENT_HEADROOM]`) plus
/// [`PENDING_CLOSE_LOCAL_URGENT_HEADROOM`] for locally initiated streams.
const PENDING_CLOSE_MIN_URGENT_HEADROOM: usize = 128;
const PENDING_CLOSE_LOCAL_URGENT_HEADROOM: usize = 64;
const PENDING_CLOSE_MAX_URGENT_HEADROOM: usize = 4096;

/// Compute the dynamic synchronous urgent `PendingCloses` hard cap for a session with the given
/// concurrent peer-stream limit so every admitted peer stream (plus local stream headroom) has
/// guaranteed terminal-`CLOSE` space even when the normal rejection queue is 100% full.
#[inline]
fn urgent_hard_cap_for_peer_limit(max_peer_streams: usize) -> usize {
    PENDING_CLOSE_QUEUE_CAP
        + max_peer_streams.clamp(
            PENDING_CLOSE_MIN_URGENT_HEADROOM,
            PENDING_CLOSE_MAX_URGENT_HEADROOM,
        )
        + PENDING_CLOSE_LOCAL_URGENT_HEADROOM
}

/// Maximum `Ping` payload length echoed verbatim in `Pong` frames (carries 8-byte monotonic
/// liveness-probe nonces intact while preventing amplification on arbitrary oversized pings).
const MAX_PING_ECHO_PAYLOAD: usize = 64;

/// Maximum time the reader waits for the writer to drain at least one slot from a saturated
/// [`PendingCloses`] queue before declaring the underlying transport writer wedged and tearing
/// down the session cleanly (so no rejected initiator ever hangs silently).
const DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(5);

/// Wire-open lifecycle states stored in [`StreamLifecycle::open_state`].
const OPEN_PENDING: u8 = 0;
const OPEN_EMITTED: u8 = 1;
const OPEN_SUPPRESSED: u8 = 2;

/// Upper bound on concurrently-open peer-initiated streams. Incoming `OPEN` frames beyond this
/// cap are rejected individually with a bounded `CLOSE` without tearing down active streams.
pub const MAX_CONCURRENT_PEER_STREAMS: usize = 1024;

/// Legacy initial per-stream receive window granted by pre-Phase-06 peers (256 KiB).
pub const LEGACY_INIT_WINDOW: usize = 256 * 1024;
/// Legacy maximum single `WindowUpdate` credit accepted without clamping (256 KiB).
pub const LEGACY_MAX_CREDIT: usize = LEGACY_INIT_WINDOW;

/// Initial per-stream receive window granted to legacy peers (256 KiB).
/// Negotiated peers advertising [`CAP_EXTENDED_WINDOW`] automatically upgrade to
/// [`EXTENDED_INIT_WINDOW`] (1 MiB).
pub const INIT_WINDOW: usize = LEGACY_INIT_WINDOW;
/// Extended per-stream receive window negotiated when both peers advertise [`CAP_EXTENDED_WINDOW`].
/// Phase 06 release A-B-B-A benchmarks at 200 ms RTT showed +255.9% on 1 stream (9.13 -> 32.50 Mbps)
/// and +318.3% on 2 streams (15.56 -> 65.11 Mbps) with zero RSS increase vs 256 KiB, while keeping
/// 4 full-window concurrent streams comfortably within `SmallVps`'s 4 MiB session buffer budget.
pub const EXTENDED_INIT_WINDOW: usize = 1024 * 1024;
/// Re-grant credit once the consumer has drained at least 64 KiB (1/4 of the 256 KiB legacy
/// window). Phase 05 release A-B-B-A benchmarks at 200 ms RTT showed +55.1% (16378 B frames) and
/// +49.7% (variable 1400/4096/16378 B frames) vs 128 KiB, while 32 KiB added ~1.8x WindowUpdate
/// frames for 0.0% additional throughput.
pub const WINDOW_THRESHOLD: usize = 64 * 1024;
/// Clamp a single `WindowUpdate`'s credit so a misbehaving peer can't overflow the send permits.
pub const MAX_CREDIT: usize = INIT_WINDOW;
/// Hard cap on bytes buffered for one stream awaiting its consumer. With flow control a compliant
/// peer stays under [`INIT_WINDOW`] / [`EXTENDED_INIT_WINDOW`]; this is the safety net against a
/// peer that ignores the window (e.g. a pre-flow-control build) — that one stream is reset rather
/// than letting the buffer grow without bound or blocking the shared reader.
pub const MAX_BUFFERED: usize = 4 * 1024 * 1024;
/// Hard cap on aggregate inbound bytes buffered across all streams of one mux session.
pub const DEFAULT_MAX_SESSION_BUFFERED: usize = 8 * 1024 * 1024;
/// Aggregate inbound mux buffer cap for `ResourceProfile::SmallVps` (1–2 GiB RAM nodes).
pub const SMALL_VPS_MAX_SESSION_BUFFERED: usize = 4 * 1024 * 1024;
/// Default inbound per-stream mpsc channel capacity (message slots).
pub const DEFAULT_STREAM_RX_SLOTS: usize = 1024;
/// Upper bound on per-stream inbound channel slots even with extended windows (prevents unbounded
/// slot allocation while allowing small 512 B frames to fill an extended window cleanly).
pub const MAX_STREAM_RX_SLOTS: usize = 4096;

/// Independent per-stream L2 MUX flow-control parameters.
///
/// Keeping `init_window`, `window_threshold`, inbound `max_window_update`, and outbound
/// `max_outbound_window_update` orthogonal allows controlled one-variable-at-a-time tuning and
/// strict wire compatibility with legacy peers that clamp single `WindowUpdate` frames at 256 KiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuxFlowControlConfig {
    /// Initial per-stream send credit window (bytes) when `CAP_FLOWCONTROL` is negotiated.
    pub init_window: usize,
    /// Minimum drained bytes before the receiver emits a `WindowUpdate` frame.
    pub window_threshold: usize,
    /// Maximum credit accepted from a single inbound `WindowUpdate` frame (bytes).
    pub max_window_update: usize,
    /// Maximum credit emitted in a single outbound `WindowUpdate` frame (bytes).
    /// Larger drained accumulations are split across multiple frames so older peers never
    /// silently clamp away part of the window.
    pub max_outbound_window_update: usize,
    /// Hard per-stream inbound byte cap awaiting `recv()`.
    pub max_buffered: usize,
    /// Hard per-session aggregate inbound byte cap across all streams awaiting `recv()`.
    pub max_session_buffered: usize,
    /// Hard per-stream inbound channel slot cap awaiting `recv()`.
    pub rx_channel_slots: usize,
}

impl Default for MuxFlowControlConfig {
    fn default() -> Self {
        Self {
            init_window: EXTENDED_INIT_WINDOW,
            window_threshold: WINDOW_THRESHOLD,
            max_window_update: EXTENDED_INIT_WINDOW,
            max_outbound_window_update: LEGACY_MAX_CREDIT,
            max_buffered: MAX_BUFFERED,
            max_session_buffered: DEFAULT_MAX_SESSION_BUFFERED,
            rx_channel_slots: DEFAULT_STREAM_RX_SLOTS,
        }
    }
}

impl MuxFlowControlConfig {
    /// Derive bounded flow-control limits matching a server [`ResourceProfile`].
    pub fn for_resource_profile(profile: ResourceProfile) -> Self {
        Self {
            max_session_buffered: match profile {
                ResourceProfile::SmallVps => SMALL_VPS_MAX_SESSION_BUFFERED,
                ResourceProfile::StandardVps => 16 * 1024 * 1024,
                ResourceProfile::PerformanceVps => 32 * 1024 * 1024,
            },
            ..Self::default()
        }
        .sanitized()
    }

    /// Sanitize parameters so invariants hold (non-zero threshold/slots/max credit,
    /// `max_buffered >= init_window`, `max_session_buffered >= max_buffered`).
    pub fn sanitized(self) -> Self {
        let init_window = self.init_window.max(MAX_FRAME_PAYLOAD);
        let window_threshold = self.window_threshold.clamp(1, init_window);
        let max_window_update = self.max_window_update.max(MAX_FRAME_PAYLOAD);
        let max_outbound_window_update = self
            .max_outbound_window_update
            .clamp(MAX_FRAME_PAYLOAD, u32::MAX as usize);
        let max_buffered = self.max_buffered.max(init_window);
        let max_session_buffered = self.max_session_buffered.max(max_buffered);
        let rx_channel_slots = self.rx_channel_slots.clamp(16, MAX_STREAM_RX_SLOTS);
        Self {
            init_window,
            window_threshold,
            max_window_update,
            max_outbound_window_update,
            max_buffered,
            max_session_buffered,
            rx_channel_slots,
        }
    }

    /// Compute the effective wire-compatible parameters for a session given whether
    /// [`CAP_EXTENDED_WINDOW`] was mutually negotiated.
    ///
    /// - Against legacy peers (`extended_window_on == false`), automatically clamps `init_window`
    ///   to `<= 256 KiB` and caps each outbound `WindowUpdate` at `<= 256 KiB` so pre-Phase-06
    ///   peers never suffer slot overflow or credit clamping loss.
    /// - Against extended-window peers (`extended_window_on == true`), scales `rx_channel_slots`
    ///   (up to [`MAX_STREAM_RX_SLOTS`]) so even 512-byte frames can utilize the full window
    ///   without spurious `try_send` stream resets.
    pub fn negotiate_effective(self, extended_window_on: bool) -> Self {
        let s = self.sanitized();
        if !extended_window_on {
            let init_window = s.init_window.min(LEGACY_INIT_WINDOW);
            let window_threshold = s.window_threshold.clamp(1, init_window);
            let max_window_update = s.max_window_update.min(LEGACY_MAX_CREDIT);
            let max_outbound_window_update = s.max_outbound_window_update.min(LEGACY_MAX_CREDIT);
            Self {
                init_window,
                window_threshold,
                max_window_update,
                max_outbound_window_update,
                max_buffered: s.max_buffered.max(init_window),
                max_session_buffered: s.max_session_buffered.max(s.max_buffered),
                rx_channel_slots: s.rx_channel_slots,
            }
        } else {
            let min_slots_for_512b = (s.init_window / 512).clamp(16, MAX_STREAM_RX_SLOTS);
            let rx_channel_slots = s
                .rx_channel_slots
                .max(min_slots_for_512b)
                .min(MAX_STREAM_RX_SLOTS);
            Self {
                init_window: s.init_window,
                window_threshold: s.window_threshold,
                max_window_update: s.max_window_update.max(s.init_window),
                max_outbound_window_update: s.max_outbound_window_update.min(LEGACY_MAX_CREDIT),
                max_buffered: s.max_buffered.max(s.init_window),
                max_session_buffered: s.max_session_buffered.max(s.max_buffered),
                rx_channel_slots,
            }
        }
    }
}

/// Keepalive timing for a mux. Only takes effect once both peers advertise
/// [`CAP_KEEPALIVE`]; otherwise the mux behaves exactly as before (a blocking read
/// with no idle timeout).
#[derive(Clone, Copy, Debug)]
pub struct KeepaliveConfig {
    /// How often to send a `Ping` on an otherwise-idle tunnel.
    pub interval: Duration,
    /// If no frame of any kind arrives within this window, the link is presumed dead
    /// (silently blackholed — no FIN/RST) and the reader exits so `closed()` fires.
    /// Must be comfortably larger than `interval` (the peer echoes our pings, so a live
    /// idle tunnel still sees a frame every `interval`).
    pub idle_timeout: Duration,
    /// Random ±jitter percentage applied to `interval` (e.g. `35` for ±35%).
    /// Defaults to `0` in [`KeepaliveConfig::default`] to preserve deterministic timing
    /// in legacy callers; use [`KeepaliveConfig::aegis_default`] for ±35% jitter.
    pub jitter_pct: u8,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        // 15s probe / 45s death = tolerate two lost probes before declaring the link
        // dead. Short enough that a censored/blackholed tunnel reconnects promptly,
        // long enough not to thrash on a merely slow path.
        Self {
            interval: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            jitter_pct: 0,
        }
    }
}

impl KeepaliveConfig {
    /// Leshiy-AEGIS keepalive profile: 15s base interval with ±35% jitter (9.75s–20.25s)
    /// and 45s idle timeout.
    pub fn aegis_default() -> Self {
        Self {
            interval: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            jitter_pct: DEFAULT_KEEPALIVE_JITTER_PCT,
        }
    }
}

/// Optional AEGIS tuning passed to [`Mux::start_with_options`] / [`Mux::new_with_options`].
#[derive(Clone, Copy, Debug)]
pub struct MuxOptions {
    /// Keepalive timing and jitter configuration.
    pub keepalive: KeepaliveConfig,
    /// Bidirectional early-session padding configuration. Emitted when `enabled` is `true`
    /// and both peers negotiate [`CAP_EARLY_PADDING`].
    pub early_padding: EarlyPaddingConfig,
    /// Force-enable the two-tier VIP QoS writer queue even when the peer did not advertise
    /// [`CAP_QOS_VIP`]. When `false`, VIP QoS activates automatically whenever [`CAP_QOS_VIP`]
    /// is negotiated.
    pub qos_vip: bool,
    /// Enable detailed bounded ring-buffer event recording inside [`MuxDiagnostics`].
    /// Off by default (cheap atomic counters are always maintained with zero disk I/O).
    pub enable_diag_events: bool,
    /// Per-stream flow-control window, threshold, and buffer limits.
    pub flow_control: MuxFlowControlConfig,
    /// Upper bound on concurrently open peer-initiated streams for this mux session.
    pub max_concurrent_peer_streams: usize,
}

impl Default for MuxOptions {
    fn default() -> Self {
        Self {
            keepalive: KeepaliveConfig::default(),
            early_padding: EarlyPaddingConfig::default(),
            qos_vip: false,
            enable_diag_events: false,
            flow_control: MuxFlowControlConfig::default(),
            max_concurrent_peer_streams: MAX_CONCURRENT_PEER_STREAMS,
        }
    }
}

impl MuxOptions {
    /// Full Leshiy-AEGIS profile: ±35% jittered keepalive, bidirectional early padding
    /// (12 frames, 64–768 B), and local VIP QoS always enabled.
    pub fn aegis_default() -> Self {
        Self {
            keepalive: KeepaliveConfig::aegis_default(),
            early_padding: EarlyPaddingConfig::default(),
            qos_vip: true,
            enable_diag_events: false,
            flow_control: MuxFlowControlConfig::default(),
            max_concurrent_peer_streams: MAX_CONCURRENT_PEER_STREAMS,
        }
    }

    /// Full Leshiy-AEGIS server profile bounded by a [`ResourceProfile`] (`max_streams_per_session`
    /// and session aggregate inbound buffer cap).
    pub fn aegis_for_resource_profile(profile: ResourceProfile) -> Self {
        Self {
            keepalive: KeepaliveConfig::aegis_default(),
            early_padding: EarlyPaddingConfig::default(),
            qos_vip: true,
            enable_diag_events: false,
            flow_control: MuxFlowControlConfig::for_resource_profile(profile),
            max_concurrent_peer_streams: profile.limits().max_streams_per_session.max(1),
        }
    }

    /// Return a copy with detailed diagnostic ring-event recording toggled.
    pub fn with_diag_events(mut self, enabled: bool) -> Self {
        self.enable_diag_events = enabled;
        self
    }

    /// Return a copy with an explicit [`MuxFlowControlConfig`].
    pub fn with_flow_control(mut self, flow_control: MuxFlowControlConfig) -> Self {
        self.flow_control = flow_control.sanitized();
        self
    }

    /// Return a copy with an explicit peer-stream concurrency ceiling.
    pub fn with_max_concurrent_peer_streams(mut self, max_streams: usize) -> Self {
        self.max_concurrent_peer_streams = max_streams.max(1);
        self
    }
}

/// A cheap, lock-free read handle for a mux's last measured round-trip latency. Cloneable;
/// hand one to a stats poller so it can read latency without locking the mux.
#[derive(Clone, Default)]
pub struct RttHandle(Arc<AtomicU64>);

impl RttHandle {
    /// Last measured RTT in microseconds, or `None` if no ping has round-tripped yet.
    pub fn micros(&self) -> Option<u64> {
        let v = self.0.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }
}

/// Correlates keepalive `Ping`s with their echoed `Pong`s to derive round-trip latency.
/// `note_ping_sent` stamps the send time; `note_pong_recv` computes the elapsed RTT.
#[derive(Default)]
struct RttState {
    last_ping: Mutex<Option<Instant>>,
    micros: RttHandle,
}

impl RttState {
    fn note_ping_sent(&self) {
        *self.last_ping.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }
    fn note_pong_recv(&self) {
        if let Some(t) = self
            .last_ping
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            // Clamp to >=1µs so a sub-microsecond RTT still reads as "known".
            let us = t.elapsed().as_micros().max(1).min(u64::MAX as u128) as u64;
            self.micros.0.store(us, Ordering::Relaxed);
        }
    }
    fn handle(&self) -> RttHandle {
        self.micros.clone()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeWireState {
    /// Queued (or awaiting enqueue) in `vip_tx`; writer has not started `write_frame` yet.
    Queued,
    /// Writer popped the `Ping` and is currently executing `writer.write_frame`.
    Sending,
    /// `writer.write_frame(&ping)` returned `Ok(())`; bytes have reached the transport.
    Sent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeWriteStatus {
    Pending,
    Sent,
    Matched,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CancelProbeResult {
    AlreadyMatched,
    AlreadySent,
    CancelledBeforeWrite,
    CancelledDuringWrite,
}

struct PendingProbe {
    nonce: u64,
    wire_state: ProbeWireState,
    matched: bool,
    failed: bool,
    notify: Arc<Notify>,
}

struct PongTrackerState {
    next_nonce: u64,
    /// Number of empty keepalive `Ping`s currently awaiting an empty `Pong`.
    /// Consumed FIFO before any legacy empty-`Pong` fallback can match an active probe,
    /// ensuring a stale keepalive `Pong` never falsely satisfies `probe_liveness_detailed`.
    keepalive_pings_in_flight: usize,
    /// Number of timed-out probes whose `Ping` started or finished wire transmission to a legacy
    /// peer that has not echoed nonces. Consumed FIFO on empty `Pong` so a late reply to an
    /// expired probe cannot satisfy a new one.
    expired_probe_pings_in_flight: usize,
    /// Latched `true` once the peer has echoed at least one 8-byte nonce `Pong` on this session.
    /// Once confirmed, empty `Pong` frames are NEVER accepted for nonced liveness probes.
    peer_echoes_nonce: bool,
    /// Latched `true` when the writer task exits so active probes return `Dead` promptly.
    closed: bool,
    probes: VecDeque<PendingProbe>,
}

/// Correlates active `probe_liveness_detailed` 8-byte monotonic `Ping` nonces against inbound
/// `Pong` frames while maintaining safe backwards compatibility with legacy peers that strip
/// `Ping` payloads and echo empty `Pong` frames.
struct PongTracker {
    state: Mutex<PongTrackerState>,
}

impl Default for PongTracker {
    fn default() -> Self {
        Self {
            state: Mutex::new(PongTrackerState {
                next_nonce: 1,
                keepalive_pings_in_flight: 0,
                expired_probe_pings_in_flight: 0,
                peer_echoes_nonce: false,
                closed: false,
                probes: VecDeque::new(),
            }),
        }
    }
}

struct KeepalivePingGuard {
    tracker: Arc<PongTracker>,
    committed: bool,
}

impl KeepalivePingGuard {
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for KeepalivePingGuard {
    fn drop(&mut self) {
        if !self.committed {
            let mut st = self.tracker.state.lock().unwrap_or_else(|e| e.into_inner());
            st.keepalive_pings_in_flight = st.keepalive_pings_in_flight.saturating_sub(1);
        }
    }
}

struct ProbeRegistrationGuard {
    tracker: Arc<PongTracker>,
    nonce: u64,
}

impl Drop for ProbeRegistrationGuard {
    fn drop(&mut self) {
        self.tracker.unregister_probe(self.nonce);
    }
}

impl PongTracker {
    fn begin_keepalive_ping(self: &Arc<Self>) -> KeepalivePingGuard {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.keepalive_pings_in_flight = st.keepalive_pings_in_flight.saturating_add(1);
        drop(st);
        KeepalivePingGuard {
            tracker: self.clone(),
            committed: false,
        }
    }

    fn register_probe(&self) -> Option<(u64, Arc<Notify>)> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return None;
        }
        let nonce = st.next_nonce;
        let next = st.next_nonce.wrapping_add(1);
        st.next_nonce = if next == 0 { 1 } else { next };
        let notify = Arc::new(Notify::new());
        st.probes.push_back(PendingProbe {
            nonce,
            wire_state: ProbeWireState::Queued,
            matched: false,
            failed: false,
            notify: notify.clone(),
        });
        Some((nonce, notify))
    }

    /// Atomically claim a queued probe `Ping` right before `writer.write_frame(&ping)`.
    ///
    /// Returns `false` if the probe was already cancelled/expired or the session closed before
    /// write I/O started, instructing the writer to drop the stale `Ping` without transmitting it.
    fn begin_probe_ping_write(&self, nonce: u64) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return false;
        }
        let Some(p) = st.probes.iter_mut().find(|p| p.nonce == nonce) else {
            return false;
        };
        if p.wire_state != ProbeWireState::Queued || p.failed {
            return false;
        }
        p.wire_state = ProbeWireState::Sending;
        true
    }

    /// Mark a probe `Ping` as fully written onto the transport after `writer.write_frame` returns
    /// `Ok(())` and wake the probe task so it enters its dedicated remote-`Pong` wait phase.
    fn finish_probe_ping_write(&self, nonce: u64) {
        let notify = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.probes
                .iter_mut()
                .find(|p| p.nonce == nonce && p.wire_state == ProbeWireState::Sending)
                .map(|p| {
                    p.wire_state = ProbeWireState::Sent;
                    p.notify.clone()
                })
        };
        if let Some(notify) = notify {
            notify.notify_waiters();
        }
    }

    /// Mark a single probe failed (e.g., dropped during owner-drop draining) and wake its waiter.
    fn fail_probe(&self, nonce: u64) {
        let notify = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.probes.iter_mut().find(|p| p.nonce == nonce).map(|p| {
                p.failed = true;
                p.notify.clone()
            })
        };
        if let Some(notify) = notify {
            notify.notify_waiters();
        }
    }

    /// Wake all pending probes as closed when the writer task terminates.
    fn close_all(&self) {
        let notifies: Vec<Arc<Notify>> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            st.probes.iter().map(|p| p.notify.clone()).collect()
        };
        for notify in notifies {
            notify.notify_waiters();
        }
    }

    fn probe_write_status(&self, nonce: u64) -> ProbeWriteStatus {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(p) = st.probes.iter().find(|p| p.nonce == nonce) else {
            return ProbeWriteStatus::Closed;
        };
        if p.matched {
            ProbeWriteStatus::Matched
        } else if p.failed || st.closed {
            ProbeWriteStatus::Closed
        } else if p.wire_state == ProbeWireState::Sent {
            ProbeWriteStatus::Sent
        } else {
            ProbeWriteStatus::Pending
        }
    }

    fn probe_pong_status(&self, nonce: u64) -> ProbeWriteStatus {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(p) = st.probes.iter().find(|p| p.nonce == nonce) else {
            return ProbeWriteStatus::Closed;
        };
        if p.matched {
            ProbeWriteStatus::Matched
        } else if p.failed || st.closed {
            ProbeWriteStatus::Closed
        } else {
            ProbeWriteStatus::Pending
        }
    }

    /// Atomically cancel a probe whose local enqueue/write deadline elapsed before `Sent`.
    ///
    /// - If `Queued`, removes the probe WITHOUT incrementing `expired_probe_pings_in_flight` so
    ///   the writer will skip transmitting the stale `Ping` altogether.
    /// - If `Sending` (mid-`write_frame`), removes the probe and accounts for it in
    ///   `expired_probe_pings_in_flight` for legacy peers because bytes may already hit the wire.
    /// - If `Sent` or already `matched`, preserves exact outcome so boundary completions are not
    ///   misclassified.
    fn cancel_if_not_sent(&self, nonce: u64) -> CancelProbeResult {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = st.probes.iter().position(|p| p.nonce == nonce) else {
            return CancelProbeResult::CancelledBeforeWrite;
        };
        if st.probes[pos].matched {
            st.probes.remove(pos);
            return CancelProbeResult::AlreadyMatched;
        }
        match st.probes[pos].wire_state {
            ProbeWireState::Sent => CancelProbeResult::AlreadySent,
            ProbeWireState::Queued => {
                st.probes.remove(pos);
                CancelProbeResult::CancelledBeforeWrite
            }
            ProbeWireState::Sending => {
                st.probes.remove(pos);
                if !st.peer_echoes_nonce {
                    st.expired_probe_pings_in_flight =
                        st.expired_probe_pings_in_flight.saturating_add(1);
                }
                CancelProbeResult::CancelledDuringWrite
            }
        }
    }

    fn unregister_probe(&self, nonce: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = st.probes.iter().position(|p| p.nonce == nonce)
            && let Some(removed) = st.probes.remove(pos)
            && matches!(
                removed.wire_state,
                ProbeWireState::Sending | ProbeWireState::Sent
            )
            && !removed.matched
            && !st.peer_echoes_nonce
        {
            st.expired_probe_pings_in_flight = st.expired_probe_pings_in_flight.saturating_add(1);
        }
    }

    fn on_pong(&self, payload: &[u8]) {
        let to_notify = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if payload.len() == 8 {
                let nonce = u64::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                st.peer_echoes_nonce = true;
                st.expired_probe_pings_in_flight = 0;
                st.probes
                    .iter_mut()
                    .find(|p| {
                        p.nonce == nonce
                            && matches!(
                                p.wire_state,
                                ProbeWireState::Sending | ProbeWireState::Sent
                            )
                            && !p.matched
                    })
                    .map(|p| {
                        p.matched = true;
                        p.notify.clone()
                    })
            } else if payload.is_empty() {
                if st.keepalive_pings_in_flight > 0 {
                    st.keepalive_pings_in_flight -= 1;
                    None
                } else if !st.peer_echoes_nonce {
                    if st.expired_probe_pings_in_flight > 0 {
                        st.expired_probe_pings_in_flight -= 1;
                        None
                    } else {
                        // Legacy peer compatibility: peer strips Ping payload and echoes empty
                        // Pong. Only match the oldest active probe whose Ping write has already
                        // started or completed (rejecting any stale/unsolicited empty Pong that
                        // arrived before our probe Ping began wire transmission).
                        st.probes
                            .iter_mut()
                            .find(|p| {
                                matches!(
                                    p.wire_state,
                                    ProbeWireState::Sending | ProbeWireState::Sent
                                ) && !p.matched
                            })
                            .map(|p| {
                                p.matched = true;
                                p.notify.clone()
                            })
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(notify) = to_notify {
            notify.notify_waiters();
        }
    }
}

/// Detailed outcome of an active `Ping` → `Pong` outer-carrier liveness probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LivenessProbeOutcome {
    /// Peer answered the probe `Ping` with a matching `Pong` before timeout.
    Alive,
    /// Probe `Ping` completed local transport write (or the mux closed), and either the mux
    /// closed or the remote-reply timeout elapsed without a matching `Pong`.
    Dead,
    /// Local VIP queue or transport writer backpressure prevented the probe `Ping` from
    /// completing local write I/O before the local write budget elapsed — local writer congestion
    /// must not be misclassified as a remote network blackout.
    EnqueueCongested,
}

/// Lock-free handle for active outer-tunnel liveness verification via MUX `Ping` → `Pong`.
///
/// Used by freeze detectors to distinguish a genuine TSPU ~16 KiB blackhole (outer TCP dead,
/// `Ping` receives no `Pong`) from a slow legitimate origin server (e.g. an HTTP `Content-Length`
/// POST waiting >4s for a response without sending TCP `FIN`, where `Ping` → `Pong` succeeds in
/// 1 RTT).
#[derive(Clone)]
pub struct MuxLivenessHandle {
    vip_tx: mpsc::Sender<Command>,
    pong: Arc<PongTracker>,
    closed_rx: watch::Receiver<bool>,
}

impl MuxLivenessHandle {
    /// Send a VIP `Ping` frame and wait up to `timeout` for a fresh `Pong` frame from the peer.
    ///
    /// Returns `true` iff the peer answered with a `Pong` before `timeout` (proving the outer
    /// carrier is alive), or `false` if the mux is already closed, the write channel failed, or
    /// `timeout` elapsed without a `Pong`.
    pub async fn probe_liveness(&self, timeout: Duration) -> bool {
        self.probe_liveness_detailed(timeout).await == LivenessProbeOutcome::Alive
    }

    /// Detailed variant of [`Self::probe_liveness`] distinguishing `Alive`, `Dead`, and
    /// `EnqueueCongested` (local VIP queue or writer backpressure preventing local `Ping` write
    /// completion).
    ///
    /// Separates the local enqueue + wire-write phase from the remote `Pong` wait phase so a
    /// writer temporarily stalled behind a prior frame returns `EnqueueCongested` and cancels the
    /// unsent `Ping` instead of reporting `Dead` or leaking a stale `Ping` onto the wire; once
    /// local write I/O finishes, the peer gets a full `timeout` budget to answer.
    ///
    /// Stamps a unique 8-byte monotonic nonce in the `Ping` payload so stale keepalive `Pong`s
    /// (empty or carrying an older probe's nonce) can never falsely satisfy a fresh probe.
    pub async fn probe_liveness_detailed(&self, timeout: Duration) -> LivenessProbeOutcome {
        if *self.closed_rx.borrow() {
            return LivenessProbeOutcome::Dead;
        }
        let Some((nonce, notify)) = self.pong.register_probe() else {
            return LivenessProbeOutcome::Dead;
        };
        let _probe_guard = ProbeRegistrationGuard {
            tracker: self.pong.clone(),
            nonce,
        };
        let mut closed_rx = self.closed_rx.clone();

        // Phase 1: Local enqueue (`vip_tx`) + local wire write completion (`write_frame` returns
        // `Ok(())`), bounded by `local_deadline`.
        let local_deadline = tokio::time::Instant::now() + timeout;
        let send_res = tokio::select! {
            biased;
            () = wait_watch_true(&mut closed_rx) => return LivenessProbeOutcome::Dead,
            res = tokio::time::timeout_at(
                local_deadline,
                self.vip_tx.send(Command::write_control(Frame {
                    stream_id: 0,
                    ftype: FrameType::Ping as u8,
                    payload: Bytes::copy_from_slice(&nonce.to_be_bytes()),
                })),
            ) => res,
        };
        match send_res {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return LivenessProbeOutcome::Dead,
            Err(_) => return LivenessProbeOutcome::EnqueueCongested,
        }

        let wait_local_write = async {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match self.pong.probe_write_status(nonce) {
                    ProbeWriteStatus::Pending => notified.await,
                    status => return status,
                }
            }
        };
        let local_write_res = tokio::select! {
            biased;
            () = wait_watch_true(&mut closed_rx) => return LivenessProbeOutcome::Dead,
            res = tokio::time::timeout_at(local_deadline, wait_local_write) => res,
        };
        match local_write_res {
            Ok(ProbeWriteStatus::Matched) => return LivenessProbeOutcome::Alive,
            Ok(ProbeWriteStatus::Closed) => return LivenessProbeOutcome::Dead,
            Ok(ProbeWriteStatus::Sent) => {}
            Ok(ProbeWriteStatus::Pending) => return LivenessProbeOutcome::EnqueueCongested,
            Err(_) => match self.pong.cancel_if_not_sent(nonce) {
                CancelProbeResult::AlreadyMatched => return LivenessProbeOutcome::Alive,
                CancelProbeResult::AlreadySent => {}
                CancelProbeResult::CancelledBeforeWrite
                | CancelProbeResult::CancelledDuringWrite => {
                    return LivenessProbeOutcome::EnqueueCongested;
                }
            },
        }

        // Phase 2: Local `Ping` write completed; give the remote peer a full `timeout` RTT wait.
        let remote_deadline = tokio::time::Instant::now() + timeout;
        let wait_pong = async {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match self.pong.probe_pong_status(nonce) {
                    ProbeWriteStatus::Matched => return true,
                    ProbeWriteStatus::Closed => return false,
                    ProbeWriteStatus::Pending | ProbeWriteStatus::Sent => notified.await,
                }
            }
        };
        tokio::select! {
            biased;
            () = wait_watch_true(&mut closed_rx) => LivenessProbeOutcome::Dead,
            alive = tokio::time::timeout_at(remote_deadline, wait_pong) => {
                if alive.unwrap_or(false) {
                    LivenessProbeOutcome::Alive
                } else {
                    LivenessProbeOutcome::Dead
                }
            }
        }
    }
}

/// Which side of the connection owns this mux.
/// Clients allocate odd stream ids; servers allocate even ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Whether a stream carries a reliable byte stream (TCP, `Data` frames) or
/// discrete datagrams (UDP/ICMP, `Datagram` frames).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamKind {
    Tcp,
    Udp,
    /// ICMP **echo** relayed on the peer's behalf (ADR-0030). Datagram-shaped like [`Udp`], but
    /// the target is a bare IP with no port, and each payload is one ICMP message (8-byte header
    /// + data) with no IP header.
    ///
    /// [`Udp`]: StreamKind::Udp
    Icmp,
}

/// Split an `Open` payload into its association kind and target. The scheme prefix is optional
/// and bare targets are TCP, which is what pre-scheme peers emit.
fn parse_open_target(raw: String) -> (StreamKind, String) {
    for (prefix, kind) in [
        ("udp:", StreamKind::Udp),
        ("icmp:", StreamKind::Icmp),
        ("tcp:", StreamKind::Tcp),
    ] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            return (kind, rest.to_string());
        }
    }
    (StreamKind::Tcp, raw)
}

/// Returns `true` when `target` addresses a DNS port (`:53` or `:853`), qualifying even TCP
/// streams for the VIP QoS queue.
fn is_dns_target(target: &str) -> bool {
    target.ends_with(":53") || target.ends_with(":853")
}

/// Two-tier writer command handle: VIP traffic (`Datagram`, `Icmp`, `Open`, `Close`,
/// `WindowUpdate`, `Ping`, `Pong`, and DNS `:53`/`:853` TCP streams) goes to `vip`; regular TCP
/// `Data` goes to `bulk`. When two-tier QoS is inactive, both fields share the same channel.
#[derive(Clone)]
struct CommandTx {
    vip: mpsc::Sender<Command>,
    bulk: mpsc::Sender<Command>,
}

/// Internal commands sent from Stream/Mux to the writer task.
enum Command {
    /// Ordering/wakeup stub for an outgoing stream whose target & sink live in [`PendingOpens`].
    Open(u32),
    /// Write an arbitrary frame (`DATA`, `DATAGRAM`, `FIN`, `CLOSE`, `WindowUpdate`, `Ping`, `Pong`).
    /// Stream-scoped frames carry their shared [`StreamLifecycle`] so the writer guarantees
    /// `OPEN(id)` precedes any `DATA`/`FIN`/`CLOSE`, suppresses frames for early-dropped streams,
    /// and never writes `DATA`/`FIN`/duplicate `CLOSE` after terminal `CLOSE`.
    Write {
        frame: Frame,
        lifecycle: Option<Arc<StreamLifecycle>>,
        /// Held across `writer.write_frame` for `CLOSE` frames popped from [`PendingCloses`] so
        /// oldest-age tracking and the session watchdog cover post-pop write I/O until completion.
        pending_close: Option<InFlightPendingCloseGuard>,
    },
}

impl Command {
    #[inline]
    fn write_control(frame: Frame) -> Self {
        Self::Write {
            frame,
            lifecycle: None,
            pending_close: None,
        }
    }

    #[inline]
    fn write_stream(frame: Frame, lifecycle: Arc<StreamLifecycle>) -> Self {
        Self::Write {
            frame,
            lifecycle: Some(lifecycle),
            pending_close: None,
        }
    }
}

/// Outgoing stream registration awaiting wire emission of its `OPEN` frame.
struct PendingOpen {
    wire_target: String,
    sink: StreamSink,
}

struct PendingOpensState {
    map: HashMap<u32, PendingOpen>,
    closed: bool,
}

/// Writer-accessible registry of locally-opened streams whose `OPEN` frame has not yet been
/// written to the wire.
///
/// Lock ordering invariant: whenever locked alongside `streams`, ALWAYS acquire `streams` FIRST
/// and `pending_opens.state` SECOND.
#[derive(Clone)]
struct PendingOpens {
    state: Arc<Mutex<PendingOpensState>>,
    count: Arc<AtomicUsize>,
}

impl PendingOpens {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(PendingOpensState {
                map: HashMap::new(),
                closed: false,
            })),
            count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Insert a pending outgoing `OPEN`. Returns `false` (and suppresses/closes `entry.sink`)
    /// if closed.
    fn insert(&self, id: u32, entry: PendingOpen) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            entry
                .sink
                .lifecycle
                .open_state
                .store(OPEN_SUPPRESSED, Ordering::Release);
            entry.sink.lifecycle.aborted.store(true, Ordering::Release);
            entry
                .sink
                .lifecycle
                .wire_closed
                .store(true, Ordering::Release);
            entry
                .sink
                .lifecycle
                .terminal_close_enqueued
                .store(true, Ordering::Release);
            drop(st);
            entry.sink.close();
            return false;
        }
        st.map.insert(id, entry);
        self.count.store(st.map.len(), Ordering::Release);
        true
    }

    #[inline]
    fn is_empty_fast(&self) -> bool {
        self.count.load(Ordering::Acquire) == 0
    }

    fn close_all(&self) {
        let drained: Vec<PendingOpen> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            let items: Vec<PendingOpen> = st.map.drain().map(|(_, p)| p).collect();
            // Mark every drained PendingOpen suppressed/closed UNDER the same mutex BEFORE
            // storing `count = 0` (Release) and closing RX, so any concurrent writer polling on a
            // half-closed transport that sees `is_empty_fast()` or `AlreadyHandled` is guaranteed
            // to observe `OPEN_SUPPRESSED` and `wire_closed == true` and drop all queued frames.
            for pending in &items {
                pending
                    .sink
                    .lifecycle
                    .open_state
                    .store(OPEN_SUPPRESSED, Ordering::Release);
                pending
                    .sink
                    .lifecycle
                    .aborted
                    .store(true, Ordering::Release);
                pending
                    .sink
                    .lifecycle
                    .wire_closed
                    .store(true, Ordering::Release);
                pending
                    .sink
                    .lifecycle
                    .terminal_close_enqueued
                    .store(true, Ordering::Release);
            }
            self.count.store(0, Ordering::Release);
            items
        };
        for pending in drained {
            pending.sink.close();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .len()
    }
}

/// RAII-accounted inbound payload chunk. Automatically decrements both per-stream and per-session
/// buffered byte counters on drop (whether dequeued by `recv_chunk`, rejected by `try_send`, or
/// discarded when an unread stream is dropped), guaranteeing zero accounting drift or leaks.
struct AccountedChunk {
    bytes: Bytes,
    len: usize,
    stream_buffered: Arc<AtomicUsize>,
    session_buffered: Arc<AtomicUsize>,
}

impl AccountedChunk {
    fn new(
        bytes: Bytes,
        stream_buffered: Arc<AtomicUsize>,
        session_buffered: Arc<AtomicUsize>,
    ) -> (Self, usize, usize) {
        let len = bytes.len();
        let stream_after = stream_buffered.fetch_add(len, Ordering::SeqCst) + len;
        let session_after = session_buffered.fetch_add(len, Ordering::SeqCst) + len;
        (
            Self {
                bytes,
                len,
                stream_buffered,
                session_buffered,
            },
            stream_after,
            session_after,
        )
    }
}

impl Drop for AccountedChunk {
    fn drop(&mut self) {
        self.stream_buffered.fetch_sub(self.len, Ordering::SeqCst);
        self.session_buffered.fetch_sub(self.len, Ordering::SeqCst);
    }
}

/// Outcome of pushing an inbound payload chunk into [`RxBuffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PushOutcome {
    Pushed,
    Closed,
    Full,
}

/// Result of popping one item from [`RxBuffer`].
enum RxPop {
    Chunk(AccountedChunk),
    CleanEof,
    Reset,
    Wait,
}

struct RxQueue {
    items: VecDeque<AccountedChunk>,
    max_slots: usize,
    remote_fin: bool,
    remote_fin_at: Option<tokio::time::Instant>,
    closed: bool,
    clean_eof: bool,
}

/// Lock-protected bounded inbound queue paired with a [`Notify`] so `DATA`, `FIN`, `CLOSE`, and
/// fair session-cap eviction compose atomically without missed wakeups.
struct RxBuffer {
    state: Mutex<RxQueue>,
    notify: Notify,
}

impl RxBuffer {
    fn new(max_slots: usize) -> Self {
        Self {
            state: Mutex::new(RxQueue {
                items: VecDeque::new(),
                max_slots,
                remote_fin: false,
                remote_fin_at: None,
                closed: false,
                clean_eof: false,
            }),
            notify: Notify::new(),
        }
    }

    fn push_data(&self, chunk: AccountedChunk) -> PushOutcome {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if q.closed || q.remote_fin {
            drop(q);
            drop(chunk);
            return PushOutcome::Closed;
        }
        if q.items.len() >= q.max_slots {
            drop(q);
            drop(chunk);
            return PushOutcome::Full;
        }
        q.items.push_back(chunk);
        drop(q);
        self.notify.notify_waiters();
        PushOutcome::Pushed
    }

    fn mark_remote_fin(&self) {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !q.closed {
            q.remote_fin = true;
            q.remote_fin_at
                .get_or_insert_with(tokio::time::Instant::now);
            q.clean_eof = true;
        }
        drop(q);
        self.notify.notify_waiters();
    }

    fn remote_fin_at(&self) -> Option<tokio::time::Instant> {
        let q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        q.remote_fin_at
    }

    fn remote_fin_or_closed(&self) -> (Option<tokio::time::Instant>, bool) {
        let q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (q.remote_fin_at, q.closed)
    }

    fn close_clean(&self) {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        q.clean_eof = true;
        drop(q);
        self.notify.notify_waiters();
    }

    fn close_peer_close(&self, half_close_on: bool) {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        if !half_close_on {
            q.clean_eof = true;
        }
        drop(q);
        self.notify.notify_waiters();
    }

    fn close_abort(&self) {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        q.clean_eof = false;
        drop(q);
        self.notify.notify_waiters();
    }

    fn close_transport(&self) {
        let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
        q.closed = true;
        drop(q);
        self.notify.notify_waiters();
    }

    /// Evict all buffered chunks immediately to reclaim session RX buffer budget under global
    /// `max_session_buffered` pressure, and mark the stream reset.
    fn evict_and_abort(&self) {
        let drained = {
            let mut q = self.state.lock().unwrap_or_else(|e| e.into_inner());
            q.closed = true;
            q.clean_eof = false;
            std::mem::take(&mut q.items)
        };
        drop(drained);
        self.notify.notify_waiters();
    }
}

/// Unified lifecycle flags shared between [`Stream`], [`StreamDropGuard`], [`StreamSink`],
/// [`PendingOpens`], and writer commands, synchronized with `(streams, pending_opens)` so:
/// 1. `OPEN(id)` ALWAYS precedes any `DATA`/`FIN`/`CLOSE` on the wire (or both are suppressed on
///    early drop before `OPEN`),
/// 2. reader eviction, `reset()`, `close()`, and `Drop` share a single atomic owner for enqueuing
///    the terminal `CLOSE`, and
/// 3. the writer never emits `DATA`/`FIN`/`WindowUpdate` or duplicate `CLOSE` after terminal `CLOSE`.
struct StreamLifecycle {
    /// Wire-open state (`OPEN_PENDING`, `OPEN_EMITTED`, or `OPEN_SUPPRESSED`).
    open_state: AtomicU8,
    /// Set immediately by urgent [`Stream::reset`], reader eviction/overflow, or full-bulk
    /// unclosed drop to forbid further `DATA` sends without waiting on `send_gate` (separated from
    /// [`Self::terminal_close_enqueued`] for cancel safety).
    aborted: AtomicBool,
    /// Set under the `streams` mutex when [`StreamDropGuard::drop`] runs.
    dropped: AtomicBool,
    /// Set once graceful `FIN` (`shutdown_write`) has been committed to the writer queue.
    local_fin_queued: AtomicBool,
    /// Set ONLY once explicit graceful [`Stream::close`] has committed a terminal `CLOSE` frame,
    /// so an early drop immediately after `open() -> send() -> close()` still emits `OPEN` ahead
    /// of already-queued `DATA` + `CLOSE` (without inserting a dead sink), whereas unilateral
    /// `open() -> shutdown_write() -> drop()` before `OPEN` suppresses `OPEN` + `DATA` + `FIN`.
    graceful_close_committed: AtomicBool,
    /// Set atomically ONLY by the single owner that commits the stream's terminal `CLOSE`
    /// (`close()`, `reset()`, `StreamDropGuard`, or reader eviction/RX-overflow), or after clean
    /// dual-FIN completion, preventing duplicate `CLOSE` frames and preserving cancel safety.
    terminal_close_enqueued: AtomicBool,
    /// Set by the writer task when a terminal `CLOSE` is emitted on the wire (or when `OPEN` is
    /// suppressed before emission), guaranteeing zero `DATA`/`FIN`/`WindowUpdate` or duplicate
    /// `CLOSE` frames ever hit the wire after terminal closure.
    wire_closed: AtomicBool,
}

impl StreamLifecycle {
    fn new(open_pending: bool) -> Self {
        Self {
            open_state: AtomicU8::new(if open_pending {
                OPEN_PENDING
            } else {
                OPEN_EMITTED
            }),
            aborted: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            local_fin_queued: AtomicBool::new(false),
            graceful_close_committed: AtomicBool::new(false),
            terminal_close_enqueued: AtomicBool::new(false),
            wire_closed: AtomicBool::new(false),
        }
    }
}

/// The receiver-side handle to a stream, stored in the shared [`Streams`] map. The reader pushes
/// inbound payloads into `rx` without waiting (overflow resets only the offending/heaviest stream),
/// tracks queued bytes in `buffered` + `session_buffered`, and credits `send_window` when a
/// `WindowUpdate` for this stream arrives.
#[derive(Clone)]
struct StreamSink {
    kind: StreamKind,
    rx: Arc<RxBuffer>,
    buffered: Arc<AtomicUsize>,
    session_buffered: Arc<AtomicUsize>,
    /// Our credit to *send* on this stream (bytes), or `None` when flow control isn't negotiated.
    send_window: Option<Arc<Semaphore>>,
    /// Unacknowledged bytes sent on this stream (`sent - acked`), bounding cumulative inbound
    /// `WindowUpdate` refills so `available_permits + held_permits + send_in_flight == W`.
    send_in_flight: Arc<AtomicUsize>,
    /// True once our writer emitted `FrameType::Fin` for this stream.
    local_fin_sent: Arc<AtomicBool>,
    /// True once our reader observed `FrameType::Fin` from the peer for this stream.
    remote_fin_received: Arc<AtomicBool>,
    /// Set when the peer closed/reset the stream or the session terminated, so any still-open
    /// write half (`send` / `shutdown_write`) observes `Error::Closed` even without flow control.
    remote_reset: Arc<AtomicBool>,
    /// Unified lifecycle state shared with [`Stream`] and [`StreamDropGuard`].
    lifecycle: Arc<StreamLifecycle>,
}

impl StreamSink {
    /// Closing the send window wakes any sender blocked acquiring credit (it errors out) when the
    /// stream is torn down, so a blocked `Stream::send` can never hang after the peer closes.
    fn close_send_window(&self) {
        if let Some(sem) = &self.send_window {
            sem.close();
        }
    }

    fn close(&self) {
        self.remote_reset.store(true, Ordering::Release);
        self.close_send_window();
        self.rx.close_transport();
    }

    fn close_clean(&self) {
        self.close_send_window();
        self.rx.close_clean();
    }

    fn close_peer_close(&self, half_close_on: bool) {
        self.remote_reset.store(true, Ordering::Release);
        self.close_send_window();
        self.rx.close_peer_close(half_close_on);
    }

    fn close_abort(&self) {
        self.remote_reset.store(true, Ordering::Release);
        self.close_send_window();
        self.rx.close_abort();
    }

    fn evict_for_session_cap(&self) {
        self.remote_reset.store(true, Ordering::Release);
        self.close_send_window();
        self.rx.evict_and_abort();
    }

    /// Atomically claim single ownership of this stream's terminal `CLOSE` and forbid further
    /// writes BEFORE waking local readers/writers, so subsequent `reset()`, `close()`, or `Drop`
    /// from the relay can never emit a duplicate `CLOSE` (while preserving already-buffered RX
    /// chunks when `evict_rx == false`).
    ///
    /// Returns `true` iff this caller won ownership and must enqueue the terminal `CLOSE`.
    fn abort_and_claim_terminal_close(&self, evict_rx: bool) -> bool {
        self.remote_reset.store(true, Ordering::Release);
        let should_enqueue_close = !self
            .lifecycle
            .terminal_close_enqueued
            .swap(true, Ordering::AcqRel);
        if evict_rx {
            self.evict_for_session_cap();
        } else {
            self.close_abort();
        }
        should_enqueue_close
    }
}

/// Build a `WindowUpdate` frame crediting `credit` bytes to `stream_id`.
fn window_update_frame(stream_id: u32, credit: u32) -> Frame {
    Frame {
        stream_id,
        ftype: FrameType::WindowUpdate as u8,
        payload: Bytes::copy_from_slice(&credit.to_be_bytes()),
    }
}

/// Create the receiver/sender halves of a new stream: a message-bounded data channel (the shared
/// reader uses try_send, never waiting), shared per-stream and per-session buffered-bytes counters,
/// and — when flow control is on — a send window seeded with `fc.init_window` credit. `target` is
/// the stream's display target; the OPEN frame's wire payload is sent separately by the caller.
#[allow(clippy::too_many_arguments)]
fn new_stream(
    id: u32,
    target: String,
    kind: StreamKind,
    cmd_tx: CommandTx,
    flowcontrol: bool,
    fc: MuxFlowControlConfig,
    half_close: bool,
    session_buffered: Arc<AtomicUsize>,
    streams: Option<Streams>,
    pending_opens: Option<PendingOpens>,
    pending_closes: PendingCloses,
    diag: Arc<MuxDiagnostics>,
    open_pending: bool,
) -> (Stream, StreamSink) {
    let rx = Arc::new(RxBuffer::new(fc.rx_channel_slots));
    let buffered = Arc::new(AtomicUsize::new(0));
    let send_window = flowcontrol.then(|| Arc::new(Semaphore::new(fc.init_window)));
    let send_in_flight = Arc::new(AtomicUsize::new(0));
    let local_fin_sent = Arc::new(AtomicBool::new(false));
    let remote_fin_received = Arc::new(AtomicBool::new(false));
    let remote_reset = Arc::new(AtomicBool::new(false));
    let lifecycle = Arc::new(StreamLifecycle::new(open_pending));
    let sink = StreamSink {
        kind,
        rx: rx.clone(),
        buffered: buffered.clone(),
        session_buffered: session_buffered.clone(),
        send_window: send_window.clone(),
        send_in_flight: send_in_flight.clone(),
        local_fin_sent,
        remote_fin_received: remote_fin_received.clone(),
        remote_reset: remote_reset.clone(),
        lifecycle: lifecycle.clone(),
    };
    let is_vip = kind != StreamKind::Tcp || is_dns_target(&target);
    let stream = Stream {
        target,
        kind,
        id,
        tx: cmd_tx.clone(),
        is_vip,
        half_close,
        fc,
        send_gate: tokio::sync::Mutex::new(SendState {
            closing: false,
            fin_sent: false,
            close_sent: false,
        }),
        lifecycle: lifecycle.clone(),
        receive: tokio::sync::Mutex::new(ReceiveState {
            consumed: 0,
            pending: None,
            eof_seen: false,
        }),
        rx: rx.clone(),
        buffered,
        send_window: send_window.clone(),
        send_in_flight,
        remote_fin_received: remote_fin_received.clone(),
        remote_reset,
        streams: streams.clone(),
        pending_opens: pending_opens.clone(),
        diag: diag.clone(),
        _drop_guard: StreamDropGuard {
            id,
            is_vip,
            tx: cmd_tx,
            rx,
            send_window,
            remote_fin_received,
            lifecycle,
            streams,
            pending_opens,
            pending_closes,
            diag,
        },
    };
    (stream, sink)
}

struct SendState {
    /// Set as soon as graceful `shutdown_write()` or `close()` begins so no new `send()` can
    /// enqueue `DATA` after it.
    closing: bool,
    /// Set once a `FIN` frame has been committed to the writer queue.
    fin_sent: bool,
    /// Set once a `CLOSE` frame has actually been committed to the writer queue (idempotent close).
    close_sent: bool,
}

/// A logical stream inside a [`Mux`].
pub struct Stream {
    /// The target string carried in the OPEN frame, with any scheme prefix stripped.
    pub target: String,
    /// Whether this stream carries TCP byte-stream data or UDP datagrams.
    pub kind: StreamKind,
    id: u32,
    tx: CommandTx,
    /// Whether payloads on this stream route through the VIP QoS queue (UDP, ICMP, or DNS
    /// `:53`/`:853` TCP).
    is_vip: bool,
    /// True iff both peers negotiated [`CAP_HALF_CLOSE`].
    half_close: bool,
    /// Effective per-stream flow-control configuration.
    fc: MuxFlowControlConfig,
    /// Serializes `send()`, `shutdown_write()`, and graceful `close()` on this stream (independent
    /// of `receive`, so upload and download remain full-duplex concurrent and the shared stream map
    /// mutex is never held across I/O).
    send_gate: tokio::sync::Mutex<SendState>,
    /// Shared lifecycle flags coordinating `close()`, `shutdown_write()`, `reset()`,
    /// [`StreamDropGuard`], and `Command::Open`.
    lifecycle: Arc<StreamLifecycle>,
    receive: tokio::sync::Mutex<ReceiveState>,
    rx: Arc<RxBuffer>,
    /// Bytes queued for this stream but not yet `recv`'d. Decremented on consume; shared with the
    /// reader, which increments it and enforces `fc.max_buffered`.
    buffered: Arc<AtomicUsize>,
    /// Our send credit (flow control on), or `None`. Drained by `send`, refilled by inbound
    /// `WindowUpdate`s (applied by the reader).
    send_window: Option<Arc<Semaphore>>,
    /// Unacknowledged bytes sent on this stream; caps cumulative inbound `WindowUpdate` refills.
    send_in_flight: Arc<AtomicUsize>,
    remote_fin_received: Arc<AtomicBool>,
    remote_reset: Arc<AtomicBool>,
    streams: Option<Streams>,
    pending_opens: Option<PendingOpens>,
    diag: Arc<MuxDiagnostics>,
    /// Field-level drop guard (keeps `pub target: String` movable without triggering E0509).
    _drop_guard: StreamDropGuard,
}

/// Reclaims 100% of unread inbound buffered bytes synchronously when a [`Stream`] is dropped,
/// closes the inbound queue so the reader will not buffer further frames for an abandoned stream,
/// atomically checks `(streams, pending_opens)` to either suppress an unsent `OPEN` (along with
/// any queued `DATA`/`FIN`/`CLOSE` unless explicit graceful `close()` committed) or remove an
/// active `streams` entry and notify the peer with a single terminal `CLOSE` (marking `aborted`
/// on full-bulk fallback so the writer drops any stale queued `DATA` after `CLOSE`).
struct StreamDropGuard {
    id: u32,
    is_vip: bool,
    tx: CommandTx,
    rx: Arc<RxBuffer>,
    send_window: Option<Arc<Semaphore>>,
    remote_fin_received: Arc<AtomicBool>,
    lifecycle: Arc<StreamLifecycle>,
    streams: Option<Streams>,
    pending_opens: Option<PendingOpens>,
    pending_closes: PendingCloses,
    diag: Arc<MuxDiagnostics>,
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        self.rx.evict_and_abort();
        if let Some(sem) = &self.send_window {
            sem.close();
        }
        let (suppressed_pending, removed) = if let Some(streams) = &self.streams {
            // Canonical lock order: `streams` FIRST, then `pending_opens.state` SECOND.
            let mut map = streams.lock().unwrap_or_else(|e| e.into_inner());
            self.lifecycle.dropped.store(true, Ordering::Release);
            let suppressed = if let Some(pending_opens) = &self.pending_opens {
                let mut po = pending_opens
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if po.map.contains_key(&self.id)
                    && !self
                        .lifecycle
                        .graceful_close_committed
                        .load(Ordering::Acquire)
                {
                    // Store suppression flags BEFORE decrementing `pending_opens.count` so any
                    // writer observing `count == 0` via Acquire is guaranteed to observe
                    // `OPEN_SUPPRESSED` and `wire_closed == true` on all memory models.
                    self.lifecycle
                        .open_state
                        .store(OPEN_SUPPRESSED, Ordering::Release);
                    self.lifecycle.aborted.store(true, Ordering::Release);
                    self.lifecycle.wire_closed.store(true, Ordering::Release);
                    self.lifecycle
                        .terminal_close_enqueued
                        .store(true, Ordering::Release);
                    let entry = po.map.remove(&self.id);
                    pending_opens.count.store(po.map.len(), Ordering::Release);
                    entry
                } else {
                    None
                }
            } else {
                None
            };
            let removed = if suppressed.is_some() {
                None
            } else {
                map.remove(&self.id)
            };
            (suppressed, removed)
        } else {
            self.lifecycle.dropped.store(true, Ordering::Release);
            (None, None)
        };
        if let Some(pending) = suppressed_pending {
            pending.sink.close_abort();
            return;
        }
        if let Some(sink) = removed {
            sink.close_abort();
            self.diag.note_stream_removed(self.id);
            let fin_queued = self.lifecycle.local_fin_queued.load(Ordering::Acquire);
            let remote_fin = self.remote_fin_received.load(Ordering::Acquire);
            if fin_queued && remote_fin {
                // Clean dual-FIN is already committed; preserve ordered DATA + FIN delivery.
                self.lifecycle
                    .terminal_close_enqueued
                    .store(true, Ordering::Release);
            } else if !self
                .lifecycle
                .terminal_close_enqueued
                .swap(true, Ordering::AcqRel)
            {
                let urgent_abort = self.lifecycle.aborted.load(Ordering::Acquire);
                if !urgent_abort && !self.is_vip {
                    // Preserve FIFO ordering behind any previously accepted `DATA` / `FIN`
                    // frames on `bulk` when a non-aborted TCP stream drops without `close()`.
                    // If `bulk` is full, mark the stream aborted and fall back to VIP /
                    // `pending_closes`: the writer emits terminal `CLOSE` (setting `wire_closed`)
                    // and drops any remaining queued `DATA`/`FIN` so `DATA` can NEVER follow
                    // terminal `CLOSE` on the wire.
                    match self.tx.bulk.try_reserve() {
                        Ok(permit) => {
                            let guard = self.pending_closes.register_direct_close(self.id, true);
                            permit.send(Command::Write {
                                frame: Frame {
                                    stream_id: self.id,
                                    ftype: FrameType::Close as u8,
                                    payload: Bytes::new(),
                                },
                                lifecycle: Some(self.lifecycle.clone()),
                                pending_close: guard,
                            });
                            let queued_approx = self
                                .tx
                                .bulk
                                .max_capacity()
                                .saturating_sub(self.tx.bulk.capacity());
                            self.diag.note_close_queued(self.id, queued_approx);
                        }
                        Err(mpsc::error::TrySendError::Full(())) => {
                            self.lifecycle.aborted.store(true, Ordering::Release);
                            let _ = enqueue_reliable_close_sync(
                                &self.tx.vip,
                                &self.pending_closes,
                                self.id,
                                Some(self.lifecycle.clone()),
                                &self.diag,
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(())) => {}
                    }
                } else {
                    let _ = enqueue_reliable_close_sync(
                        &self.tx.vip,
                        &self.pending_closes,
                        self.id,
                        Some(self.lifecycle.clone()),
                        &self.diag,
                    );
                }
            }
        }
    }
}

struct ReceiveState {
    consumed: usize,
    // Retain a dequeued chunk if recv is cancelled while waiting for command capacity.
    pending: Option<Bytes>,
    eof_seen: bool,
}

impl Stream {
    /// Stream identifier on the wire.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// True if both peers negotiated independent write half-close ([`CAP_HALF_CLOSE`]).
    pub fn supports_half_close(&self) -> bool {
        self.half_close && self.kind == StreamKind::Tcp
    }

    /// Remaining send credit in bytes when flow control is negotiated, or `None`.
    pub fn available_credit(&self) -> Option<usize> {
        self.send_window.as_ref().map(|s| s.available_permits())
    }

    /// Inbound bytes currently queued for this stream awaiting `recv`.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered.load(Ordering::Relaxed)
    }

    /// True if the peer has aborted/reset this stream (or closed it without clean half-close FIN).
    pub fn is_remote_reset(&self) -> bool {
        self.remote_reset.load(Ordering::Acquire)
    }

    /// Wait without consuming buffered inbound payload until the peer resets/aborts this stream.
    ///
    /// Used by server egress open guards to cancel hung dials when a single client stream is
    /// reset/closed even after client `FIN` or after pre-open buffering has reached its limit.
    pub async fn wait_remote_reset(&self) {
        loop {
            let notified = self.rx.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_remote_reset() {
                return;
            }
            notified.await;
        }
    }

    /// Exact [`tokio::time::Instant`] when the MUX reader first observed wire `FrameType::Fin`
    /// from the peer on this stream, independent of whether buffered inbound `DATA` chunks have
    /// been drained via [`Self::recv`] / [`Self::recv_chunk`].
    pub fn remote_fin_at(&self) -> Option<tokio::time::Instant> {
        self.rx.remote_fin_at()
    }

    /// Wait without consuming buffered inbound payload until wire `FrameType::Fin` arrives from
    /// the peer (returning `Some(instant)`) or the stream closes/resets without `FIN` (`None`).
    pub async fn wait_remote_fin(&self) -> Option<tokio::time::Instant> {
        loop {
            let notified = self.rx.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (fin_at, closed) = self.rx.remote_fin_or_closed();
            if fin_at.is_some() {
                return fin_at;
            }
            if closed || self.is_remote_reset() {
                return None;
            }
            notified.await;
        }
    }

    /// Single source of truth for this stream's ordered FIFO writer queue.
    ///
    /// VIP streams (UDP, ICMP, DNS `:53`/`:853` TCP) route both payloads and graceful `FIN`/`CLOSE`
    /// through `vip`. Regular TCP streams route `DATA` and graceful `FIN`/`CLOSE` through `bulk`
    /// so a graceful close/FIN can never overtake previously accepted `DATA` frames of the same
    /// stream while `vip` keeps bypassing congested bulk traffic for other streams.
    #[inline]
    fn ordered_tx(&self) -> &mpsc::Sender<Command> {
        if self.is_vip {
            &self.tx.vip
        } else {
            &self.tx.bulk
        }
    }

    /// Send payload bytes. TCP streams chunk into `Data` frames; UDP streams send the
    /// whole datagram in one `Datagram` frame (oversized datagrams are rejected).
    ///
    /// Invariant: once `send` returns `Ok(())`, every accepted byte is already committed to this
    /// stream's FIFO writer queue ahead of any subsequent graceful [`Self::shutdown_write`] or
    /// [`Self::close`]. If `send` is cancelled while waiting for credit or writer queue capacity,
    /// any acquired send credit is automatically refunded (zero leaked permits).
    ///
    /// Each plaintext frame = 5-byte header + payload. Cap the payload at
    /// [`MAX_FRAME_PAYLOAD`] so the sealed frame fits ONE TLS 1.3 record on the
    /// REALITY transport (the most size-restrictive path); larger frames are
    /// writable but unreadable there, deadlocking the stream.
    #[inline]
    fn write_aborted(&self) -> bool {
        self.lifecycle.aborted.load(Ordering::Acquire) || self.remote_reset.load(Ordering::Acquire)
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        if self.write_aborted() {
            return Err(Error::Closed);
        }
        let state = self.send_gate.lock().await;
        if state.closing || self.write_aborted() {
            return Err(Error::Closed);
        }
        let tx = self.ordered_tx();
        match self.kind {
            StreamKind::Tcp => {
                // Chunk via zero-copy `split_to` — each chunk is a refcounted slice
                // of `data`, not a fresh copy.
                let mut data = data;
                while !data.is_empty() {
                    if self.write_aborted() {
                        return Err(Error::Closed);
                    }
                    let n = data.len().min(MAX_FRAME_PAYLOAD);
                    let chunk = data.split_to(n);
                    let credit_permit = self.acquire_credit_permit(n).await?;
                    let wait_start = Instant::now();
                    let slot = tx.reserve().await.map_err(|_| Error::Closed)?;
                    if self.write_aborted() {
                        // Drop `slot` and `credit_permit` (refunding permits).
                        return Err(Error::Closed);
                    }
                    if let Some(p) = credit_permit {
                        // Record in-flight bytes before enqueuing DATA so an immediate peer
                        // WindowUpdate can never observe a stale in-flight counter.
                        self.send_in_flight.fetch_add(n, Ordering::AcqRel);
                        p.forget();
                    }
                    slot.send(Command::write_stream(
                        Frame {
                            stream_id: self.id,
                            ftype: FrameType::Data as u8,
                            payload: chunk,
                        },
                        self.lifecycle.clone(),
                    ));
                    let wait_us = wait_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
                    if wait_us > 0 {
                        self.diag.note_writer_queue_wait(wait_us);
                    }
                    self.diag
                        .note_data_queued(self.id, n, self.available_credit().unwrap_or(0));
                }
                Ok(())
            }
            // ICMP echo is datagram-shaped: one message per frame, never chunked (ADR-0030).
            StreamKind::Udp | StreamKind::Icmp => {
                // A datagram is one indivisible frame, so it must itself fit one record.
                if data.len() > MAX_FRAME_PAYLOAD {
                    return Err(Error::Protocol("datagram exceeds max frame payload".into()));
                }
                let n = data.len();
                let credit_permit = self.acquire_credit_permit(n).await?;
                let slot = tx.reserve().await.map_err(|_| Error::Closed)?;
                if self.write_aborted() {
                    return Err(Error::Closed);
                }
                if let Some(p) = credit_permit {
                    self.send_in_flight.fetch_add(n, Ordering::AcqRel);
                    p.forget();
                }
                slot.send(Command::write_stream(
                    Frame {
                        stream_id: self.id,
                        ftype: FrameType::Datagram as u8,
                        payload: data,
                    },
                    self.lifecycle.clone(),
                ));
                self.diag
                    .note_data_queued(self.id, n, self.available_credit().unwrap_or(0));
                Ok(())
            }
        }
    }

    /// Block until we hold `n` bytes of send credit for this stream (flow control on), returning
    /// the [`OwnedSemaphorePermit`] so the caller only commits (`forget()`) it once the frame is
    /// actually queued into the writer channel. Dropping the permit on cancellation refunds all
    /// `n` bytes automatically.
    async fn acquire_credit_permit(&self, n: usize) -> Result<Option<OwnedSemaphorePermit>> {
        if let Some(sem) = &self.send_window {
            let avail_before = sem.available_permits();
            if avail_before >= n
                && let Ok(permit) = Arc::clone(sem).try_acquire_many_owned(n as u32)
            {
                return Ok(Some(permit));
            }
            self.diag.note_credit_wait_start(self.id, n, avail_before);
            let t0 = Instant::now();
            let permit = Arc::clone(sem)
                .acquire_many_owned(n as u32)
                .await
                .map_err(|_| Error::Closed)?;
            let wait_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
            self.diag
                .note_credit_wait_done(self.id, n, wait_us, sem.available_permits());
            return Ok(Some(permit));
        }
        Ok(None)
    }

    /// Receive the next payload chunk, explicitly distinguishing clean remote EOF (`Ok(None)`)
    /// from abnormal stream reset or underlying transport loss (`Err(Error::Closed)`).
    pub async fn recv_chunk(&self) -> Result<Option<Bytes>> {
        if self.lifecycle.aborted.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let mut receive = self.receive.lock().await;
        if self.lifecycle.aborted.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        if receive.eof_seen {
            return Ok(None);
        }
        if receive.pending.is_none() {
            let accounted = loop {
                let notified = self.rx.notify.notified();
                tokio::pin!(notified);
                // Register waiter BEFORE inspecting state so no wakeup can ever be missed.
                notified.as_mut().enable();
                let next = {
                    let mut q = self.rx.state.lock().unwrap_or_else(|e| e.into_inner());
                    if self.lifecycle.aborted.load(Ordering::Acquire) {
                        RxPop::Reset
                    } else if let Some(chunk) = q.items.pop_front() {
                        RxPop::Chunk(chunk)
                    } else if q.closed && !q.clean_eof {
                        RxPop::Reset
                    } else if q.remote_fin || (q.closed && q.clean_eof) {
                        RxPop::CleanEof
                    } else {
                        RxPop::Wait
                    }
                };
                match next {
                    RxPop::Chunk(chunk) => break chunk,
                    RxPop::CleanEof => {
                        receive.eof_seen = true;
                        return Ok(None);
                    }
                    RxPop::Reset => return Err(Error::Closed),
                    RxPop::Wait => notified.await,
                }
            };
            let chunk = accounted.bytes.clone();
            let n = chunk.len();
            drop(accounted);
            let after = self.buffered.load(Ordering::SeqCst);
            self.diag.note_app_read(self.id, n, after);
            if self.send_window.is_some() {
                receive.consumed += n;
            }
            receive.pending = Some(chunk);
        }
        if receive.consumed >= self.fc.window_threshold {
            let max_step = self
                .fc
                .max_outbound_window_update
                .clamp(1, u32::MAX as usize);
            // Reserve first per step: cancellation must never lose the pending payload or
            // partially committed credit, and splitting prevents legacy peers (256 KiB clamp)
            // from silently dropping excess credit.
            while receive.consumed > 0 {
                let step = receive.consumed.min(max_step);
                if let Ok(permit) = self.tx.vip.reserve().await {
                    permit.send(Command::write_stream(
                        window_update_frame(self.id, step as u32),
                        self.lifecycle.clone(),
                    ));
                    self.diag.note_window_update_queued(self.id, step);
                    receive.consumed -= step;
                } else {
                    break;
                }
            }
        }
        Ok(Some(receive.pending.take().expect("pending receive chunk")))
    }

    /// Receive the next payload chunk from the peer. Returns `Err(Error::Closed)` on both clean
    /// EOF and transport closure for legacy callers; prefer [`Self::recv_chunk`] when EOF and
    /// transport/reset errors must be distinguished.
    pub async fn recv(&self) -> Result<Bytes> {
        self.recv_chunk().await?.ok_or(Error::Closed)
    }

    /// Gracefully shut down ONLY our outgoing write side of this TCP stream in FIFO order after
    /// all previously accepted `DATA`, while keeping the reverse read side open for the peer's
    /// response.
    ///
    /// Only emits [`FrameType::Fin`] when both peers negotiated [`CAP_HALF_CLOSE`]; against legacy
    /// peers this is a safe no-op (never sends an unknown frame on the wire).
    pub async fn shutdown_write(&self) -> Result<()> {
        if !self.supports_half_close() {
            return Ok(());
        }
        if self.write_aborted() {
            return Err(Error::Closed);
        }
        let mut state = self.send_gate.lock().await;
        state.closing = true;
        if self.write_aborted() {
            return Err(Error::Closed);
        }
        if state.fin_sent || state.close_sent {
            return Ok(());
        }
        let tx = self.ordered_tx();
        let slot = tx.reserve().await.map_err(|_| Error::Closed)?;
        if self.write_aborted() {
            return Err(Error::Closed);
        }
        self.diag.note_fin_queued(self.id);
        self.lifecycle
            .local_fin_queued
            .store(true, Ordering::Release);
        slot.send(Command::write_stream(
            Frame {
                stream_id: self.id,
                ftype: FrameType::Fin as u8,
                payload: Bytes::new(),
            },
            self.lifecycle.clone(),
        ));
        state.fin_sent = true;
        Ok(())
    }

    /// Gracefully close the stream in FIFO order after every previously accepted `DATA` frame.
    ///
    /// Rejects any subsequent [`Self::send`] calls, emits at most one `CLOSE` frame (double close
    /// is idempotent), and enqueues `CLOSE` into [`Self::ordered_tx`] so regular TCP close can
    /// never overtake queued bulk `DATA`. If both directions have already completed half-close
    /// (`FIN` sent and received), returns `Ok(())` without sending a redundant `CLOSE`. If a prior
    /// [`Self::reset`] was cancelled before its `CLOSE` frame could be enqueued, completes that
    /// pending VIP `CLOSE` delivery. For urgent aborts (revocation, quota exhaustion, cancellation,
    /// or fatal errors), use [`Self::reset`].
    pub async fn close(&self) -> Result<()> {
        let mut state = self.send_gate.lock().await;
        state.closing = true;
        if self.lifecycle.aborted.load(Ordering::Acquire) {
            drop(state);
            if self
                .lifecycle
                .terminal_close_enqueued
                .load(Ordering::Acquire)
            {
                return Ok(());
            }
            return self.reset().await;
        }
        if state.close_sent
            || self
                .lifecycle
                .terminal_close_enqueued
                .load(Ordering::Acquire)
        {
            return Ok(());
        }
        if state.fin_sent && self.remote_fin_received.load(Ordering::Acquire) {
            state.close_sent = true;
            self.lifecycle
                .terminal_close_enqueued
                .store(true, Ordering::Release);
            return Ok(());
        }
        let tx = self.ordered_tx();
        let queued_approx = tx.max_capacity().saturating_sub(tx.capacity());
        let slot = tx.reserve().await.map_err(|_| Error::Closed)?;
        if self.lifecycle.aborted.load(Ordering::Acquire) {
            drop(slot);
            drop(state);
            if self
                .lifecycle
                .terminal_close_enqueued
                .load(Ordering::Acquire)
            {
                return Ok(());
            }
            return self.reset().await;
        }
        if self
            .lifecycle
            .terminal_close_enqueued
            .swap(true, Ordering::AcqRel)
        {
            state.close_sent = true;
            return Ok(());
        }
        self.lifecycle
            .graceful_close_committed
            .store(true, Ordering::Release);
        self.diag.note_close_queued(self.id, queued_approx);
        let close_guard = self
            ._drop_guard
            .pending_closes
            .register_direct_close(self.id, !self.is_vip);
        slot.send(Command::Write {
            frame: Frame {
                stream_id: self.id,
                ftype: FrameType::Close as u8,
                payload: Bytes::new(),
            },
            lifecycle: Some(self.lifecycle.clone()),
            pending_close: close_guard,
        });
        state.close_sent = true;
        Ok(())
    }

    /// Urgently abort/reset the stream via the VIP control queue without waiting behind congested
    /// bulk data or blocked send credit.
    ///
    /// Cancel-safe: immediately forbids further `DATA` sends and closes local waiters, then
    /// reserves a VIP slot BEFORE marking the terminal `CLOSE` frame enqueued (never holding a
    /// mutex across `.await`). If cancelled while VIP is full, a subsequent `reset()` or `close()`
    /// still delivers exactly one terminal `CLOSE` frame. If the session is already closed,
    /// performs local cleanup and returns `Err(Error::Closed)`.
    ///
    /// Use for revocation, quota exhaustion, explicit reset, cancellation, or transport errors.
    pub async fn reset(&self) -> Result<()> {
        let first_abort = !self.lifecycle.aborted.swap(true, Ordering::AcqRel);
        if let Some(sem) = &self.send_window {
            sem.close();
        }
        self.rx.close_abort();
        if first_abort {
            self.diag.note_cancel_or_abort(self.id);
        }
        if self
            .lifecycle
            .terminal_close_enqueued
            .load(Ordering::Acquire)
        {
            return Ok(());
        }
        let permit = match self.tx.vip.reserve().await {
            Ok(p) => p,
            Err(_) => {
                let (removed_pending, removed_stream) = if let Some(streams) = &self.streams {
                    let mut map = streams.lock().unwrap_or_else(|e| e.into_inner());
                    let pending = self.pending_opens.as_ref().and_then(|po| {
                        let mut pst = po.state.lock().unwrap_or_else(|e| e.into_inner());
                        let entry = pst.map.remove(&self.id);
                        po.count.store(pst.map.len(), Ordering::Release);
                        entry
                    });
                    (pending, map.remove(&self.id))
                } else {
                    (None, None)
                };
                if let Some(pending) = removed_pending {
                    pending.sink.close_abort();
                }
                if let Some(sink) = removed_stream {
                    sink.close_abort();
                    self.diag.note_stream_removed(self.id);
                }
                return Err(Error::Closed);
            }
        };
        if self
            .lifecycle
            .terminal_close_enqueued
            .swap(true, Ordering::AcqRel)
        {
            return Ok(());
        }
        let queued_approx = self
            .tx
            .bulk
            .max_capacity()
            .saturating_sub(self.tx.bulk.capacity());
        self.diag.note_close_queued(self.id, queued_approx);
        let close_guard = self
            ._drop_guard
            .pending_closes
            .register_direct_close(self.id, false);
        permit.send(Command::Write {
            frame: Frame {
                stream_id: self.id,
                ftype: FrameType::Close as u8,
                payload: Bytes::new(),
            },
            lifecycle: Some(self.lifecycle.clone()),
            pending_close: close_guard,
        });
        Ok(())
    }
}

struct PendingCloseEntry {
    stream_id: u32,
    lifecycle: Option<Arc<StreamLifecycle>>,
    enqueued_at: Instant,
    enqueued_at_tokio: tokio::time::Instant,
    enqueued_offset_us: u64,
}

struct InFlightPendingClose {
    seq: u64,
    stream_id: u32,
    enqueued_at: Instant,
    enqueued_at_tokio: tokio::time::Instant,
    enqueued_offset_us: u64,
}

struct DirectCloseEntry {
    seq: u64,
    stream_id: u32,
    enqueued_at_tokio: tokio::time::Instant,
    /// True for graceful FIFO bulk closes that legitimately wait behind actively draining bulk
    /// `DATA` frames (their stall clock advances whenever any transport write completes); false
    /// for urgent/VIP closes enforced strictly from enqueue through `write_frame` completion.
    is_bulk: bool,
}

/// RAII guard for a terminal `CLOSE` currently tracked through transport write I/O — either popped
/// from [`PendingCloses`] (`direct == false`) or enqueued directly onto `vip`/`bulk`
/// (`direct == true`). Keeps oldest-age telemetry and the session watchdog active until the
/// `CLOSE` frame write actually finishes (or is dropped on skip/cancellation).
struct InFlightPendingCloseGuard {
    pending_closes: PendingCloses,
    seq: u64,
    direct: bool,
}

impl Drop for InFlightPendingCloseGuard {
    fn drop(&mut self) {
        if self.direct {
            self.pending_closes.complete_direct_close(self.seq);
        } else {
            self.pending_closes.complete_in_flight(self.seq);
        }
    }
}

struct PoppedPendingClose {
    stream_id: u32,
    lifecycle: Option<Arc<StreamLifecycle>>,
    guard: InFlightPendingCloseGuard,
}

struct PendingCloseState {
    queue: VecDeque<PendingCloseEntry>,
    queued_ids: HashSet<u32>,
    in_flight: VecDeque<InFlightPendingClose>,
    direct_closes: VecDeque<DirectCloseEntry>,
    bulk_direct_count: usize,
    last_write_progress_tokio: Option<tokio::time::Instant>,
    next_seq: u64,
    closed: bool,
}

impl PendingCloseState {
    fn oldest_active(&self) -> Option<(u32, Instant, tokio::time::Instant, u64)> {
        let inf = self.in_flight.front().map(|e| {
            (
                e.stream_id,
                e.enqueued_at,
                e.enqueued_at_tokio,
                e.enqueued_offset_us,
            )
        });
        let queued = self.queue.front().map(|e| {
            (
                e.stream_id,
                e.enqueued_at,
                e.enqueued_at_tokio,
                e.enqueued_offset_us,
            )
        });
        match (inf, queued) {
            (Some(a), Some(b)) => {
                if a.2 <= b.2 {
                    Some(a)
                } else {
                    Some(b)
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn oldest_watchdog_deadline(&self) -> Option<(u32, tokio::time::Instant, usize)> {
        let total = self.queue.len() + self.in_flight.len() + self.direct_closes.len();
        if total == 0 {
            return None;
        }
        let mut best: Option<(u32, tokio::time::Instant)> =
            self.oldest_active().map(|o| (o.0, o.2));
        for entry in &self.direct_closes {
            let effective_start = if entry.is_bulk {
                self.last_write_progress_tokio
                    .map_or(entry.enqueued_at_tokio, |p| entry.enqueued_at_tokio.max(p))
            } else {
                entry.enqueued_at_tokio
            };
            match best {
                Some((_, best_start)) if best_start <= effective_start => {}
                _ => best = Some((entry.stream_id, effective_start)),
            }
        }
        best.map(|(stream_id, start)| (stream_id, start, total))
    }

    #[inline]
    fn is_watchdog_empty(&self) -> bool {
        self.queue.is_empty() && self.in_flight.is_empty() && self.direct_closes.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PushCloseOutcome {
    Queued,
    Deduplicated,
    Full,
    Closed,
}

/// Bounded, deduplicating pending-`CLOSE` queue shared between the reader task, `StreamDropGuard`,
/// and the writer task so urgent `CLOSE` frames are never silently dropped when the VIP channel
/// is transiently saturated, while remaining strictly bounded in memory under sustained flood.
///
/// Tracks per-entry enqueue timestamps through actual I/O completion for BOTH overflowed
/// `PendingCloses` entries (`in_flight`) AND direct `vip`/`bulk` terminal `CLOSE` commands
/// (`direct_closes`) to expose oldest pending close age and drive the writer's session-wide
/// terminal-`CLOSE` watchdog, dynamically sizes synchronous urgent headroom from the session's
/// stream limits, and fails closed (`closed_tx.send(true)`) if synchronous urgent headroom is
/// ever exhausted.
#[derive(Clone)]
struct PendingCloses {
    state: Arc<Mutex<PendingCloseState>>,
    notify: Arc<Notify>,
    space_notify: Arc<Notify>,
    watchdog_notify: Arc<Notify>,
    watchdog_timed_out: Arc<AtomicBool>,
    urgent_hard_cap: Arc<AtomicUsize>,
    bulk_direct_count: Arc<AtomicUsize>,
    closed_tx: Option<watch::Sender<bool>>,
    diag: Option<Arc<MuxDiagnostics>>,
}

impl PendingCloses {
    #[cfg(test)]
    fn new() -> Self {
        Self::new_inner(
            None,
            urgent_hard_cap_for_peer_limit(PENDING_CLOSE_MIN_URGENT_HEADROOM),
            None,
        )
    }

    fn with_session(
        diag: Arc<MuxDiagnostics>,
        max_peer_streams: usize,
        closed_tx: watch::Sender<bool>,
    ) -> Self {
        Self::new_inner(
            Some(diag),
            urgent_hard_cap_for_peer_limit(max_peer_streams),
            Some(closed_tx),
        )
    }

    fn new_inner(
        diag: Option<Arc<MuxDiagnostics>>,
        urgent_hard_cap: usize,
        closed_tx: Option<watch::Sender<bool>>,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(PendingCloseState {
                queue: VecDeque::new(),
                queued_ids: HashSet::new(),
                in_flight: VecDeque::new(),
                direct_closes: VecDeque::new(),
                bulk_direct_count: 0,
                last_write_progress_tokio: None,
                next_seq: 0,
                closed: false,
            })),
            notify: Arc::new(Notify::new()),
            space_notify: Arc::new(Notify::new()),
            watchdog_notify: Arc::new(Notify::new()),
            watchdog_timed_out: Arc::new(AtomicBool::new(false)),
            urgent_hard_cap: Arc::new(AtomicUsize::new(
                urgent_hard_cap.max(PENDING_CLOSE_QUEUE_CAP),
            )),
            bulk_direct_count: Arc::new(AtomicUsize::new(0)),
            closed_tx,
            diag,
        }
    }

    #[inline]
    fn urgent_hard_cap(&self) -> usize {
        self.urgent_hard_cap.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn set_urgent_hard_cap_for_test(&self, cap: usize) {
        self.urgent_hard_cap
            .store(cap.max(PENDING_CLOSE_QUEUE_CAP), Ordering::Relaxed);
    }

    /// Track a terminal `CLOSE` enqueued directly on `vip` (`is_bulk == false`) or `bulk`
    /// (`is_bulk == true`) until its `writer.write_frame` completes (or the command is skipped or
    /// cancelled), ensuring the session-wide watchdog bounds direct closes even when the overflow
    /// `PendingCloses` queue is empty.
    fn register_direct_close(
        &self,
        stream_id: u32,
        is_bulk: bool,
    ) -> Option<InFlightPendingCloseGuard> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return None;
        }
        let was_empty = st.is_watchdog_empty();
        let seq = st.next_seq;
        st.next_seq = st.next_seq.wrapping_add(1);
        st.direct_closes.push_back(DirectCloseEntry {
            seq,
            stream_id,
            enqueued_at_tokio: tokio::time::Instant::now(),
            is_bulk,
        });
        if is_bulk {
            st.bulk_direct_count += 1;
            self.bulk_direct_count
                .store(st.bulk_direct_count, Ordering::Release);
        }
        drop(st);
        if was_empty {
            self.watchdog_notify.notify_one();
        }
        Some(InFlightPendingCloseGuard {
            pending_closes: self.clone(),
            seq,
            direct: true,
        })
    }

    fn complete_direct_close(&self, seq: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = st.direct_closes.iter().position(|e| e.seq == seq) else {
            return;
        };
        let Some(entry) = st.direct_closes.remove(pos) else {
            return;
        };
        if entry.is_bulk {
            st.bulk_direct_count = st.bulk_direct_count.saturating_sub(1);
            self.bulk_direct_count
                .store(st.bulk_direct_count, Ordering::Release);
        }
        let now_empty = st.is_watchdog_empty();
        drop(st);
        if now_empty {
            self.watchdog_notify.notify_one();
        }
    }

    /// Record forward transport write completion so graceful bulk `CLOSE` frames waiting behind
    /// actively draining bulk `DATA` frames do not false-positive the stall watchdog. Lock-free
    /// no-op on the hot path whenever no direct bulk `CLOSE` is active.
    #[inline]
    fn note_write_progress(&self) {
        if self.bulk_direct_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.bulk_direct_count > 0 {
            st.last_write_progress_tokio = Some(tokio::time::Instant::now());
        }
    }

    fn push_with_cap(
        &self,
        stream_id: u32,
        lifecycle: Option<Arc<StreamLifecycle>>,
        cap: usize,
    ) -> PushCloseOutcome {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return PushCloseOutcome::Closed;
        }
        if st.queued_ids.contains(&stream_id) {
            return PushCloseOutcome::Deduplicated;
        }
        if st.queue.len() >= cap {
            return PushCloseOutcome::Full;
        }
        let was_empty = st.is_watchdog_empty();
        let enqueued_at = Instant::now();
        let enqueued_at_tokio = tokio::time::Instant::now();
        let enqueued_offset_us = self.diag.as_ref().map_or(0, |d| d.elapsed_us());
        st.queued_ids.insert(stream_id);
        st.queue.push_back(PendingCloseEntry {
            stream_id,
            lifecycle,
            enqueued_at,
            enqueued_at_tokio,
            enqueued_offset_us,
        });
        if let Some(diag) = &self.diag
            && let Some(oldest) = st.oldest_active()
        {
            diag.note_pending_close_pushed(st.queue.len() + st.in_flight.len(), oldest.3);
        }
        drop(st);
        self.notify.notify_one();
        if was_empty {
            self.watchdog_notify.notify_one();
        }
        PushCloseOutcome::Queued
    }

    fn push(&self, stream_id: u32, lifecycle: Option<Arc<StreamLifecycle>>) -> PushCloseOutcome {
        self.push_with_cap(stream_id, lifecycle, PENDING_CLOSE_QUEUE_CAP)
    }

    fn push_urgent(
        &self,
        stream_id: u32,
        lifecycle: Option<Arc<StreamLifecycle>>,
    ) -> PushCloseOutcome {
        self.push_with_cap(stream_id, lifecycle, self.urgent_hard_cap())
    }

    fn pop(&self) -> Option<PoppedPendingClose> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = st.queue.pop_front()?;
        st.queued_ids.remove(&entry.stream_id);
        let seq = st.next_seq;
        st.next_seq = st.next_seq.wrapping_add(1);
        st.in_flight.push_back(InFlightPendingClose {
            seq,
            stream_id: entry.stream_id,
            enqueued_at: entry.enqueued_at,
            enqueued_at_tokio: entry.enqueued_at_tokio,
            enqueued_offset_us: entry.enqueued_offset_us,
        });
        let remaining_queued = st.queue.len();
        drop(st);
        if remaining_queued < PENDING_CLOSE_QUEUE_CAP {
            self.space_notify.notify_waiters();
        }
        Some(PoppedPendingClose {
            stream_id: entry.stream_id,
            lifecycle: entry.lifecycle,
            guard: InFlightPendingCloseGuard {
                pending_closes: self.clone(),
                seq,
                direct: false,
            },
        })
    }

    fn complete_in_flight(&self, seq: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = st.in_flight.iter().position(|e| e.seq == seq) else {
            return;
        };
        let Some(entry) = st.in_flight.remove(pos) else {
            return;
        };
        let remaining_active = st.queue.len() + st.in_flight.len();
        if let Some(diag) = &self.diag {
            let completed_age_us = entry
                .enqueued_at
                .elapsed()
                .as_micros()
                .min(u64::MAX as u128) as u64;
            let next_oldest = st.oldest_active().map(|o| o.3);
            diag.note_pending_close_popped(remaining_active, next_oldest, completed_age_us);
        }
        let now_empty = st.is_watchdog_empty();
        drop(st);
        if now_empty {
            self.watchdog_notify.notify_one();
        }
    }

    fn oldest_age(&self) -> Option<Duration> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.oldest_active().map(|o| o.1.elapsed())
    }

    fn oldest_active_deadline_info(&self) -> Option<(u32, tokio::time::Instant, usize)> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.oldest_watchdog_deadline()
    }

    fn len(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.queue.len() + st.in_flight.len()
    }

    #[cfg(test)]
    fn direct_close_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .direct_closes
            .len()
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    fn mark_watchdog_timeout_once(&self) -> bool {
        !self.watchdog_timed_out.swap(true, Ordering::AcqRel)
    }

    fn fail_closed(&self) {
        self.close();
        if let Some(closed_tx) = &self.closed_tx {
            let _ = closed_tx.send(true);
        }
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        drop(st);
        self.notify.notify_waiters();
        self.space_notify.notify_waiters();
        self.watchdog_notify.notify_waiters();
    }

    fn close_and_clear(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        st.queue.clear();
        st.queued_ids.clear();
        st.in_flight.clear();
        st.direct_closes.clear();
        st.bulk_direct_count = 0;
        st.last_write_progress_tokio = None;
        self.bulk_direct_count.store(0, Ordering::Release);
        if let Some(diag) = &self.diag {
            diag.note_pending_close_cleared();
        }
        drop(st);
        self.notify.notify_waiters();
        self.space_notify.notify_waiters();
        self.watchdog_notify.notify_waiters();
    }
}

/// Non-blocking urgent `CLOSE` enqueue for synchronous [`StreamDropGuard::drop`].
///
/// Uses dynamically sized urgent headroom so a peer `OPEN` flood holding the reader at
/// [`PENDING_CLOSE_QUEUE_CAP`] can never crowd out active local/peer stream drops. If the hard
/// cap is ever exceeded, fails closed (`closed_tx.send(true)`) so NO remote peer stream can ever
/// remain hung without either a terminal `CLOSE` or session teardown.
fn enqueue_reliable_close_sync(
    vip: &mpsc::Sender<Command>,
    pending_closes: &PendingCloses,
    stream_id: u32,
    lifecycle: Option<Arc<StreamLifecycle>>,
    diag: &MuxDiagnostics,
) -> bool {
    match vip.try_reserve() {
        Ok(permit) => {
            let guard = pending_closes.register_direct_close(stream_id, false);
            permit.send(Command::Write {
                frame: Frame {
                    stream_id,
                    ftype: FrameType::Close as u8,
                    payload: Bytes::new(),
                },
                lifecycle,
                pending_close: guard,
            });
            diag.note_close_queued(stream_id, 0);
            true
        }
        Err(mpsc::error::TrySendError::Closed(())) => false,
        Err(mpsc::error::TrySendError::Full(())) => {
            match pending_closes.push_urgent(stream_id, lifecycle) {
                PushCloseOutcome::Queued => {
                    diag.note_close_queued(stream_id, 0);
                    true
                }
                PushCloseOutcome::Deduplicated => true,
                PushCloseOutcome::Full => {
                    let depth = pending_closes.len();
                    diag.note_pending_close_urgent_fail_closed(stream_id, depth);
                    tracing::warn!(
                        stream_id,
                        pending_close_depth = depth,
                        urgent_hard_cap = pending_closes.urgent_hard_cap(),
                        "synchronous urgent PendingCloses overflowed dynamic hard cap; failing closed to prevent hung peer stream"
                    );
                    pending_closes.fail_closed();
                    false
                }
                PushCloseOutcome::Closed => false,
            }
        }
    }
}

/// Reliably enqueue a reader-originated `CLOSE` (capacity rejection, RX overflow reset, or
/// session-cap eviction) onto the bounded VIP channel or [`PendingCloses`].
///
/// Guarantees ZERO silent drops of unique rejected/evicted stream IDs: when both VIP and
/// `pending_closes` (at [`PENDING_CLOSE_QUEUE_CAP`]) are full, backpressures the reader on
/// `space_notify` until the writer drains a slot. Bounded by `backpressure_timeout`: if a wedged
/// transport writer makes zero draining progress for the entire watchdog window, returns `false`
/// so the reader closes the wedged session cleanly and no initiator hangs silently.
async fn enqueue_reliable_close_async(
    vip: &mpsc::Sender<Command>,
    pending_closes: &PendingCloses,
    stream_id: u32,
    lifecycle: Option<Arc<StreamLifecycle>>,
    diag: &MuxDiagnostics,
    backpressure_timeout: Duration,
) -> bool {
    match vip.try_reserve() {
        Ok(permit) => {
            let guard = pending_closes.register_direct_close(stream_id, false);
            permit.send(Command::Write {
                frame: Frame {
                    stream_id,
                    ftype: FrameType::Close as u8,
                    payload: Bytes::new(),
                },
                lifecycle,
                pending_close: guard,
            });
            diag.note_close_queued(stream_id, 0);
            return true;
        }
        Err(mpsc::error::TrySendError::Closed(())) => return false,
        Err(mpsc::error::TrySendError::Full(())) => {}
    }

    let deadline = tokio::time::Instant::now() + backpressure_timeout;
    let mut noted_wait = false;
    loop {
        // Register waiter BEFORE attempting `push` so no writer pop wakeup can ever be missed.
        let space_notified = pending_closes.space_notify.notified();
        tokio::pin!(space_notified);
        space_notified.as_mut().enable();

        match pending_closes.push(stream_id, lifecycle.clone()) {
            PushCloseOutcome::Queued => {
                diag.note_close_queued(stream_id, 0);
                return true;
            }
            PushCloseOutcome::Deduplicated => return true,
            PushCloseOutcome::Closed => return false,
            PushCloseOutcome::Full => {
                if vip.is_closed() {
                    return false;
                }
                if !noted_wait {
                    noted_wait = true;
                    diag.note_pending_close_backpressure_wait(stream_id, pending_closes.len());
                }
                if tokio::time::timeout_at(deadline, space_notified)
                    .await
                    .is_err()
                {
                    let depth = pending_closes.len();
                    if pending_closes.mark_watchdog_timeout_once() {
                        diag.note_pending_close_backpressure_timeout(stream_id, depth);
                    }
                    tracing::warn!(
                        stream_id,
                        pending_close_depth = depth,
                        timeout_ms = backpressure_timeout.as_millis() as u64,
                        "wedged transport writer failed to drain PendingCloses before watchdog deadline; closing session"
                    );
                    return false;
                }
            }
        }
    }
}

/// Shared map of active streams: stream_id → receiver-side handle.
type Streams = Arc<Mutex<HashMap<u32, StreamSink>>>;

#[cfg(test)]
type TestBarrierSlot = Arc<Mutex<Option<(Arc<Notify>, Arc<Notify>)>>>;

/// Maximum time the writer spends flushing already-queued frames after the public [`Mux`] handle
/// is dropped before forcibly closing a wedged transport writer.
const OWNER_DROP_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Signals all background tasks when the public [`Mux`] owner drops so cancelled race candidates
/// or discarded tunnels never leak tasks or sockets (even if the peer keeps answering pings).
struct MuxOwnerDrop(watch::Sender<bool>);

impl Drop for MuxOwnerDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// `Send`-safe wait until a `watch::Receiver<bool>` becomes `true` (or its sender drops).
async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
struct TaskAliveGuard(Arc<AtomicUsize>);

#[cfg(test)]
impl TaskAliveGuard {
    fn spawn_new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter.clone())
    }
}

#[cfg(test)]
impl Drop for TaskAliveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How often [`suspend_watchdog`] compares the wall clock against the last inbound frame. Bounds
/// how quickly a link that died while the device slept is noticed once the CPU wakes.
const WATCHDOG_POLL: Duration = Duration::from_secs(2);

/// Wall-clock milliseconds since the Unix epoch.
///
/// `SystemTime` is the only suspend-inclusive clock available here: `Instant` — and therefore
/// every `tokio::time` timer — is `CLOCK_MONOTONIC`, which stops while the device is suspended.
/// `CLOCK_BOOTTIME` would be the precise tool but needs `libc::clock_gettime`, and this crate is
/// `#![forbid(unsafe_code)]`.
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Has more than `idle_timeout` of *wall-clock* time passed since the last inbound frame?
///
/// `saturating_sub` makes a backwards clock step (NTP correction, user setting the clock) report
/// zero elapsed rather than underflowing into a spurious "dead". A large *forward* step can
/// false-positive, which costs one reconnect — the safe direction to err in.
fn wall_clock_stale(last_millis: u64, now_millis: u64, idle_timeout: Duration) -> bool {
    Duration::from_millis(now_millis.saturating_sub(last_millis)) > idle_timeout
}

/// Force `closed()` once the wall clock shows the link has been silent past `idle_timeout`.
///
/// The reader's own `tokio::time::timeout` cannot cover this case, because it runs on
/// `CLOCK_MONOTONIC` and so does not advance while the device is suspended. A phone that sleeps
/// longer than the peer's idle timeout wakes to a session the peer tore down minutes or hours
/// ago, while its own timer's monotonic budget is nearly untouched — so the mux still reports
/// alive, `open()` cheerfully hands out streams on a dead socket, and apps see flows that hang
/// instead of failing. Comparing the wall clock closes that window: this task's `sleep` is
/// frozen by suspend too, which is exactly right — it fires on the first tick after wake.
///
/// Only meaningful with [`CAP_KEEPALIVE`] negotiated; without it a live-but-idle link legitimately
/// produces no frames and this would false-positive continuously.
///
/// Publishing closure cancels both transport loops, including a blocked write or read.
/// Their cleanup releases registered and queued streams, and lets the supervisor re-dial.
async fn suspend_watchdog(
    last_seen: Arc<AtomicU64>,
    streams: Streams,
    closed_tx: watch::Sender<bool>,
    idle_timeout: Duration,
    poll: Duration,
    now: impl Fn() -> u64 + Send + 'static,
) {
    let mut closed_rx = closed_tx.subscribe();
    loop {
        // Checked before the wait, not only via `changed()`: `subscribe()` marks the value
        // current at that moment as seen, so a session closed before this task was first polled
        // would never produce a `changed()` and this would spin forever.
        if *closed_rx.borrow_and_update() {
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            // Someone else (reader I/O error, writer death) tore the session down first.
            _ = closed_rx.changed() => return,
        }
        if wall_clock_stale(last_seen.load(Ordering::Relaxed), now(), idle_timeout) {
            tracing::warn!(
                "tunnel silent past the idle timeout in wall-clock terms (suspend?); declaring it dead"
            );
            close_all_streams(&streams);
            let _ = closed_tx.send(true);
            return;
        }
    }
}

/// Drain the stream map, closing every send window — wakes any sender blocked on credit (it
/// errors) and drops each `data_tx` so consumers see EOF. Called when a task tears the session
/// down, so no stream is left hanging.
fn close_all_streams(streams: &Streams) {
    let drained: Vec<StreamSink> = streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
        .map(|(_, s)| s)
        .collect();
    for sink in drained {
        sink.close();
    }
}

/// Select and remove the heaviest sibling stream exceeding `incoming_buffered` ONLY IF aggregate
/// `session_buffered` still exceeds `max_session_buffered` right before committing removal.
///
/// Re-checking `session_buffered.load(Ordering::Acquire)` immediately before eviction ensures a
/// sibling whose consumer just drained below the cap is never evicted unnecessarily.
fn select_session_cap_eviction_victim(
    streams: &Streams,
    session_buffered: &AtomicUsize,
    max_session_buffered: usize,
    incoming_stream_id: u32,
    incoming_buffered: usize,
) -> Option<(u32, usize, StreamSink, usize)> {
    let mut map = streams.lock().unwrap_or_else(|e| e.into_inner());
    if session_buffered.load(Ordering::Acquire) <= max_session_buffered {
        return None;
    }
    let chosen = map
        .iter()
        .filter(|(id, _)| **id != incoming_stream_id)
        .map(|(id, s)| (*id, s.buffered.load(Ordering::Acquire)))
        .filter(|(_, b)| *b > incoming_buffered && *b > 0)
        .max_by(|(id_a, b_a), (id_b, b_b)| b_a.cmp(b_b).then_with(|| id_b.cmp(id_a)));
    let sess_now = session_buffered.load(Ordering::Acquire);
    if sess_now <= max_session_buffered {
        return None;
    }
    chosen.and_then(|(vid, vbuf)| map.remove(&vid).map(|vsink| (vid, vbuf, vsink, sess_now)))
}

/// Outcome of flushing a pending outgoing `OPEN(id)` from [`PendingOpens`].
enum OpenFlushResult {
    AlreadyHandled,
    Suppressed,
    Written,
    WriteError,
}

/// Atomically remove `id` from [`PendingOpens`], register its sink in `streams` (unless early
/// dropped or draining), and write `FrameType::Open` on the wire ahead of any first `DATA`, `FIN`,
/// or `CLOSE` for `id`.
#[allow(clippy::too_many_arguments)]
async fn flush_pending_open<W: FrameWrite>(
    id: u32,
    draining: bool,
    emit_padding: bool,
    writer: &mut W,
    streams: &Streams,
    pending_opens: &PendingOpens,
    diag: &MuxDiagnostics,
    last_real_tx: &AtomicU64,
    padding_state: &mut Option<PaddingState>,
) -> OpenFlushResult {
    if pending_opens.is_empty_fast() {
        return OpenFlushResult::AlreadyHandled;
    }
    let (wire_target, post_lock_sink) = {
        // Canonical lock order: `streams` FIRST, then `pending_opens.state` SECOND.
        let mut map = streams.lock().unwrap_or_else(|e| e.into_inner());
        let mut po = pending_opens
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(pending) = po.map.remove(&id) else {
            return OpenFlushResult::AlreadyHandled;
        };
        let PendingOpen { wire_target, sink } = pending;
        if sink.lifecycle.dropped.load(Ordering::Acquire) {
            if !sink
                .lifecycle
                .graceful_close_committed
                .load(Ordering::Acquire)
            {
                // Early drop without explicit `close()` (including unilateral `shutdown_write() ->
                // drop()`): suppress `OPEN` and any queued `DATA`/`FIN`/`CLOSE` completely.
                sink.lifecycle
                    .open_state
                    .store(OPEN_SUPPRESSED, Ordering::Release);
                sink.lifecycle.aborted.store(true, Ordering::Release);
                sink.lifecycle.wire_closed.store(true, Ordering::Release);
                sink.lifecycle
                    .terminal_close_enqueued
                    .store(true, Ordering::Release);
                pending_opens.count.store(po.map.len(), Ordering::Release);
                (None, Some(sink))
            } else {
                // Explicit `open() -> [send()] -> close() -> drop()`: emit `OPEN` ahead of queued
                // `DATA` + `CLOSE` without registering a dead sink.
                sink.lifecycle
                    .open_state
                    .store(OPEN_EMITTED, Ordering::Release);
                pending_opens.count.store(po.map.len(), Ordering::Release);
                (Some(wire_target), None)
            }
        } else if !draining {
            sink.lifecycle
                .open_state
                .store(OPEN_EMITTED, Ordering::Release);
            map.insert(id, sink);
            diag.note_active_streams(map.len());
            pending_opens.count.store(po.map.len(), Ordering::Release);
            (Some(wire_target), None)
        } else {
            sink.lifecycle
                .open_state
                .store(OPEN_EMITTED, Ordering::Release);
            pending_opens.count.store(po.map.len(), Ordering::Release);
            (Some(wire_target), Some(sink))
        }
    };
    let Some(wire_target) = wire_target else {
        if let Some(sink) = post_lock_sink {
            sink.close_abort();
        }
        return OpenFlushResult::Suppressed;
    };
    if let Some(sink) = post_lock_sink {
        sink.close();
    }
    if writer
        .write_frame(&Frame {
            stream_id: id,
            ftype: FrameType::Open as u8,
            payload: Bytes::from(wire_target.into_bytes()),
        })
        .await
        .is_err()
    {
        return OpenFlushResult::WriteError;
    }
    last_real_tx.store(now_millis(), Ordering::Relaxed);
    if emit_padding
        && !draining
        && let Some(ps) = padding_state.as_mut()
        && let Some(pad_frame) = ps.next_padding_frame()
        && writer.write_frame(&pad_frame).await.is_err()
    {
        return OpenFlushResult::WriteError;
    }
    OpenFlushResult::Written
}

/// Pick the next command for the writer task with strict pending-`CLOSE` + VIP priority and
/// two-level anti-starvation:
///
/// 1. After [`PENDING_CLOSE_BURST_LIMIT`] consecutive pending `CLOSE` frames, yields one slot to
///    `vip_rx` so `WindowUpdate`, `OPEN`, `Pong`, and VIP datagrams for healthy sibling streams
///    cannot be starved during sustained capacity-rejection floods.
/// 2. When two-tier QoS is active (`bulk_rx.is_some()`), after [`VIP_BURST_LIMIT`] consecutive
///    high-priority frames (`pending_closes` + `vip_rx`), yields one slot to a pending bulk frame
///    so bulk TCP streams can never starve.
async fn recv_next_command(
    pending_closes: &PendingCloses,
    vip_rx: &mut Option<mpsc::Receiver<Command>>,
    bulk_rx: &mut Option<mpsc::Receiver<Command>>,
    vip_streak: &mut u8,
    pending_close_streak: &mut u8,
) -> Option<Command> {
    loop {
        if let Some(brx) = bulk_rx.as_mut()
            && *vip_streak >= VIP_BURST_LIMIT
        {
            *vip_streak = 0;
            match brx.try_recv() {
                Ok(cmd) => return Some(cmd),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    *bulk_rx = None;
                    continue;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        if let Some(vrx) = vip_rx.as_mut()
            && *pending_close_streak >= PENDING_CLOSE_BURST_LIMIT
        {
            *pending_close_streak = 0;
            match vrx.try_recv() {
                Ok(cmd) => {
                    *vip_streak = vip_streak.saturating_add(1);
                    return Some(cmd);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    *vip_rx = None;
                    continue;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        let pc_notified = pending_closes.notify.notified();
        tokio::pin!(pc_notified);
        pc_notified.as_mut().enable();
        if let Some(entry) = pending_closes.pop() {
            *pending_close_streak = pending_close_streak.saturating_add(1);
            *vip_streak = vip_streak.saturating_add(1);
            return Some(Command::Write {
                frame: Frame {
                    stream_id: entry.stream_id,
                    ftype: FrameType::Close as u8,
                    payload: Bytes::new(),
                },
                lifecycle: entry.lifecycle,
                pending_close: Some(entry.guard),
            });
        }
        match (vip_rx.as_mut(), bulk_rx.as_mut()) {
            (Some(vrx), Some(brx)) => {
                tokio::select! {
                    biased;
                    () = &mut pc_notified => continue,
                    opt = vrx.recv() => {
                        match opt {
                            Some(cmd) => {
                                *pending_close_streak = 0;
                                *vip_streak = vip_streak.saturating_add(1);
                                return Some(cmd);
                            }
                            None => {
                                *vip_rx = None;
                                continue;
                            }
                        }
                    }
                    opt = brx.recv() => {
                        match opt {
                            Some(cmd) => {
                                *vip_streak = 0;
                                return Some(cmd);
                            }
                            None => {
                                *bulk_rx = None;
                                continue;
                            }
                        }
                    }
                }
            }
            (Some(vrx), None) => {
                tokio::select! {
                    biased;
                    () = &mut pc_notified => continue,
                    opt = vrx.recv() => {
                        match opt {
                            Some(cmd) => {
                                *pending_close_streak = 0;
                                *vip_streak = vip_streak.saturating_add(1);
                                return Some(cmd);
                            }
                            None => {
                                *vip_rx = None;
                                continue;
                            }
                        }
                    }
                }
            }
            (None, Some(brx)) => {
                tokio::select! {
                    biased;
                    () = &mut pc_notified => continue,
                    opt = brx.recv() => {
                        match opt {
                            Some(cmd) => {
                                *vip_streak = 0;
                                return Some(cmd);
                            }
                            None => {
                                *bulk_rx = None;
                                continue;
                            }
                        }
                    }
                }
            }
            (None, None) => return None,
        }
    }
}

/// Multiplexer: owns the background reader/writer tasks for one [`Session`].
pub struct Mux {
    cmd_tx: CommandTx,
    incoming: mpsc::Receiver<Stream>,
    next_id: Option<u32>,
    pub negotiated: Negotiated,
    closed_rx: watch::Receiver<bool>,
    /// Whether per-stream flow control was negotiated; controls whether outgoing streams get a
    /// send window.
    flowcontrol: bool,
    /// Effective per-stream flow-control configuration.
    flow_control: MuxFlowControlConfig,
    /// Aggregate inbound bytes currently buffered across all streams of this mux session.
    session_buffered: Arc<AtomicUsize>,
    /// Whether independent write half-close (`FrameType::Fin`) was negotiated.
    half_close: bool,
    /// Last keepalive round-trip latency (lock-free read handle).
    rtt: RttHandle,
    /// Lock-free handle for active `Ping` → `Pong` outer-tunnel liveness probes.
    liveness: MuxLivenessHandle,
    /// Lightweight diagnostic counters and optional bounded ring event log.
    diag: Arc<MuxDiagnostics>,
    /// Shared active-stream map handle (passed to streams for closed-session reset cleanup).
    streams: Streams,
    /// Writer-accessible registry of unsent outgoing `OPEN` frames (ensures `OPEN(id)` always
    /// precedes any `DATA`/`FIN`/`CLOSE` for `id` on the wire).
    pending_opens: PendingOpens,
    /// Bounded pending-`CLOSE` fallback queue shared with writer, reader, and `StreamDropGuard`.
    pending_closes: PendingCloses,
    /// Signals background tasks to shut down cleanly when this public [`Mux`] handle drops.
    _owner_drop: MuxOwnerDrop,
    #[cfg(test)]
    bg_tasks_alive: Arc<AtomicUsize>,
    #[cfg(test)]
    reader_post_pending_drain_barrier: TestBarrierSlot,
}

impl Mux {
    /// Start the mux with the default keepalive timing ([`KeepaliveConfig::default`]).
    /// Keepalive only activates if the peer also advertises [`CAP_KEEPALIVE`]; otherwise
    /// this behaves exactly as a plain mux (blocking read, no idle timeout).
    pub async fn start<R, W>(reader: R, writer: W, local_hello: Hello, role: Role) -> Result<Mux>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        Self::start_with_options(reader, writer, local_hello, role, MuxOptions::default()).await
    }

    /// Start the mux over a completed session:
    /// 1. Exchange HELLO frames (write own, then read peer's) — deadlock-free on
    ///    full-duplex because both sides write before reading.
    /// 2. Spawn a writer task and a reader task.
    /// 3. If [`CAP_KEEPALIVE`] is negotiated, run keepalive: the reader bounds each
    ///    read by `keepalive.idle_timeout` (a silent peer trips `closed()`), answers
    ///    `Ping` with `Pong`, and a sender task emits a `Ping` every `keepalive.interval`.
    pub async fn start_with_keepalive<R, W>(
        reader: R,
        writer: W,
        local_hello: Hello,
        role: Role,
        keepalive: KeepaliveConfig,
    ) -> Result<Mux>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        Self::start_with_options(
            reader,
            writer,
            local_hello,
            role,
            MuxOptions {
                keepalive,
                ..MuxOptions::default()
            },
        )
        .await
    }

    /// Alias for [`Self::start_with_options`], exposing full AEGIS configuration
    /// (jittered keepalive, bidirectional early padding, and local VIP QoS).
    pub async fn new_with_options<R, W>(
        reader: R,
        writer: W,
        local_hello: Hello,
        role: Role,
        options: MuxOptions,
    ) -> Result<Mux>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        Self::start_with_options(reader, writer, local_hello, role, options).await
    }

    /// Start the mux with explicit [`MuxOptions`] (keepalive timing & jitter, bidirectional
    /// early padding, and two-tier VIP QoS).
    pub async fn start_with_options<R, W>(
        mut reader: R,
        mut writer: W,
        local_hello: Hello,
        role: Role,
        options: MuxOptions,
    ) -> Result<Mux>
    where
        R: FrameRead + Send + 'static,
        W: FrameWrite + Send + 'static,
    {
        let keepalive = options.keepalive;

        // --- HELLO exchange (before spawning tasks) ---
        let peer_frame = tokio::time::timeout(Duration::from_secs(10), async {
            writer
                .write_frame(&Frame {
                    stream_id: 0,
                    ftype: FrameType::Hello as u8,
                    payload: Bytes::from(local_hello.encode()),
                })
                .await?;
            reader.read_frame().await
        })
        .await
        .map_err(|_| Error::Closed)??;
        if base_type(peer_frame.ftype) != FrameType::Hello as u8 {
            return Err(Error::Version("expected HELLO first".into()));
        }
        let negotiated = negotiate(&local_hello, &Hello::decode(&peer_frame.payload)?)?;

        let keepalive_on = negotiated.capabilities & CAP_KEEPALIVE != 0;
        let flowcontrol_on = negotiated.capabilities & CAP_FLOWCONTROL != 0;
        let half_close_on = negotiated.capabilities & CAP_HALF_CLOSE != 0;
        let extended_window_on = negotiated.capabilities & CAP_EXTENDED_WINDOW != 0;
        let early_padding_on =
            options.early_padding.enabled && (negotiated.capabilities & CAP_EARLY_PADDING != 0);
        let qos_vip_on = options.qos_vip || (negotiated.capabilities & CAP_QOS_VIP != 0);
        let flow_control = options.flow_control.negotiate_effective(extended_window_on);
        let max_peer_streams = options.max_concurrent_peer_streams.max(1);

        // Idle tolerance (ADR-0031). `KeepaliveConfig::idle_timeout` is the local fallback — the
        // symmetric behaviour used against a peer that can't negotiate — and the negotiated values
        // refine it when both sides can. Keeping the fallback rather than hardcoding the default
        // is what lets a caller (a test, a tuned deployment) still pick its own timing.
        let (local_idle_timeout, peer_idle_tolerance) =
            if negotiated.capabilities & crate::version::CAP_IDLE_TOLERANCE != 0 {
                (
                    // What we tolerate of *their* silence: the value they asked for.
                    Duration::from_secs(negotiated.local_idle_tolerance as u64),
                    // What they tolerate of *ours*: the value we asked for. Only they can answer
                    // "have you given up on me?", which is what the suspend watchdog asks.
                    Duration::from_secs(negotiated.peer_idle_tolerance as u64),
                )
            } else {
                (keepalive.idle_timeout, keepalive.idle_timeout)
            };
        let pending_close_timeout = if keepalive_on {
            DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT.min(local_idle_timeout)
        } else {
            DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT
        };

        // --- shared state ---
        let diag = Arc::new(MuxDiagnostics::new(options.enable_diag_events));
        let session_buffered = Arc::new(AtomicUsize::new(0));
        let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
        let pending_opens = PendingOpens::new();
        let (closed_tx, closed_rx) = watch::channel(false);
        let pending_closes =
            PendingCloses::with_session(diag.clone(), max_peer_streams, closed_tx.clone());
        let (vip_tx, vip_rx) = mpsc::channel::<Command>(256);
        let mut vip_rx = Some(vip_rx);
        let (bulk_tx, mut bulk_rx) = if qos_vip_on {
            let (tx, rx) = mpsc::channel::<Command>(256);
            (tx, Some(rx))
        } else {
            (vip_tx.clone(), None)
        };
        let cmd_tx = CommandTx {
            vip: vip_tx,
            bulk: bulk_tx,
        };
        let (inc_tx, incoming) = mpsc::channel::<Stream>(32);
        let (owner_dropped_tx, owner_dropped_rx) = watch::channel(false);
        #[cfg(test)]
        let bg_tasks_alive = Arc::new(AtomicUsize::new(0));
        #[cfg(test)]
        let reader_post_pending_drain_barrier: TestBarrierSlot = Arc::new(Mutex::new(None));

        // Correlates keepalive/probe Pings with echoed Pongs → RTT + nonce-checked liveness.
        let rtt = Arc::new(RttState::default());
        let rtt_handle = rtt.handle();
        let pong_tracker = Arc::new(PongTracker::default());
        let liveness = MuxLivenessHandle {
            vip_tx: cmd_tx.vip.clone(),
            pong: pong_tracker.clone(),
            closed_rx: closed_rx.clone(),
        };

        // Wall-clock stamps of real outbound/inbound traffic so keepalive suppresses redundant
        // pings while real bidirectional traffic is actively flowing.
        let last_real_tx = Arc::new(AtomicU64::new(0));
        let last_real_rx = Arc::new(AtomicU64::new(0));

        // --- writer task: drains pending_closes + VIP + bulk queues, registers streams, emits early padding ---
        {
            let w_streams = streams.clone();
            let w_pending_opens = pending_opens.clone();
            let w_pending_closes = pending_closes.clone();
            let wd_pending_closes = pending_closes.clone();
            let w_rtt = rtt.clone();
            let w_pong = pong_tracker.clone();
            let w_closed = closed_tx.clone();
            let w_last_real_tx = last_real_tx.clone();
            let w_diag = diag.clone();
            let wd_diag = diag.clone();
            let mut writer_closed = closed_rx.clone();
            let mut writer_owner_dropped = owner_dropped_rx.clone();
            let mut deadline_owner_dropped = owner_dropped_rx.clone();
            let wd_owner_dropped = owner_dropped_rx.clone();
            let mut padding_state =
                early_padding_on.then(|| PaddingState::new(options.early_padding));
            #[cfg(test)]
            let w_task_guard = TaskAliveGuard::spawn_new(&bg_tasks_alive);
            tokio::spawn(async move {
                #[cfg(test)]
                let _guard = w_task_guard;
                // A cancelled frame write retires the transport; it must never be resumed.
                let write_loop = async {
                    let mut vip_streak: u8 = 0;
                    let mut pending_close_streak: u8 = 0;
                    let mut draining = false;
                    loop {
                        let cmd = if draining {
                            recv_next_command(
                                &w_pending_closes,
                                &mut vip_rx,
                                &mut bulk_rx,
                                &mut vip_streak,
                                &mut pending_close_streak,
                            )
                            .await
                        } else {
                            let selected = tokio::select! {
                                biased;
                                cmd = recv_next_command(
                                    &w_pending_closes,
                                    &mut vip_rx,
                                    &mut bulk_rx,
                                    &mut vip_streak,
                                    &mut pending_close_streak,
                                ) => Some(cmd),
                                () = wait_watch_true(&mut writer_owner_dropped) => None,
                            };
                            match selected {
                                Some(cmd) => cmd,
                                None => {
                                    draining = true;
                                    w_pending_closes.close();
                                    if let Some(vrx) = vip_rx.as_mut() {
                                        vrx.close();
                                    }
                                    if let Some(brx) = bulk_rx.as_mut() {
                                        brx.close();
                                    }
                                    continue;
                                }
                            }
                        };
                        let Some(cmd) = cmd else {
                            return draining || *writer_owner_dropped.borrow();
                        };
                        let wrote_real_frame = match cmd {
                            Command::Open(id) => {
                                match flush_pending_open(
                                    id,
                                    draining,
                                    false,
                                    &mut writer,
                                    &w_streams,
                                    &w_pending_opens,
                                    &w_diag,
                                    &w_last_real_tx,
                                    &mut padding_state,
                                )
                                .await
                                {
                                    OpenFlushResult::Written => {
                                        w_pending_closes.note_write_progress();
                                        true
                                    }
                                    OpenFlushResult::AlreadyHandled
                                    | OpenFlushResult::Suppressed => {
                                        // Duplicate VIP OPEN stub (already promoted ahead of an
                                        // earlier bulk frame) or early-dropped stream suppressed
                                        // before OPEN: avoid skewing VIP anti-starvation counter.
                                        vip_streak = vip_streak.saturating_sub(1);
                                        false
                                    }
                                    OpenFlushResult::WriteError => {
                                        return draining || *writer_owner_dropped.borrow();
                                    }
                                }
                            }
                            Command::Write {
                                frame: f,
                                lifecycle,
                                pending_close,
                            } => {
                                let bt = base_type(f.ftype);
                                if draining
                                    && (bt == FrameType::Ping as u8
                                        || bt == FrameType::Pong as u8
                                        || bt == FrameType::Padding as u8
                                        || bt == FrameType::WindowUpdate as u8)
                                {
                                    if bt == FrameType::Ping as u8 && f.payload.len() == 8 {
                                        let nonce = u64::from_be_bytes([
                                            f.payload[0],
                                            f.payload[1],
                                            f.payload[2],
                                            f.payload[3],
                                            f.payload[4],
                                            f.payload[5],
                                            f.payload[6],
                                            f.payload[7],
                                        ]);
                                        w_pong.fail_probe(nonce);
                                    }
                                    continue;
                                }
                                if let Some(lc) = &lifecycle {
                                    let open_st = lc.open_state.load(Ordering::Acquire);
                                    if open_st != OPEN_EMITTED {
                                        if open_st == OPEN_PENDING {
                                            match flush_pending_open(
                                                f.stream_id,
                                                draining,
                                                true,
                                                &mut writer,
                                                &w_streams,
                                                &w_pending_opens,
                                                &w_diag,
                                                &w_last_real_tx,
                                                &mut padding_state,
                                            )
                                            .await
                                            {
                                                OpenFlushResult::Written => {
                                                    w_pending_closes.note_write_progress();
                                                }
                                                OpenFlushResult::Suppressed => continue,
                                                OpenFlushResult::AlreadyHandled => {
                                                    // Only permit frame emission if OPEN was
                                                    // explicitly confirmed emitted; any drained or
                                                    // suppressed pending open is dropped.
                                                    if lc.open_state.load(Ordering::Acquire)
                                                        != OPEN_EMITTED
                                                    {
                                                        continue;
                                                    }
                                                }
                                                OpenFlushResult::WriteError => {
                                                    return draining
                                                        || *writer_owner_dropped.borrow();
                                                }
                                            }
                                        } else {
                                            continue;
                                        }
                                    }
                                    if bt == FrameType::Close as u8 {
                                        if lc.wire_closed.swap(true, Ordering::AcqRel) {
                                            continue;
                                        }
                                    } else if lc.wire_closed.load(Ordering::Acquire) {
                                        continue;
                                    }
                                }
                                if bt == FrameType::Close as u8
                                    && let Some(sink) = w_streams
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&f.stream_id)
                                {
                                    sink.close();
                                    w_diag.note_stream_removed(f.stream_id);
                                }
                                let probe_nonce =
                                    if bt == FrameType::Ping as u8 && f.payload.len() == 8 {
                                        let nonce = u64::from_be_bytes([
                                            f.payload[0],
                                            f.payload[1],
                                            f.payload[2],
                                            f.payload[3],
                                            f.payload[4],
                                            f.payload[5],
                                            f.payload[6],
                                            f.payload[7],
                                        ]);
                                        if !w_pong.begin_probe_ping_write(nonce) {
                                            // Probe expired/cancelled before write started: drop
                                            // without emitting a stale Ping on the wire.
                                            continue;
                                        }
                                        w_rtt.note_ping_sent();
                                        Some(nonce)
                                    } else {
                                        None
                                    };
                                let write_t0 = Instant::now();
                                if writer.write_frame(&f).await.is_err() {
                                    return draining || *writer_owner_dropped.borrow();
                                }
                                if let Some(nonce) = probe_nonce {
                                    w_pong.finish_probe_ping_write(nonce);
                                }
                                // Release any tracked terminal-CLOSE guard immediately once
                                // transport write I/O finishes so end-to-end age and watchdog
                                // deadlines accurately cover enqueue -> write completion.
                                drop(pending_close);
                                w_pending_closes.note_write_progress();
                                let write_us =
                                    write_t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
                                if bt == FrameType::Data as u8 || bt == FrameType::Datagram as u8 {
                                    w_diag.note_data_written(
                                        f.stream_id,
                                        f.payload.len(),
                                        write_us,
                                    );
                                } else if bt == FrameType::Fin as u8 {
                                    w_diag.note_fin_written(f.stream_id);
                                    let mut map =
                                        w_streams.lock().unwrap_or_else(|e| e.into_inner());
                                    if let Some(sink) = map.get(&f.stream_id) {
                                        sink.local_fin_sent.store(true, Ordering::Release);
                                        if sink.remote_fin_received.load(Ordering::Acquire)
                                            && let Some(removed) = map.remove(&f.stream_id)
                                        {
                                            removed.close_clean();
                                            w_diag.note_stream_removed(f.stream_id);
                                        }
                                    }
                                } else if bt == FrameType::Close as u8 {
                                    let bulk_pending = bulk_rx.as_ref().map_or(0, |b| b.len());
                                    w_diag.note_close_written(f.stream_id, bulk_pending);
                                } else if bt == FrameType::WindowUpdate as u8
                                    && f.payload.len() == 4
                                {
                                    let credit = u32::from_be_bytes([
                                        f.payload[0],
                                        f.payload[1],
                                        f.payload[2],
                                        f.payload[3],
                                    ]) as usize;
                                    w_diag.note_window_update_written(f.stream_id, credit);
                                }
                                if bt != FrameType::Ping as u8
                                    && bt != FrameType::Pong as u8
                                    && bt != FrameType::Padding as u8
                                {
                                    w_last_real_tx.store(now_millis(), Ordering::Relaxed);
                                }
                                bt != FrameType::Padding as u8
                            }
                        };

                        if !draining
                            && wrote_real_frame
                            && let Some(ps) = padding_state.as_mut()
                            && let Some(pad_frame) = ps.next_padding_frame()
                        {
                            if writer.write_frame(&pad_frame).await.is_err() {
                                return *writer_owner_dropped.borrow();
                            }
                            w_pending_closes.note_write_progress();
                        }
                    }
                };
                // Session-wide oldest-age + post-pop I/O watchdog for PendingCloses: enforces
                // `pending_close_timeout` even with 1..=256 entries (no subsequent 257th push) and
                // even when the writer stalls inside `write_frame` AFTER popping a pending close.
                let pending_close_watchdog = async {
                    loop {
                        let wd_notified = wd_pending_closes.watchdog_notify.notified();
                        tokio::pin!(wd_notified);
                        wd_notified.as_mut().enable();
                        let Some((_, oldest_enqueued_tokio, _)) =
                            wd_pending_closes.oldest_active_deadline_info()
                        else {
                            if wd_pending_closes.is_closed() {
                                std::future::pending::<()>().await;
                            }
                            wd_notified.await;
                            continue;
                        };
                        let deadline = oldest_enqueued_tokio + pending_close_timeout;
                        tokio::select! {
                            biased;
                            () = tokio::time::sleep_until(deadline) => {
                                if let Some((cur_stream_id, cur_enqueued_tokio, cur_depth)) =
                                    wd_pending_closes.oldest_active_deadline_info()
                                    && cur_enqueued_tokio + pending_close_timeout
                                        <= tokio::time::Instant::now()
                                {
                                    if wd_pending_closes.mark_watchdog_timeout_once() {
                                        wd_diag.note_pending_close_backpressure_timeout(
                                            cur_stream_id,
                                            cur_depth,
                                        );
                                    }
                                    tracing::warn!(
                                        stream_id = cur_stream_id,
                                        pending_close_depth = cur_depth,
                                        timeout_ms = pending_close_timeout.as_millis() as u64,
                                        "pending CLOSE exceeded oldest-age / post-pop I/O watchdog deadline; closing wedged session"
                                    );
                                    return;
                                }
                            }
                            () = wd_notified => {}
                        }
                    }
                };
                let owner_drop_deadline = async {
                    wait_watch_true(&mut deadline_owner_dropped).await;
                    tokio::time::sleep(OWNER_DROP_DRAIN_TIMEOUT).await;
                };
                let owner_dropped_exit = tokio::select! {
                    biased;
                    _ = writer_closed.wait_for(|closed| *closed) => false,
                    draining_exit = write_loop => draining_exit,
                    () = owner_drop_deadline => true,
                    () = pending_close_watchdog => *wd_owner_dropped.borrow(),
                };
                // Queued opens have not entered the registry yet, but already expose a
                // send window to their caller. Close every pending open, probe, and channel receiver.
                w_pong.close_all();
                w_pending_closes.close_and_clear();
                w_pending_opens.close_all();
                if let Some(mut vrx) = vip_rx.take() {
                    vrx.close();
                    while vrx.recv().await.is_some() {}
                    drop(vrx);
                }
                if let Some(mut brx) = bulk_rx.take() {
                    brx.close();
                    while brx.recv().await.is_some() {}
                    drop(brx);
                }
                // Release queue waiters as well as send-credit waiters.
                drop(writer);
                close_all_streams(&w_streams);
                if !owner_dropped_exit {
                    let _ = w_closed.send(true);
                }
            });
        }

        // Wall-clock stamp of the last inbound frame, for `suspend_watchdog`. Seeded at the
        // handshake, which is the last moment we know the link was alive.
        let last_seen = Arc::new(AtomicU64::new(now_millis()));

        // --- reader task: dispatches inbound frames to per-stream senders ---
        {
            let r_streams = streams.clone();
            let r_pending_opens = pending_opens.clone();
            let r_pending_closes = pending_closes.clone();
            let r_rtt = rtt.clone();
            let r_pong = pong_tracker.clone();
            let r_cmd_tx = cmd_tx.clone();
            let r_closed = closed_tx.clone();
            let r_last_seen = last_seen.clone();
            let r_last_real_rx = last_real_rx.clone();
            let r_session_buffered = session_buffered.clone();
            let r_diag = diag.clone();
            let idle_timeout = local_idle_timeout;
            let mut reader_closed = closed_rx.clone();
            let mut reader_owner_dropped = owner_dropped_rx.clone();
            #[cfg(test)]
            let r_task_guard = TaskAliveGuard::spawn_new(&bg_tasks_alive);
            #[cfg(test)]
            let r_post_pending_drain_barrier = reader_post_pending_drain_barrier.clone();
            tokio::spawn(async move {
                #[cfg(test)]
                let _guard = r_task_guard;
                let read_loop = async {
                    loop {
                        // With keepalive negotiated, bound each read by the idle timeout: a
                        // silently blackholed link (no FIN/RST) delivers no frame, so the read
                        // never returns — the timeout fires, we exit, and `closed()` flips so
                        // the supervisor reconnects. Without keepalive, read as before (the peer
                        // won't echo our pings, so an idle timeout would false-positive).
                        let read = reader.read_frame();
                        let f = if keepalive_on {
                            match tokio::time::timeout(idle_timeout, read).await {
                                Ok(Ok(f)) => f,
                                Ok(Err(_)) | Err(_) => break, // I/O error OR idle timeout → dead
                            }
                        } else {
                            match read.await {
                                Ok(f) => f,
                                Err(_) => break,
                            }
                        };
                        // Any frame proves the link was alive just now. Stamped in wall-clock terms
                        // so `suspend_watchdog` can tell real silence from a frozen monotonic timer.
                        let now = now_millis();
                        r_last_seen.store(now, Ordering::Relaxed);
                        let bt = base_type(f.ftype);
                        if bt == FrameType::Padding as u8 || bt == FrameType::MigrateHint as u8 {
                            // Non-critical AEGIS shaping / carrier-rotation hint: safely ignore
                            // without tearing down the session.
                            continue;
                        } else if bt == FrameType::Ping as u8 {
                            // Echo a Pong so the peer can confirm our liveness. Echo bounded
                            // payload (e.g. 8-byte probe nonces) verbatim while keeping empty
                            // keepalive Pings empty on the wire. Best-effort: if the writer is
                            // gone the session is already dying.
                            let pong_payload = if f.payload.len() <= MAX_PING_ECHO_PAYLOAD {
                                f.payload
                            } else {
                                Bytes::new()
                            };
                            let _ = r_cmd_tx
                                .vip
                                .send(Command::write_control(Frame {
                                    stream_id: 0,
                                    ftype: FrameType::Pong as u8,
                                    payload: pong_payload,
                                }))
                                .await;
                            continue;
                        } else if bt == FrameType::Pong as u8 {
                            // Receipt already reset the idle timer above; record the round-trip
                            // and correlate against any active nonced liveness probes.
                            r_rtt.note_pong_recv();
                            r_pong.on_pong(&f.payload);
                            continue;
                        } else if bt == FrameType::Open as u8 {
                            r_last_real_rx.store(now, Ordering::Relaxed);
                            if f.stream_id == 0 {
                                break; // malformed OPEN targeting control stream 0 → abort session
                            }
                            let precheck = {
                                let map = r_streams.lock().unwrap_or_else(|e| e.into_inner());
                                if map.contains_key(&f.stream_id) {
                                    Err(()) // duplicate active stream_id → protocol violation
                                } else {
                                    Ok(map.len() >= max_peer_streams)
                                }
                            };
                            match precheck {
                                Err(()) => break,
                                Ok(true) => {
                                    r_diag.note_open_rejected_capacity(f.stream_id);
                                    if !enqueue_reliable_close_async(
                                        &r_cmd_tx.vip,
                                        &r_pending_closes,
                                        f.stream_id,
                                        None,
                                        &r_diag,
                                        pending_close_timeout,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                Ok(false) => {}
                            }
                            let raw = String::from_utf8_lossy(&f.payload).into_owned();
                            let (kind, target) = parse_open_target(raw);
                            let (stream, sink) = new_stream(
                                f.stream_id,
                                target,
                                kind,
                                r_cmd_tx.clone(),
                                flowcontrol_on,
                                flow_control,
                                half_close_on,
                                r_session_buffered.clone(),
                                Some(r_streams.clone()),
                                None,
                                r_pending_closes.clone(),
                                r_diag.clone(),
                                false,
                            );
                            let insert_outcome = {
                                let mut map = r_streams.lock().unwrap_or_else(|e| e.into_inner());
                                if map.contains_key(&f.stream_id) {
                                    Err(())
                                } else if map.len() >= max_peer_streams {
                                    Ok(false)
                                } else {
                                    map.insert(f.stream_id, sink);
                                    r_diag.note_active_streams(map.len());
                                    Ok(true)
                                }
                            };
                            match insert_outcome {
                                Err(()) => break,
                                Ok(false) => {
                                    drop(stream);
                                    r_diag.note_open_rejected_capacity(f.stream_id);
                                    if !enqueue_reliable_close_async(
                                        &r_cmd_tx.vip,
                                        &r_pending_closes,
                                        f.stream_id,
                                        None,
                                        &r_diag,
                                        pending_close_timeout,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                    continue;
                                }
                                Ok(true) => {}
                            }
                            if inc_tx.send(stream).await.is_err() {
                                break;
                            }
                        } else if bt == FrameType::Data as u8 || bt == FrameType::Datagram as u8 {
                            r_last_real_rx.store(now, Ordering::Relaxed);
                            // DATA (stream) and DATAGRAM (one packet) both route to the per-stream
                            // buffer. Nonblocking enqueue bounds message count, per-stream bytes,
                            // and aggregate session bytes without head-of-line blocking other
                            // streams. Clone the sink out of the map first so we never hold the
                            // Mutex guard across an .await.
                            let sink = r_streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&f.stream_id)
                                .cloned();
                            if let Some(sink) = sink {
                                let n = f.payload.len();
                                if sink.remote_fin_received.load(Ordering::Acquire) {
                                    r_diag.note_late_data_dropped(f.stream_id, n);
                                    continue;
                                }
                                let (accounted, buffered, mut sess_buffered) = AccountedChunk::new(
                                    f.payload,
                                    sink.buffered.clone(),
                                    sink.session_buffered.clone(),
                                );
                                // Fairness under tight session caps (e.g. SmallVps 4 MiB): if this
                                // stream is within its own per-stream cap, prefer evicting a
                                // heavier stalled/slow sibling stream (reclaiming its buffered
                                // bytes immediately) rather than unfairly dropping an innocent
                                // short stream.
                                if buffered <= flow_control.max_buffered
                                    && sess_buffered > flow_control.max_session_buffered
                                {
                                    let mut writer_dead = false;
                                    while sess_buffered > flow_control.max_session_buffered {
                                        let current_buffered =
                                            sink.buffered.load(Ordering::Acquire);
                                        let Some((vid, vbuf, vsink, sess_at_evict)) =
                                            select_session_cap_eviction_victim(
                                                &r_streams,
                                                &sink.session_buffered,
                                                flow_control.max_session_buffered,
                                                f.stream_id,
                                                current_buffered,
                                            )
                                        else {
                                            break;
                                        };
                                        let should_enqueue_close =
                                            vsink.abort_and_claim_terminal_close(true);
                                        r_diag.note_rx_buffer_overflow_reset(
                                            vid,
                                            vbuf,
                                            sess_at_evict,
                                        );
                                        r_diag.note_stream_removed(vid);
                                        if should_enqueue_close
                                            && !enqueue_reliable_close_async(
                                                &r_cmd_tx.vip,
                                                &r_pending_closes,
                                                vid,
                                                Some(vsink.lifecycle.clone()),
                                                &r_diag,
                                                pending_close_timeout,
                                            )
                                            .await
                                        {
                                            writer_dead = true;
                                            break;
                                        }
                                        sess_buffered =
                                            sink.session_buffered.load(Ordering::Acquire);
                                    }
                                    if writer_dead {
                                        drop(accounted);
                                        break;
                                    }
                                    sess_buffered = sink.session_buffered.load(Ordering::Acquire);
                                }
                                let overflow = buffered > flow_control.max_buffered
                                    || sess_buffered > flow_control.max_session_buffered;
                                let push_outcome = if overflow {
                                    drop(accounted);
                                    PushOutcome::Full
                                } else {
                                    sink.rx.push_data(accounted)
                                };
                                if overflow || push_outcome == PushOutcome::Full {
                                    // `accounted` already dropped (auto-decremented both counters).
                                    // Reset just this stream instead of buffering without bound or
                                    // stalling the mux.
                                    if overflow {
                                        r_diag.note_rx_buffer_overflow_reset(
                                            f.stream_id,
                                            n,
                                            buffered.max(sess_buffered),
                                        );
                                    } else {
                                        r_diag.note_rx_try_send_failed(f.stream_id, n, buffered);
                                    }
                                    let evicted = r_streams
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&f.stream_id);
                                    if let Some(evicted) = evicted {
                                        let should_enqueue_close =
                                            evicted.abort_and_claim_terminal_close(false);
                                        r_diag.note_stream_removed(f.stream_id);
                                        if should_enqueue_close
                                            && !enqueue_reliable_close_async(
                                                &r_cmd_tx.vip,
                                                &r_pending_closes,
                                                f.stream_id,
                                                Some(evicted.lifecycle.clone()),
                                                &r_diag,
                                                pending_close_timeout,
                                            )
                                            .await
                                        {
                                            break;
                                        }
                                    }
                                } else if push_outcome == PushOutcome::Closed {
                                    r_diag.note_late_data_dropped(f.stream_id, n);
                                } else {
                                    r_diag.note_data_received(f.stream_id, n, buffered);
                                }
                            } else {
                                r_diag.note_late_data_dropped(f.stream_id, f.payload.len());
                            }
                        } else if bt == FrameType::WindowUpdate as u8 {
                            // The peer drained `credit` bytes we sent: refill our send window for
                            // this stream, enforcing exact 4-byte payload length, the single-frame
                            // limit, and the cumulative ceiling (`available + held + in_flight == W`)
                            // so a buggy/malicious peer cannot inject trailing bytes or inflate send
                            // credit beyond the negotiated window.
                            if f.payload.len() != 4 {
                                r_diag.note_malformed_control_frame_dropped(
                                    f.stream_id,
                                    f.payload.len(),
                                );
                                continue;
                            }
                            r_last_real_rx.store(now, Ordering::Relaxed);
                            let credit = u32::from_be_bytes([
                                f.payload[0],
                                f.payload[1],
                                f.payload[2],
                                f.payload[3],
                            ]) as usize;
                            let sink = r_streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&f.stream_id)
                                .cloned();
                            if let Some(sink) = sink
                                && let Some(sem) = &sink.send_window
                            {
                                let in_flight = sink.send_in_flight.load(Ordering::Acquire);
                                let max_single = credit.min(flow_control.max_window_update);
                                let granted = max_single.min(in_flight);
                                let excess = credit.saturating_sub(granted);
                                if granted > 0 {
                                    sink.send_in_flight.fetch_sub(granted, Ordering::AcqRel);
                                    sem.add_permits(granted);
                                }
                                let avail_after = sem.available_permits();
                                r_diag.note_window_update_received(
                                    f.stream_id,
                                    granted,
                                    avail_after,
                                );
                                if excess > 0 {
                                    r_diag.note_window_update_clamped(
                                        f.stream_id,
                                        excess,
                                        avail_after,
                                    );
                                }
                            }
                        } else if bt == FrameType::Fin as u8 {
                            if !half_close_on {
                                if is_critical(f.ftype) {
                                    break; // unnegotiated critical frame → abort session
                                }
                                // Non-critical FIN when CAP_HALF_CLOSE was not negotiated: ignore.
                                continue;
                            }
                            if !f.payload.is_empty() {
                                r_diag.note_malformed_control_frame_dropped(
                                    f.stream_id,
                                    f.payload.len(),
                                );
                                continue;
                            }
                            r_last_real_rx.store(now, Ordering::Relaxed);
                            r_diag.note_fin_received(f.stream_id);
                            let mut map = r_streams.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(sink) = map.get(&f.stream_id).cloned()
                                && sink.kind == StreamKind::Tcp
                            {
                                sink.remote_fin_received.store(true, Ordering::Release);
                                sink.rx.mark_remote_fin();
                                if sink.local_fin_sent.load(Ordering::Acquire)
                                    && let Some(removed) = map.remove(&f.stream_id)
                                {
                                    removed.close_clean();
                                    r_diag.note_stream_removed(f.stream_id);
                                }
                            }
                        } else if bt == FrameType::Close as u8 {
                            r_last_real_rx.store(now, Ordering::Relaxed);
                            r_diag.note_close_received(f.stream_id);
                            if let Some(sink) = r_streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&f.stream_id)
                            {
                                sink.close_peer_close(half_close_on);
                                r_diag.note_stream_removed(f.stream_id);
                            }
                        } else if is_critical(f.ftype) {
                            break; // unknown critical frame → abort session
                        }
                        // unknown non-critical frame → silently ignore (continue)
                    }
                };
                let owner_dropped_exit = tokio::select! {
                    biased;
                    _ = reader_closed.wait_for(|closed| *closed) => false,
                    () = wait_watch_true(&mut reader_owner_dropped) => true,
                    () = read_loop => false,
                };
                // Drop the transport read half and channel handles immediately. When exiting due
                // to public Mux drop, let the writer finish draining already-queued frames before
                // publishing `closed_tx = true`.
                drop(reader);
                drop(r_cmd_tx);
                drop(inc_tx);
                close_all_streams(&r_streams);
                if !owner_dropped_exit {
                    r_pending_opens.close_all();
                    #[cfg(test)]
                    {
                        let barrier = r_post_pending_drain_barrier
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        if let Some((entered, release)) = barrier {
                            entered.notify_one();
                            release.notified().await;
                        }
                    }
                    let _ = r_closed.send(true);
                }
            });
        }

        // --- keepalive sender task: emit a jittered Ping when the tunnel has been idle so a live
        //     link stays refreshed without presenting a fixed-period metronome, and suppress pings
        //     while real bidirectional traffic is actively flowing. Only runs when the cap is
        //     negotiated. ---
        if keepalive_on {
            let ka_vip_tx = cmd_tx.vip.clone();
            let mut ka_closed = closed_rx.clone();
            let mut ka_owner_dropped = owner_dropped_rx.clone();
            let base_interval = keepalive.interval;
            let jitter_pct = keepalive.jitter_pct;
            let ka_rtt = rtt.clone();
            let ka_pong = pong_tracker.clone();
            let ka_last_tx = last_real_tx.clone();
            let ka_last_rx = last_real_rx.clone();
            #[cfg(test)]
            let ka_task_guard = TaskAliveGuard::spawn_new(&bg_tasks_alive);
            tokio::spawn(async move {
                #[cfg(test)]
                let _guard = ka_task_guard;
                // Wall clock, not `tokio::time::sleep(interval)`: a monotonic sleep is frozen
                // mid-count by suspend, so on waking it still wants a full `interval` of *awake*
                // time before firing. An Android alarm that holds the CPU for a couple of seconds
                // every 9 minutes would take hours to accumulate that, which would make the whole
                // keepalive-through-sleep story (ADR-0031) a no-op. Deciding by wall clock fires
                // on the first poll after any wake — alarm, screen-on, or laptop resume.
                let mut last_ping_millis = 0u64; // 0 ⇒ due immediately, so RTT is known at connect
                let mut next_interval = jittered_interval(base_interval, jitter_pct);
                loop {
                    if *ka_closed.borrow() || *ka_owner_dropped.borrow() {
                        break; // connection already closed or Mux owner dropped
                    }
                    let now = now_millis();
                    let last_bidir_traffic = ka_last_tx
                        .load(Ordering::Relaxed)
                        .min(ka_last_rx.load(Ordering::Relaxed));
                    let recent_traffic = last_bidir_traffic > 0
                        && !wall_clock_stale(last_bidir_traffic, now, next_interval);
                    if last_ping_millis == 0
                        || (wall_clock_stale(last_ping_millis, now, next_interval)
                            && !recent_traffic)
                    {
                        // Stamp the send time; the peer echoes a Pong the reader task times.
                        ka_rtt.note_ping_sent();
                        let ka_ping_guard = ka_pong.begin_keepalive_ping();
                        let send_res = tokio::select! {
                            biased;
                            () = wait_watch_true(&mut ka_owner_dropped) => break,
                            res = ka_vip_tx.send(Command::write_control(Frame {
                                stream_id: 0,
                                ftype: FrameType::Ping as u8,
                                payload: Bytes::new(),
                            })) => res,
                        };
                        if send_res.is_err() {
                            break; // writer gone; guard decrements in-flight keepalive count
                        }
                        ka_ping_guard.commit();
                        last_ping_millis = now_millis();
                        next_interval = jittered_interval(base_interval, jitter_pct);
                    }
                    tokio::select! {
                        biased;
                        () = wait_watch_true(&mut ka_owner_dropped) => break,
                        _ = tokio::time::sleep(WATCHDOG_POLL.min(base_interval)) => {}
                        // The closed flag flipped (or the sender dropped) → re-check at the
                        // top of the loop and exit. `changed()` is Send (unlike `wait_for`).
                        changed = ka_closed.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }

        // --- suspend watchdog: the reader's idle timeout above runs on CLOCK_MONOTONIC, which
        //     stops while the device is suspended, so it cannot notice a link the peer timed out
        //     while we slept. Gated on the same cap as the reader's timeout, for the same reason:
        //     only with keepalive negotiated does a live link guarantee periodic frames. ---
        if keepalive_on {
            let wd_streams = streams.clone();
            let wd_closed = closed_tx.clone();
            let mut wd_owner_dropped = owner_dropped_rx;
            #[cfg(test)]
            let wd_task_guard = TaskAliveGuard::spawn_new(&bg_tasks_alive);
            tokio::spawn(async move {
                #[cfg(test)]
                let _guard = wd_task_guard;
                tokio::select! {
                    biased;
                    () = wait_watch_true(&mut wd_owner_dropped) => {}
                    () = suspend_watchdog(
                        last_seen,
                        wd_streams,
                        wd_closed,
                        // The *peer's* patience, not ours. With CAP_IDLE_TOLERANCE the phone asks for
                        // minutes, so a short sleep no longer trips this at all (ADR-0031).
                        peer_idle_tolerance,
                        WATCHDOG_POLL,
                        now_millis,
                    ) => {}
                }
            });
        }

        let next_id = Some(if role == Role::Client { 1 } else { 2 });
        Ok(Mux {
            cmd_tx,
            incoming,
            next_id,
            negotiated,
            closed_rx,
            flowcontrol: flowcontrol_on,
            flow_control,
            session_buffered,
            half_close: half_close_on,
            rtt: rtt_handle,
            liveness,
            diag,
            streams,
            pending_opens,
            pending_closes,
            _owner_drop: MuxOwnerDrop(owner_dropped_tx),
            #[cfg(test)]
            bg_tasks_alive,
            #[cfg(test)]
            reader_post_pending_drain_barrier,
        })
    }

    #[cfg(test)]
    fn background_tasks_alive(&self) -> Arc<AtomicUsize> {
        self.bg_tasks_alive.clone()
    }

    #[cfg(test)]
    fn install_reader_post_pending_drain_barrier(
        &self,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    ) {
        *self
            .reader_post_pending_drain_barrier
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((entered, release));
    }

    #[cfg(test)]
    fn set_next_id_for_test(&mut self, next_id: Option<u32>) {
        self.next_id = next_id;
    }

    #[cfg(test)]
    fn set_pending_close_urgent_hard_cap_for_test(&self, cap: usize) {
        self.pending_closes.set_urgent_hard_cap_for_test(cap);
    }

    #[cfg(test)]
    fn pending_close_urgent_hard_cap(&self) -> usize {
        self.pending_closes.urgent_hard_cap()
    }

    #[cfg(test)]
    fn active_stream_count(&self) -> usize {
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    fn contains_stream(&self, id: u32) -> bool {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&id)
    }

    #[cfg(test)]
    fn pending_open_len(&self) -> usize {
        self.pending_opens.len()
    }

    #[cfg(test)]
    fn pending_close_len(&self) -> usize {
        self.pending_closes.len()
    }

    #[cfg(test)]
    fn active_direct_close_len(&self) -> usize {
        self.pending_closes.direct_close_len()
    }

    #[cfg(test)]
    fn push_pending_close_for_test(&self, stream_id: u32) -> PushCloseOutcome {
        self.pending_closes.push(stream_id, None)
    }

    /// Age of the oldest `CLOSE` currently queued in [`PendingCloses`], or `None` when empty.
    pub fn oldest_pending_close_age(&self) -> Option<Duration> {
        self.pending_closes.oldest_age()
    }

    /// Effective per-stream flow-control configuration used by this mux.
    pub fn flow_control_config(&self) -> MuxFlowControlConfig {
        self.flow_control
    }

    /// Aggregate inbound bytes currently buffered across all streams of this mux session.
    pub fn session_buffered_bytes(&self) -> usize {
        self.session_buffered.load(Ordering::Relaxed)
    }

    /// Cheap lock-free diagnostic handle for this mux (zero disk I/O).
    pub fn diagnostics(&self) -> Arc<MuxDiagnostics> {
        self.diag.clone()
    }

    /// A lock-free handle to this mux's last keepalive round-trip latency.
    pub fn rtt_handle(&self) -> RttHandle {
        self.rtt.clone()
    }

    /// A lock-free handle for active `Ping` → `Pong` liveness probes on this mux.
    pub fn liveness_handle(&self) -> MuxLivenessHandle {
        self.liveness.clone()
    }

    /// Last keepalive round-trip latency in microseconds, or `None` if not yet measured.
    pub fn rtt_micros(&self) -> Option<u64> {
        self.rtt.micros()
    }

    /// Allocate the next unique local stream ID without ever wrapping `u32`.
    /// Once the `u32` parity space is exhausted, returns `Err(Error::Closed)` so the caller
    /// reconnects on a fresh mux session instead of colliding with existing IDs or stream 0.
    fn alloc_stream_id(next_id: &mut Option<u32>) -> Result<u32> {
        let id = (*next_id).ok_or(Error::Closed)?;
        *next_id = id.checked_add(2);
        Ok(id)
    }

    /// Open a new outgoing stream to `target`.
    /// Clients get odd ids, servers get even ids.
    pub async fn open(&mut self, target: &str) -> Result<Stream> {
        if self.next_id.is_none() {
            return Err(Error::Closed);
        }
        let permit = self.cmd_tx.vip.reserve().await.map_err(|_| Error::Closed)?;
        let id = Self::alloc_stream_id(&mut self.next_id)?;
        let (stream, sink) = new_stream(
            id,
            target.to_string(),
            StreamKind::Tcp,
            self.cmd_tx.clone(),
            self.flowcontrol,
            self.flow_control,
            self.half_close,
            self.session_buffered.clone(),
            Some(self.streams.clone()),
            Some(self.pending_opens.clone()),
            self.pending_closes.clone(),
            self.diag.clone(),
            true,
        );
        if !self.pending_opens.insert(
            id,
            PendingOpen {
                wire_target: target.to_string(),
                sink,
            },
        ) {
            return Err(Error::Closed);
        }
        self.diag.note_open_queued(id);
        permit.send(Command::Open(id));
        Ok(stream)
    }

    /// Open a new outgoing UDP datagram association to `target` ("host:port").
    /// Requires the peer to have advertised `CAP_DATAGRAM` during negotiation.
    /// The OPEN frame carries the target with a `udp:` scheme prefix.
    pub async fn open_datagram(&mut self, target: &str) -> Result<Stream> {
        if self.negotiated.capabilities & crate::version::CAP_DATAGRAM == 0 {
            return Err(Error::Protocol("peer does not support CAP_DATAGRAM".into()));
        }
        if self.next_id.is_none() {
            return Err(Error::Closed);
        }
        let permit = self.cmd_tx.vip.reserve().await.map_err(|_| Error::Closed)?;
        let id = Self::alloc_stream_id(&mut self.next_id)?;
        let (stream, sink) = new_stream(
            id,
            target.to_string(),
            StreamKind::Udp,
            self.cmd_tx.clone(),
            self.flowcontrol,
            self.flow_control,
            self.half_close,
            self.session_buffered.clone(),
            Some(self.streams.clone()),
            Some(self.pending_opens.clone()),
            self.pending_closes.clone(),
            self.diag.clone(),
            true,
        );
        if !self.pending_opens.insert(
            id,
            PendingOpen {
                wire_target: format!("udp:{target}"),
                sink,
            },
        ) {
            return Err(Error::Closed);
        }
        self.diag.note_open_queued(id);
        permit.send(Command::Open(id));
        Ok(stream)
    }

    /// Open a new outgoing ICMP **echo** association to `target` — a bare IP, no port (ADR-0030).
    /// Requires the peer to have advertised `CAP_ICMP`. The OPEN frame carries the target with an
    /// `icmp:` scheme prefix; each subsequent datagram is one ICMP message with no IP header.
    pub async fn open_icmp(&mut self, target: &str) -> Result<Stream> {
        if self.negotiated.capabilities & crate::version::CAP_ICMP == 0 {
            return Err(Error::Protocol("peer does not support CAP_ICMP".into()));
        }
        if self.next_id.is_none() {
            return Err(Error::Closed);
        }
        let permit = self.cmd_tx.vip.reserve().await.map_err(|_| Error::Closed)?;
        let id = Self::alloc_stream_id(&mut self.next_id)?;
        let (stream, sink) = new_stream(
            id,
            target.to_string(),
            StreamKind::Icmp,
            self.cmd_tx.clone(),
            self.flowcontrol,
            self.flow_control,
            self.half_close,
            self.session_buffered.clone(),
            Some(self.streams.clone()),
            Some(self.pending_opens.clone()),
            self.pending_closes.clone(),
            self.diag.clone(),
            true,
        );
        if !self.pending_opens.insert(
            id,
            PendingOpen {
                wire_target: format!("icmp:{target}"),
                sink,
            },
        ) {
            return Err(Error::Closed);
        }
        self.diag.note_open_queued(id);
        permit.send(Command::Open(id));
        Ok(stream)
    }

    /// Wait for the next inbound stream opened by the peer.
    pub async fn accept(&mut self) -> Result<Stream> {
        self.incoming.recv().await.ok_or(Error::Closed)
    }

    /// A receiver that flips to `true` once this mux's reader or writer task exits
    /// (the underlying connection dropped). Clients `select!`/`wait_for` on this to
    /// detect tunnel loss. The state latches, so a receiver cloned after closure still
    /// observes `true`.
    pub fn closed_receiver(&self) -> watch::Receiver<bool> {
        self.closed_rx.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{PROTOCOL_MAJOR, generate_keypair};
    use crate::session::Session;
    use crate::version::Hello;

    #[test]
    fn rtt_unknown_until_a_ping_round_trips() {
        let s = RttState::default();
        assert!(s.handle().micros().is_none());
        // A stray Pong with no outstanding Ping records nothing.
        s.note_pong_recv();
        assert!(s.handle().micros().is_none());
    }

    #[test]
    fn rtt_recorded_after_ping_then_pong() {
        let s = RttState::default();
        s.note_ping_sent();
        std::thread::sleep(Duration::from_millis(2)); // guarantee a non-zero elapsed
        s.note_pong_recv();
        let us = s.handle().micros().expect("rtt should be known");
        assert!(us >= 1000, "expected >=1ms, got {us}µs");
    }

    fn hello() -> Hello {
        Hello::new(1, 1, 0)
    }

    fn hello_dg() -> Hello {
        Hello::new(1, 1, crate::version::CAP_DATAGRAM)
    }

    #[tokio::test]
    async fn datagram_open_send_recv_one_assoc() {
        let server = generate_keypair().unwrap();
        let server_pub = server.public.clone();
        let server_priv = server.private.clone();
        let (c_io, s_io) = tokio::io::duplex(16384);

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start(r, w, hello_dg(), Role::Server).await.unwrap();
            let stream = mux.accept().await.unwrap();
            assert_eq!(stream.kind, StreamKind::Udp);
            assert_eq!(stream.target, "1.2.3.4:53"); // scheme stripped
            let dgram = stream.recv().await.unwrap();
            stream.send(dgram).await.unwrap(); // echo one datagram back
        });

        let client = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, hello_dg(), Role::Client).await.unwrap();
        let s = mux.open_datagram("1.2.3.4:53").await.unwrap();
        assert_eq!(s.kind, StreamKind::Udp);
        s.send(Bytes::from_static(b"\x00\x01\x02")).await.unwrap();
        let echoed = s.recv().await.unwrap();
        assert_eq!(echoed.as_ref(), b"\x00\x01\x02");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn open_datagram_fails_without_cap() {
        let server = generate_keypair().unwrap();
        let server_pub = server.public.clone();
        let server_priv = server.private.clone();
        let (c_io, s_io) = tokio::io::duplex(16384);
        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            // server advertises NO capability
            let _mux = Mux::start(r, w, hello(), Role::Server).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let client = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, hello_dg(), Role::Client).await.unwrap();
        // negotiated cap = client(CAP) & server(0) = 0 → open_datagram refused
        assert!(mux.open_datagram("1.2.3.4:53").await.is_err());
        srv.abort();
    }

    #[tokio::test]
    async fn closed_fires_when_reader_errors() {
        use crate::error::Error;
        use crate::frame::{Frame, FrameType};
        use crate::transport::{FrameRead, FrameWrite};
        use core::future::Future;

        // Reader: first call returns a valid HELLO (consumed by `start`); the second
        // call (the reader task's first read) errors, simulating a dropped transport.
        struct MockReader {
            sent_hello: bool,
        }
        impl FrameRead for MockReader {
            fn read_frame(&mut self) -> impl Future<Output = crate::Result<Frame>> + Send {
                let first = !self.sent_hello;
                self.sent_hello = true;
                async move {
                    if first {
                        Ok(Frame {
                            stream_id: 0,
                            ftype: FrameType::Hello as u8,
                            payload: Bytes::from(hello().encode()),
                        })
                    } else {
                        Err(Error::Closed)
                    }
                }
            }
        }

        struct MockWriter;
        impl FrameWrite for MockWriter {
            async fn write_frame(&mut self, _frame: &Frame) -> crate::Result<()> {
                Ok(())
            }
        }

        let mux = Mux::start(
            MockReader { sent_hello: false },
            MockWriter,
            hello(),
            Role::Client,
        )
        .await
        .unwrap();

        let mut closed = mux.closed_receiver();
        tokio::time::timeout(std::time::Duration::from_secs(2), closed.wait_for(|v| *v))
            .await
            .expect("closed signal should fire when the reader task errors")
            .unwrap();

        // The state is latched: a freshly-cloned receiver also observes `true`.
        assert!(*mux.closed_receiver().borrow());
    }

    fn hello_ka() -> Hello {
        Hello::new(1, 1, crate::version::CAP_KEEPALIVE)
    }

    fn hello_fc() -> Hello {
        Hello::new(1, 1, crate::version::CAP_FLOWCONTROL)
    }

    /// A reader that yields a fixed script of frames, then blocks forever (never EOF,
    /// never errors) — models a silently blackholed link (no FIN/RST).
    struct ScriptedThenSilent {
        frames: std::collections::VecDeque<Frame>,
    }
    impl crate::transport::FrameRead for ScriptedThenSilent {
        fn read_frame(
            &mut self,
        ) -> impl core::future::Future<Output = crate::Result<Frame>> + Send {
            let next = self.frames.pop_front();
            async move {
                match next {
                    Some(f) => Ok(f),
                    None => std::future::pending().await,
                }
            }
        }
    }

    /// A writer that records every frame it's asked to send.
    #[derive(Clone)]
    struct RecordingWriter {
        sent: Arc<Mutex<Vec<Frame>>>,
    }
    impl crate::transport::FrameWrite for RecordingWriter {
        async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(frame.clone());
            Ok(())
        }
    }

    fn hello_frame(h: Hello) -> Frame {
        Frame {
            stream_id: 0,
            ftype: FrameType::Hello as u8,
            payload: Bytes::from(h.encode()),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_hello_write_is_bounded() {
        struct BlockedWriter;
        impl FrameWrite for BlockedWriter {
            async fn write_frame(&mut self, _: &Frame) -> crate::Result<()> {
                std::future::pending().await
            }
        }
        let result = tokio::time::timeout(
            Duration::from_secs(11),
            Mux::start(
                ScriptedThenSilent {
                    frames: Default::default(),
                },
                BlockedWriter,
                hello(),
                Role::Server,
            ),
        )
        .await;
        assert!(matches!(result, Ok(Err(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_hello_is_bounded() {
        let result = tokio::time::timeout(
            Duration::from_secs(11),
            Mux::start(
                ScriptedThenSilent {
                    frames: Default::default(),
                },
                RecordingWriter {
                    sent: Default::default(),
                },
                hello(),
                Role::Server,
            ),
        )
        .await;
        assert!(
            matches!(result, Ok(Err(_))),
            "mux must enforce its own negotiation deadline"
        );
    }

    #[tokio::test]
    async fn empty_frame_flood_resets_only_stalled_stream() {
        let mut frames = std::collections::VecDeque::from([hello_frame(hello_dg())]);
        for id in [1, 3] {
            frames.push_back(Frame {
                stream_id: id,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"udp:echo:0"),
            });
        }
        for _ in 0..1025 {
            frames.push_back(Frame {
                stream_id: 1,
                ftype: FrameType::Datagram as u8,
                payload: Bytes::new(),
            });
        }
        frames.push_back(Frame {
            stream_id: 3,
            ftype: FrameType::Datagram as u8,
            payload: Bytes::from_static(b"alive"),
        });
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut mux = Mux::start(
            ScriptedThenSilent { frames },
            RecordingWriter { sent: sent.clone() },
            hello_dg(),
            Role::Server,
        )
        .await
        .unwrap();
        let stalled = mux.accept().await.unwrap();
        let other = mux.accept().await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), other.recv())
                .await
                .unwrap()
                .unwrap(),
            b"alive"[..]
        );
        tokio::task::yield_now().await;
        assert!(
            sent.lock()
                .unwrap()
                .iter()
                .any(|f| f.stream_id == 1 && f.ftype == FrameType::Close as u8),
            "empty frames must hit a message-count bound"
        );
        assert!(
            stalled.recv().await.unwrap().is_empty(),
            "valid empty UDP remains deliverable"
        );
    }

    #[tokio::test]
    async fn cancelled_credit_update_preserves_received_payload() {
        let (tx, mut commands) = mpsc::channel(1);
        let cmd_tx = CommandTx {
            vip: tx.clone(),
            bulk: tx.clone(),
        };
        let session_buf = Arc::new(AtomicUsize::new(0));
        let (stream, sink) = new_stream(
            1,
            "target:443".into(),
            StreamKind::Tcp,
            cmd_tx,
            true,
            MuxFlowControlConfig::default(),
            true,
            session_buf.clone(),
            None,
            None,
            PendingCloses::new(),
            Arc::new(MuxDiagnostics::new(false)),
            false,
        );
        tx.send(Command::write_control(window_update_frame(99, 1)))
            .await
            .unwrap();
        let payload = Bytes::from(vec![42; WINDOW_THRESHOLD]);
        let (accounted, _, _) =
            AccountedChunk::new(payload.clone(), sink.buffered.clone(), session_buf);
        assert_eq!(sink.rx.push_data(accounted), PushOutcome::Pushed);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), stream.recv())
                .await
                .is_err()
        );
        commands.recv().await.unwrap();
        assert_eq!(stream.recv().await.unwrap(), payload);
        match commands.recv().await.unwrap() {
            Command::Write { frame, .. } => assert_eq!(
                frame.payload,
                window_update_frame(1, WINDOW_THRESHOLD as u32).payload
            ),
            _ => panic!("expected credit update"),
        }
        assert_eq!(sink.buffered.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reader_close_releases_a_full_queue_and_blocked_writer() {
        struct Reader {
            hello: bool,
            fail: Arc<tokio::sync::Notify>,
        }
        impl FrameRead for Reader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                if !self.hello {
                    self.hello = true;
                    return Ok(hello_frame(Hello::new(1, 1, CAP_FLOWCONTROL)));
                }
                self.fail.notified().await;
                Err(Error::Closed)
            }
        }
        struct Writer {
            blocked: Arc<tokio::sync::Notify>,
            dropped: Arc<tokio::sync::Notify>,
        }
        impl Drop for Writer {
            fn drop(&mut self) {
                self.dropped.notify_one();
            }
        }
        impl FrameWrite for Writer {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if frame.ftype == FrameType::Hello as u8 {
                    return Ok(());
                }
                self.blocked.notify_one();
                std::future::pending().await
            }
        }
        let fail = Arc::new(tokio::sync::Notify::new());
        let blocked = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(tokio::sync::Notify::new());
        let mut mux = Mux::start(
            Reader {
                hello: false,
                fail: fail.clone(),
            },
            Writer {
                blocked: blocked.clone(),
                dropped: dropped.clone(),
            },
            Hello::new(1, 1, CAP_FLOWCONTROL),
            Role::Client,
        )
        .await
        .unwrap();
        let stream = mux.open("target:443").await.unwrap();
        blocked.notified().await;
        // This stream's Open is queued, not registered by the blocked writer.
        let queued = mux.open("queued:443").await.unwrap();
        let window = queued.send_window.as_ref().unwrap();
        window
            .acquire_many(INIT_WINDOW as u32)
            .await
            .unwrap()
            .forget();
        let mut queued_send = Box::pin(queued.send(Bytes::from_static(b"blocked credit")));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut queued_send)
                .await
                .is_err()
        );
        for _ in 0..255 {
            stream.send(Bytes::from_static(b"x")).await.unwrap();
        }
        let mut open = Box::pin(mux.open("next:443"));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut open)
                .await
                .is_err()
        );
        fail.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut open)
                .await
                .expect("reader closure must release queued opens")
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("closure must drop the blocked transport writer");
        assert!(
            tokio::time::timeout(Duration::from_secs(1), queued_send)
                .await
                .expect("queued opens must release send-credit waiters")
                .is_err()
        );
        assert!(
            stream
                .send(Bytes::from_static(b"after close"))
                .await
                .is_err()
        );
    }

    // --- `Open` scheme prefixes (ADR-0030) --------------------------------------------

    #[test]
    fn open_target_scheme_selects_the_association_kind() {
        assert_eq!(
            parse_open_target("udp:1.1.1.1:53".into()),
            (StreamKind::Udp, "1.1.1.1:53".to_string())
        );
        assert_eq!(
            parse_open_target("icmp:1.1.1.1".into()),
            (StreamKind::Icmp, "1.1.1.1".to_string())
        );
        assert_eq!(
            parse_open_target("tcp:example.com:443".into()),
            (StreamKind::Tcp, "example.com:443".to_string())
        );
    }

    /// A bare target is TCP — what a peer predating the scheme prefixes emits.
    #[test]
    fn bare_open_target_is_tcp() {
        assert_eq!(
            parse_open_target("example.com:443".into()),
            (StreamKind::Tcp, "example.com:443".to_string())
        );
    }

    /// A v6 literal is full of colons and an `icmp:` target has no port, so neither may be
    /// mistaken for a scheme. Only a leading, exactly-matching prefix counts.
    #[test]
    fn open_target_only_strips_a_leading_scheme() {
        assert_eq!(
            parse_open_target("icmp:2001:db8::1".into()),
            (StreamKind::Icmp, "2001:db8::1".to_string())
        );
        assert_eq!(
            parse_open_target("[2001:db8::1]:443".into()),
            (StreamKind::Tcp, "[2001:db8::1]:443".to_string())
        );
        // A host that merely *contains* a scheme name is not that scheme.
        assert_eq!(
            parse_open_target("not-udp:80".into()),
            (StreamKind::Tcp, "not-udp:80".to_string())
        );
    }

    /// An un-upgraded server leaves CAP_ICMP clear, and the client must refuse to emit an `icmp:`
    /// open rather than send a scheme the peer would parse as a bare TCP hostname.
    #[tokio::test]
    async fn open_icmp_fails_without_cap() {
        let server = generate_keypair().unwrap();
        let server_pub = server.public.clone();
        let server_priv = server.private.clone();
        let (c_io, s_io) = tokio::io::duplex(16384);
        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            // server advertises NO capability
            let _mux = Mux::start(r, w, hello(), Role::Server).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let client = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, hello_icmp(), Role::Client).await.unwrap();
        // negotiated cap = client(CAP_ICMP) & server(0) = 0 → open_icmp refused
        assert!(matches!(
            mux.open_icmp("1.1.1.1").await,
            Err(Error::Protocol(_))
        ));
        srv.abort();
    }

    fn hello_icmp() -> Hello {
        Hello::new(1, 1, crate::version::CAP_ICMP)
    }

    // --- suspend watchdog -------------------------------------------------------------
    // `tokio::time::pause()` controls the *monotonic* clock only, so a suspend is modelled the
    // one way it actually presents: wall clock leaps forward while `last_seen` — which only a
    // real inbound frame advances — stays put. Hence the injected `now`.

    const IDLE: Duration = Duration::from_secs(45);
    const POLL: Duration = Duration::from_millis(10);

    /// Spawn a watchdog over a fake wall clock. Returns the knobs plus a receiver to observe
    /// `closed`, and the handle so the test can abort the task.
    fn spawn_watchdog(
        last_seen_millis: u64,
        now_millis: u64,
    ) -> (
        Arc<AtomicU64>,
        Arc<AtomicU64>,
        watch::Receiver<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let last_seen = Arc::new(AtomicU64::new(last_seen_millis));
        let now = Arc::new(AtomicU64::new(now_millis));
        let (closed_tx, closed_rx) = watch::channel(false);
        let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
        let n = now.clone();
        let handle = tokio::spawn(suspend_watchdog(
            last_seen.clone(),
            streams,
            closed_tx,
            IDLE,
            POLL,
            move || n.load(Ordering::Relaxed),
        ));
        (last_seen, now, closed_rx, handle)
    }

    #[test]
    fn wall_clock_stale_needs_more_than_the_timeout() {
        // Exactly at the boundary is not yet stale (`>`), one milli past it is.
        assert!(!wall_clock_stale(1_000, 1_000 + 45_000, IDLE));
        assert!(wall_clock_stale(1_000, 1_000 + 45_001, IDLE));
        assert!(!wall_clock_stale(1_000, 1_000, IDLE));
    }

    /// An NTP correction stepping the clock backwards must not be read as a dead link.
    #[test]
    fn wall_clock_stale_ignores_a_backwards_clock_step() {
        assert!(!wall_clock_stale(5_000_000, 1_000, IDLE));
        assert!(!wall_clock_stale(u64::MAX, 0, IDLE));
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_leaves_a_link_that_keeps_receiving_frames_alone() {
        let (last_seen, now, closed_rx, handle) = spawn_watchdog(1_000, 1_000);
        // Hours of wall clock pass, but frames keep arriving, so `last_seen` tracks it.
        for _ in 0..10 {
            tokio::time::sleep(POLL * 3).await;
            let t = now.fetch_add(600_000, Ordering::Relaxed) + 600_000;
            last_seen.store(t, Ordering::Relaxed);
        }
        assert!(
            !*closed_rx.borrow(),
            "a link still receiving frames must never be declared dead"
        );
        // Without this the test would also pass against a watchdog that panicked or returned on
        // its first tick — "never closed" is only meaningful while it is still watching.
        assert!(
            !handle.is_finished(),
            "watchdog must still be running, not dead"
        );
        handle.abort();
    }

    /// The bug this exists for: the phone slept past the peer's idle timeout, so the peer tore
    /// the session down. Monotonic timers learned nothing (they were frozen too) — only the wall
    /// clock shows the gap.
    #[tokio::test(start_paused = true)]
    async fn watchdog_closes_a_link_that_died_while_suspended() {
        let (_last_seen, now, mut closed_rx, _handle) = spawn_watchdog(1_000, 1_000);
        // One hour of suspend: wall clock leaps, `last_seen` cannot move — no frame arrived.
        now.store(1_000 + 3_600_000, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(5), closed_rx.wait_for(|v| *v))
            .await
            .expect("watchdog must declare the link dead on the first tick after wake")
            .unwrap();
    }

    /// Whoever notices the death first wins; the watchdog must not outlive a session the reader
    /// already tore down. Covers both orderings, including a close that lands before the
    /// watchdog is ever polled — where there is no `changed()` edge left to observe.
    #[tokio::test(start_paused = true)]
    async fn watchdog_exits_when_another_task_closes_the_session() {
        for close_before_first_poll in [false, true] {
            let last_seen = Arc::new(AtomicU64::new(1_000));
            let (closed_tx, _closed_rx) = watch::channel(false);
            let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
            let observer = closed_tx.clone();
            if close_before_first_poll {
                observer.send(true).unwrap();
            }
            let handle = tokio::spawn(suspend_watchdog(
                last_seen,
                streams,
                closed_tx,
                IDLE,
                POLL,
                || 1_000, // clock frozen: only the close can end this task
            ));
            if !close_before_first_poll {
                tokio::task::yield_now().await;
                observer.send(true).unwrap(); // the reader hit an I/O error
            }
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .unwrap_or_else(|_| {
                    panic!("watchdog must exit once the session is closed (close_before_first_poll={close_before_first_poll})")
                })
                .unwrap();
        }
    }

    #[tokio::test]
    async fn keepalive_trips_closed_on_silent_peer() {
        // Peer advertises CAP_KEEPALIVE in its HELLO, then goes silent forever. The
        // idle-read timeout must fire `closed()` so the supervisor can reconnect —
        // without keepalive the reader would block on read_frame() indefinitely.
        let reader = ScriptedThenSilent {
            frames: vec![hello_frame(hello_ka())].into(),
        };
        let cfg = KeepaliveConfig {
            interval: std::time::Duration::from_millis(20),
            idle_timeout: std::time::Duration::from_millis(80),
            jitter_pct: 0,
        };
        let mux = Mux::start_with_keepalive(
            reader,
            RecordingWriter {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            hello_ka(),
            Role::Client,
            cfg,
        )
        .await
        .unwrap();

        let mut closed = mux.closed_receiver();
        tokio::time::timeout(std::time::Duration::from_secs(1), closed.wait_for(|v| *v))
            .await
            .expect("idle keepalive timeout must fire closed() on a silent peer")
            .unwrap();
    }

    /// With CAP_IDLE_TOLERANCE negotiated, the *peer's* request governs how long we tolerate its
    /// silence — not our local fallback. Same silent peer and same 80ms local config as the test
    /// above, but now it has asked us for the (clamped) minimum of 15s, so timing it out at 80ms
    /// would mean the negotiation never reached the reader and the whole wire change is inert.
    #[tokio::test]
    async fn a_negotiated_tolerance_overrides_the_local_fallback() {
        let peer = Hello {
            version: 1,
            min_supported: 1,
            capabilities: crate::version::CAP_KEEPALIVE | crate::version::CAP_IDLE_TOLERANCE,
            idle_tolerance: 0, // floors to MIN_IDLE_TOLERANCE (15s) — far past the 80ms fallback
        };
        let reader = ScriptedThenSilent {
            frames: vec![hello_frame(peer)].into(),
        };
        let cfg = KeepaliveConfig {
            interval: std::time::Duration::from_millis(20),
            idle_timeout: std::time::Duration::from_millis(80),
            jitter_pct: 0,
        };
        let mux = Mux::start_with_keepalive(
            reader,
            RecordingWriter {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            peer,
            Role::Client,
            cfg,
        )
        .await
        .unwrap();

        let mut closed = mux.closed_receiver();
        // The 80ms fallback must NOT fire: the peer asked for 15s and we granted it.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(400),
                closed.wait_for(|v| *v)
            )
            .await
            .is_err(),
            "the negotiated tolerance must govern, not the local fallback"
        );
    }

    #[tokio::test]
    async fn no_keepalive_cap_keeps_silent_peer_open() {
        // Backward compatibility: if the cap is NOT negotiated (peer HELLO without it),
        // a silent-but-idle tunnel must NOT trip closed() — no spurious idle timeout.
        let reader = ScriptedThenSilent {
            frames: vec![hello_frame(hello())].into(),
        };
        let cfg = KeepaliveConfig {
            interval: std::time::Duration::from_millis(20),
            idle_timeout: std::time::Duration::from_millis(50),
            jitter_pct: 0,
        };
        let mux = Mux::start_with_keepalive(
            reader,
            RecordingWriter {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            hello_ka(), // we advertise it, peer does not → not negotiated
            Role::Client,
            cfg,
        )
        .await
        .unwrap();

        let mut closed = mux.closed_receiver();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(300),
                closed.wait_for(|v| *v)
            )
            .await
            .is_err(),
            "without the keepalive cap, an idle tunnel must stay open"
        );
    }

    #[tokio::test]
    async fn ping_is_answered_with_pong() {
        // A received Ping must be echoed as a Pong so the peer can confirm our liveness.
        let reader = ScriptedThenSilent {
            frames: vec![
                hello_frame(hello_ka()),
                Frame {
                    stream_id: 0,
                    ftype: FrameType::Ping as u8,
                    payload: Bytes::new(),
                },
            ]
            .into(),
        };
        let sent = Arc::new(Mutex::new(Vec::new()));
        let cfg = KeepaliveConfig {
            // Long timers so neither our own ping nor the idle timeout interfere.
            interval: std::time::Duration::from_secs(30),
            idle_timeout: std::time::Duration::from_secs(30),
            jitter_pct: 0,
        };
        let _mux = Mux::start_with_keepalive(
            reader,
            RecordingWriter { sent: sent.clone() },
            hello_ka(),
            Role::Client,
            cfg,
        )
        .await
        .unwrap();

        // Poll until a Pong shows up in the recorded writes.
        let saw_pong = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| base_type(f.ftype) == FrameType::Pong as u8)
                {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(saw_pong, "a received Ping must be answered with a Pong");
    }

    #[tokio::test]
    async fn keepalive_emits_periodic_pings() {
        // With the cap negotiated, the mux must proactively send Ping frames so the
        // peer keeps seeing traffic on an otherwise idle tunnel.
        let reader = ScriptedThenSilent {
            frames: vec![hello_frame(hello_ka())].into(),
        };
        let sent = Arc::new(Mutex::new(Vec::new()));
        let cfg = KeepaliveConfig {
            interval: std::time::Duration::from_millis(20),
            idle_timeout: std::time::Duration::from_secs(30), // don't let idle kill it first
            jitter_pct: 0,
        };
        let _mux = Mux::start_with_keepalive(
            reader,
            RecordingWriter { sent: sent.clone() },
            hello_ka(),
            Role::Client,
            cfg,
        )
        .await
        .unwrap();

        let saw_ping = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| base_type(f.ftype) == FrameType::Ping as u8)
                {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(saw_ping, "keepalive must emit periodic Ping frames");
    }

    #[tokio::test]
    async fn rejects_excess_opens_without_aborting_session() {
        use crate::frame::{Frame, FrameType};
        use crate::transport::FrameRead;
        use core::future::Future;

        // Reader: HELLO, then MAX_CONCURRENT_PEER_STREAMS + 3 OPEN frames with fresh ids,
        // then pends forever. Excess OPENs must be rejected individually with CLOSE while
        // keeping the stream map bounded at MAX_CONCURRENT_PEER_STREAMS and keeping the
        // session alive.
        struct FloodReader {
            next: u32,
        }
        impl FrameRead for FloodReader {
            fn read_frame(&mut self) -> impl Future<Output = crate::Result<Frame>> + Send {
                let id = self.next;
                self.next += 1;
                async move {
                    if id == 0 {
                        Ok(Frame {
                            stream_id: 0,
                            ftype: FrameType::Hello as u8,
                            payload: Bytes::from(hello().encode()),
                        })
                    } else if id <= (MAX_CONCURRENT_PEER_STREAMS as u32 + 3) {
                        Ok(Frame {
                            stream_id: id,
                            ftype: FrameType::Open as u8,
                            payload: Bytes::from_static(b"echo:0"),
                        })
                    } else {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                }
            }
        }

        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut mux = Mux::start(
            FloodReader { next: 0 },
            RecordingWriter { sent: sent.clone() },
            hello(),
            Role::Server,
        )
        .await
        .unwrap();

        let closed = mux.closed_receiver();
        let mut accepted = Vec::with_capacity(MAX_CONCURRENT_PEER_STREAMS);
        for _ in 0..MAX_CONCURRENT_PEER_STREAMS {
            accepted.push(
                tokio::time::timeout(Duration::from_secs(5), mux.accept())
                    .await
                    .expect("must accept streams up to MAX_CONCURRENT_PEER_STREAMS")
                    .expect("session must stay alive up to cap"),
            );
        }

        // Wait until all 3 excess OPENs have been rejected with CLOSE frames.
        let excess_ids = [
            MAX_CONCURRENT_PEER_STREAMS as u32 + 1,
            MAX_CONCURRENT_PEER_STREAMS as u32 + 2,
            MAX_CONCURRENT_PEER_STREAMS as u32 + 3,
        ];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let closes: Vec<u32> = sent
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|f| base_type(f.ftype) == FrameType::Close as u8)
                    .map(|f| f.stream_id)
                    .collect();
                if excess_ids.iter().all(|id| closes.contains(id)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("excess OPENs must receive CLOSE rejection frames");

        assert!(
            !*closed.borrow(),
            "normal capacity exhaustion must not tear down the mux session"
        );
        assert_eq!(mux.active_stream_count(), MAX_CONCURRENT_PEER_STREAMS);
        assert_eq!(mux.diagnostics().snapshot().open_rejected_capacity, 3);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), mux.accept())
                .await
                .is_err(),
            "rejected OPENs must never be delivered to accept()"
        );
        drop(accepted);
    }

    #[tokio::test]
    async fn malformed_open_still_aborts_session() {
        // Case 1: OPEN with stream_id == 0 (reserved for control) must tear down session.
        {
            let frames = VecDeque::from([
                hello_frame(hello()),
                Frame {
                    stream_id: 0,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"bad:0"),
                },
            ]);
            let mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                hello(),
                Role::Server,
            )
            .await
            .unwrap();
            let mut closed = mux.closed_receiver();
            tokio::time::timeout(Duration::from_secs(2), closed.wait_for(|v| *v))
                .await
                .expect("OPEN with stream_id 0 must abort session")
                .unwrap();
        }

        // Case 2: Duplicate OPEN for an already-active stream_id must tear down session.
        {
            let frames = VecDeque::from([
                hello_frame(hello()),
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"ok:443"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"dup:443"),
                },
            ]);
            let mut mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                hello(),
                Role::Server,
            )
            .await
            .unwrap();
            let _first = mux.accept().await.unwrap();
            let mut closed = mux.closed_receiver();
            tokio::time::timeout(Duration::from_secs(2), closed.wait_for(|v| *v))
                .await
                .expect("duplicate active OPEN must abort session")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn slow_stream_does_not_block_another_with_flow_control() {
        // A stalled stream (its consumer never reads) must NOT head-of-line-block another stream.
        // The peer pushes 200 frames on stream A — far past the old 64-deep per-stream channel —
        // then one frame on stream B. With the shared reader no longer blocking on a slow stream,
        // B's frame is delivered even though A is never drained. (Pre-fix, the reader would block
        // on A's full channel and B.recv() would hang.)
        let mut frames: std::collections::VecDeque<Frame> = std::collections::VecDeque::new();
        frames.push_back(hello_frame(hello_fc()));
        frames.push_back(Frame {
            stream_id: 1,
            ftype: FrameType::Open as u8,
            payload: Bytes::from_static(b"echo:a"),
        });
        frames.push_back(Frame {
            stream_id: 3,
            ftype: FrameType::Open as u8,
            payload: Bytes::from_static(b"echo:b"),
        });
        for _ in 0..200 {
            frames.push_back(Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: Bytes::from(vec![0u8; 100]),
            });
        }
        frames.push_back(Frame {
            stream_id: 3,
            ftype: FrameType::Data as u8,
            payload: Bytes::from_static(b"hello-b"),
        });

        let reader = ScriptedThenSilent { frames };
        let mut mux = Mux::start(
            reader,
            RecordingWriter {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            hello_fc(),
            Role::Server,
        )
        .await
        .unwrap();

        let a = mux.accept().await.unwrap(); // stream A: id 1, intentionally never drained
        let b = mux.accept().await.unwrap(); // stream B: id 3
        assert_eq!(a.target, "echo:a");
        assert_eq!(b.target, "echo:b");

        let got = tokio::time::timeout(Duration::from_secs(1), b.recv())
            .await
            .expect("stream B must not be head-of-line-blocked by the stalled stream A")
            .unwrap();
        assert_eq!(got.as_ref(), b"hello-b");
    }

    #[tokio::test]
    async fn flow_control_allows_transfer_larger_than_window() {
        // Send `8 * negotiated_window + 37` bytes through a real session for both legacy 256 KiB
        // and CAP_EXTENDED_WINDOW 1 MiB windows so WindowUpdate refilling is always exercised.
        let mut ext_hello = hello_fc();
        ext_hello.capabilities |= CAP_EXTENDED_WINDOW;

        for (hello, expected_win) in [
            (hello_fc(), LEGACY_INIT_WINDOW),
            (ext_hello, EXTENDED_INIT_WINDOW),
        ] {
            let total = 8 * expected_win + 37;
            let server = generate_keypair().unwrap();
            let server_pub = server.public.clone();
            let server_priv = server.private.clone();
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);

            let srv = tokio::spawn(async move {
                let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                    .await
                    .unwrap();
                let (r, w) = sess.into_halves();
                let mut mux = Mux::start(r, w, hello, Role::Server).await.unwrap();
                assert_eq!(mux.flow_control_config().init_window, expected_win);
                let stream = mux.accept().await.unwrap();
                let mut got = 0usize;
                while got < total {
                    match stream.recv().await {
                        Ok(b) if !b.is_empty() => got += b.len(),
                        _ => break,
                    }
                }
                got
            });

            let client = generate_keypair().unwrap();
            let sess = Session::connect(c_io, &server_pub, &client.private, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start(r, w, hello, Role::Client).await.unwrap();
            assert_eq!(mux.flow_control_config().init_window, expected_win);
            let s = mux.open("sink:0").await.unwrap();
            let full_chunk = Bytes::from(vec![7u8; 32 * 1024]);
            let mut sent = 0usize;
            while sent < total {
                let n = full_chunk.len().min(total - sent);
                s.send(full_chunk.slice(..n)).await.unwrap();
                sent += n;
            }

            let got = tokio::time::timeout(Duration::from_secs(15), srv)
                .await
                .expect("transfer larger than the window must not deadlock")
                .unwrap();
            assert_eq!(got, total);
        }
    }

    #[tokio::test]
    async fn open_data_close_one_stream() {
        let server = generate_keypair().unwrap();
        let server_pub = server.public.clone();
        let server_priv = server.private.clone();
        let (c_io, s_io) = tokio::io::duplex(16384);

        // server: accept first inbound stream, echo until close
        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start(r, w, hello(), Role::Server).await.unwrap();
            let stream = mux.accept().await.unwrap();
            assert_eq!(stream.target, "echo:0");
            let data = stream.recv().await.unwrap();
            stream.send(data).await.unwrap();
            stream.close().await.unwrap();
        });

        let client = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, hello(), Role::Client).await.unwrap();
        let s = mux.open("echo:0").await.unwrap();
        s.send(Bytes::from_static(b"ping")).await.unwrap();
        let echoed = s.recv().await.unwrap();
        assert_eq!(echoed.as_ref(), b"ping");
        srv.await.unwrap();
    }

    // --- Leshiy-AEGIS: VIP QoS, Padding/MigrateHint, Early Padding, Jittered Keepalive ---

    #[test]
    fn dns_target_classification() {
        assert!(is_dns_target("1.1.1.1:53"));
        assert!(is_dns_target("[2606:4700:4700::1111]:53"));
        assert!(is_dns_target("dns.google:853"));
        assert!(!is_dns_target("example.com:443"));
        assert!(!is_dns_target("mdns.local:5353"));
        assert!(!is_dns_target("example.com:8530"));
    }

    /// Writer that records all written frames and can pause on demand on the next frame
    /// matching a predicate, letting tests fill both VIP and bulk queues deterministically.
    struct GatedWriter {
        sent: Arc<Mutex<Vec<Frame>>>,
        arm_pause: Arc<std::sync::atomic::AtomicBool>,
        paused: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl FrameWrite for GatedWriter {
        async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
            if self
                .arm_pause
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.paused.notify_one();
                self.release.notified().await;
            }
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(frame.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn vip_datagram_and_dns_bypass_congested_bulk_queue() {
        let caps = crate::version::CAP_DATAGRAM | CAP_QOS_VIP;
        let h = Hello::new(1, 1, caps);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let paused = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let mut mux = Mux::start(
            ScriptedThenSilent {
                frames: vec![hello_frame(h)].into(),
            },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Client,
        )
        .await
        .unwrap();

        let bulk_stream = mux.open("download.example:443").await.unwrap();
        let udp_stream = mux.open_datagram("1.1.1.1:53").await.unwrap();
        let dot_stream = mux.open("dns.google:853").await.unwrap();

        // Wait until all 3 Open frames (plus Hello) have flushed through the writer.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent.lock().unwrap().len() >= 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        // Pause the writer on the very next frame (bulk #0), then congest the bulk queue
        // with 40 bulk TCP frames BEFORE submitting the VIP datagram and DNS-over-TLS frame.
        arm_pause.store(true, Ordering::Release);
        bulk_stream
            .send(Bytes::from_static(b"bulk-0"))
            .await
            .unwrap();
        paused.notified().await;

        for i in 1..=40u32 {
            bulk_stream
                .send(Bytes::from(format!("bulk-{i}")))
                .await
                .unwrap();
        }
        // Submit VIP frames AFTER the bulk queue is already congested!
        udp_stream
            .send(Bytes::from_static(b"vip-udp-first"))
            .await
            .unwrap();
        dot_stream
            .send(Bytes::from_static(b"vip-dot-second"))
            .await
            .unwrap();

        // Release the writer and wait until all frames drain (4 + 41 bulk + 2 VIP = 47).
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sent.lock().unwrap().len() >= 47 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        let frames = sent.lock().unwrap();
        let pos_udp = frames
            .iter()
            .position(|f| f.payload.as_ref() == b"vip-udp-first")
            .expect("vip UDP datagram must be sent");
        let pos_dot = frames
            .iter()
            .position(|f| f.payload.as_ref() == b"vip-dot-second")
            .expect("vip DNS-over-TLS frame must be sent");
        let pos_bulk_1 = frames
            .iter()
            .position(|f| f.payload.as_ref() == b"bulk-1")
            .expect("queued bulk-1 must be sent");

        assert!(
            pos_udp < pos_bulk_1,
            "VIP datagram (pos {pos_udp}) must overtake congested bulk-1 (pos {pos_bulk_1})"
        );
        assert!(
            pos_dot < pos_bulk_1,
            "VIP DNS :853 frame (pos {pos_dot}) must overtake congested bulk-1 (pos {pos_bulk_1})"
        );
    }

    #[tokio::test]
    async fn vip_qos_anti_starvation_yields_to_bulk_after_burst_limit() {
        let caps = crate::version::CAP_DATAGRAM | CAP_QOS_VIP;
        let h = Hello::new(1, 1, caps);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let paused = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let mut mux = Mux::start(
            ScriptedThenSilent {
                frames: vec![hello_frame(h)].into(),
            },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Client,
        )
        .await
        .unwrap();

        let bulk_stream = mux.open("download.example:443").await.unwrap();
        let udp_stream = mux.open_datagram("1.1.1.1:53").await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent.lock().unwrap().len() >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        arm_pause.store(true, Ordering::Release);
        bulk_stream.send(Bytes::from_static(b"b0")).await.unwrap();
        paused.notified().await;

        for i in 1..=4 {
            bulk_stream
                .send(Bytes::from(format!("b{i}")))
                .await
                .unwrap();
        }
        for i in 0..16 {
            udp_stream.send(Bytes::from(format!("v{i}"))).await.unwrap();
        }

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sent.lock().unwrap().len() >= 3 + 1 + 4 + 16 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        // After b0 (at index 3), verify the first bulk frame b1 is scheduled no later than
        // immediately after VIP_BURST_LIMIT (8) consecutive VIP frames.
        let frames = sent.lock().unwrap();
        let tail = &frames[4..];
        let first_bulk_offset = tail
            .iter()
            .position(|f| base_type(f.ftype) == FrameType::Data as u8)
            .expect("queued bulk frames must make progress");
        assert_eq!(
            first_bulk_offset,
            usize::from(VIP_BURST_LIMIT),
            "bulk must receive a turn right after VIP_BURST_LIMIT ({VIP_BURST_LIMIT}) consecutive VIP frames"
        );
    }

    #[tokio::test]
    async fn padding_and_migrate_hint_frames_are_safely_ignored() {
        let frames = std::collections::VecDeque::from([
            hello_frame(hello()),
            Frame {
                stream_id: 0,
                ftype: FrameType::Padding as u8,
                payload: Bytes::from(vec![0xAA; 128]),
            },
            Frame {
                stream_id: 0,
                ftype: FrameType::MigrateHint as u8,
                payload: Bytes::from_static(b"port:8443"),
            },
            Frame {
                stream_id: 1,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"echo:0"),
            },
            Frame {
                stream_id: 0,
                ftype: FrameType::Padding as u8,
                payload: Bytes::from(vec![0xBB; 64]),
            },
            Frame {
                stream_id: 1,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"after-padding"),
            },
        ]);

        let mut mux = Mux::start(
            ScriptedThenSilent { frames },
            RecordingWriter {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            hello(),
            Role::Server,
        )
        .await
        .unwrap();

        let s = mux.accept().await.unwrap();
        let data = tokio::time::timeout(Duration::from_secs(1), s.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data.as_ref(), b"after-padding");
        assert!(!*mux.closed_receiver().borrow());
    }

    #[tokio::test]
    async fn early_padding_emits_companion_frames_via_new_with_options() {
        let h = Hello::new(1, 1, CAP_EARLY_PADDING);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let opts = MuxOptions {
            keepalive: KeepaliveConfig::default(),
            early_padding: EarlyPaddingConfig {
                enabled: true,
                initial_frames: 4,
                min_pad: 32,
                max_pad: 96,
            },
            qos_vip: true,
            ..MuxOptions::default()
        };

        let mut mux = Mux::new_with_options(
            ScriptedThenSilent {
                frames: vec![hello_frame(h)].into(),
            },
            RecordingWriter { sent: sent.clone() },
            h,
            Role::Client,
            opts,
        )
        .await
        .unwrap();

        let s = mux.open("example.com:443").await.unwrap();
        for _ in 0..6 {
            s.send(Bytes::from_static(b"payload")).await.unwrap();
        }

        // Wait for 1 Hello + 1 Open + 6 Data + 4 Padding = 12 frames.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent.lock().unwrap().len() >= 12 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let frames = sent.lock().unwrap();
        let paddings: Vec<&Frame> = frames
            .iter()
            .filter(|f| base_type(f.ftype) == FrameType::Padding as u8)
            .collect();
        assert_eq!(paddings.len(), 4);
        for p in paddings {
            assert_eq!(p.stream_id, 0);
            assert!(p.payload.len() >= 32 && p.payload.len() <= 96);
        }
    }

    #[tokio::test]
    async fn keepalive_suppresses_redundant_pings_during_active_traffic() {
        let server = generate_keypair().unwrap();
        let server_pub = server.public.clone();
        let server_priv = server.private.clone();
        let (c_io, s_io) = tokio::io::duplex(32 * 1024);

        let ka_hello = Hello::new(1, 1, CAP_KEEPALIVE);
        let opts = MuxOptions {
            keepalive: KeepaliveConfig {
                interval: Duration::from_millis(40),
                idle_timeout: Duration::from_secs(5),
                jitter_pct: 0,
            },
            early_padding: EarlyPaddingConfig::disabled(),
            qos_vip: true,
            ..MuxOptions::default()
        };

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::new_with_options(r, w, ka_hello, Role::Server, opts)
                .await
                .unwrap();
            let stream = mux.accept().await.unwrap();
            while let Ok(chunk) = stream.recv().await {
                if stream.send(chunk).await.is_err() {
                    break;
                }
            }
        });

        struct CountingWriter<W> {
            inner: W,
            pings: Arc<AtomicUsize>,
        }
        impl<W: FrameWrite + Send> FrameWrite for CountingWriter<W> {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if base_type(frame.ftype) == FrameType::Ping as u8 {
                    self.pings.fetch_add(1, Ordering::Relaxed);
                }
                self.inner.write_frame(frame).await
            }
        }

        let client = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let pings = Arc::new(AtomicUsize::new(0));
        let mut mux = Mux::new_with_options(
            r,
            CountingWriter {
                inner: w,
                pings: pings.clone(),
            },
            ka_hello,
            Role::Client,
            opts,
        )
        .await
        .unwrap();

        let stream = mux.open("active:443").await.unwrap();
        // Exchange real bidirectional data every 10ms over 160ms (4x keepalive interval).
        for _ in 0..16 {
            stream.send(Bytes::from_static(b"data")).await.unwrap();
            let echoed = stream.recv().await.unwrap();
            assert_eq!(echoed.as_ref(), b"data");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Only the initial RTT-discovery ping at connect should have been sent (<= 1).
        assert!(
            pings.load(Ordering::Relaxed) <= 1,
            "expected at most the initial connect ping while real traffic flows, saw {}",
            pings.load(Ordering::Relaxed)
        );
        srv.abort();
    }

    #[tokio::test]
    async fn tcp_close_preserves_queued_data_with_vip() {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL;
        let h = Hello::new(1, 1, caps);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let paused = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let mut mux = Mux::start_with_options(
            ScriptedThenSilent {
                frames: vec![hello_frame(h)].into(),
            },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Client,
            MuxOptions::default().with_diag_events(true),
        )
        .await
        .unwrap();

        let stream = mux.open("target.test:443").await.unwrap();
        let sid = stream.id();

        // Wait until HELLO + OPEN have flushed through the writer.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| f.stream_id == sid && base_type(f.ftype) == FrameType::Open as u8)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("OPEN frame must flush");

        // Pause the writer deterministically on the first small DATA frame.
        let head = Bytes::from_static(b"first-data-head!");
        arm_pause.store(true, Ordering::Release);
        stream.send(head.clone()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), paused.notified())
            .await
            .expect("writer must pause on first DATA");

        // While the writer is blocked, queue exactly 128 KiB of distinguishable payload
        // (total 16 + 131_072 = 131_088 B < 256 KiB INIT_WINDOW), then close gracefully.
        const TAIL_LEN: usize = 128 * 1024;
        let tail: Vec<u8> = (0..TAIL_LEN)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect();
        stream.send(Bytes::from(tail.clone())).await.unwrap();
        stream.close().await.unwrap();

        // Expected frame count for this stream:
        // 1 Open + 1 head Data + ceil(131_072 / 16_378) = 9 tail Data + 1 Close = 12 frames.
        let expected_data_frames = 1 + TAIL_LEN.div_ceil(MAX_FRAME_PAYLOAD);
        let expected_stream_frames = 1 + expected_data_frames + 1;

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let count = sent
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|f| f.stream_id == sid)
                    .count();
                if count >= expected_stream_frames {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("all queued DATA and CLOSE frames must drain");

        let frames: Vec<Frame> = sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.stream_id == sid)
            .cloned()
            .collect();

        let close_positions: Vec<usize> = frames
            .iter()
            .enumerate()
            .filter(|(_, f)| base_type(f.ftype) == FrameType::Close as u8)
            .map(|(idx, _)| idx)
            .collect();
        assert_eq!(
            close_positions.len(),
            1,
            "expected exactly one CLOSE frame, got {:?}",
            close_positions
        );
        let close_pos = close_positions[0];

        let late_data_frames: Vec<&Frame> = frames[close_pos + 1..]
            .iter()
            .filter(|f| base_type(f.ftype) == FrameType::Data as u8)
            .collect();
        let late_data_bytes: usize = late_data_frames.iter().map(|f| f.payload.len()).sum();
        assert!(
            late_data_frames.is_empty(),
            "CLOSE overtook {} queued DATA frames ({} bytes lost after CLOSE!)",
            late_data_frames.len(),
            late_data_bytes
        );

        let mut received_before_close = Vec::with_capacity(head.len() + tail.len());
        for f in &frames[..close_pos] {
            if base_type(f.ftype) == FrameType::Data as u8 {
                received_before_close.extend_from_slice(&f.payload);
            }
        }
        let mut expected = Vec::with_capacity(head.len() + tail.len());
        expected.extend_from_slice(&head);
        expected.extend_from_slice(&tail);
        assert_eq!(
            received_before_close.len(),
            expected.len(),
            "reconstructed byte count before CLOSE mismatch"
        );
        assert_eq!(
            received_before_close, expected,
            "reconstructed byte payload before CLOSE mismatch"
        );
    }

    #[tokio::test]
    async fn pair_mux_close_preserves_tail_both_directions_with_vip_and_concurrent_stream() {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        // Tight duplex buffer to maximize writer backpressure and bulk queue buildup.
        let (c_io, s_io) = tokio::io::duplex(8 * 1024);

        const PAYLOAD_LEN: usize = 384 * 1024 + 37;
        let client_payload: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|i| ((i.wrapping_mul(17) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let server_payload: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 9) ^ 0x5a) & 0xff) as u8)
            .collect();
        let expected_c = client_payload.clone();
        let expected_s = server_payload.clone();

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start_with_options(
                r,
                w,
                h,
                Role::Server,
                MuxOptions::default().with_diag_events(true),
            )
            .await
            .unwrap();
            let s_diag = mux.diagnostics();

            let s_up = mux.accept().await.unwrap();
            let s_down = mux.accept().await.unwrap();
            let s_neighbor = mux.accept().await.unwrap();
            let s_vip = mux.accept().await.unwrap();

            // Neighbor bulk stream runs concurrently.
            let neighbor_task = tokio::spawn(async move {
                let mut total = 0usize;
                while let Ok(b) = s_neighbor.recv().await {
                    total += b.len();
                }
                total
            });

            // VIP UDP stream echoes immediately despite bulk load.
            let vip_task = tokio::spawn(async move {
                let pkt = s_vip.recv().await.unwrap();
                s_vip.send(pkt).await.unwrap();
                s_vip.close().await.unwrap();
            });

            // Direction 1: client sends 384 KiB + 37 B and closes immediately; server must
            // receive every single byte before EOF.
            let up_task = tokio::spawn(async move {
                let mut got = Vec::with_capacity(PAYLOAD_LEN);
                while let Ok(chunk) = s_up.recv().await {
                    got.extend_from_slice(&chunk);
                }
                got
            });

            // Direction 2: server sends 384 KiB + 37 B and closes immediately; client must
            // receive every single byte before EOF.
            let down_task = tokio::spawn(async move {
                s_down.send(Bytes::from(expected_s)).await.unwrap();
                s_down.close().await.unwrap();
            });

            let got_up = up_task.await.unwrap();
            down_task.await.unwrap();
            let neighbor_bytes = neighbor_task.await.unwrap();
            vip_task.await.unwrap();
            (got_up, neighbor_bytes, s_diag.snapshot())
        });

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start_with_options(
            r,
            w,
            h,
            Role::Client,
            MuxOptions::default().with_diag_events(true),
        )
        .await
        .unwrap();
        let c_diag = mux.diagnostics();

        let c_up = mux.open("upload.test:443").await.unwrap();
        let c_down = mux.open("download.test:443").await.unwrap();
        let c_neighbor = mux.open("neighbor.test:443").await.unwrap();
        let c_vip = mux.open_datagram("198.51.100.1:53").await.unwrap();

        let neighbor_send = tokio::spawn(async move {
            let chunk = Bytes::from(vec![0x33u8; 32 * 1024]);
            for _ in 0..8 {
                c_neighbor.send(chunk.clone()).await.unwrap();
            }
            c_neighbor.close().await.unwrap();
        });

        let up_send = tokio::spawn(async move {
            c_up.send(Bytes::from(client_payload)).await.unwrap();
            c_up.close().await.unwrap();
        });

        let vip_check = tokio::spawn(async move {
            c_vip.send(Bytes::from_static(b"vip-ping")).await.unwrap();
            let echoed = c_vip.recv().await.unwrap();
            assert_eq!(echoed.as_ref(), b"vip-ping");
        });

        let mut got_down = Vec::with_capacity(PAYLOAD_LEN);
        while let Ok(chunk) = c_down.recv().await {
            got_down.extend_from_slice(&chunk);
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            up_send.await.unwrap();
            neighbor_send.await.unwrap();
            vip_check.await.unwrap();
        })
        .await
        .expect("all client tasks must finish promptly");

        let (got_up, neighbor_bytes, s_snap) = tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("server must finish promptly")
            .unwrap();
        let c_snap = c_diag.snapshot();

        assert_eq!(got_up.len(), expected_c.len());
        assert_eq!(got_up, expected_c);
        assert_eq!(got_down.len(), server_payload.len());
        assert_eq!(got_down, server_payload);
        assert_eq!(neighbor_bytes, 8 * 32 * 1024);
        assert_eq!(
            s_snap.late_data_after_close_dropped, 0,
            "server must drop zero late DATA frames"
        );
        assert_eq!(
            c_snap.late_data_after_close_dropped, 0,
            "client must drop zero late DATA frames"
        );
    }

    #[tokio::test]
    async fn tcp_close_preserves_data_without_qos_and_without_flow_control() {
        for (qos_cap, fc_cap) in [(false, true), (true, false), (false, false)] {
            let mut caps = 0u64;
            if qos_cap {
                caps |= CAP_QOS_VIP;
            }
            if fc_cap {
                caps |= CAP_FLOWCONTROL;
            }
            let h = Hello::new(1, 1, caps);
            let server_kp = generate_keypair().unwrap();
            let server_pub = server_kp.public.clone();
            let server_priv = server_kp.private.clone();
            let (c_io, s_io) = tokio::io::duplex(8 * 1024);

            const LEN: usize = 192 * 1024 + 13;
            let payload: Vec<u8> = (0..LEN).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
            let expected = payload.clone();

            let srv = tokio::spawn(async move {
                let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                    .await
                    .unwrap();
                let (r, w) = sess.into_halves();
                let mut mux = Mux::start(r, w, h, Role::Server).await.unwrap();
                let s = mux.accept().await.unwrap();
                let mut got = Vec::with_capacity(LEN);
                while let Ok(b) = s.recv().await {
                    got.extend_from_slice(&b);
                }
                (got, mux.diagnostics().snapshot())
            });

            let client_kp = generate_keypair().unwrap();
            let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start(r, w, h, Role::Client).await.unwrap();
            let s = mux.open("compat.test:443").await.unwrap();
            s.send(Bytes::from(payload)).await.unwrap();
            s.close().await.unwrap();

            let (got, snap) = tokio::time::timeout(Duration::from_secs(5), srv)
                .await
                .expect("transfer must complete within deadline")
                .unwrap();
            assert_eq!(got, expected, "mismatch for qos={qos_cap} fc={fc_cap}");
            assert_eq!(snap.late_data_after_close_dropped, 0);
        }
    }

    #[tokio::test]
    async fn send_after_close_rejected_double_close_idempotent_reset_bypasses_bulk_and_cancel_refunds_credit()
     {
        // Part 1: send-after-close, double-close, and urgent reset bypassing congested bulk queue.
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL;
        let h = Hello::new(1, 1, caps);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let paused = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());

        let mut mux = Mux::start(
            ScriptedThenSilent {
                frames: vec![hello_frame(h)].into(),
            },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Client,
        )
        .await
        .unwrap();

        let s1 = mux.open("graceful.test:443").await.unwrap();
        let s2 = mux.open("abort.test:443").await.unwrap();
        let s1_id = s1.id();
        let s2_id = s2.id();

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent.lock().unwrap().len() >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        // Pause writer on first DATA, congest bulk queue on s1, then close s1 twice + try send.
        arm_pause.store(true, Ordering::Release);
        s1.send(Bytes::from_static(b"s1-head")).await.unwrap();
        paused.notified().await;

        for i in 0..10u8 {
            s1.send(Bytes::from(vec![i; 4096])).await.unwrap();
        }
        s1.close().await.unwrap();
        // Double close must be idempotent and never emit a second CLOSE.
        s1.close().await.unwrap();
        // Sending after graceful close must immediately fail.
        assert!(matches!(
            s1.send(Bytes::from_static(b"too-late")).await,
            Err(Error::Closed)
        ));

        // Urgent reset on s2 must route over VIP and overtake s1's congested bulk frames!
        s2.reset().await.unwrap();

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let done = {
                    let frames = sent.lock().unwrap();
                    let s1_closed = frames.iter().any(|f| {
                        f.stream_id == s1_id && base_type(f.ftype) == FrameType::Close as u8
                    });
                    let s2_closed = frames.iter().any(|f| {
                        f.stream_id == s2_id && base_type(f.ftype) == FrameType::Close as u8
                    });
                    s1_closed && s2_closed
                };
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        let frames = sent.lock().unwrap().clone();
        let s1_closes = frames
            .iter()
            .filter(|f| f.stream_id == s1_id && base_type(f.ftype) == FrameType::Close as u8)
            .count();
        assert_eq!(s1_closes, 1, "double close must emit exactly one CLOSE");
        assert!(
            !frames.iter().any(|f| f.payload.as_ref() == b"too-late"),
            "rejected send after close must never hit the wire"
        );
        let pos_s2_reset = frames
            .iter()
            .position(|f| f.stream_id == s2_id && base_type(f.ftype) == FrameType::Close as u8)
            .unwrap();
        let pos_s1_close = frames
            .iter()
            .position(|f| f.stream_id == s1_id && base_type(f.ftype) == FrameType::Close as u8)
            .unwrap();
        assert!(
            pos_s2_reset < pos_s1_close,
            "urgent VIP reset ({pos_s2_reset}) must bypass congested bulk queue ahead of s1 close ({pos_s1_close})"
        );

        // Part 2: Cancelling `send()` while writer queue is full must refund 100% of send credit.
        let (vip_tx, _vip_rx) = mpsc::channel(1);
        let (bulk_tx, mut bulk_rx) = mpsc::channel(1);
        let cmd_tx = CommandTx {
            vip: vip_tx,
            bulk: bulk_tx,
        };
        let (stream, _sink) = new_stream(
            77,
            "cancel.test:443".into(),
            StreamKind::Tcp,
            cmd_tx,
            true,
            MuxFlowControlConfig::default(),
            true,
            Arc::new(AtomicUsize::new(0)),
            None,
            None,
            PendingCloses::new(),
            Arc::new(MuxDiagnostics::new(false)),
            false,
        );
        // Fill the 1-slot bulk queue with 1000 bytes.
        stream.send(Bytes::from(vec![1u8; 1000])).await.unwrap();
        let credit_after_first = stream.available_credit().unwrap();
        assert_eq!(credit_after_first, EXTENDED_INIT_WINDOW - 1000);

        // Second send acquires 4096 bytes of credit then blocks on full bulk_tx. Cancel it!
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            stream.send(Bytes::from(vec![2u8; 4096])),
        )
        .await;
        assert!(cancelled.is_err(), "send must block on full writer channel");
        assert_eq!(
            stream.available_credit().unwrap(),
            credit_after_first,
            "cancelled send must refund 100% of acquired credit (zero permit leak)"
        );

        // Drain the first frame and verify subsequent send succeeds cleanly.
        let _ = bulk_rx.recv().await.unwrap();
        stream.send(Bytes::from(vec![3u8; 512])).await.unwrap();
        assert_eq!(stream.available_credit().unwrap(), credit_after_first - 512);
    }

    #[tokio::test]
    async fn negotiated_half_close_preserves_delayed_large_response_and_distinguishes_reset() {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE;
        let h = Hello::new(1, 1, caps);
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);

        const REQ_LEN: usize = 64 * 1024 + 19;
        const RESP_LEN: usize = 512 * 1024 + 37;
        let req_payload: Vec<u8> = (0..REQ_LEN).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
        let resp_payload: Vec<u8> = (0..RESP_LEN)
            .map(|i| ((i * 37 + 11) & 0xff) as u8)
            .collect();
        let expected_req = req_payload.clone();
        let expected_resp = resp_payload.clone();

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start(r, w, h, Role::Server).await.unwrap();

            // Stream 1: client sends request + shutdown_write(), server reads to clean EOF,
            // waits 40ms (~1-2 RTT), then sends 512 KiB+ response + shutdown_write().
            let s1 = mux.accept().await.unwrap();
            assert!(s1.supports_half_close());
            let mut got_req = Vec::with_capacity(REQ_LEN);
            while let Some(chunk) = s1.recv_chunk().await.unwrap() {
                got_req.extend_from_slice(&chunk);
            }
            assert_eq!(got_req, expected_req);
            tokio::time::sleep(Duration::from_millis(40)).await;
            s1.send(Bytes::from(expected_resp)).await.unwrap();
            s1.shutdown_write().await.unwrap();

            // Stream 2: server abruptly resets without FIN; client recv_chunk MUST return Err!
            let s2 = mux.accept().await.unwrap();
            s2.send(Bytes::from_static(b"partial-before-reset"))
                .await
                .unwrap();
            s2.reset().await.unwrap();
        });

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, h, Role::Client).await.unwrap();

        let s1 = mux.open("halfclose.test:443").await.unwrap();
        assert!(s1.supports_half_close());
        s1.send(Bytes::from(req_payload)).await.unwrap();
        s1.shutdown_write().await.unwrap();
        // No new writes accepted after shutdown_write.
        assert!(matches!(
            s1.send(Bytes::from_static(b"after-fin")).await,
            Err(Error::Closed)
        ));

        let mut got_resp = Vec::with_capacity(RESP_LEN);
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), s1.recv_chunk())
            .await
            .expect("delayed response after client half-close must not stall")
            .expect("clean remote FIN must return Ok(None), not Err")
        {
            got_resp.extend_from_slice(&chunk);
        }
        assert_eq!(got_resp, resp_payload);
        s1.close().await.unwrap();

        let s2 = mux.open("reset.test:443").await.unwrap();
        let saw_err = loop {
            match tokio::time::timeout(Duration::from_secs(2), s2.recv_chunk())
                .await
                .expect("reset stream must terminate promptly")
            {
                Ok(Some(_)) => {}
                Ok(None) => panic!("abrupt reset without FIN must NOT appear as clean EOF"),
                Err(_) => break true,
            }
        };
        assert!(saw_err);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn legacy_peer_without_half_close_never_receives_fin_frames() {
        let new_hello = Hello::new(1, 1, CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE);
        let old_hello = Hello::new(1, 1, CAP_QOS_VIP | CAP_FLOWCONTROL);
        let sent = Arc::new(Mutex::new(Vec::new()));

        let mut mux = Mux::start(
            ScriptedThenSilent {
                frames: vec![hello_frame(old_hello)].into(),
            },
            RecordingWriter { sent: sent.clone() },
            new_hello,
            Role::Client,
        )
        .await
        .unwrap();

        let s = mux.open("legacy.test:443").await.unwrap();
        assert!(!s.supports_half_close());
        s.send(Bytes::from_static(b"payload")).await.unwrap();
        // Calling shutdown_write against an old peer must be a safe no-op (zero Fin frames).
        s.shutdown_write().await.unwrap();
        s.close().await.unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| base_type(f.ftype) == FrameType::Close as u8)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        let frames = sent.lock().unwrap();
        assert!(
            !frames
                .iter()
                .any(|f| base_type(f.ftype) == FrameType::Fin as u8),
            "must never emit FrameType::Fin to a peer that did not advertise CAP_HALF_CLOSE"
        );
    }

    #[tokio::test]
    async fn max_streams_limit_two_preserves_active_streams_and_reopens_after_close() {
        let h = Hello::new(
            1,
            1,
            CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW,
        );
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let srv_opts = MuxOptions::default().with_max_concurrent_peer_streams(2);
        let release_s1 = Arc::new(tokio::sync::Notify::new());
        let release_s2 = Arc::new(tokio::sync::Notify::new());
        let rel_s1_srv = release_s1.clone();
        let rel_s2_srv = release_s2.clone();

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start_with_options(r, w, h, Role::Server, srv_opts)
                .await
                .unwrap();
            let s_closed = mux.closed_receiver();

            let s1 = mux.accept().await.unwrap();
            let s2 = mux.accept().await.unwrap();

            let t1 = tokio::spawn(async move {
                let first = s1.recv_chunk().await.unwrap().unwrap();
                assert_eq!(first.as_ref(), b"s1-req-1");
                s1.send(Bytes::from_static(b"s1-resp-1")).await.unwrap();
                rel_s1_srv.notified().await;
                let second = s1.recv_chunk().await.unwrap().unwrap();
                assert_eq!(second.as_ref(), b"s1-req-2");
                assert!(s1.recv_chunk().await.unwrap().is_none());
                s1.send(Bytes::from_static(b"s1-resp-2")).await.unwrap();
                s1.shutdown_write().await.unwrap();
                s1.close().await.unwrap();
            });

            let t2 = tokio::spawn(async move {
                let first = s2.recv_chunk().await.unwrap().unwrap();
                assert_eq!(first.as_ref(), b"s2-req-1");
                s2.send(Bytes::from_static(b"s2-resp-1")).await.unwrap();
                rel_s2_srv.notified().await;
                let second = s2.recv_chunk().await.unwrap().unwrap();
                assert_eq!(second.as_ref(), b"s2-req-2");
                assert!(s2.recv_chunk().await.unwrap().is_none());
                s2.send(Bytes::from_static(b"s2-resp-2")).await.unwrap();
                s2.shutdown_write().await.unwrap();
                s2.close().await.unwrap();
            });

            // Wait for the 4th stream (after s1 closes); the rejected 3rd stream must never arrive.
            let s4 = tokio::time::timeout(Duration::from_secs(5), mux.accept())
                .await
                .expect("s4 must be accepted after s1 frees a slot")
                .expect("server mux must stay open");
            assert_eq!(
                s4.target, "after-free.test:443",
                "rejected 3rd stream must never be delivered to accept()"
            );
            let msg = s4.recv_chunk().await.unwrap().unwrap();
            assert_eq!(msg.as_ref(), b"s4-hello");
            assert!(s4.recv_chunk().await.unwrap().is_none());
            s4.send(Bytes::from_static(b"s4-world")).await.unwrap();
            s4.shutdown_write().await.unwrap();
            s4.close().await.unwrap();

            t1.await.unwrap();
            t2.await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while mux.active_stream_count() > 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("all server stream map entries must clean up after close");
            assert!(!*s_closed.borrow(), "server mux must never tear down");
            assert_eq!(mux.session_buffered_bytes(), 0);
            (mux.diagnostics().snapshot(), mux)
        });

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, h, Role::Client).await.unwrap();
        let c_closed = mux.closed_receiver();

        let s1 = mux.open("stream1.test:443").await.unwrap();
        let s2 = mux.open("stream2.test:443").await.unwrap();

        s1.send(Bytes::from_static(b"s1-req-1")).await.unwrap();
        s2.send(Bytes::from_static(b"s2-req-1")).await.unwrap();
        assert_eq!(
            s1.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"s1-resp-1"
        );
        assert_eq!(
            s2.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"s2-resp-1"
        );

        // Open a 3rd stream while limit=2 is full: must be cleanly rejected with CLOSE while
        // keeping the mux session and streams 1 & 2 completely alive!
        let s3 = mux.open("rejected3.test:443").await.unwrap();
        let s3_id = s3.id();
        let s3_res = tokio::time::timeout(Duration::from_secs(2), s3.recv_chunk())
            .await
            .expect("rejected 3rd stream must receive CLOSE promptly");
        assert!(
            s3_res.is_err(),
            "rejected 3rd stream must fail with Closed, got {s3_res:?}"
        );
        assert!(
            !mux.contains_stream(s3_id),
            "rejected 3rd stream must be cleaned up from client stream map"
        );
        assert!(
            !*c_closed.borrow(),
            "client mux must remain open after 3rd stream rejection"
        );

        // Complete s1 cleanly so a slot frees up, while s2 stays open.
        release_s1.notify_one();
        s1.send(Bytes::from_static(b"s1-req-2")).await.unwrap();
        s1.shutdown_write().await.unwrap();
        assert_eq!(
            s1.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"s1-resp-2"
        );
        assert!(s1.recv_chunk().await.unwrap().is_none());
        s1.close().await.unwrap();
        // Give server a brief moment to remove s1 on FIN+FIN.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Open a new stream s4 now that 1 slot is free: must succeed!
        let s4 = mux.open("after-free.test:443").await.unwrap();
        s4.send(Bytes::from_static(b"s4-hello")).await.unwrap();
        s4.shutdown_write().await.unwrap();
        assert_eq!(
            s4.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"s4-world"
        );
        assert!(s4.recv_chunk().await.unwrap().is_none());
        s4.close().await.unwrap();

        // Finish s2 cleanly with 100% intact data.
        release_s2.notify_one();
        s2.send(Bytes::from_static(b"s2-req-2")).await.unwrap();
        s2.shutdown_write().await.unwrap();
        assert_eq!(
            s2.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"s2-resp-2"
        );
        assert!(s2.recv_chunk().await.unwrap().is_none());
        s2.close().await.unwrap();

        let (s_snap, _s_mux) = tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("server must finish cleanly")
            .unwrap();
        assert_eq!(s_snap.active_streams_peak, 2);
        assert_eq!(s_snap.open_rejected_capacity, 1);
        assert!(!*c_closed.borrow());
    }

    #[tokio::test]
    async fn small_vps_profile_511_512_513_preserves_all_512_streams() {
        let h = Hello::new(
            1,
            1,
            CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW,
        );
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(512 * 1024);

        let srv_opts = MuxOptions::aegis_for_resource_profile(ResourceProfile::SmallVps);
        assert_eq!(srv_opts.max_concurrent_peer_streams, 512);

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            let mut mux = Mux::start_with_options(r, w, h, Role::Server, srv_opts)
                .await
                .unwrap();
            let s_closed = mux.closed_receiver();

            let mut handles = Vec::with_capacity(512);
            for i in 0..512usize {
                let s = tokio::time::timeout(Duration::from_secs(10), mux.accept())
                    .await
                    .unwrap_or_else(|_| panic!("accept stream {i} timed out"))
                    .unwrap_or_else(|e| panic!("accept stream {i} failed: {e}"));
                handles.push(tokio::spawn(async move {
                    let req = s.recv_chunk().await.unwrap().unwrap();
                    let expected = format!("req-{i}");
                    assert_eq!(req.as_ref(), expected.as_bytes());
                    assert!(s.recv_chunk().await.unwrap().is_none());
                    s.send(Bytes::from(format!("resp-{i}"))).await.unwrap();
                    s.shutdown_write().await.unwrap();
                    s.close().await.unwrap();
                }));
            }
            for hnd in handles {
                hnd.await.unwrap();
            }
            assert!(!*s_closed.borrow(), "server mux must remain open");
            (mux.diagnostics().snapshot(), mux)
        });

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (r, w) = sess.into_halves();
        let mut mux = Mux::start(r, w, h, Role::Client).await.unwrap();
        let c_closed = mux.closed_receiver();

        // Open 511 streams, then the 512th stream (exact SmallVps ceiling).
        let mut streams = Vec::with_capacity(512);
        for i in 0..511usize {
            streams.push(mux.open(&format!("s-{i}.test:443")).await.unwrap());
        }
        streams.push(mux.open("s-511.test:443").await.unwrap());

        // Open the 513th stream: must be rejected cleanly with CLOSE while keeping all 512 intact.
        let s513 = mux.open("s-512-overflow.test:443").await.unwrap();
        let s513_res = tokio::time::timeout(Duration::from_secs(5), s513.recv_chunk())
            .await
            .expect("513th stream must be rejected promptly");
        assert!(
            s513_res.is_err(),
            "513th stream must fail with Closed, got {s513_res:?}"
        );
        assert!(
            !*c_closed.borrow(),
            "client mux must stay alive after 513th stream rejection"
        );

        // Exchange data on all 512 active streams and verify 100% integrity.
        let mut client_tasks = Vec::with_capacity(512);
        for (i, s) in streams.into_iter().enumerate() {
            client_tasks.push(tokio::spawn(async move {
                s.send(Bytes::from(format!("req-{i}"))).await.unwrap();
                s.shutdown_write().await.unwrap();
                let resp = s.recv_chunk().await.unwrap().unwrap();
                assert_eq!(resp.as_ref(), format!("resp-{i}").as_bytes());
                assert!(s.recv_chunk().await.unwrap().is_none());
                s.close().await.unwrap();
            }));
        }
        for t in client_tasks {
            t.await.unwrap();
        }

        let (snap, _s_mux) = tokio::time::timeout(Duration::from_secs(15), srv)
            .await
            .expect("server must finish all 512 streams")
            .unwrap();
        assert_eq!(snap.active_streams_peak, 512);
        assert_eq!(snap.open_rejected_capacity, 1);
        assert!(!*c_closed.borrow());
    }

    #[tokio::test]
    async fn small_vps_4mib_cap_preserves_short_stream_over_four_full_slow_streams() {
        let h = Hello::new(
            1,
            1,
            CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW,
        );
        let srv_opts = MuxOptions::aegis_for_resource_profile(ResourceProfile::SmallVps);
        assert_eq!(
            srv_opts.flow_control.max_session_buffered,
            SMALL_VPS_MAX_SESSION_BUFFERED
        );

        let mut frames = std::collections::VecDeque::from([hello_frame(h)]);
        for id in [1u32, 3, 5, 7, 9] {
            frames.push_back(Frame {
                stream_id: id,
                ftype: FrameType::Open as u8,
                payload: Bytes::from(format!("stream-{id}.test:443")),
            });
        }
        // Fill 4 slow streams (1, 3, 5, 7) to 1 MiB each = exact 4 MiB SmallVps session cap.
        for id in [1u32, 3, 5, 7] {
            let mut remaining = EXTENDED_INIT_WINDOW;
            while remaining > 0 {
                let n = remaining.min(MAX_FRAME_PAYLOAD);
                frames.push_back(Frame {
                    stream_id: id,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from(vec![id as u8; n]),
                });
                remaining -= n;
            }
        }
        // Now a 5th innocent short stream (id=9) sends 1 KiB + FIN.
        let short_payload = vec![0xABu8; 1024];
        frames.push_back(Frame {
            stream_id: 9,
            ftype: FrameType::Data as u8,
            payload: Bytes::from(short_payload.clone()),
        });
        frames.push_back(Frame {
            stream_id: 9,
            ftype: FrameType::Fin as u8,
            payload: Bytes::new(),
        });

        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut mux = Mux::start_with_options(
            ScriptedThenSilent { frames },
            RecordingWriter { sent: sent.clone() },
            h,
            Role::Server,
            srv_opts,
        )
        .await
        .unwrap();

        let s1 = mux.accept().await.unwrap();
        let s3 = mux.accept().await.unwrap();
        let s5 = mux.accept().await.unwrap();
        let s7 = mux.accept().await.unwrap();
        let s9 = mux.accept().await.unwrap();

        // Short 5th stream MUST survive and receive 100% of its payload + clean EOF!
        let got_short = tokio::time::timeout(Duration::from_secs(2), s9.recv_chunk())
            .await
            .expect("short 5th stream must not stall")
            .expect("short 5th stream must not be unfairly dropped before full slow streams")
            .expect("short 5th stream must receive payload");
        assert_eq!(got_short.as_ref(), short_payload.as_slice());
        assert!(
            s9.recv_chunk().await.unwrap().is_none(),
            "short 5th stream must observe clean FIN"
        );

        // Session buffer must never exceed the 4 MiB SmallVps cap.
        assert!(
            mux.session_buffered_bytes() <= SMALL_VPS_MAX_SESSION_BUFFERED,
            "session_buffered={} exceeded 4 MiB cap",
            mux.session_buffered_bytes()
        );

        // One of the full slow streams (stream 1, oldest full hogger) was evicted with CLOSE,
        // while the other 3 slow streams remain intact and readable.
        assert!(
            s1.recv_chunk().await.is_err(),
            "evicted full slow stream must observe reset error"
        );
        for (stream, expected_byte) in [(&s3, 3u8), (&s5, 5u8), (&s7, 7u8)] {
            let chunk = stream
                .recv_chunk()
                .await
                .expect("non-evicted slow stream must remain intact")
                .expect("slow stream must still have its buffered data");
            assert!(chunk.iter().all(|&b| b == expected_byte));
        }
        assert!(
            sent.lock()
                .unwrap()
                .iter()
                .any(|f| f.stream_id == 1 && base_type(f.ftype) == FrameType::Close as u8),
            "evicted slow stream must be notified with CLOSE"
        );
        assert!(
            !sent
                .lock()
                .unwrap()
                .iter()
                .any(|f| f.stream_id == 9 && base_type(f.ftype) == FrameType::Close as u8),
            "short 5th stream must NOT be sent CLOSE"
        );
    }

    #[tokio::test]
    async fn reset_is_cancel_safe_and_concurrent_retry_delivers_single_close_preserving_sibling() {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut mux = Mux::start(
            ScriptedThenSilent {
                frames: VecDeque::from([hello_frame(h)]),
            },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Client,
        )
        .await
        .unwrap();

        let s_target = mux.open("reset-target.test:443").await.unwrap();
        let s_sibling = mux.open("sibling-keep.test:443").await.unwrap();
        let s_vip_filler = mux.open_datagram("198.51.100.1:53").await.unwrap();
        let target_id = s_target.id();
        let sibling_id = s_sibling.id();

        // Wait until HELLO + all 3 OPEN frames flush so all streams are registered in `streams`.
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent.lock().unwrap().len() >= 4
                    && mux.contains_stream(target_id)
                    && mux.contains_stream(sibling_id)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("all 3 OPEN frames must flush");

        // Pause writer on a VIP datagram, then completely fill the 256-slot VIP channel.
        arm_pause.store(true, Ordering::Release);
        s_vip_filler.send(Bytes::from_static(b"p")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), paused.notified())
            .await
            .expect("writer must pause on filler datagram");

        for _ in 0..256 {
            s_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
        }

        // Poll reset() deterministically once while VIP queue is full -> must return Pending.
        {
            let mut reset_fut = Box::pin(s_target.reset());
            let first_poll =
                std::future::poll_fn(|cx| std::task::Poll::Ready(reset_fut.as_mut().poll(cx)))
                    .await;
            assert!(
                first_poll.is_pending(),
                "reset() must return Pending while VIP channel is full"
            );
            // Cancel the future by dropping `reset_fut`!
        }

        // Even after cancelling reset(), further DATA sends on s_target must already be forbidden.
        assert!(matches!(
            s_target.send(Bytes::from_static(b"blocked")).await,
            Err(Error::Closed)
        ));

        // Release writer so the 257 filler datagrams drain from VIP.
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sent.lock().unwrap().len() >= 4 + 257 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("VIP queue must drain after releasing writer");

        // Now call reset() concurrently from 2 tasks after the earlier cancellation.
        let s_target = Arc::new(s_target);
        let t1 = {
            let s = s_target.clone();
            tokio::spawn(async move { s.reset().await })
        };
        let t2 = {
            let s = s_target.clone();
            tokio::spawn(async move { s.reset().await })
        };
        t1.await.unwrap().unwrap();
        t2.await.unwrap().unwrap();

        // Wait until CLOSE for target_id is written to the wire.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sent.lock().unwrap().iter().any(|f| {
                    f.stream_id == target_id && base_type(f.ftype) == FrameType::Close as u8
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("retry after cancelled reset() MUST deliver terminal CLOSE frame");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let target_closes = sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.stream_id == target_id && base_type(f.ftype) == FrameType::Close as u8)
            .count();
        assert_eq!(
            target_closes, 1,
            "concurrent dual reset() after cancellation must deliver exactly ONE CLOSE"
        );
        assert!(
            !mux.contains_stream(target_id),
            "target stream must be removed from streams map"
        );
        assert!(
            matches!(
                s_target.send(Bytes::from_static(b"late")).await,
                Err(Error::Closed)
            ),
            "target stream send credit must remain closed"
        );

        // Sibling stream must remain completely intact!
        assert!(mux.contains_stream(sibling_id));
        s_sibling
            .send(Bytes::from_static(b"sibling-alive"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| f.stream_id == sibling_id && f.payload.as_ref() == b"sibling-alive")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("sibling stream data must flow intact after target reset");
    }

    #[tokio::test]
    async fn cancelled_reset_followed_by_close_delivers_single_close_and_closed_session_cleans_up()
    {
        // Part 1: Cancel reset() while VIP is full, then call close() -> MUST deliver 1 CLOSE.
        let (vip_tx, mut vip_rx) = mpsc::channel(1);
        let (bulk_tx, mut bulk_rx) = mpsc::channel(1);
        let cmd_tx = CommandTx {
            vip: vip_tx.clone(),
            bulk: bulk_tx,
        };
        let (stream, _sink) = new_stream(
            42,
            "cancel-close.test:443".into(),
            StreamKind::Tcp,
            cmd_tx,
            true,
            MuxFlowControlConfig::default(),
            true,
            Arc::new(AtomicUsize::new(0)),
            None,
            None,
            PendingCloses::new(),
            Arc::new(MuxDiagnostics::new(false)),
            false,
        );
        // Fill the 1-slot VIP queue.
        vip_tx
            .send(Command::write_control(Frame {
                stream_id: 0,
                ftype: FrameType::Ping as u8,
                payload: Bytes::new(),
            }))
            .await
            .unwrap();
        {
            let mut reset_fut = Box::pin(stream.reset());
            let poll =
                std::future::poll_fn(|cx| std::task::Poll::Ready(reset_fut.as_mut().poll(cx)))
                    .await;
            assert!(poll.is_pending());
        }
        // Drain VIP, then call close(): must complete the pending terminal CLOSE via VIP.
        let _ = vip_rx.recv().await.unwrap();
        stream.close().await.unwrap();
        match vip_rx.try_recv() {
            Ok(Command::Write { frame: f, .. }) => {
                assert_eq!(f.stream_id, 42);
                assert_eq!(base_type(f.ftype), FrameType::Close as u8);
            }
            other => panic!(
                "close() after cancelled reset() must enqueue CLOSE on VIP, got {:?}",
                other.is_ok()
            ),
        }
        assert!(bulk_rx.try_recv().is_err());

        // Part 2: reset() on an already-closed session performs local cleanup and returns Err(Closed).
        let (vip_tx2, vip_rx2) = mpsc::channel(1);
        let (bulk_tx2, _bulk_rx2) = mpsc::channel(1);
        drop(vip_rx2);
        let streams2: Streams = Arc::new(Mutex::new(HashMap::new()));
        let (stream2, sink2) = new_stream(
            43,
            "dead-session.test:443".into(),
            StreamKind::Tcp,
            CommandTx {
                vip: vip_tx2,
                bulk: bulk_tx2,
            },
            true,
            MuxFlowControlConfig::default(),
            true,
            Arc::new(AtomicUsize::new(0)),
            Some(streams2.clone()),
            None,
            PendingCloses::new(),
            Arc::new(MuxDiagnostics::new(false)),
            false,
        );
        streams2.lock().unwrap().insert(43, sink2);
        assert!(matches!(stream2.reset().await, Err(Error::Closed)));
        assert!(
            !streams2.lock().unwrap().contains_key(&43),
            "closed-session reset() must still clean up local streams map entry"
        );
        assert!(matches!(
            stream2.send(Bytes::from_static(b"nope")).await,
            Err(Error::Closed)
        ));
        assert!(matches!(stream2.recv_chunk().await, Err(Error::Closed)));
    }

    #[tokio::test]
    async fn close_after_fin_is_visible_to_still_open_half_with_and_without_flow_control() {
        for fc_on in [false, true] {
            let caps = CAP_HALF_CLOSE | if fc_on { CAP_FLOWCONTROL } else { 0 };
            let h = Hello::new(1, 1, caps);

            // Direction A: Peer sends DATA + FIN, then immediately sends abortive CLOSE while our
            // write half is still open. Our write half (send & shutdown_write) MUST see Err(Closed)
            // even when CAP_FLOWCONTROL is disabled!
            let frames = VecDeque::from([
                hello_frame(h),
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"half-a.test:443"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"req-before-fin"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Fin as u8,
                    payload: Bytes::new(),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Close as u8,
                    payload: Bytes::new(),
                },
                // Direction B: Peer opens stream 3, sends partial DATA, then CLOSE without FIN
                // (while we half-closed our write half). Our still-open read half MUST see Err!
                Frame {
                    stream_id: 3,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"half-b.test:443"),
                },
                Frame {
                    stream_id: 3,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"partial-no-fin"),
                },
                Frame {
                    stream_id: 3,
                    ftype: FrameType::Close as u8,
                    payload: Bytes::new(),
                },
            ]);
            let mut mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h,
                Role::Server,
            )
            .await
            .unwrap();

            let s1 = mux.accept().await.unwrap();
            let s3 = mux.accept().await.unwrap();

            // Wait until reader processes CLOSE for both streams.
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.contains_stream(1) || mux.contains_stream(3) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("reader must process CLOSE frames");

            // Direction A: still-open write half MUST observe Err(Closed) regardless of fc_on.
            assert!(
                matches!(
                    s1.send(Bytes::from_static(b"reply-after-close")).await,
                    Err(Error::Closed)
                ),
                "send() on still-open write half must fail after peer FIN+CLOSE (fc_on={fc_on})"
            );
            assert!(
                matches!(s1.shutdown_write().await, Err(Error::Closed)),
                "shutdown_write() on still-open write half must fail after peer FIN+CLOSE (fc_on={fc_on})"
            );

            // Direction B: still-open read half MUST observe Err(Closed), NOT Ok(None).
            let got = s3.recv_chunk().await.unwrap().unwrap();
            assert_eq!(got.as_ref(), b"partial-no-fin");
            assert!(
                matches!(s3.recv_chunk().await, Err(Error::Closed)),
                "abrupt CLOSE without FIN must fail read half with Err(Closed) (fc_on={fc_on})"
            );
        }
    }

    #[tokio::test]
    async fn fin_requires_half_close_cap_and_drops_data_after_fin() {
        // Part 1: Without negotiated CAP_HALF_CLOSE, non-critical FIN is safely ignored and does
        // not prematurely end the stream, whereas critical FIN aborts the session.
        {
            let h_no_hc = Hello::new(1, 1, CAP_FLOWCONTROL);
            let frames = VecDeque::from([
                hello_frame(h_no_hc),
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"no-hc.test:443"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"before-fin"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Fin as u8,
                    payload: Bytes::new(),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"after-ignored-fin"),
                },
            ]);
            let mut mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h_no_hc,
                Role::Server,
            )
            .await
            .unwrap();
            let s = mux.accept().await.unwrap();
            assert_eq!(
                s.recv_chunk().await.unwrap().unwrap().as_ref(),
                b"before-fin"
            );
            let second = tokio::time::timeout(Duration::from_secs(1), s.recv_chunk())
                .await
                .expect("stream must stay open when unnegotiated non-critical FIN arrives")
                .expect("stream must not error")
                .expect("unnegotiated non-critical FIN must NOT produce EOF");
            assert_eq!(second.as_ref(), b"after-ignored-fin");
            assert!(
                tokio::time::timeout(Duration::from_millis(30), s.recv_chunk())
                    .await
                    .is_err(),
                "unnegotiated non-critical FIN must leave stream open (no premature EOF)"
            );
            assert_eq!(mux.diagnostics().snapshot().fin_frames_received, 0);
            assert!(!*mux.closed_receiver().borrow());
        }

        // Part 1b: Unnegotiated CRITICAL FIN must abort the session as an unknown critical frame.
        {
            let h_no_hc = Hello::new(1, 1, CAP_FLOWCONTROL);
            let frames = VecDeque::from([
                hello_frame(h_no_hc),
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"crit-fin.test:443"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Fin as u8 | crate::frame::CRITICAL_BIT,
                    payload: Bytes::new(),
                },
            ]);
            let mut mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h_no_hc,
                Role::Server,
            )
            .await
            .unwrap();
            let _s = mux.accept().await.unwrap();
            let mut closed = mux.closed_receiver();
            tokio::time::timeout(Duration::from_secs(1), closed.wait_for(|v| *v))
                .await
                .expect("unnegotiated critical FIN must abort session")
                .unwrap();
        }

        // Part 2: With CAP_HALF_CLOSE negotiated, any DATA arriving after FIN on the same stream
        // MUST be dropped (never delivered, zero residual buffered bytes, counter incremented).
        {
            let h_hc = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
            let frames = VecDeque::from([
                hello_frame(h_hc),
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"hc.test:443"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"valid-before-fin"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Fin as u8,
                    payload: Bytes::new(),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"illegal-after-fin-1"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"illegal-after-fin-2"),
                },
            ]);
            let mut mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h_hc,
                Role::Server,
            )
            .await
            .unwrap();
            let s = mux.accept().await.unwrap();
            assert_eq!(
                s.recv_chunk().await.unwrap().unwrap().as_ref(),
                b"valid-before-fin"
            );
            assert!(
                s.recv_chunk().await.unwrap().is_none(),
                "DATA after FIN must be rejected and EOF returned cleanly"
            );
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.diagnostics().snapshot().late_data_after_close_dropped < 2 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("both DATA frames after FIN must be dropped and counted");
            assert_eq!(s.buffered_bytes(), 0);
            assert_eq!(mux.session_buffered_bytes(), 0);
        }
    }

    #[tokio::test]
    async fn full_rx_queue_with_concurrent_fin_never_misses_eof_wakeup() {
        let fc = MuxFlowControlConfig {
            rx_channel_slots: 16,
            ..MuxFlowControlConfig::default()
        };
        for _ in 0..200 {
            let (tx, _rx) = mpsc::channel(16);
            let cmd_tx = CommandTx {
                vip: tx.clone(),
                bulk: tx,
            };
            let sess_buf = Arc::new(AtomicUsize::new(0));
            let (stream, sink) = new_stream(
                1,
                "fin-race.test:443".into(),
                StreamKind::Tcp,
                cmd_tx,
                false,
                fc,
                true,
                sess_buf.clone(),
                None,
                None,
                PendingCloses::new(),
                Arc::new(MuxDiagnostics::new(false)),
                false,
            );
            // Fill all 16 RX slots completely.
            for i in 0..16u8 {
                let (chunk, _, _) = AccountedChunk::new(
                    Bytes::from(vec![i; 4]),
                    sink.buffered.clone(),
                    sess_buf.clone(),
                );
                assert_eq!(sink.rx.push_data(chunk), PushOutcome::Pushed);
            }
            // Race concurrent drain against incoming FIN while queue is completely full.
            let consumer = tokio::spawn(async move {
                let mut count = 0usize;
                while let Some(c) = stream.recv_chunk().await.unwrap() {
                    assert_eq!(c.len(), 4);
                    count += 1;
                }
                count
            });
            let producer = tokio::spawn(async move {
                sink.remote_fin_received.store(true, Ordering::Release);
                sink.rx.mark_remote_fin();
            });
            producer.await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(2), consumer)
                .await
                .expect("consumer must never miss FIN wakeup after draining full RX queue")
                .unwrap();
            assert_eq!(got, 16);
            assert_eq!(sess_buf.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn window_update_cumulative_credit_ceiling_prevents_inflation() {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        for (caps, expected_w) in [
            (CAP_FLOWCONTROL, LEGACY_INIT_WINDOW),
            (CAP_FLOWCONTROL | CAP_EXTENDED_WINDOW, EXTENDED_INIT_WINDOW),
        ] {
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(64);
            in_tx.send(hello_frame(h)).await.unwrap();
            let sent = Arc::new(Mutex::new(Vec::new()));

            let mut mux = Mux::start(
                ChannelReader { rx: in_rx },
                RecordingWriter { sent: sent.clone() },
                h,
                Role::Client,
            )
            .await
            .unwrap();

            let s = mux.open("wu-cap.test:443").await.unwrap();
            let sid = s.id();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !mux.contains_stream(sid) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(s.available_credit(), Some(expected_w));

            // Flood 10 unsolicited WindowUpdates while 0 bytes are in flight -> credit MUST stay W.
            for _ in 0..10 {
                in_tx
                    .send(window_update_frame(sid, expected_w as u32))
                    .await
                    .unwrap();
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.diagnostics().snapshot().window_updates_received < 10 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                s.available_credit(),
                Some(expected_w),
                "repeated unsolicited WindowUpdates must not inflate credit beyond W={expected_w}"
            );
            let snap1 = mux.diagnostics().snapshot();
            assert_eq!(snap1.window_update_credit_clamped, 10);
            assert_eq!(snap1.window_update_bytes_clamped, 10 * expected_w as u64);

            // Send 100_000 bytes (now 100_000 bytes in flight), then receive inflated WU(250_000):
            // only 100_000 bytes may be credited, clamping available credit at W.
            s.send(Bytes::from(vec![0x55u8; 100_000])).await.unwrap();
            assert_eq!(s.available_credit(), Some(expected_w - 100_000));
            in_tx.send(window_update_frame(sid, 250_000)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.diagnostics().snapshot().window_updates_received < 11 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                s.available_credit(),
                Some(expected_w),
                "oversized WindowUpdate must clamp at negotiated window W={expected_w}"
            );
            let snap2 = mux.diagnostics().snapshot();
            assert_eq!(snap2.window_update_credit_clamped, 11);
            assert_eq!(
                snap2.window_update_bytes_clamped,
                10 * expected_w as u64 + 150_000
            );

            // Legitimate send + exact matching WindowUpdate refills cleanly with zero clamping.
            s.send(Bytes::from(vec![0xAAu8; 32_768])).await.unwrap();
            assert_eq!(s.available_credit(), Some(expected_w - 32_768));
            in_tx.send(window_update_frame(sid, 32_768)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.diagnostics().snapshot().window_updates_received < 12 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(s.available_credit(), Some(expected_w));
            let snap3 = mux.diagnostics().snapshot();
            assert_eq!(snap3.window_update_credit_clamped, 11);
            assert_eq!(
                snap3.window_update_bytes_clamped,
                10 * expected_w as u64 + 150_000
            );
        }
    }

    #[tokio::test]
    async fn dropping_mux_shuts_down_all_background_tasks_even_when_peer_answers_ping() {
        struct DropChannelReader {
            rx: mpsc::Receiver<Frame>,
            dropped: Arc<Notify>,
        }
        impl Drop for DropChannelReader {
            fn drop(&mut self) {
                self.dropped.notify_waiters();
            }
        }
        impl FrameRead for DropChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        struct PingEchoWriter {
            peer_in_tx: mpsc::Sender<Frame>,
            dropped: Arc<Notify>,
        }
        impl Drop for PingEchoWriter {
            fn drop(&mut self) {
                self.dropped.notify_waiters();
            }
        }
        impl FrameWrite for PingEchoWriter {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if base_type(frame.ftype) == FrameType::Ping as u8 {
                    let _ = self.peer_in_tx.try_send(Frame {
                        stream_id: 0,
                        ftype: FrameType::Pong as u8,
                        payload: Bytes::new(),
                    });
                }
                Ok(())
            }
        }

        let (in_tx, in_rx) = mpsc::channel::<Frame>(32);
        in_tx.send(hello_frame(hello_ka())).await.unwrap();
        let reader_dropped = Arc::new(Notify::new());
        let writer_dropped = Arc::new(Notify::new());

        let mux = Mux::start_with_keepalive(
            DropChannelReader {
                rx: in_rx,
                dropped: reader_dropped.clone(),
            },
            PingEchoWriter {
                peer_in_tx: in_tx.clone(),
                dropped: writer_dropped.clone(),
            },
            hello_ka(),
            Role::Client,
            KeepaliveConfig {
                interval: Duration::from_millis(15),
                idle_timeout: Duration::from_secs(60),
                jitter_pct: 0,
            },
        )
        .await
        .unwrap();

        // Confirm keepalive Ping/Pong loop is actively running (so peer keeps link alive).
        tokio::time::timeout(Duration::from_secs(1), async {
            while mux.rtt_micros().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("keepalive ping/pong roundtrip must succeed while Mux is alive");

        let bg_tasks = mux.background_tasks_alive();
        assert_eq!(
            bg_tasks.load(Ordering::Acquire),
            4,
            "keepalive mux should have 4 live background tasks (writer, reader, keepalive, watchdog)"
        );

        let mut closed = mux.closed_receiver();
        let reader_wait = reader_dropped.notified();
        let writer_wait = writer_dropped.notified();
        tokio::pin!(reader_wait);
        tokio::pin!(writer_wait);
        reader_wait.as_mut().enable();
        writer_wait.as_mut().enable();

        // Drop the sole public Mux owner (e.g. losing Happy Eyeballs race candidate).
        drop(mux);

        // Background tasks MUST terminate promptly and drop reader/writer even though `_in_tx`
        // stays alive and the peer answered every Ping!
        tokio::time::timeout(Duration::from_secs(1), async {
            reader_wait.await;
            writer_wait.await;
            // All closed_tx senders drop on clean owner shutdown (so wait_for unblocks without
            // falsely marking an abnormal transport error).
            assert!(closed.wait_for(|v| *v).await.is_err());
            while bg_tasks.load(Ordering::Acquire) > 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("dropping Mux must promptly shut down reader, writer, keepalive, and watchdog");
        assert_eq!(bg_tasks.load(Ordering::Acquire), 0);
        drop(in_tx);
    }

    #[tokio::test]
    async fn saturated_vip_still_delivers_capacity_reject_close_reliably_preserving_siblings() {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let (in_tx, in_rx) = mpsc::channel::<Frame>(512);
        in_tx.send(hello_frame(h)).await.unwrap();

        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut mux = Mux::start_with_options(
            ChannelReader { rx: in_rx },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Server,
            MuxOptions::default().with_max_concurrent_peer_streams(2),
        )
        .await
        .unwrap();
        let closed = mux.closed_receiver();

        // Open 2 streams up to max_concurrent_peer_streams=2: one VIP UDP stream to saturate the
        // 256-slot VIP channel, and one regular TCP sibling stream that must remain healthy.
        in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"udp:198.51.100.1:53"),
            })
            .await
            .unwrap();
        in_tx
            .send(Frame {
                stream_id: 3,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"sibling.test:443"),
            })
            .await
            .unwrap();

        let s_vip_filler = mux.accept().await.unwrap();
        let s_sibling = mux.accept().await.unwrap();
        assert_eq!(mux.active_stream_count(), 2);

        // Pause the writer on the first filler datagram, then fill all 256 slots of VIP.
        arm_pause.store(true, Ordering::Release);
        s_vip_filler.send(Bytes::from_static(b"p")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), paused.notified())
            .await
            .expect("writer must pause on first VIP datagram");
        for _ in 0..256 {
            s_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
        }

        // Send 3 incoming OPEN frames over max_streams while VIP is 100% saturated.
        let rejected_ids = [5u32, 7, 9];
        for id in rejected_ids {
            in_tx
                .send(Frame {
                    stream_id: id,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from(format!("excess-{id}.test:443")),
                })
                .await
                .unwrap();
        }
        // Also send a DATA frame for the sibling stream to prove the reader loop never stalls.
        in_tx
            .send(Frame {
                stream_id: 3,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"sibling-alive"),
            })
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            while mux.diagnostics().snapshot().open_rejected_capacity < 3 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("reader must process all 3 excess OPENs without blocking");

        let got = tokio::time::timeout(Duration::from_secs(1), s_sibling.recv_chunk())
            .await
            .expect("sibling stream must remain readable while VIP is full")
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), b"sibling-alive");

        // Unpause the writer so the 257 filler datagrams and pending reject CLOSEs drain.
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sent.lock().unwrap().len() >= 258 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("VIP queue must drain after releasing writer");

        // Wait briefly and assert ALL 3 rejected OPENs reliably transmitted their CLOSE frames.
        let got_all_closes = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                let closes: Vec<u32> = sent
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|f| base_type(f.ftype) == FrameType::Close as u8)
                    .map(|f| f.stream_id)
                    .collect();
                if rejected_ids.iter().all(|id| closes.contains(id)) {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            got_all_closes,
            "all rejected OPEN streams {rejected_ids:?} must reliably deliver CLOSE even when VIP was transiently full"
        );
        assert_eq!(
            mux.diagnostics().snapshot().reject_close_overflow_dropped,
            0
        );
        assert!(!*closed.borrow(), "session must remain open");
        assert!(mux.contains_stream(3), "sibling stream must remain intact");

        // Verify sibling stream can still write outbound data cleanly.
        s_sibling
            .send(Bytes::from_static(b"sibling-reply"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| f.stream_id == 3 && f.payload.as_ref() == b"sibling-reply")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("sibling stream outbound write must succeed");
    }

    #[tokio::test]
    async fn pending_close_overflow_flood_backpressures_delivers_all_unique_closes_and_tracks_age()
    {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        // Direct unit check for deduplication, hard cap, and oldest-age tracking on PendingCloses.
        {
            let pc = PendingCloses::new();
            assert!(pc.oldest_age().is_none());
            assert_eq!(pc.push(42, None), PushCloseOutcome::Queued);
            assert_eq!(pc.push(42, None), PushCloseOutcome::Deduplicated);
            assert_eq!(pc.len(), 1);
            assert!(pc.oldest_age().is_some());
            assert_eq!(pc.pop().map(|e| e.stream_id), Some(42));
            assert_eq!(pc.len(), 0);
            assert!(pc.oldest_age().is_none());

            for i in 0..PENDING_CLOSE_QUEUE_CAP as u32 {
                assert_eq!(pc.push(1000 + i, None), PushCloseOutcome::Queued);
            }
            assert_eq!(pc.push(1000, None), PushCloseOutcome::Deduplicated);
            assert_eq!(pc.push(999_999, None), PushCloseOutcome::Full);
        }

        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let excess_total = PENDING_CLOSE_QUEUE_CAP + 40;
        let (in_tx, in_rx) = mpsc::channel::<Frame>(excess_total + 32);
        in_tx.send(hello_frame(h)).await.unwrap();

        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let mut mux = Mux::start_with_options(
            ChannelReader { rx: in_rx },
            GatedWriter {
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Server,
            MuxOptions::default().with_max_concurrent_peer_streams(1),
        )
        .await
        .unwrap();
        let closed = mux.closed_receiver();

        in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"udp:198.51.100.1:53"),
            })
            .await
            .unwrap();
        let s_vip_filler = mux.accept().await.unwrap();

        // Pause writer and saturate all 256 VIP slots.
        arm_pause.store(true, Ordering::Release);
        s_vip_filler.send(Bytes::from_static(b"p")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), paused.notified())
            .await
            .expect("writer must pause on first VIP datagram");
        for _ in 0..256 {
            s_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
        }

        // Send first 256 distinct excess OPENs (filling PendingCloses), then 10 duplicate retries
        // of already-queued IDs (must deduplicate without consuming slots or blocking), then 40
        // more distinct excess OPENs beyond PENDING_CLOSE_QUEUE_CAP (must backpressure, NOT drop!).
        for i in 0..PENDING_CLOSE_QUEUE_CAP {
            let sid = 3 + (i as u32) * 2;
            in_tx
                .send(Frame {
                    stream_id: sid,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"flood.test:443"),
                })
                .await
                .unwrap();
        }
        for i in 0..10u32 {
            let sid = 3 + i * 2;
            in_tx
                .send(Frame {
                    stream_id: sid,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"flood-dup.test:443"),
                })
                .await
                .unwrap();
        }
        for i in PENDING_CLOSE_QUEUE_CAP..excess_total {
            let sid = 3 + (i as u32) * 2;
            in_tx
                .send(Frame {
                    stream_id: sid,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"flood-overflow.test:443"),
                })
                .await
                .unwrap();
        }

        // Wait until the reader reaches the 257th unique ID and enters backpressure wait.
        tokio::time::timeout(Duration::from_secs(2), async {
            while mux
                .diagnostics()
                .snapshot()
                .pending_close_backpressure_waits
                < 1
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("reader must backpressure on PendingCloses full rather than silently dropping");

        tokio::time::sleep(Duration::from_millis(5)).await;
        let snap_paused = mux.diagnostics().snapshot();
        assert_eq!(mux.pending_close_len(), PENDING_CLOSE_QUEUE_CAP);
        assert_eq!(snap_paused.pending_close_depth, PENDING_CLOSE_QUEUE_CAP);
        assert_eq!(snap_paused.pending_close_peak, PENDING_CLOSE_QUEUE_CAP);
        assert!(mux.oldest_pending_close_age().is_some());
        assert!(
            snap_paused.oldest_pending_close_age_us > 0,
            "live oldest_pending_close_age_us must advance while PendingCloses is queued"
        );
        assert_eq!(
            snap_paused.reject_close_overflow_dropped, 0,
            "zero unique rejection decisions may be silently dropped"
        );
        assert!(!*closed.borrow());

        // Release writer: ALL PENDING_CLOSE_QUEUE_CAP + 40 unique rejected IDs MUST be delivered!
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let unique_closes: HashSet<u32> = sent
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|f| base_type(f.ftype) == FrameType::Close as u8)
                    .map(|f| f.stream_id)
                    .collect();
                if unique_closes.len() >= excess_total && mux.pending_close_len() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("ALL 296 unique rejected stream IDs (including all 40 overflow IDs) must drain");

        let close_ids: HashSet<u32> = sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| base_type(f.ftype) == FrameType::Close as u8)
            .map(|f| f.stream_id)
            .collect();
        for i in 0..excess_total {
            let sid = 3 + (i as u32) * 2;
            assert!(
                close_ids.contains(&sid),
                "missing terminal CLOSE for rejected stream_id={sid} (index {i})"
            );
        }
        assert_eq!(close_ids.len(), excess_total);
        let snap_after = mux.diagnostics().snapshot();
        assert_eq!(snap_after.reject_close_overflow_dropped, 0);
        assert!(snap_after.max_pending_close_age_us > 0);
        assert_eq!(snap_after.pending_close_depth, 0);
        assert_eq!(snap_after.oldest_pending_close_age_us, 0);
        assert_eq!(mux.pending_close_len(), 0);
        assert!(mux.oldest_pending_close_age().is_none());
        assert!(!*closed.borrow());
        drop(s_vip_filler);
    }

    #[tokio::test]
    async fn early_stream_drop_before_writer_processes_open_skips_wire_open_and_leaves_zero_streams()
     {
        struct GatedForwardWriter<W> {
            inner: W,
            sent: Arc<Mutex<Vec<Frame>>>,
            arm_pause: Arc<AtomicBool>,
            paused: Arc<Notify>,
            release: Arc<Notify>,
        }
        impl<W: FrameWrite + Send> FrameWrite for GatedForwardWriter<W> {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if self
                    .arm_pause
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    self.paused.notify_one();
                    self.release.notified().await;
                }
                self.sent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(frame.clone());
                self.inner.write_frame(frame).await
            }
        }

        let caps = CAP_QOS_VIP
            | CAP_FLOWCONTROL
            | CAP_HALF_CLOSE
            | CAP_EXTENDED_WINDOW
            | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            Mux::start(r, w, h, Role::Server).await.unwrap()
        });

        let sent = Arc::new(Mutex::new(Vec::new()));
        let arm_pause = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (c_r, c_w) = sess.into_halves();
        let mut client_mux = Mux::start(
            c_r,
            GatedForwardWriter {
                inner: c_w,
                sent: sent.clone(),
                arm_pause: arm_pause.clone(),
                paused: paused.clone(),
                release: release.clone(),
            },
            h,
            Role::Client,
        )
        .await
        .unwrap();
        let mut server_mux = srv.await.unwrap();

        // Pause the client writer on a blocker stream's OPEN frame so subsequent OPEN commands
        // queue in VIP without being processed yet.
        arm_pause.store(true, Ordering::Release);
        let s_blocker = client_mux.open("blocker.test:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), paused.notified())
            .await
            .expect("client writer must pause on blocker OPEN");

        // Open both a TCP stream and a UDP stream and drop BOTH BEFORE the writer ever runs them.
        let s_early_tcp = client_mux.open("early-drop-tcp.test:443").await.unwrap();
        let early_tcp_id = s_early_tcp.id();
        drop(s_early_tcp);

        let s_early_udp = client_mux.open_datagram("198.51.100.1:53").await.unwrap();
        let early_udp_id = s_early_udp.id();
        drop(s_early_udp);

        // Enqueue a marker DATA + CLOSE on s_blocker so we know for certain the writer has passed
        // the queued early OPENs once the server observes s_blocker's DATA + CLOSE.
        s_blocker
            .send(Bytes::from_static(b"after-early-drops"))
            .await
            .unwrap();
        s_blocker.close().await.unwrap();
        drop(s_blocker);

        // Unpause the writer and let all queued commands flush.
        release.notify_one();

        let srv_blocker = tokio::time::timeout(Duration::from_secs(2), server_mux.accept())
            .await
            .expect("server must accept blocker stream")
            .unwrap();
        assert_eq!(srv_blocker.target, "blocker.test:443");
        let got = srv_blocker.recv_chunk().await.unwrap().unwrap();
        assert_eq!(got.as_ref(), b"after-early-drops");
        assert!(srv_blocker.recv_chunk().await.is_err());
        drop(srv_blocker);

        // Wait briefly to ensure no extra OPEN frames arrive on the server.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), server_mux.accept())
                .await
                .is_err(),
            "dropped early streams must NEVER be accepted by the server"
        );

        let frames = sent.lock().unwrap();
        assert!(
            !frames.iter().any(|f| {
                (f.stream_id == early_tcp_id || f.stream_id == early_udp_id)
                    && base_type(f.ftype) == FrameType::Open as u8
            }),
            "OPEN must NEVER be sent on the wire for streams dropped before writer processed Command::Open"
        );
        assert_eq!(
            client_mux.active_stream_count(),
            0,
            "client streams map must have 0 entries (no leaked dead sink)"
        );
        assert_eq!(
            server_mux.active_stream_count(),
            0,
            "server streams map must have 0 entries"
        );
    }

    #[tokio::test]
    async fn drop_after_insert_without_close_or_reset_notifies_peer_and_frees_slot_preserving_sibling()
     {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW;
        let h = Hello::new(1, 1, caps);
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            Mux::start(r, w, h, Role::Server).await.unwrap()
        });

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (c_r, c_w) = sess.into_halves();
        let mut client_mux = Mux::start(c_r, c_w, h, Role::Client).await.unwrap();
        let mut server_mux = srv.await.unwrap();

        let s_abandoned = client_mux.open("abandoned.test:443").await.unwrap();
        let s_sibling = client_mux.open("sibling.test:443").await.unwrap();
        let abandoned_id = s_abandoned.id();
        let sibling_id = s_sibling.id();

        let srv_abandoned = server_mux.accept().await.unwrap();
        let srv_sibling = server_mux.accept().await.unwrap();

        // Exchange 1 frame on both streams so both are registered on client and server.
        s_abandoned
            .send(Bytes::from_static(b"ping-a"))
            .await
            .unwrap();
        assert_eq!(
            srv_abandoned.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"ping-a"
        );
        srv_abandoned
            .send(Bytes::from_static(b"pong-a"))
            .await
            .unwrap();
        assert_eq!(
            s_abandoned.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"pong-a"
        );

        s_sibling.send(Bytes::from_static(b"ping-s")).await.unwrap();
        assert_eq!(
            srv_sibling.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"ping-s"
        );
        assert_eq!(client_mux.active_stream_count(), 2);
        assert_eq!(server_mux.active_stream_count(), 2);

        // Drop `s_abandoned` WITHOUT calling close() or reset().
        drop(s_abandoned);
        assert!(
            !client_mux.contains_stream(abandoned_id),
            "dropping stream must remove local map entry synchronously"
        );

        // Remote peer MUST observe closure promptly and free its stream slot!
        let peer_res = tokio::time::timeout(Duration::from_secs(1), srv_abandoned.recv_chunk())
            .await
            .expect("remote peer must observe closure promptly when stream is dropped unclosed");
        assert!(
            peer_res.is_err(),
            "unclosed stream drop must abort remote peer stream with Closed, got {peer_res:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while server_mux.contains_stream(abandoned_id) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("remote peer must free its stream slot promptly");
        assert_eq!(server_mux.active_stream_count(), 1);
        drop(srv_abandoned);

        // Also verify reverse direction: server drops an accepted stream without close()/reset().
        let s_rev = client_mux.open("rev-abandoned.test:443").await.unwrap();
        let rev_id = s_rev.id();
        let srv_rev = server_mux.accept().await.unwrap();
        s_rev.send(Bytes::from_static(b"hi-rev")).await.unwrap();
        assert_eq!(
            srv_rev.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"hi-rev"
        );
        drop(srv_rev);
        let rev_res = tokio::time::timeout(Duration::from_secs(1), s_rev.recv_chunk())
            .await
            .expect("client must observe closure promptly when server drops accepted stream");
        assert!(rev_res.is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            while client_mux.contains_stream(rev_id) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("client must free its stream slot promptly");
        drop(s_rev);

        // Sibling stream must stay completely healthy throughout!
        assert!(client_mux.contains_stream(sibling_id));
        assert!(server_mux.contains_stream(sibling_id));
        srv_sibling
            .send(Bytes::from_static(b"sibling-ok"))
            .await
            .unwrap();
        assert_eq!(
            s_sibling.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"sibling-ok"
        );
        s_sibling.shutdown_write().await.unwrap();
        assert!(srv_sibling.recv_chunk().await.unwrap().is_none());
        srv_sibling.shutdown_write().await.unwrap();
        assert!(s_sibling.recv_chunk().await.unwrap().is_none());
        s_sibling.close().await.unwrap();
        srv_sibling.close().await.unwrap();
        drop(s_sibling);
        drop(srv_sibling);

        tokio::time::timeout(Duration::from_secs(1), async {
            while client_mux.active_stream_count() > 0 || server_mux.active_stream_count() > 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("both stream maps must drain to 0 after sibling closes");
    }

    #[tokio::test]
    async fn drop_after_graceful_close_or_dual_fin_preserves_ordered_data_without_abortive_vip_close()
     {
        struct GatedForwardWriter<W> {
            inner: W,
            sent: Arc<Mutex<Vec<Frame>>>,
            arm_pause: Arc<AtomicBool>,
            paused: Arc<Notify>,
            release: Arc<Notify>,
        }
        impl<W: FrameWrite + Send> FrameWrite for GatedForwardWriter<W> {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if self
                    .arm_pause
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    self.paused.notify_one();
                    self.release.notified().await;
                }
                self.sent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(frame.clone());
                self.inner.write_frame(frame).await
            }
        }

        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW;
        let h = Hello::new(1, 1, caps);
        let server_kp = generate_keypair().unwrap();
        let server_pub = server_kp.public.clone();
        let server_priv = server_kp.private.clone();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let srv_sent = Arc::new(Mutex::new(Vec::new()));
        let srv_arm_pause = Arc::new(AtomicBool::new(false));
        let srv_paused = Arc::new(Notify::new());
        let srv_release = Arc::new(Notify::new());

        let srv_sent_c = srv_sent.clone();
        let srv_arm_c = srv_arm_pause.clone();
        let srv_paused_c = srv_paused.clone();
        let srv_release_c = srv_release.clone();
        let srv = tokio::spawn(async move {
            let sess = Session::accept(s_io, &server_priv, PROTOCOL_MAJOR)
                .await
                .unwrap();
            let (r, w) = sess.into_halves();
            Mux::start(
                r,
                GatedForwardWriter {
                    inner: w,
                    sent: srv_sent_c,
                    arm_pause: srv_arm_c,
                    paused: srv_paused_c,
                    release: srv_release_c,
                },
                h,
                Role::Server,
            )
            .await
            .unwrap()
        });

        let cli_sent = Arc::new(Mutex::new(Vec::new()));
        let cli_arm_pause = Arc::new(AtomicBool::new(false));
        let cli_paused = Arc::new(Notify::new());
        let cli_release = Arc::new(Notify::new());

        let client_kp = generate_keypair().unwrap();
        let sess = Session::connect(c_io, &server_pub, &client_kp.private, PROTOCOL_MAJOR)
            .await
            .unwrap();
        let (c_r, c_w) = sess.into_halves();
        let mut client_mux = Mux::start(
            c_r,
            GatedForwardWriter {
                inner: c_w,
                sent: cli_sent.clone(),
                arm_pause: cli_arm_pause.clone(),
                paused: cli_paused.clone(),
                release: cli_release.clone(),
            },
            h,
            Role::Client,
        )
        .await
        .unwrap();
        let mut server_mux = srv.await.unwrap();

        // Part 1: Drop immediately after graceful `send() + close()` while writer is paused.
        // Ordered DATA + CLOSE on `bulk` must NOT be overtaken by an abortive VIP CLOSE.
        let s1 = client_mux.open("graceful-drop.test:443").await.unwrap();
        let s1_id = s1.id();
        let srv_s1 = server_mux.accept().await.unwrap();
        let payload1: Vec<u8> = (0..64 * 1024 + 17)
            .map(|i| ((i * 31 + 5) & 0xff) as u8)
            .collect();

        cli_arm_pause.store(true, Ordering::Release);
        s1.send(Bytes::from_static(b"head")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), cli_paused.notified())
            .await
            .expect("client writer must pause on s1 head");
        s1.send(Bytes::from(payload1.clone())).await.unwrap();
        s1.close().await.unwrap();
        drop(s1); // Drop while 64 KiB + CLOSE are still queued in `bulk`!

        cli_release.notify_one();
        let mut got1 = Vec::new();
        while let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_secs(2), srv_s1.recv_chunk())
                .await
                .expect("server must receive all s1 chunks")
        {
            got1.extend_from_slice(&chunk);
        }
        let mut expected1 = b"head".to_vec();
        expected1.extend_from_slice(&payload1);
        assert_eq!(
            got1, expected1,
            "dropping s1 after close() must not overtake bulk DATA"
        );
        let s1_closes = cli_sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.stream_id == s1_id && base_type(f.ftype) == FrameType::Close as u8)
            .count();
        assert_eq!(s1_closes, 1, "must emit exactly ONE CLOSE for s1");
        drop(srv_s1);

        // Part 2: Dual-FIN drop without calling close(): server reads client FIN
        // (`remote_fin_received == true`), pauses server writer, queues 64 KiB + `shutdown_write()`
        // (`local_fin_queued == true`), and drops `srv_s2` without calling `close()`.
        // ZERO CLOSE frames may overtake DATA + FIN; client must observe full payload + Ok(None).
        let s2 = client_mux.open("dualfin-drop.test:443").await.unwrap();
        let s2_id = s2.id();
        let srv_s2 = server_mux.accept().await.unwrap();
        s2.send(Bytes::from_static(b"req")).await.unwrap();
        s2.shutdown_write().await.unwrap();
        assert_eq!(srv_s2.recv_chunk().await.unwrap().unwrap().as_ref(), b"req");
        assert!(srv_s2.recv_chunk().await.unwrap().is_none());

        let payload2: Vec<u8> = (0..64 * 1024 + 29)
            .map(|i| ((i * 19 + 3) & 0xff) as u8)
            .collect();
        srv_arm_pause.store(true, Ordering::Release);
        srv_s2.send(Bytes::from_static(b"r0")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), srv_paused.notified())
            .await
            .expect("server writer must pause on s2 head");
        srv_s2.send(Bytes::from(payload2.clone())).await.unwrap();
        srv_s2.shutdown_write().await.unwrap();
        drop(srv_s2); // Drop without calling close() while DATA + FIN are queued in `bulk`!

        srv_release.notify_one();
        let mut got2 = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), s2.recv_chunk())
            .await
            .expect("client must receive full dual-FIN response")
            .expect("dual-FIN drop must NOT send abortive CLOSE")
        {
            got2.extend_from_slice(&chunk);
        }
        let mut expected2 = b"r0".to_vec();
        expected2.extend_from_slice(&payload2);
        assert_eq!(got2, expected2);
        let s2_closes = srv_sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.stream_id == s2_id && base_type(f.ftype) == FrameType::Close as u8)
            .count();
        assert_eq!(
            s2_closes, 0,
            "clean dual-FIN drop must emit ZERO CLOSE frames"
        );
        drop(s2);

        // Part 3: Early drop right after `open() -> send() -> close()` BEFORE writer runs OPEN:
        // OPEN + DATA + CLOSE must still flush to peer cleanly while client map stays clean.
        cli_arm_pause.store(true, Ordering::Release);
        let s_gate = client_mux.open("gate.test:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), cli_paused.notified())
            .await
            .expect("client writer must pause on gate OPEN");
        let s3 = client_mux.open("fast-graceful.test:443").await.unwrap();
        s3.send(Bytes::from_static(b"fast-payload")).await.unwrap();
        s3.close().await.unwrap();
        drop(s3);
        s_gate.close().await.unwrap();
        drop(s_gate);

        cli_release.notify_one();
        let srv_gate = server_mux.accept().await.unwrap();
        assert_eq!(srv_gate.target, "gate.test:443");
        drop(srv_gate);
        let srv_s3 = tokio::time::timeout(Duration::from_secs(2), server_mux.accept())
            .await
            .expect("gracefully closed early-dropped stream must still open and deliver")
            .unwrap();
        assert_eq!(srv_s3.target, "fast-graceful.test:443");
        assert_eq!(
            srv_s3.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"fast-payload"
        );
        assert!(srv_s3.recv_chunk().await.is_err());
        drop(srv_s3);

        tokio::time::timeout(Duration::from_secs(1), async {
            while client_mux.active_stream_count() > 0 || server_mux.active_stream_count() > 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("both stream maps must drain cleanly to 0");
    }

    #[tokio::test]
    async fn malformed_non_empty_fin_and_non_4_byte_window_update_are_ignored_and_counted() {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        // Part 1 (M2): Non-empty FIN payload MUST be ignored/dropped (never ending the stream),
        // while subsequent DATA and a valid empty FIN continue working normally.
        {
            let h = Hello::new(1, 1, CAP_FLOWCONTROL | CAP_HALF_CLOSE);
            let frames = VecDeque::from([
                hello_frame(h),
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"m2-fin.test:443"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"before-bad-fin"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Fin as u8,
                    payload: Bytes::from_static(b"unexpected-fin-payload"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"after-bad-fin"),
                },
                Frame {
                    stream_id: 1,
                    ftype: FrameType::Fin as u8,
                    payload: Bytes::new(),
                },
            ]);
            let mut mux = Mux::start(
                ScriptedThenSilent { frames },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h,
                Role::Server,
            )
            .await
            .unwrap();
            let s = mux.accept().await.unwrap();
            assert_eq!(
                s.recv_chunk().await.unwrap().unwrap().as_ref(),
                b"before-bad-fin"
            );
            let after = s
                .recv_chunk()
                .await
                .expect("malformed non-empty FIN must not reset stream")
                .expect("malformed non-empty FIN must be ignored and NOT produce premature EOF");
            assert_eq!(after.as_ref(), b"after-bad-fin");
            assert!(
                s.recv_chunk().await.unwrap().is_none(),
                "subsequent valid empty FIN must still produce clean EOF"
            );
            let snap = mux.diagnostics().snapshot();
            assert_eq!(
                snap.fin_frames_received, 1,
                "only the valid empty FIN should count toward fin_frames_received"
            );
            assert_eq!(
                snap.malformed_control_frames_dropped, 1,
                "non-empty FIN must increment malformed_control_frames_dropped"
            );
            assert!(!*mux.closed_receiver().borrow());
        }

        // Part 2 (M5): WindowUpdate payload length MUST be strictly == 4 (reject 0, 3, 5, 8 B).
        {
            let h = Hello::new(1, 1, CAP_FLOWCONTROL);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(32);
            in_tx.send(hello_frame(h)).await.unwrap();
            let mut mux = Mux::start(
                ChannelReader { rx: in_rx },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h,
                Role::Client,
            )
            .await
            .unwrap();
            let s = mux.open("m5-wu.test:443").await.unwrap();
            let sid = s.id();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !mux.contains_stream(sid) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();

            s.send(Bytes::from(vec![0x5Au8; 32_768])).await.unwrap();
            let expected_after_send = LEGACY_INIT_WINDOW - 32_768;
            assert_eq!(s.available_credit(), Some(expected_after_send));

            // Send 0-byte, 3-byte, 5-byte, and 8-byte malformed WindowUpdates.
            for bad_payload in [
                Bytes::new(),
                Bytes::from_static(&[0x00, 0x00, 0x40]),
                Bytes::from_static(&[0x00, 0x00, 0x40, 0x00, 0xFF]),
                Bytes::from_static(&[0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x01]),
            ] {
                in_tx
                    .send(Frame {
                        stream_id: sid,
                        ftype: FrameType::WindowUpdate as u8,
                        payload: bad_payload,
                    })
                    .await
                    .unwrap();
            }
            // Send a DATA barrier frame so we know the reader processed all 4 malformed WUs.
            in_tx
                .send(Frame {
                    stream_id: sid,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"wu-barrier"),
                })
                .await
                .unwrap();
            assert_eq!(
                s.recv_chunk().await.unwrap().unwrap().as_ref(),
                b"wu-barrier"
            );
            assert_eq!(
                s.available_credit(),
                Some(expected_after_send),
                "malformed WindowUpdate frames (len != 4) must NOT grant any credit"
            );
            let snap_bad = mux.diagnostics().snapshot();
            assert_eq!(snap_bad.window_updates_received, 0);
            assert_eq!(
                snap_bad.malformed_control_frames_dropped, 4,
                "all 4 malformed WindowUpdate frames (0/3/5/8 B) must be counted"
            );

            // A valid exact 4-byte WindowUpdate MUST still refill credit cleanly.
            in_tx.send(window_update_frame(sid, 32_768)).await.unwrap();
            in_tx
                .send(Frame {
                    stream_id: sid,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::from_static(b"wu-ok"),
                })
                .await
                .unwrap();
            assert_eq!(s.recv_chunk().await.unwrap().unwrap().as_ref(), b"wu-ok");
            assert_eq!(s.available_credit(), Some(LEGACY_INIT_WINDOW));
            assert_eq!(mux.diagnostics().snapshot().window_updates_received, 1);
            assert_eq!(
                mux.diagnostics()
                    .snapshot()
                    .malformed_control_frames_dropped,
                4
            );
        }
    }

    #[tokio::test]
    async fn rx_evict_and_abort_reclaims_all_bytes_and_sibling_drain_recheck_avoids_unnecessary_eviction()
     {
        // Part 1 (M4): RxBuffer::evict_and_abort drains via std::mem::take without temp Vec and
        // synchronously reclaims 100% of per-stream and session buffered bytes.
        let (tx, _rx) = mpsc::channel(16);
        let cmd_tx = CommandTx {
            vip: tx.clone(),
            bulk: tx,
        };
        let session_buf = Arc::new(AtomicUsize::new(0));
        let streams: Streams = Arc::new(Mutex::new(HashMap::new()));
        let diag = Arc::new(MuxDiagnostics::new(false));
        let (s1, sink1) = new_stream(
            1,
            "heavy.test:443".into(),
            StreamKind::Tcp,
            cmd_tx.clone(),
            true,
            MuxFlowControlConfig::default(),
            true,
            session_buf.clone(),
            Some(streams.clone()),
            None,
            PendingCloses::new(),
            diag.clone(),
            false,
        );
        let (s3, sink3) = new_stream(
            3,
            "short.test:443".into(),
            StreamKind::Tcp,
            cmd_tx,
            true,
            MuxFlowControlConfig::default(),
            true,
            session_buf.clone(),
            Some(streams.clone()),
            None,
            PendingCloses::new(),
            diag,
            false,
        );
        streams.lock().unwrap().insert(1, sink1.clone());
        streams.lock().unwrap().insert(3, sink3.clone());

        for _ in 0..8 {
            let (chunk, _, _) = AccountedChunk::new(
                Bytes::from(vec![0x11u8; 4096]),
                sink1.buffered.clone(),
                session_buf.clone(),
            );
            assert_eq!(sink1.rx.push_data(chunk), PushOutcome::Pushed);
        }
        assert_eq!(sink1.buffered.load(Ordering::Acquire), 32_768);
        assert_eq!(session_buf.load(Ordering::Acquire), 32_768);

        // Part 2 (M4): When session_buffered <= max_session_buffered (e.g. sibling just drained
        // down to the cap right before eviction), select_session_cap_eviction_victim MUST NOT
        // evict the sibling stream!
        assert!(
            select_session_cap_eviction_victim(&streams, &session_buf, 32_768, 3, 1024).is_none(),
            "must NOT evict sibling once session_buffered <= max_session_buffered"
        );
        assert!(
            streams.lock().unwrap().contains_key(&1),
            "sibling stream 1 must remain intact in streams map when session_buffered <= cap"
        );

        // When session_buffered > max_session_buffered, eviction selects and removes stream 1.
        let (vid, vbuf, vsink, sess_at_evict) =
            select_session_cap_eviction_victim(&streams, &session_buf, 32_767, 3, 1024)
                .expect("must select heavy sibling when session_buffered > cap");
        assert_eq!(vid, 1);
        assert_eq!(vbuf, 32_768);
        assert_eq!(sess_at_evict, 32_768);
        vsink.evict_for_session_cap();
        assert_eq!(sink1.buffered.load(Ordering::Acquire), 0);
        assert_eq!(session_buf.load(Ordering::Acquire), 0);
        assert!(matches!(s1.recv_chunk().await, Err(Error::Closed)));
        drop(s1);
        drop(s3);
    }

    // -----------------------------------------------------------------------------------------
    // Round-3 Deep Audit Regression Suite: H1 (OPEN ordering), H2 (PendingCloses zero-drop &
    // VIP interleaving), and M1 (Unified StreamLifecycle across unilateral FIN, full-bulk drop,
    // and eviction single-CLOSE).
    // -----------------------------------------------------------------------------------------

    struct MemFrameReader {
        rx: mpsc::Receiver<Frame>,
    }
    impl FrameRead for MemFrameReader {
        async fn read_frame(&mut self) -> crate::Result<Frame> {
            self.rx.recv().await.ok_or(Error::Closed)
        }
    }

    struct MemGatedFrameWriter {
        tx: mpsc::Sender<Frame>,
        sent: Arc<Mutex<Vec<Frame>>>,
        arm_pause: Arc<AtomicBool>,
        paused: Arc<Notify>,
        release: Arc<Notify>,
    }
    impl FrameWrite for MemGatedFrameWriter {
        async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
            if self
                .arm_pause
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.paused.notify_one();
                self.release.notified().await;
            }
            self.sent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(frame.clone());
            self.tx.send(frame.clone()).await.map_err(|_| Error::Closed)
        }
    }

    struct MemFramePipeControl {
        sent: Arc<Mutex<Vec<Frame>>>,
        arm_pause: Arc<AtomicBool>,
        paused: Arc<Notify>,
        release: Arc<Notify>,
    }

    async fn start_mem_mux_pair(
        hello: Hello,
        cli_opts: MuxOptions,
        srv_opts: MuxOptions,
        chan_cap: usize,
    ) -> (Mux, MemFramePipeControl, Mux, MemFramePipeControl) {
        let (c2s_tx, c2s_rx) = mpsc::channel::<Frame>(chan_cap);
        let (s2c_tx, s2c_rx) = mpsc::channel::<Frame>(chan_cap);

        let cli_ctrl = MemFramePipeControl {
            sent: Arc::new(Mutex::new(Vec::new())),
            arm_pause: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };
        let srv_ctrl = MemFramePipeControl {
            sent: Arc::new(Mutex::new(Vec::new())),
            arm_pause: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };

        let cli_w = MemGatedFrameWriter {
            tx: c2s_tx,
            sent: cli_ctrl.sent.clone(),
            arm_pause: cli_ctrl.arm_pause.clone(),
            paused: cli_ctrl.paused.clone(),
            release: cli_ctrl.release.clone(),
        };
        let srv_w = MemGatedFrameWriter {
            tx: s2c_tx,
            sent: srv_ctrl.sent.clone(),
            arm_pause: srv_ctrl.arm_pause.clone(),
            paused: srv_ctrl.paused.clone(),
            release: srv_ctrl.release.clone(),
        };

        let srv_task = tokio::spawn(async move {
            Mux::start_with_options(
                MemFrameReader { rx: c2s_rx },
                srv_w,
                hello,
                Role::Server,
                srv_opts,
            )
            .await
            .unwrap()
        });
        let cli_mux = Mux::start_with_options(
            MemFrameReader { rx: s2c_rx },
            cli_w,
            hello,
            Role::Client,
            cli_opts,
        )
        .await
        .unwrap();
        let srv_mux = srv_task.await.unwrap();
        (cli_mux, cli_ctrl, srv_mux, srv_ctrl)
    }

    #[tokio::test]
    async fn h1_concurrent_opens_never_allow_data_fin_or_close_to_overtake_open() {
        #[derive(Clone, Copy, Debug)]
        enum FirstAction {
            Data,
            Fin,
            Close,
        }

        const DUMMY_PC_BASE: u32 = 100_001;

        for &open_count in &[7usize, 8, 9, 17] {
            for &busy_pending_closes in &[false, true] {
                for &qos_on in &[true, false] {
                    for &action in &[FirstAction::Data, FirstAction::Fin, FirstAction::Close] {
                        let caps = CAP_FLOWCONTROL
                            | CAP_HALF_CLOSE
                            | CAP_EXTENDED_WINDOW
                            | if qos_on { CAP_QOS_VIP } else { 0 };
                        let h = Hello::new(1, 1, caps);
                        let opts = MuxOptions {
                            qos_vip: qos_on,
                            ..MuxOptions::default()
                        };
                        let (mut client_mux, cli_ctrl, mut server_mux, _srv_ctrl) =
                            start_mem_mux_pair(h, opts, opts, 512).await;

                        // Stall client writer on a gate stream's OPEN frame so all N concurrent
                        // opens + first bulk frame + optional busy PendingCloses queue up together.
                        cli_ctrl.arm_pause.store(true, Ordering::Release);
                        let s_gate = client_mux.open("h1-gate.test:443").await.unwrap();
                        let gate_id = s_gate.id();
                        tokio::time::timeout(Duration::from_secs(1), cli_ctrl.paused.notified())
                            .await
                            .expect("client writer must pause on gate OPEN");

                        if busy_pending_closes {
                            for k in 0..10u32 {
                                assert_eq!(
                                    client_mux.push_pending_close_for_test(DUMMY_PC_BASE + k * 2),
                                    PushCloseOutcome::Queued
                                );
                            }
                        }

                        let mut opened = Vec::with_capacity(open_count);
                        for i in 0..open_count {
                            let s = client_mux
                                .open(&format!("h1-n{open_count}-s{i}.test:443"))
                                .await
                                .unwrap();
                            opened.push(s);
                        }
                        let target_idx = open_count - 1;
                        let target_id = opened[target_idx].id();
                        let expected_payload =
                            format!("h1-payload-n{open_count}-id{target_id}-qos{qos_on}");

                        match action {
                            FirstAction::Data => {
                                opened[target_idx]
                                    .send(Bytes::from(expected_payload.clone()))
                                    .await
                                    .unwrap();
                            }
                            FirstAction::Fin => {
                                opened[target_idx].shutdown_write().await.unwrap();
                            }
                            FirstAction::Close => {
                                opened[target_idx].close().await.unwrap();
                            }
                        }
                        s_gate.close().await.unwrap();
                        drop(s_gate);

                        // Unpause writer and accept gate + all N streams on server.
                        cli_ctrl.release.notify_one();

                        let mut server_streams: HashMap<u32, Stream> =
                            HashMap::with_capacity(open_count + 1);
                        for _ in 0..=open_count {
                            let st =
                                tokio::time::timeout(Duration::from_secs(2), server_mux.accept())
                                    .await
                                    .expect("server must accept all opened streams")
                                    .unwrap();
                            server_streams.insert(st.id(), st);
                        }

                        // Drain gate stream cleanly.
                        let srv_gate = server_streams.remove(&gate_id).unwrap();
                        assert!(
                            tokio::time::timeout(Duration::from_secs(1), srv_gate.recv_chunk())
                                .await
                                .unwrap()
                                .is_err()
                        );
                        drop(srv_gate);

                        // Verify target stream outcome with zero lost bytes.
                        let srv_target = server_streams.remove(&target_id).unwrap();
                        match action {
                            FirstAction::Data => {
                                let got = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    srv_target.recv_chunk(),
                                )
                                .await
                                .expect("server must receive first DATA without late drop")
                                .expect("target stream must not reset")
                                .expect("target stream must receive payload");
                                assert_eq!(got.as_ref(), expected_payload.as_bytes());
                                opened[target_idx].close().await.unwrap();
                                assert!(
                                    tokio::time::timeout(
                                        Duration::from_secs(1),
                                        srv_target.recv_chunk()
                                    )
                                    .await
                                    .unwrap()
                                    .is_err()
                                );
                            }
                            FirstAction::Fin => {
                                assert!(
                                    tokio::time::timeout(
                                        Duration::from_secs(2),
                                        srv_target.recv_chunk()
                                    )
                                    .await
                                    .expect("server must observe clean remote FIN")
                                    .unwrap()
                                    .is_none(),
                                    "first FIN must arrive after OPEN as clean EOF"
                                );
                                srv_target
                                    .send(Bytes::from_static(b"fin-ack"))
                                    .await
                                    .unwrap();
                                srv_target.shutdown_write().await.unwrap();
                                let reply = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    opened[target_idx].recv_chunk(),
                                )
                                .await
                                .unwrap()
                                .unwrap()
                                .unwrap();
                                assert_eq!(reply.as_ref(), b"fin-ack");
                                assert!(opened[target_idx].recv_chunk().await.unwrap().is_none());
                            }
                            FirstAction::Close => {
                                assert!(
                                    tokio::time::timeout(
                                        Duration::from_secs(2),
                                        srv_target.recv_chunk()
                                    )
                                    .await
                                    .expect("server must observe CLOSE cleanly after OPEN")
                                    .is_err()
                                );
                            }
                        }
                        drop(srv_target);

                        // Verify every sibling stream transfers data cleanly and closes.
                        for (idx, cli_s) in opened.iter().enumerate() {
                            if idx == target_idx {
                                continue;
                            }
                            let sid = cli_s.id();
                            let msg = format!("sib-{sid}");
                            cli_s.send(Bytes::from(msg.clone())).await.unwrap();
                            cli_s.close().await.unwrap();
                            let srv_s = server_streams.remove(&sid).unwrap();
                            let got =
                                tokio::time::timeout(Duration::from_secs(2), srv_s.recv_chunk())
                                    .await
                                    .unwrap()
                                    .unwrap()
                                    .unwrap();
                            assert_eq!(got.as_ref(), msg.as_bytes());
                            assert!(
                                tokio::time::timeout(Duration::from_secs(1), srv_s.recv_chunk())
                                    .await
                                    .unwrap()
                                    .is_err()
                            );
                            drop(srv_s);
                        }
                        drop(opened);

                        // Wait for both maps to drain completely to 0.
                        tokio::time::timeout(Duration::from_secs(2), async {
                            while client_mux.active_stream_count() > 0
                                || client_mux.pending_open_len() > 0
                                || server_mux.active_stream_count() > 0
                            {
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                        })
                        .await
                        .expect("both stream maps and pending_opens must clean up to 0");

                        // Assert strict wire invariant: OPEN(id) ALWAYS first & emitted once!
                        let frames = cli_ctrl.sent.lock().unwrap().clone();
                        let mut open_counts: HashMap<u32, usize> = HashMap::new();
                        for f in &frames {
                            let bt = base_type(f.ftype);
                            if f.stream_id == 0 || f.stream_id >= DUMMY_PC_BASE {
                                continue;
                            }
                            if bt == FrameType::Open as u8 {
                                let count = open_counts.entry(f.stream_id).or_insert(0);
                                *count += 1;
                                assert_eq!(
                                    *count, 1,
                                    "duplicate OPEN on wire for stream_id={} (N={open_count}, busy_pc={busy_pending_closes}, qos={qos_on}, action={action:?})",
                                    f.stream_id
                                );
                            } else {
                                assert!(
                                    open_counts.contains_key(&f.stream_id),
                                    "frame type {bt} overtook OPEN for stream_id={} (N={open_count}, busy_pc={busy_pending_closes}, qos={qos_on}, action={action:?})",
                                    f.stream_id
                                );
                            }
                        }
                        assert_eq!(
                            server_mux
                                .diagnostics()
                                .snapshot()
                                .late_data_after_close_dropped,
                            0,
                            "zero late drops allowed (N={open_count}, busy_pc={busy_pending_closes}, qos={qos_on}, action={action:?})"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn h2_paired_300_rejection_flood_delivers_all_closes_and_preserves_neighbor_window_progress()
     {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let fc = MuxFlowControlConfig {
            init_window: 64 * 1024,
            window_threshold: 16 * 1024,
            max_window_update: 64 * 1024,
            max_outbound_window_update: 64 * 1024,
            max_buffered: 512 * 1024,
            max_session_buffered: 1024 * 1024,
            rx_channel_slots: 256,
        };
        let cli_opts = MuxOptions::default().with_flow_control(fc);
        let srv_opts = MuxOptions::default()
            .with_flow_control(fc)
            .with_max_concurrent_peer_streams(2);

        let (mut client_mux, _cli_ctrl, mut server_mux, srv_ctrl) =
            start_mem_mux_pair(h, cli_opts, srv_opts, 1024).await;
        let cli_closed = client_mux.closed_receiver();
        let srv_closed = server_mux.closed_receiver();

        // Fill the server's 2 allowed peer-stream slots: 1 healthy TCP neighbor + 1 VIP filler.
        let s_neighbor = client_mux.open("neighbor.test:443").await.unwrap();
        let neighbor_id = s_neighbor.id();
        let s_vip_filler = client_mux.open_datagram("198.51.100.1:53").await.unwrap();
        let srv_neighbor = server_mux.accept().await.unwrap();
        let srv_vip_filler = server_mux.accept().await.unwrap();

        // Pre-deliver 32 KiB on the healthy neighbor stream so `srv_neighbor` can emit a
        // `WindowUpdate` into `vip_rx` right before we finish saturating server VIP.
        let pre_chunk = vec![0xA5u8; 32 * 1024];
        s_neighbor
            .send(Bytes::from(pre_chunk.clone()))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while srv_neighbor.buffered_bytes() < pre_chunk.len() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("pre_chunk must reach server neighbor RX buffer");

        // Pause server writer on first VIP filler datagram, fill 248 VIP slots, then drain
        // pre_chunk on srv_neighbor (queuing WindowUpdate at VIP slot 249), then fill remaining
        // 7 VIP slots so server VIP is 100% saturated (256/256).
        srv_ctrl.arm_pause.store(true, Ordering::Release);
        srv_vip_filler.send(Bytes::from_static(b"p")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), srv_ctrl.paused.notified())
            .await
            .expect("server writer must pause on first VIP datagram");
        for _ in 0..248 {
            srv_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
        }
        let mut pre_got = Vec::with_capacity(pre_chunk.len());
        while pre_got.len() < pre_chunk.len() {
            pre_got.extend_from_slice(&srv_neighbor.recv_chunk().await.unwrap().unwrap());
        }
        assert_eq!(pre_got, pre_chunk);
        for _ in 0..7 {
            srv_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
        }

        // Flood 300 unique excess OPENs (256 + 44 beyond PENDING_CLOSE_QUEUE_CAP) from client!
        const REJECT_TOTAL: usize = 300;
        let mut rejected_streams = Vec::with_capacity(REJECT_TOTAL);
        let mut rejected_ids = HashSet::with_capacity(REJECT_TOTAL);
        for i in 0..REJECT_TOTAL {
            let s = client_mux
                .open(&format!("flood-{i}.test:443"))
                .await
                .unwrap();
            rejected_ids.insert(s.id());
            rejected_streams.push(s);
        }

        // Wait until server reader hits PendingCloses(256) and enters backpressure wait.
        tokio::time::timeout(Duration::from_secs(2), async {
            while server_mux
                .diagnostics()
                .snapshot()
                .pending_close_backpressure_waits
                < 1
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("server reader must enter PendingCloses backpressure");
        tokio::time::sleep(Duration::from_millis(5)).await;
        let paused_snap = server_mux.diagnostics().snapshot();
        assert_eq!(server_mux.pending_close_len(), PENDING_CLOSE_QUEUE_CAP);
        assert!(paused_snap.oldest_pending_close_age_us > 0);
        assert_eq!(paused_snap.reject_close_overflow_dropped, 0);

        // Simultaneously pump 256 KiB (4 full 64 KiB windows!) across the live neighbor stream
        // while releasing the server writer to drain all 300 rejected CLOSEs + VIP + WindowUpdates.
        const NEIGHBOR_BYTES: usize = 256 * 1024;
        let neighbor_payload: Vec<u8> = (0..NEIGHBOR_BYTES)
            .map(|i| ((i * 29 + 7) & 0xff) as u8)
            .collect();
        let expected_neighbor = neighbor_payload.clone();

        let cli_neighbor_task = tokio::spawn(async move {
            s_neighbor
                .send(Bytes::from(neighbor_payload))
                .await
                .unwrap();
            s_neighbor.shutdown_write().await.unwrap();
            let ack = s_neighbor.recv_chunk().await.unwrap().unwrap();
            assert_eq!(ack.as_ref(), b"neighbor-ok");
            assert!(s_neighbor.recv_chunk().await.unwrap().is_none());
        });
        let srv_neighbor_task = tokio::spawn(async move {
            let mut got = Vec::with_capacity(NEIGHBOR_BYTES);
            while let Some(chunk) = srv_neighbor.recv_chunk().await.unwrap() {
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, expected_neighbor);
            srv_neighbor
                .send(Bytes::from_static(b"neighbor-ok"))
                .await
                .unwrap();
            srv_neighbor.shutdown_write().await.unwrap();
        });

        // Release server writer!
        srv_ctrl.release.notify_one();

        // Verify EVERY SINGLE ONE of the 300 unique rejected streams receives terminal CLOSE!
        let mut received_reject_ids = HashSet::with_capacity(REJECT_TOTAL);
        for s in rejected_streams {
            let sid = s.id();
            let res = tokio::time::timeout(Duration::from_secs(5), s.recv_chunk())
                .await
                .unwrap_or_else(|_| {
                    panic!("rejected stream_id={sid} hung forever without terminal CLOSE")
                });
            assert!(
                res.is_err(),
                "rejected stream_id={sid} must terminate with Err(Closed), got {res:?}"
            );
            received_reject_ids.insert(sid);
        }
        assert_eq!(received_reject_ids, rejected_ids);

        // Verify healthy neighbor stream completed all 4 window rounds without starvation!
        tokio::time::timeout(Duration::from_secs(5), cli_neighbor_task)
            .await
            .expect("neighbor client stream must not starve during rejection flood")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), srv_neighbor_task)
            .await
            .expect("neighbor server stream must not starve during rejection flood")
            .unwrap();

        // Check VIP interleaving against PendingCloses in the server wire log:
        // WindowUpdates for `neighbor_id` must NOT be starved behind all 300 rejection CLOSEs.
        {
            let frames = srv_ctrl.sent.lock().unwrap();
            let first_wu_pos = frames
                .iter()
                .position(|f| {
                    f.stream_id == neighbor_id
                        && base_type(f.ftype) == FrameType::WindowUpdate as u8
                })
                .expect("neighbor must transmit WindowUpdate frames");
            let last_reject_close_pos = frames
                .iter()
                .rposition(|f| {
                    rejected_ids.contains(&f.stream_id)
                        && base_type(f.ftype) == FrameType::Close as u8
                })
                .expect("rejected streams must transmit CLOSE frames");
            assert!(
                first_wu_pos < last_reject_close_pos,
                "neighbor WindowUpdate (pos {first_wu_pos}) must interleave ahead of final rejection CLOSE (pos {last_reject_close_pos})"
            );
        }

        let srv_snap = server_mux.diagnostics().snapshot();
        let cli_snap = client_mux.diagnostics().snapshot();
        assert_eq!(srv_snap.open_rejected_capacity, REJECT_TOTAL as u64);
        assert_eq!(srv_snap.reject_close_overflow_dropped, 0);
        assert!(srv_snap.max_pending_close_age_us > 0);
        assert!(
            srv_snap.window_updates_written >= 8,
            "expected sustained WindowUpdates written, got {}",
            srv_snap.window_updates_written
        );
        assert!(
            cli_snap.window_updates_received >= 8,
            "expected sustained WindowUpdates received, got {}",
            cli_snap.window_updates_received
        );
        assert!(!*cli_closed.borrow());
        assert!(!*srv_closed.borrow());

        // Close filler stream and verify both stream maps drain to 0.
        s_vip_filler.close().await.unwrap();
        drop(s_vip_filler);
        drop(srv_vip_filler);
        tokio::time::timeout(Duration::from_secs(2), async {
            while client_mux.active_stream_count() > 0
                || server_mux.active_stream_count() > 0
                || server_mux.pending_close_len() > 0
            {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("both stream maps and pending_closes must drain to 0");
    }

    #[tokio::test(start_paused = true)]
    async fn h2_wedged_writer_during_pending_close_backpressure_closes_session_cleanly() {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }
        struct WedgeAfterArmWriter {
            arm_wedge: Arc<AtomicBool>,
            wedged: Arc<Notify>,
        }
        impl FrameWrite for WedgeAfterArmWriter {
            async fn write_frame(&mut self, _frame: &Frame) -> crate::Result<()> {
                if self.arm_wedge.load(Ordering::Acquire) {
                    self.wedged.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        }

        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | crate::version::CAP_DATAGRAM;
        let h = Hello::new(1, 1, caps);
        let (in_tx, in_rx) = mpsc::channel::<Frame>(PENDING_CLOSE_QUEUE_CAP + 16);
        in_tx.send(hello_frame(h)).await.unwrap();

        let arm_wedge = Arc::new(AtomicBool::new(false));
        let wedged = Arc::new(Notify::new());
        let mut mux = Mux::start_with_options(
            ChannelReader { rx: in_rx },
            WedgeAfterArmWriter {
                arm_wedge: arm_wedge.clone(),
                wedged: wedged.clone(),
            },
            h,
            Role::Server,
            MuxOptions::default().with_max_concurrent_peer_streams(1),
        )
        .await
        .unwrap();
        let mut closed = mux.closed_receiver();

        in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"udp:198.51.100.1:53"),
            })
            .await
            .unwrap();
        let s_filler = mux.accept().await.unwrap();

        // Wedge writer permanently, then fill all 256 VIP slots + 256 PendingCloses + 1 more OPEN.
        arm_wedge.store(true, Ordering::Release);
        s_filler.send(Bytes::from_static(b"w")).await.unwrap();
        wedged.notified().await;
        for _ in 0..256 {
            s_filler.send(Bytes::from_static(b"f")).await.unwrap();
        }
        for i in 0..=PENDING_CLOSE_QUEUE_CAP {
            in_tx
                .send(Frame {
                    stream_id: 3 + (i as u32) * 2,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"wedge.test:443"),
                })
                .await
                .unwrap();
        }

        // Let reader reach backpressure wait, then verify watchdog tears down the wedged session
        // once DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT elapses.
        tokio::time::timeout(
            DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT + Duration::from_secs(1),
            closed.wait_for(|v| *v),
        )
        .await
        .expect("wedged writer during PendingCloses backpressure must close session cleanly")
        .unwrap();

        let snap = mux.diagnostics().snapshot();
        assert_eq!(snap.pending_close_backpressure_waits, 1);
        assert_eq!(snap.pending_close_backpressure_timeouts, 1);
        assert_eq!(snap.reject_close_overflow_dropped, 0);
        drop(s_filler);
    }

    #[tokio::test]
    async fn m1_unilateral_fin_early_drop_suppresses_before_open_and_closes_cleanly_after_open() {
        let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW;
        let h = Hello::new(1, 1, caps);
        let opts = MuxOptions::default();
        let (mut client_mux, cli_ctrl, mut server_mux, _srv_ctrl) =
            start_mem_mux_pair(h, opts, opts, 256).await;

        // Part 1: `open() -> send() -> shutdown_write() -> drop()` BEFORE OPEN hits wire.
        // Writer MUST suppress OPEN, DATA, FIN, and CLOSE completely (zero wire frames, zero
        // ghost stream on peer, zero leaked entries in either map).
        cli_ctrl.arm_pause.store(true, Ordering::Release);
        let s_gate = client_mux.open("m1-gate.test:443").await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), cli_ctrl.paused.notified())
            .await
            .expect("client writer must pause on gate OPEN");

        let s_early_fin = client_mux
            .open("early-unilateral-fin.test:443")
            .await
            .unwrap();
        let early_fin_id = s_early_fin.id();
        s_early_fin
            .send(Bytes::from_static(b"dropped-before-open"))
            .await
            .unwrap();
        s_early_fin.shutdown_write().await.unwrap();
        drop(s_early_fin);

        s_gate.send(Bytes::from_static(b"gate-ok")).await.unwrap();
        s_gate.close().await.unwrap();
        drop(s_gate);

        cli_ctrl.release.notify_one();
        let srv_gate = tokio::time::timeout(Duration::from_secs(2), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_gate.target, "m1-gate.test:443");
        assert_eq!(
            srv_gate.recv_chunk().await.unwrap().unwrap().as_ref(),
            b"gate-ok"
        );
        assert!(srv_gate.recv_chunk().await.is_err());
        drop(srv_gate);

        assert!(
            tokio::time::timeout(Duration::from_millis(50), server_mux.accept())
                .await
                .is_err(),
            "unilateral FIN early-dropped before OPEN must NEVER be accepted by server"
        );
        {
            let frames = cli_ctrl.sent.lock().unwrap();
            let leaked: Vec<_> = frames
                .iter()
                .filter(|f| f.stream_id == early_fin_id)
                .collect();
            assert!(
                leaked.is_empty(),
                "zero frames may hit wire for unilateral-FIN stream dropped before OPEN, got {leaked:?}"
            );
        }
        assert_eq!(client_mux.active_stream_count(), 0);
        assert_eq!(client_mux.pending_open_len(), 0);
        assert_eq!(server_mux.active_stream_count(), 0);

        // Part 2: `open()` already on wire -> `send() -> shutdown_write() -> drop()` (unilateral
        // FIN with no remote FIN). Terminal CLOSE MUST follow FIN so peer relay never hangs!
        let s_wire_fin = client_mux
            .open("onwire-unilateral-fin.test:443")
            .await
            .unwrap();
        let wire_fin_id = s_wire_fin.id();
        let srv_wire_fin = tokio::time::timeout(Duration::from_secs(2), server_mux.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_wire_fin.id(), wire_fin_id);

        cli_ctrl.arm_pause.store(true, Ordering::Release);
        s_wire_fin
            .send(Bytes::from_static(b"part2-head"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), cli_ctrl.paused.notified())
            .await
            .expect("client writer must pause on part2 head");
        s_wire_fin
            .send(Bytes::from_static(b"part2-tail"))
            .await
            .unwrap();
        s_wire_fin.shutdown_write().await.unwrap();
        drop(s_wire_fin); // Unilateral FIN drop AFTER OPEN is already on wire!

        cli_ctrl.release.notify_one();

        // Server must observe closure promptly and free its slot (no hang waiting for response!).
        tokio::time::timeout(Duration::from_secs(2), async {
            while server_mux.contains_stream(wire_fin_id) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("server must receive terminal CLOSE after unilateral FIN drop and free slot");
        assert!(
            matches!(
                srv_wire_fin
                    .send(Bytes::from_static(b"reply-after-close"))
                    .await,
                Err(Error::Closed)
            ),
            "peer relay write must fail promptly after unilateral FIN + drop CLOSE"
        );
        drop(srv_wire_fin);

        let wire_fin_types: Vec<u8> = cli_ctrl
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.stream_id == wire_fin_id)
            .map(|f| base_type(f.ftype))
            .collect();
        assert_eq!(
            wire_fin_types,
            vec![
                FrameType::Open as u8,
                FrameType::Data as u8,
                FrameType::Data as u8,
                FrameType::Fin as u8,
                FrameType::Close as u8,
            ],
            "on-wire unilateral FIN drop must emit OPEN -> DATA* -> FIN -> exact 1 CLOSE"
        );
        assert_eq!(client_mux.active_stream_count(), 0);
        assert_eq!(server_mux.active_stream_count(), 0);
    }

    #[tokio::test]
    async fn m1_drop_registered_stream_with_full_bulk_never_writes_data_after_close() {
        for &qos_on in &[true, false] {
            let caps = CAP_FLOWCONTROL
                | CAP_HALF_CLOSE
                | CAP_EXTENDED_WINDOW
                | if qos_on { CAP_QOS_VIP } else { 0 };
            let h = Hello::new(1, 1, caps);
            let opts = MuxOptions {
                qos_vip: qos_on,
                ..MuxOptions::default()
            };
            let (mut client_mux, cli_ctrl, mut server_mux, _srv_ctrl) =
                start_mem_mux_pair(h, opts, opts, 1024).await;

            let s_target = client_mux.open("fullbulk-drop.test:443").await.unwrap();
            let target_id = s_target.id();
            let s_filler = client_mux.open("fullbulk-filler.test:443").await.unwrap();
            let filler_id = s_filler.id();

            let srv_target = server_mux.accept().await.unwrap();
            let srv_filler = server_mux.accept().await.unwrap();

            // Pause client writer on a filler DATA frame.
            cli_ctrl.arm_pause.store(true, Ordering::Release);
            s_filler.send(Bytes::from_static(b"pause")).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), cli_ctrl.paused.notified())
                .await
                .expect("client writer must pause on filler frame");

            // Enqueue 8 DATA frames on s_target, then saturate all remaining slots of `bulk` (256
            // total) with filler DATA frames so `bulk.try_send` in `Drop` returns `Full`.
            for i in 0..8u8 {
                s_target.send(Bytes::from(vec![i; 64])).await.unwrap();
            }
            for _ in 0..(256 - 8) {
                s_filler.send(Bytes::from_static(b"F")).await.unwrap();
            }

            // Drop registered s_target while bulk is 100% full -> falls back to VIP/PendingCloses.
            drop(s_target);
            cli_ctrl.release.notify_one();

            // Peer must observe s_target closure promptly and free its slot.
            tokio::time::timeout(Duration::from_secs(2), async {
                while server_mux.contains_stream(target_id) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("peer must observe terminal CLOSE on full-bulk drop");
            drop(srv_target);

            // Drain all filler frames on server to ensure every queued bulk frame was processed by
            // the client writer (proving stale s_target DATA frames were dropped after CLOSE!).
            s_filler.close().await.unwrap();
            drop(s_filler);
            let mut filler_bytes = 0usize;
            while let Ok(Some(c)) =
                tokio::time::timeout(Duration::from_secs(2), srv_filler.recv_chunk())
                    .await
                    .unwrap()
            {
                filler_bytes += c.len();
            }
            assert_eq!(filler_bytes, 5 + (256 - 8));
            drop(srv_filler);

            tokio::time::timeout(Duration::from_secs(2), async {
                while client_mux.active_stream_count() > 0 || server_mux.active_stream_count() > 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("both stream maps must drain to 0");

            // Inspect wire frames for `target_id`: exact 1 CLOSE and ZERO DATA/FIN after CLOSE!
            let target_types: Vec<u8> = cli_ctrl
                .sent
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.stream_id == target_id)
                .map(|f| base_type(f.ftype))
                .collect();
            let close_positions: Vec<usize> = target_types
                .iter()
                .enumerate()
                .filter_map(|(i, &t)| (t == FrameType::Close as u8).then_some(i))
                .collect();
            assert_eq!(
                close_positions.len(),
                1,
                "must emit exact 1 CLOSE for dropped stream_id={target_id} (qos={qos_on}), got {target_types:?}"
            );
            let close_pos = close_positions[0];
            assert_eq!(
                close_pos,
                target_types.len() - 1,
                "ZERO frames (DATA/FIN/WU/CLOSE) may appear after terminal CLOSE for stream_id={target_id} (qos={qos_on}), got {target_types:?}"
            );
            assert!(
                cli_ctrl
                    .sent
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|f| f.stream_id == filler_id
                        && base_type(f.ftype) == FrameType::Close as u8)
            );
        }
    }

    #[tokio::test]
    async fn m1_eviction_and_rx_overflow_claim_single_close_preventing_duplicate_on_reset_or_close()
    {
        // Part 1: Session-cap victim eviction followed by relay `reset()`, `close()`, and `drop`.
        {
            let h = Hello::new(
                1,
                1,
                CAP_QOS_VIP | CAP_FLOWCONTROL | CAP_HALF_CLOSE | CAP_EXTENDED_WINDOW,
            );
            let srv_opts = MuxOptions::aegis_for_resource_profile(ResourceProfile::SmallVps);
            let mut frames = VecDeque::from([hello_frame(h)]);
            for id in [1u32, 3, 5, 7, 9] {
                frames.push_back(Frame {
                    stream_id: id,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from(format!("evict-{id}.test:443")),
                });
            }
            for id in [1u32, 3, 5, 7] {
                let mut remaining = EXTENDED_INIT_WINDOW;
                while remaining > 0 {
                    let n = remaining.min(MAX_FRAME_PAYLOAD);
                    frames.push_back(Frame {
                        stream_id: id,
                        ftype: FrameType::Data as u8,
                        payload: Bytes::from(vec![id as u8; n]),
                    });
                    remaining -= n;
                }
            }
            frames.push_back(Frame {
                stream_id: 9,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"short-survivor"),
            });

            let sent = Arc::new(Mutex::new(Vec::new()));
            let mut mux = Mux::start_with_options(
                ScriptedThenSilent { frames },
                RecordingWriter { sent: sent.clone() },
                h,
                Role::Server,
                srv_opts,
            )
            .await
            .unwrap();

            let s1 = mux.accept().await.unwrap();
            let _s3 = mux.accept().await.unwrap();
            let _s5 = mux.accept().await.unwrap();
            let _s7 = mux.accept().await.unwrap();
            let s9 = mux.accept().await.unwrap();

            // Wait for survivor s9 to receive its payload (proving victim s1 was evicted).
            let got = tokio::time::timeout(Duration::from_secs(2), s9.recv_chunk())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(got.as_ref(), b"short-survivor");

            // Victim observes Err(Closed) -> relay cleanup invokes reset(), close(), AND drop!
            assert!(matches!(s1.recv_chunk().await, Err(Error::Closed)));
            s1.reset().await.unwrap();
            s1.close().await.unwrap();
            drop(s1);

            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if sent
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|f| f.stream_id == 1 && base_type(f.ftype) == FrameType::Close as u8)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("eviction CLOSE for stream 1 must be written");
            tokio::time::sleep(Duration::from_millis(30)).await;

            let s1_closes = sent
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.stream_id == 1 && base_type(f.ftype) == FrameType::Close as u8)
                .count();
            assert_eq!(
                s1_closes, 1,
                "session-cap eviction + subsequent reset()/close()/drop MUST emit exact 1 CLOSE"
            );
        }

        // Part 2: Per-stream RX slot overflow racing with concurrent `close()` and `reset()`.
        {
            struct ChannelReader {
                rx: mpsc::Receiver<Frame>,
            }
            impl FrameRead for ChannelReader {
                async fn read_frame(&mut self) -> crate::Result<Frame> {
                    self.rx.recv().await.ok_or(Error::Closed)
                }
            }

            let h = Hello::new(1, 1, CAP_QOS_VIP | CAP_HALF_CLOSE);
            let fc = MuxFlowControlConfig {
                rx_channel_slots: 16,
                ..MuxFlowControlConfig::default()
            };
            let (in_tx, in_rx) = mpsc::channel::<Frame>(64);
            in_tx.send(hello_frame(h)).await.unwrap();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                RecordingWriter { sent: sent.clone() },
                h,
                Role::Server,
                MuxOptions::default().with_flow_control(fc),
            )
            .await
            .unwrap();

            in_tx
                .send(Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"rx-overflow.test:443"),
                })
                .await
                .unwrap();
            let s1 = Arc::new(mux.accept().await.unwrap());

            // Race concurrent close() & reset() against 24 inbound DATA frames overflowing 16 slots.
            let s1_close = s1.clone();
            let close_task = tokio::spawn(async move {
                let _ = s1_close.close().await;
            });
            let s1_reset = s1.clone();
            let reset_task = tokio::spawn(async move {
                let _ = s1_reset.reset().await;
            });
            for i in 0..24u8 {
                in_tx
                    .send(Frame {
                        stream_id: 1,
                        ftype: FrameType::Data as u8,
                        payload: Bytes::from(vec![i; 16]),
                    })
                    .await
                    .unwrap();
            }
            close_task.await.unwrap();
            reset_task.await.unwrap();
            drop(s1);

            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if sent
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|f| f.stream_id == 1 && base_type(f.ftype) == FrameType::Close as u8)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("terminal CLOSE for stream 1 must be written");
            tokio::time::sleep(Duration::from_millis(30)).await;

            let s1_frames: Vec<u8> = sent
                .lock()
                .unwrap()
                .iter()
                .filter(|f| f.stream_id == 1)
                .map(|f| base_type(f.ftype))
                .collect();
            let s1_closes = s1_frames
                .iter()
                .filter(|&&t| t == FrameType::Close as u8)
                .count();
            assert_eq!(
                s1_closes, 1,
                "RX overflow racing concurrent close()/reset()/drop MUST emit exact 1 CLOSE, got {s1_frames:?}"
            );
            assert_eq!(
                s1_frames.iter().rposition(|&t| t == FrameType::Close as u8),
                Some(s1_frames.len() - 1),
                "ZERO frames may follow terminal CLOSE on wire, got {s1_frames:?}"
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // Round-4 Deep Audit Regression Suite:
    // - High N1: Dynamic urgent PendingCloses headroom + fail-closed hard-cap overflow safety net
    //   + session-wide oldest-age & post-pop I/O watchdog + u32 stream-id wrap safety.
    // - Medium N3: Concurrent reader `PendingOpens::close_all()` race with writer on half-closed
    //   transport.
    // - M9 Ping Nonce: 8-byte monotonic probe nonce echo, stale keepalive/old-nonce rejection,
    //   legacy empty-Pong compatibility, and VIP congestion detection.
    // -----------------------------------------------------------------------------------------

    #[tokio::test]
    async fn n1_sync_drop_boundaries_256_plus_64_65_128_and_neighbor_progress_shared_and_split() {
        let fc = MuxFlowControlConfig {
            init_window: 64 * 1024,
            window_threshold: 16 * 1024,
            max_window_update: 64 * 1024,
            max_outbound_window_update: 64 * 1024,
            max_buffered: 512 * 1024,
            max_session_buffered: 2 * 1024 * 1024,
            rx_channel_slots: 256,
        };

        // Part 1: Boundaries 127/128/129 + 256 rejections + {64, 65} active VIP Drops with a live
        // neighbor stream making full multi-window progress on BOTH split (qos=true) and shared
        // (qos=false) writer queues.
        for &qos_on in &[true, false] {
            for &drop_vip_count in &[64usize, 65usize] {
                let caps = CAP_FLOWCONTROL
                    | CAP_HALF_CLOSE
                    | crate::version::CAP_DATAGRAM
                    | if qos_on { CAP_QOS_VIP } else { 0 };
                let h = Hello::new(1, 1, caps);
                let cli_opts = MuxOptions {
                    qos_vip: qos_on,
                    ..MuxOptions::default()
                }
                .with_flow_control(fc);
                let srv_opts = MuxOptions {
                    qos_vip: qos_on,
                    ..MuxOptions::default()
                }
                .with_flow_control(fc)
                .with_max_concurrent_peer_streams(128);

                let (mut client_mux, _cli_ctrl, mut server_mux, srv_ctrl) =
                    start_mem_mux_pair(h, cli_opts, srv_opts, 2048).await;
                let cli_closed = client_mux.closed_receiver();
                let srv_closed = server_mux.closed_receiver();
                assert!(
                    server_mux.pending_close_urgent_hard_cap() >= PENDING_CLOSE_QUEUE_CAP + 128,
                    "SmallVps-scale session must size urgent PendingCloses headroom >= 256+128"
                );

                // Admit 127 streams first (1 healthy TCP neighbor + 126 VIP UDP streams), verifying
                // exact 127 boundary, then admit 128th (1 VIP filler) -> 128 active!
                let s_neighbor = client_mux.open("n1-neighbor.test:443").await.unwrap();
                let neighbor_id = s_neighbor.id();
                let srv_neighbor = server_mux.accept().await.unwrap();

                let mut cli_vips = Vec::with_capacity(126);
                let mut srv_vips = Vec::with_capacity(126);
                for i in 0..126usize {
                    let cs = client_mux
                        .open_datagram(&format!("198.51.100.{}:53", (i % 200) + 1))
                        .await
                        .unwrap();
                    let ss = server_mux.accept().await.unwrap();
                    cli_vips.push(cs);
                    srv_vips.push(ss);
                }
                assert_eq!(server_mux.active_stream_count(), 127);

                let s_vip_filler = client_mux.open_datagram("198.51.100.250:53").await.unwrap();
                let srv_vip_filler = server_mux.accept().await.unwrap();
                assert_eq!(server_mux.active_stream_count(), 128);

                // Pre-deliver 32 KiB on neighbor so srv_neighbor queues a WindowUpdate right into
                // the saturated VIP/shared queue.
                let pre_chunk = vec![0x5Au8; 32 * 1024];
                s_neighbor
                    .send(Bytes::from(pre_chunk.clone()))
                    .await
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(2), async {
                    while srv_neighbor.buffered_bytes() < pre_chunk.len() {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                })
                .await
                .expect("neighbor pre_chunk must arrive on server");

                // Pause server writer and saturate all 256 VIP/shared queue slots.
                srv_ctrl.arm_pause.store(true, Ordering::Release);
                srv_vip_filler.send(Bytes::from_static(b"p")).await.unwrap();
                tokio::time::timeout(Duration::from_secs(2), srv_ctrl.paused.notified())
                    .await
                    .expect("server writer must pause on first VIP filler frame");
                for _ in 0..248 {
                    srv_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
                }
                let mut pre_got = Vec::with_capacity(pre_chunk.len());
                while pre_got.len() < pre_chunk.len() {
                    pre_got.extend_from_slice(&srv_neighbor.recv_chunk().await.unwrap().unwrap());
                }
                assert_eq!(pre_got, pre_chunk);
                for _ in 0..7 {
                    srv_vip_filler.send(Bytes::from_static(b"f")).await.unwrap();
                }

                // Send exact 256 excess OPENs (starting at 129th stream) filling normal PendingCloses
                // to 256/256 WITHOUT any 257th async rejection push!
                let mut expected_close_ids: HashSet<u32> =
                    HashSet::with_capacity(PENDING_CLOSE_QUEUE_CAP + drop_vip_count);
                let mut rejected_cli = Vec::with_capacity(PENDING_CLOSE_QUEUE_CAP);
                for i in 0..PENDING_CLOSE_QUEUE_CAP {
                    let s = client_mux
                        .open(&format!("n1-reject-{i}.test:443"))
                        .await
                        .unwrap();
                    expected_close_ids.insert(s.id());
                    rejected_cli.push(s);
                }
                tokio::time::timeout(Duration::from_secs(2), async {
                    while server_mux.pending_close_len() < PENDING_CLOSE_QUEUE_CAP {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                })
                .await
                .expect("256 excess OPENs (129..=384) must fill PendingCloses to 256");
                assert_eq!(
                    server_mux.diagnostics().snapshot().open_rejected_capacity,
                    PENDING_CLOSE_QUEUE_CAP as u64
                );
                assert_eq!(
                    server_mux
                        .diagnostics()
                        .snapshot()
                        .pending_close_backpressure_waits,
                    0,
                    "no 257th async rejection push occurred"
                );

                // Synchronously drop `drop_vip_count` (64 or 65) active server VIP streams!
                // With the old 256+64 cap, drop #65 was silently lost while session stayed alive.
                let mut dropped_cli_vips = Vec::with_capacity(drop_vip_count);
                for _ in 0..drop_vip_count {
                    let ss = srv_vips.pop().unwrap();
                    let cs = cli_vips.pop().unwrap();
                    assert_eq!(ss.id(), cs.id());
                    expected_close_ids.insert(ss.id());
                    drop(ss);
                    dropped_cli_vips.push(cs);
                }
                assert_eq!(
                    server_mux.pending_close_len(),
                    PENDING_CLOSE_QUEUE_CAP + drop_vip_count,
                    "all 256+{drop_vip_count} closes must sit in PendingCloses without silent loss (qos={qos_on})"
                );
                assert!(!*srv_closed.borrow());

                // Simultaneously pump 256 KiB (4 full 64 KiB windows) on live neighbor stream while
                // unpausing the server writer!
                const NEIGHBOR_BYTES: usize = 256 * 1024;
                let neighbor_payload: Vec<u8> = (0..NEIGHBOR_BYTES)
                    .map(|i| ((i * 37 + 11) & 0xff) as u8)
                    .collect();
                let expected_neighbor = neighbor_payload.clone();

                let cli_neighbor_task = tokio::spawn(async move {
                    s_neighbor
                        .send(Bytes::from(neighbor_payload))
                        .await
                        .unwrap();
                    s_neighbor.shutdown_write().await.unwrap();
                    let ack = s_neighbor.recv_chunk().await.unwrap().unwrap();
                    assert_eq!(ack.as_ref(), b"n1-ok");
                    assert!(s_neighbor.recv_chunk().await.unwrap().is_none());
                });
                let srv_neighbor_task = tokio::spawn(async move {
                    let mut got = Vec::with_capacity(NEIGHBOR_BYTES);
                    while let Some(chunk) = srv_neighbor.recv_chunk().await.unwrap() {
                        got.extend_from_slice(&chunk);
                    }
                    assert_eq!(got, expected_neighbor);
                    srv_neighbor
                        .send(Bytes::from_static(b"n1-ok"))
                        .await
                        .unwrap();
                    srv_neighbor.shutdown_write().await.unwrap();
                });

                srv_ctrl.release.notify_one();

                // Verify EVERY SINGLE ONE of the 256 rejected + 64/65 dropped VIP streams closes!
                let mut observed_ids = HashSet::with_capacity(expected_close_ids.len());
                for s in rejected_cli.into_iter().chain(dropped_cli_vips.into_iter()) {
                    let sid = s.id();
                    let res = tokio::time::timeout(Duration::from_secs(5), s.recv_chunk())
                        .await
                        .unwrap_or_else(|_| {
                            panic!(
                                "stream_id={sid} hung without terminal CLOSE (qos={qos_on}, drops={drop_vip_count})"
                            )
                        });
                    assert!(res.is_err(), "stream_id={sid} must receive terminal CLOSE");
                    observed_ids.insert(sid);
                }
                assert_eq!(observed_ids, expected_close_ids);

                tokio::time::timeout(Duration::from_secs(5), cli_neighbor_task)
                    .await
                    .expect("neighbor client stream must progress without starvation")
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(5), srv_neighbor_task)
                    .await
                    .expect("neighbor server stream must progress without starvation")
                    .unwrap();

                // Verify exact ID set, ZERO duplicate CLOSEs, and WindowUpdate interleaving!
                {
                    let frames = srv_ctrl.sent.lock().unwrap();
                    let mut close_counts: HashMap<u32, usize> = HashMap::new();
                    for f in frames.iter() {
                        if base_type(f.ftype) == FrameType::Close as u8
                            && expected_close_ids.contains(&f.stream_id)
                        {
                            *close_counts.entry(f.stream_id).or_insert(0) += 1;
                        }
                    }
                    assert_eq!(close_counts.len(), expected_close_ids.len());
                    for (&sid, &cnt) in &close_counts {
                        assert_eq!(
                            cnt, 1,
                            "expected exact 1 CLOSE (0 duplicates) for stream_id={sid} (qos={qos_on}, drops={drop_vip_count})"
                        );
                    }
                    assert!(
                        frames.iter().any(|f| f.stream_id == neighbor_id
                            && base_type(f.ftype) == FrameType::WindowUpdate as u8),
                        "live neighbor must emit WindowUpdates (qos={qos_on}, drops={drop_vip_count})"
                    );
                }

                let snap = server_mux.diagnostics().snapshot();
                assert_eq!(snap.reject_close_overflow_dropped, 0);
                assert_eq!(snap.pending_close_urgent_fail_closed, 0);
                assert!(!*cli_closed.borrow());
                assert!(!*srv_closed.borrow());

                // Clean up surviving streams.
                drop(srv_vips);
                drop(cli_vips);
                drop(srv_vip_filler);
                drop(s_vip_filler);
                tokio::time::timeout(Duration::from_secs(3), async {
                    while server_mux.active_stream_count() > 0 || server_mux.pending_close_len() > 0
                    {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                })
                .await
                .expect("server streams and pending closes must drain to 0");
            }
        }

        // Part 2: Full 256 rejections + ALL 128 active VIP streams dropped simultaneously on a
        // SmallVps-sized session (`max_concurrent_peer_streams = 128`) across split & shared queues!
        for &qos_on in &[true, false] {
            let caps = CAP_FLOWCONTROL
                | CAP_HALF_CLOSE
                | crate::version::CAP_DATAGRAM
                | if qos_on { CAP_QOS_VIP } else { 0 };
            let h = Hello::new(1, 1, caps);
            let cli_opts = MuxOptions {
                qos_vip: qos_on,
                ..MuxOptions::default()
            }
            .with_flow_control(fc);
            let srv_opts = MuxOptions {
                qos_vip: qos_on,
                ..MuxOptions::default()
            }
            .with_flow_control(fc)
            .with_max_concurrent_peer_streams(128);

            let (mut client_mux, _cli_ctrl, mut server_mux, srv_ctrl) =
                start_mem_mux_pair(h, cli_opts, srv_opts, 2048).await;
            let cli_closed = client_mux.closed_receiver();
            let srv_closed = server_mux.closed_receiver();

            let mut cli_vips = Vec::with_capacity(128);
            let mut srv_vips = Vec::with_capacity(128);
            for i in 0..128usize {
                let cs = client_mux
                    .open_datagram(&format!("198.51.101.{}:53", (i % 200) + 1))
                    .await
                    .unwrap();
                let ss = server_mux.accept().await.unwrap();
                cli_vips.push(cs);
                srv_vips.push(ss);
            }
            assert_eq!(server_mux.active_stream_count(), 128);

            // Pause server writer on the 128th VIP stream and fill all 256 queue slots.
            srv_ctrl.arm_pause.store(true, Ordering::Release);
            srv_vips[127].send(Bytes::from_static(b"p")).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), srv_ctrl.paused.notified())
                .await
                .expect("server writer must pause");
            for _ in 0..256 {
                srv_vips[127].send(Bytes::from_static(b"f")).await.unwrap();
            }

            // Fill normal PendingCloses with 256 excess OPEN rejections (no 257th push).
            let mut expected_ids: HashSet<u32> = HashSet::with_capacity(256 + 128);
            let mut rejected_cli = Vec::with_capacity(256);
            for i in 0..256usize {
                let s = client_mux
                    .open(&format!("n1-all128-rej-{i}.test:443"))
                    .await
                    .unwrap();
                expected_ids.insert(s.id());
                rejected_cli.push(s);
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while server_mux.pending_close_len() < 256 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();

            // Synchronously drop ALL 128 active server VIP streams at once -> 256 + 128 = 384!
            for ss in srv_vips {
                expected_ids.insert(ss.id());
                drop(ss);
            }
            assert_eq!(server_mux.pending_close_len(), 256 + 128);
            assert!(!*srv_closed.borrow());

            srv_ctrl.release.notify_one();

            // ALL 384 unique stream IDs must receive terminal CLOSE with zero duplicates!
            // (The filler stream `srv_vips[127]` wrote its initial pause datagram before its
            // terminal CLOSE, so drain any pre-CLOSE filler datagrams and verify terminal Err.)
            let filler_id = cli_vips[127].id();
            let mut got_ids = HashSet::with_capacity(384);
            for s in rejected_cli.into_iter().chain(cli_vips.into_iter()) {
                let sid = s.id();
                let terminal = tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        match s.recv_chunk().await {
                            Ok(Some(_)) if sid == filler_id => continue,
                            other => break other,
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    panic!("stream_id={sid} hung in 256+128 drop test (qos={qos_on})")
                });
                assert!(
                    terminal.is_err(),
                    "stream_id={sid} must terminate with Err(Closed), got {terminal:?}"
                );
                got_ids.insert(sid);
            }
            assert_eq!(got_ids, expected_ids);

            {
                let frames = srv_ctrl.sent.lock().unwrap();
                let mut counts: HashMap<u32, usize> = HashMap::new();
                for f in frames.iter() {
                    if base_type(f.ftype) == FrameType::Close as u8 {
                        *counts.entry(f.stream_id).or_insert(0) += 1;
                    }
                }
                assert_eq!(counts.len(), 384);
                assert!(counts.values().all(|&c| c == 1));
            }
            let snap = server_mux.diagnostics().snapshot();
            assert_eq!(snap.reject_close_overflow_dropped, 0);
            assert_eq!(snap.pending_close_urgent_fail_closed, 0);
            assert!(!*cli_closed.borrow());
            assert!(!*srv_closed.borrow());
            tokio::time::timeout(Duration::from_secs(2), async {
                while server_mux.active_stream_count() > 0 || server_mux.pending_close_len() > 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn n1_sync_drop_hard_cap_overflow_fails_closed_preventing_hung_peer() {
        for &qos_on in &[true, false] {
            let caps = CAP_FLOWCONTROL
                | CAP_HALF_CLOSE
                | crate::version::CAP_DATAGRAM
                | if qos_on { CAP_QOS_VIP } else { 0 };
            let h = Hello::new(1, 1, caps);
            let cli_opts = MuxOptions {
                qos_vip: qos_on,
                ..MuxOptions::default()
            };
            let srv_opts = MuxOptions {
                qos_vip: qos_on,
                ..MuxOptions::default()
            }
            .with_max_concurrent_peer_streams(6);

            let (mut client_mux, _cli_ctrl, mut server_mux, srv_ctrl) =
                start_mem_mux_pair(h, cli_opts, srv_opts, 1024).await;
            let mut cli_closed = client_mux.closed_receiver();
            let mut srv_closed = server_mux.closed_receiver();

            // Force a tight urgent hard cap (256 + 4) to exercise the absolute fail-closed safety
            // net deterministically when synchronous Drops exceed hard cap.
            server_mux.set_pending_close_urgent_hard_cap_for_test(PENDING_CLOSE_QUEUE_CAP + 4);

            let mut cli_vips = Vec::with_capacity(6);
            let mut srv_vips = Vec::with_capacity(6);
            for i in 0..6usize {
                let cs = client_mux
                    .open_datagram(&format!("198.51.102.{}:53", i + 1))
                    .await
                    .unwrap();
                let ss = server_mux.accept().await.unwrap();
                cli_vips.push(cs);
                srv_vips.push(ss);
            }

            // Pause server writer and saturate all 256 VIP/shared slots.
            srv_ctrl.arm_pause.store(true, Ordering::Release);
            srv_vips[5].send(Bytes::from_static(b"p")).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), srv_ctrl.paused.notified())
                .await
                .unwrap();
            for _ in 0..256 {
                srv_vips[5].send(Bytes::from_static(b"f")).await.unwrap();
            }

            // Fill normal PendingCloses to 256 with excess OPEN rejections.
            let mut rejected_cli = Vec::with_capacity(PENDING_CLOSE_QUEUE_CAP);
            for i in 0..PENDING_CLOSE_QUEUE_CAP {
                rejected_cli.push(
                    client_mux
                        .open(&format!("n1-fc-{i}.test:443"))
                        .await
                        .unwrap(),
                );
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while server_mux.pending_close_len() < PENDING_CLOSE_QUEUE_CAP {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();

            // First 4 synchronous VIP drops fit within 256 + 4 -> session stays alive.
            for ss in srv_vips.drain(0..4) {
                drop(ss);
            }
            assert_eq!(server_mux.pending_close_len(), PENDING_CLOSE_QUEUE_CAP + 4);
            assert!(!*srv_closed.borrow());

            // 5th synchronous VIP drop hits PushCloseOutcome::Full -> MUST fail closed immediately
            // (closed_tx.send(true)) so NO remote peer stream can ever hang silently!
            drop(srv_vips.remove(0));

            tokio::time::timeout(Duration::from_secs(2), srv_closed.wait_for(|v| *v))
                .await
                .expect("urgent PendingCloses overflow must fail closed on server immediately")
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), cli_closed.wait_for(|v| *v))
                .await
                .expect("fail-closed server teardown must propagate to client")
                .unwrap();

            for s in cli_vips.into_iter().chain(rejected_cli.into_iter()) {
                let res = tokio::time::timeout(Duration::from_secs(2), s.recv_chunk())
                    .await
                    .expect("no client stream may hang after fail-closed teardown");
                assert!(res.is_err());
            }

            let snap = server_mux.diagnostics().snapshot();
            assert_eq!(snap.reject_close_overflow_dropped, 0);
            assert_eq!(snap.pending_close_urgent_fail_closed, 1);
            drop(srv_vips);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn n1_single_stuck_pending_close_without_257th_push_hits_watchdog_deadline() {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }
        struct WedgeAfterArmWriter {
            arm_wedge: Arc<AtomicBool>,
            wedged: Arc<Notify>,
        }
        impl FrameWrite for WedgeAfterArmWriter {
            async fn write_frame(&mut self, _frame: &Frame) -> crate::Result<()> {
                if self.arm_wedge.load(Ordering::Acquire) {
                    self.wedged.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        }

        for &stuck_count in &[1usize, PENDING_CLOSE_QUEUE_CAP] {
            let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | crate::version::CAP_DATAGRAM;
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(PENDING_CLOSE_QUEUE_CAP + 16);
            in_tx.send(hello_frame(h)).await.unwrap();

            let arm_wedge = Arc::new(AtomicBool::new(false));
            let wedged = Arc::new(Notify::new());
            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                WedgeAfterArmWriter {
                    arm_wedge: arm_wedge.clone(),
                    wedged: wedged.clone(),
                },
                h,
                Role::Server,
                MuxOptions::default().with_max_concurrent_peer_streams(1),
            )
            .await
            .unwrap();
            let mut closed = mux.closed_receiver();

            in_tx
                .send(Frame {
                    stream_id: 1,
                    ftype: FrameType::Open as u8,
                    payload: Bytes::from_static(b"udp:198.51.100.103:53"),
                })
                .await
                .unwrap();
            let s_filler = mux.accept().await.unwrap();

            // Wedge writer on a VIP filler frame, saturate VIP, then push `stuck_count` (1 or 256)
            // excess OPEN rejections with ZERO subsequent 257th push!
            arm_wedge.store(true, Ordering::Release);
            s_filler.send(Bytes::from_static(b"w")).await.unwrap();
            wedged.notified().await;
            for _ in 0..256 {
                s_filler.send(Bytes::from_static(b"f")).await.unwrap();
            }
            for i in 0..stuck_count {
                in_tx
                    .send(Frame {
                        stream_id: 3 + (i as u32) * 2,
                        ftype: FrameType::Open as u8,
                        payload: Bytes::from_static(b"stuck-no-257th.test:443"),
                    })
                    .await
                    .unwrap();
            }
            tokio::time::timeout(Duration::from_secs(1), async {
                while mux.pending_close_len() < stuck_count {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("stuck pending closes must reach PendingCloses");
            assert_eq!(mux.pending_close_len(), stuck_count);

            // Must NOT fire early before deadline.
            tokio::time::sleep(DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT - Duration::from_secs(1))
                .await;
            assert!(
                !*closed.borrow(),
                "watchdog must not fire prematurely before pending_close_timeout (count={stuck_count})"
            );

            // Must fire cleanly once pending_close_timeout elapses even with NO 257th push!
            tokio::time::timeout(Duration::from_secs(2), closed.wait_for(|v| *v))
                .await
                .expect("session-wide oldest-age watchdog must close session without a 257th push")
                .unwrap();

            let snap = mux.diagnostics().snapshot();
            assert_eq!(snap.pending_close_backpressure_waits, 0);
            assert_eq!(snap.pending_close_backpressure_timeouts, 1);
            assert_eq!(snap.reject_close_overflow_dropped, 0);
            drop(s_filler);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn n1_writer_stalled_inside_write_frame_after_pop_hits_watchdog_deadline() {
        struct WedgeOnPendingCloseWriter {
            target_close_id: u32,
            wedged: Arc<Notify>,
        }
        impl FrameWrite for WedgeOnPendingCloseWriter {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if base_type(frame.ftype) == FrameType::Close as u8
                    && frame.stream_id == self.target_close_id
                {
                    self.wedged.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        }

        const TARGET_ID: u32 = 999;
        let h = Hello::new(1, 1, CAP_QOS_VIP | CAP_FLOWCONTROL);
        let wedged = Arc::new(Notify::new());
        let mux = Mux::start_with_options(
            ScriptedThenSilent {
                frames: VecDeque::from([hello_frame(h)]),
            },
            WedgeOnPendingCloseWriter {
                target_close_id: TARGET_ID,
                wedged: wedged.clone(),
            },
            h,
            Role::Server,
            MuxOptions::default(),
        )
        .await
        .unwrap();
        let mut closed = mux.closed_receiver();

        // Push a single PendingClose entry: the writer immediately pops it (emptying the FIFO
        // queue!) and then stalls permanently INSIDE `writer.write_frame(&close_frame)`.
        assert_eq!(
            mux.push_pending_close_for_test(TARGET_ID),
            PushCloseOutcome::Queued
        );
        tokio::time::timeout(Duration::from_secs(1), wedged.notified())
            .await
            .expect("writer must pop the pending close and enter write_frame");

        // Even AFTER pop(), the in-flight entry stays accounted in pending_close_len() & oldest_age!
        assert_eq!(mux.pending_close_len(), 1);
        assert!(mux.oldest_pending_close_age().is_some());

        // Must NOT fire prematurely, and MUST fire once pending_close_timeout elapses!
        tokio::time::sleep(DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT - Duration::from_secs(1))
            .await;
        assert!(!*closed.borrow());

        tokio::time::timeout(Duration::from_secs(2), closed.wait_for(|v| *v))
            .await
            .expect("post-pop stalled write_frame on pending close must hit watchdog deadline")
            .unwrap();

        let snap = mux.diagnostics().snapshot();
        assert_eq!(snap.pending_close_backpressure_timeouts, 1);
        assert_eq!(snap.reject_close_overflow_dropped, 0);
    }

    #[tokio::test]
    async fn u32_stream_id_exhaustion_returns_closed_without_wrapping() {
        let caps =
            CAP_QOS_VIP | CAP_FLOWCONTROL | crate::version::CAP_DATAGRAM | crate::version::CAP_ICMP;
        let h = Hello::new(1, 1, caps);

        // Client allocates odd IDs: u32::MAX - 2, u32::MAX, then Err(Error::Closed) (no wrap to 1!).
        {
            let mut mux = Mux::start(
                ScriptedThenSilent {
                    frames: VecDeque::from([hello_frame(h)]),
                },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h,
                Role::Client,
            )
            .await
            .unwrap();
            mux.set_next_id_for_test(Some(u32::MAX - 2));

            let s1 = mux.open("wrap-c1.test:443").await.unwrap();
            assert_eq!(s1.id(), u32::MAX - 2);
            let s2 = mux.open_datagram("198.51.100.1:53").await.unwrap();
            assert_eq!(s2.id(), u32::MAX);

            assert!(matches!(
                mux.open("wrap-c3.test:443").await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                mux.open_datagram("198.51.100.1:53").await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                mux.open_icmp("198.51.100.1").await,
                Err(Error::Closed)
            ));
            drop((s1, s2));
        }

        // Server allocates even IDs: u32::MAX - 3, u32::MAX - 1, then Err(Error::Closed) (no wrap to 0!).
        {
            let mut mux = Mux::start(
                ScriptedThenSilent {
                    frames: VecDeque::from([hello_frame(h)]),
                },
                RecordingWriter {
                    sent: Arc::new(Mutex::new(Vec::new())),
                },
                h,
                Role::Server,
            )
            .await
            .unwrap();
            mux.set_next_id_for_test(Some(u32::MAX - 3));

            let s1 = mux.open("wrap-s1.test:443").await.unwrap();
            assert_eq!(s1.id(), u32::MAX - 3);
            let s2 = mux.open_icmp("198.51.100.2").await.unwrap();
            assert_eq!(s2.id(), u32::MAX - 1);

            assert!(matches!(
                mux.open("wrap-s3.test:443").await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                mux.open_datagram("198.51.100.2:53").await,
                Err(Error::Closed)
            ));
            assert!(matches!(
                mux.open_icmp("198.51.100.2").await,
                Err(Error::Closed)
            ));
            drop((s1, s2));
        }
    }

    #[tokio::test]
    async fn n3_reader_drain_all_race_on_half_closed_transport_writes_zero_frames_for_pending_opens()
     {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        for &qos_on in &[true, false] {
            let caps = CAP_FLOWCONTROL
                | CAP_HALF_CLOSE
                | crate::version::CAP_DATAGRAM
                | if qos_on { CAP_QOS_VIP } else { 0 };
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(16);
            in_tx.send(hello_frame(h)).await.unwrap();

            let sent = Arc::new(Mutex::new(Vec::new()));
            let arm_pause = Arc::new(AtomicBool::new(false));
            let paused = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());

            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                GatedWriter {
                    sent: sent.clone(),
                    arm_pause: arm_pause.clone(),
                    paused: paused.clone(),
                    release: release.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    qos_vip: qos_on,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let mut closed = mux.closed_receiver();

            // Establish two already-emitted streams (one TCP bulk, one UDP VIP) so we can send
            // post-race sentinels across both queues after reader drains `PendingOpens`.
            let s_live_tcp = mux.open("n3-live-tcp.test:443").await.unwrap();
            let s_live_vip = mux.open_datagram("198.51.100.104:53").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !mux.contains_stream(s_live_tcp.id()) || !mux.contains_stream(s_live_vip.id())
                {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();

            // Pause the writer on a live frame while writer half remains fully writable.
            arm_pause.store(true, Ordering::Release);
            s_live_vip.send(Bytes::from_static(b"gate")).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), paused.notified())
                .await
                .expect("writer must pause on gate frame");

            // Queue 3 brand-new OPEN_PENDING streams with immediate DATA, FIN, and CLOSE frames.
            let s_data = mux.open("n3-pending-data.test:443").await.unwrap();
            let s_fin = mux.open("n3-pending-fin.test:443").await.unwrap();
            let s_close = mux.open("n3-pending-close.test:443").await.unwrap();
            let drained_ids = [s_data.id(), s_fin.id(), s_close.id()];

            s_data
                .send(Bytes::from_static(b"must-never-hit-wire"))
                .await
                .unwrap();
            s_fin.shutdown_write().await.unwrap();
            s_close.close().await.unwrap();
            assert_eq!(mux.pending_open_len(), 3);

            // Queue sentinel frames AFTER the OPEN_PENDING commands on both VIP and bulk queues.
            s_live_vip
                .send(Bytes::from_static(b"n3-vip-sentinel"))
                .await
                .unwrap();
            s_live_tcp
                .send(Bytes::from_static(b"n3-bulk-sentinel"))
                .await
                .unwrap();

            // Install deterministic barrier between `r_pending_opens.close_all()` and `r_closed.send(true)`.
            let barrier_entered = Arc::new(Notify::new());
            let barrier_release = Arc::new(Notify::new());
            mux.install_reader_post_pending_drain_barrier(
                barrier_entered.clone(),
                barrier_release.clone(),
            );

            // Half-close the transport: reader gets EOF while writer stays 100% writable!
            drop(in_tx);
            tokio::time::timeout(Duration::from_secs(1), barrier_entered.notified())
                .await
                .expect("reader must hit post-PendingOpens::close_all barrier");

            // At this exact deterministic instant: PendingOpens has been drained, closed_tx is STILL false!
            assert_eq!(mux.pending_open_len(), 0);
            assert!(!*closed.borrow());

            // Let the writer drain every queued command while closed_tx is STILL false!
            release.notify_one();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let (saw_vip, saw_bulk) = {
                        let frames = sent.lock().unwrap();
                        (
                            frames
                                .iter()
                                .any(|f| f.payload.as_ref() == b"n3-vip-sentinel"),
                            frames
                                .iter()
                                .any(|f| f.payload.as_ref() == b"n3-bulk-sentinel"),
                        )
                    };
                    if saw_vip && saw_bulk {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("writer must drain both queues past all drained OPEN_PENDING commands");

            // Assert ZERO frames (OPEN, DATA, FIN, CLOSE) were ever written for drained OPEN_PENDING streams!
            {
                let frames = sent.lock().unwrap();
                let leaked: Vec<_> = frames
                    .iter()
                    .filter(|f| drained_ids.contains(&f.stream_id))
                    .collect();
                assert!(
                    leaked.is_empty(),
                    "ZERO frames may be written for drained OPEN_PENDING streams on half-closed transport (qos={qos_on}), got {leaked:?}"
                );
            }

            // Release the reader barrier and confirm clean session closure.
            barrier_release.notify_one();
            tokio::time::timeout(Duration::from_secs(1), closed.wait_for(|v| *v))
                .await
                .expect("session must close once reader passes barrier")
                .unwrap();
            drop((s_data, s_fin, s_close, s_live_tcp, s_live_vip));
        }
    }

    #[tokio::test]
    async fn m9_liveness_probe_nonce_rejects_stale_pongs_accepts_matching_nonce_and_detects_vip_congestion()
     {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }
        struct PingSpyWriter {
            pings: Arc<Mutex<Vec<Bytes>>>,
            ping_seen: Arc<Notify>,
            arm_pause: Arc<AtomicBool>,
            paused: Arc<Notify>,
            release: Arc<Notify>,
        }
        impl FrameWrite for PingSpyWriter {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                if self
                    .arm_pause
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    self.paused.notify_one();
                    self.release.notified().await;
                }
                if base_type(frame.ftype) == FrameType::Ping as u8 {
                    self.pings.lock().unwrap().push(frame.payload.clone());
                    self.ping_seen.notify_waiters();
                }
                Ok(())
            }
        }

        // Part 1 & 2: Stale empty keepalive Pong & stale/mismatched 8-byte Pong MUST NOT satisfy
        // fresh probe_liveness_detailed; matching echoed nonce returns Alive; full VIP returns
        // EnqueueCongested.
        {
            let caps = CAP_KEEPALIVE | CAP_QOS_VIP | crate::version::CAP_DATAGRAM;
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(32);
            in_tx.send(hello_frame(h)).await.unwrap();

            let pings = Arc::new(Mutex::new(Vec::<Bytes>::new()));
            let ping_seen = Arc::new(Notify::new());
            let arm_pause = Arc::new(AtomicBool::new(false));
            let paused = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());

            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                PingSpyWriter {
                    pings: pings.clone(),
                    ping_seen: ping_seen.clone(),
                    arm_pause: arm_pause.clone(),
                    paused: paused.clone(),
                    release: release.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    keepalive: KeepaliveConfig {
                        interval: Duration::from_secs(30),
                        idle_timeout: Duration::from_secs(60),
                        jitter_pct: 0,
                    },
                    qos_vip: true,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let liveness = mux.liveness_handle();

            // Wait for the initial empty keepalive Ping (keepalive_pings_in_flight == 1).
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if !pings.lock().unwrap().is_empty() {
                        break;
                    }
                    ping_seen.notified().await;
                }
            })
            .await
            .expect("initial keepalive Ping must be sent");
            assert!(
                pings.lock().unwrap()[0].is_empty(),
                "keepalive Ping must preserve empty payload"
            );

            // Start probe #1 while the keepalive Ping is STILL unanswered.
            let l1 = liveness.clone();
            let probe1 = tokio::spawn(async move {
                l1.probe_liveness_detailed(Duration::from_millis(120)).await
            });

            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if pings.lock().unwrap().len() >= 2 {
                        break;
                    }
                    ping_seen.notified().await;
                }
            })
            .await
            .expect("probe #1 Ping must be written");
            let nonce1_bytes = pings.lock().unwrap()[1].clone();
            assert_eq!(nonce1_bytes.len(), 8, "probe Ping must carry 8-byte nonce");
            let nonce1 = u64::from_be_bytes(nonce1_bytes.as_ref().try_into().unwrap());
            assert_ne!(nonce1, 0);

            // Inject stale empty keepalive Pong + mismatched 8-byte nonce Pong!
            in_tx
                .send(Frame {
                    stream_id: 0,
                    ftype: FrameType::Pong as u8,
                    payload: Bytes::new(),
                })
                .await
                .unwrap();
            in_tx
                .send(Frame {
                    stream_id: 0,
                    ftype: FrameType::Pong as u8,
                    payload: Bytes::copy_from_slice(&(nonce1 + 777).to_be_bytes()),
                })
                .await
                .unwrap();

            assert_eq!(
                probe1.await.unwrap(),
                LivenessProbeOutcome::Dead,
                "stale empty keepalive Pong and mismatched-nonce Pong MUST NOT satisfy probe #1"
            );

            // Start probe #2: must stamp a fresh monotonic nonce2 > nonce1; late Pong(nonce1)
            // and unsolicited empty Pong must NOT satisfy it, while Pong(nonce2) returns Alive!
            let l2 = liveness.clone();
            let probe2 =
                tokio::spawn(
                    async move { l2.probe_liveness_detailed(Duration::from_secs(2)).await },
                );
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if pings.lock().unwrap().len() >= 3 {
                        break;
                    }
                    ping_seen.notified().await;
                }
            })
            .await
            .expect("probe #2 Ping must be written");
            let nonce2_bytes = pings.lock().unwrap()[2].clone();
            assert_eq!(nonce2_bytes.len(), 8);
            let nonce2 = u64::from_be_bytes(nonce2_bytes.as_ref().try_into().unwrap());
            assert!(nonce2 > nonce1, "probe nonces must be strictly monotonic");

            // Send stale Pong(nonce1) and an unsolicited empty Pong; probe #2 must remain pending!
            in_tx
                .send(Frame {
                    stream_id: 0,
                    ftype: FrameType::Pong as u8,
                    payload: nonce1_bytes,
                })
                .await
                .unwrap();
            in_tx
                .send(Frame {
                    stream_id: 0,
                    ftype: FrameType::Pong as u8,
                    payload: Bytes::new(),
                })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                !probe2.is_finished(),
                "stale nonce1 Pong and empty Pong must not complete probe #2"
            );

            // Now send matching Pong(nonce2) -> probe #2 returns Alive immediately!
            in_tx
                .send(Frame {
                    stream_id: 0,
                    ftype: FrameType::Pong as u8,
                    payload: nonce2_bytes,
                })
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), probe2)
                    .await
                    .unwrap()
                    .unwrap(),
                LivenessProbeOutcome::Alive
            );

            // Part 3: Full VIP queue returns LivenessProbeOutcome::EnqueueCongested!
            let s_vip = mux.open_datagram("198.51.100.105:53").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !mux.contains_stream(s_vip.id()) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            arm_pause.store(true, Ordering::Release);
            s_vip.send(Bytes::from_static(b"p")).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), paused.notified())
                .await
                .unwrap();
            for _ in 0..256 {
                s_vip.send(Bytes::from_static(b"f")).await.unwrap();
            }
            assert_eq!(
                liveness
                    .probe_liveness_detailed(Duration::from_millis(50))
                    .await,
                LivenessProbeOutcome::EnqueueCongested,
                "saturated VIP queue must report EnqueueCongested rather than Dead"
            );
            release.notify_one();
            drop(s_vip);
        }

        // Part 4: Real paired Mux <-> Mux echoes exact 8-byte probe nonces while keeping keepalive
        // Pings/Pongs empty on the wire.
        {
            let h = Hello::new(1, 1, CAP_KEEPALIVE | CAP_QOS_VIP);
            let opts = MuxOptions {
                keepalive: KeepaliveConfig {
                    interval: Duration::from_secs(30),
                    idle_timeout: Duration::from_secs(60),
                    jitter_pct: 0,
                },
                qos_vip: true,
                ..MuxOptions::default()
            };
            let (client_mux, cli_ctrl, _server_mux, srv_ctrl) =
                start_mem_mux_pair(h, opts, opts, 128).await;

            // Wait for initial empty keepalive Ping -> empty Pong round-trip.
            tokio::time::timeout(Duration::from_secs(1), async {
                while client_mux.rtt_micros().is_none() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();

            assert_eq!(
                client_mux
                    .liveness_handle()
                    .probe_liveness_detailed(Duration::from_secs(1))
                    .await,
                LivenessProbeOutcome::Alive
            );

            let cli_nonced_ping = cli_ctrl
                .sent
                .lock()
                .unwrap()
                .iter()
                .find(|f| base_type(f.ftype) == FrameType::Ping as u8 && f.payload.len() == 8)
                .map(|f| f.payload.clone())
                .expect("client probe must emit 8-byte nonce Ping");
            let srv_echoed_pong = srv_ctrl.sent.lock().unwrap().iter().any(|f| {
                base_type(f.ftype) == FrameType::Pong as u8 && f.payload == cli_nonced_ping
            });
            assert!(
                srv_echoed_pong,
                "server reader must echo exact 8-byte probe nonce back in FrameType::Pong"
            );
            let cli_empty_ka_ping = cli_ctrl
                .sent
                .lock()
                .unwrap()
                .iter()
                .any(|f| base_type(f.ftype) == FrameType::Ping as u8 && f.payload.is_empty());
            let srv_empty_ka_pong = srv_ctrl
                .sent
                .lock()
                .unwrap()
                .iter()
                .any(|f| base_type(f.ftype) == FrameType::Pong as u8 && f.payload.is_empty());
            assert!(cli_empty_ka_ping && srv_empty_ka_pong);
        }

        // Part 5: Backwards compatibility with legacy peer that strips Ping payload and echoes
        // empty Pong when no earlier keepalive Ping is outstanding.
        {
            struct LegacyPongEchoWriter {
                peer_in_tx: mpsc::Sender<Frame>,
            }
            impl FrameWrite for LegacyPongEchoWriter {
                async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                    if base_type(frame.ftype) == FrameType::Ping as u8 {
                        let _ = self.peer_in_tx.try_send(Frame {
                            stream_id: 0,
                            ftype: FrameType::Pong as u8,
                            payload: Bytes::new(),
                        });
                    }
                    Ok(())
                }
            }

            let h = Hello::new(1, 1, CAP_QOS_VIP); // keepalive off -> no outstanding keepalive ping
            let (in_tx, in_rx) = mpsc::channel::<Frame>(16);
            in_tx.send(hello_frame(h)).await.unwrap();
            let mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                LegacyPongEchoWriter {
                    peer_in_tx: in_tx.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    qos_vip: true,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(
                mux.liveness_handle()
                    .probe_liveness_detailed(Duration::from_secs(1))
                    .await,
                LivenessProbeOutcome::Alive,
                "legacy peer stripping Ping nonce and echoing empty Pong must still succeed when no keepalive Ping is outstanding"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn r5_remote_fin_at_and_wait_remote_fin_fire_before_draining_buffered_data() {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        let caps = CAP_HALF_CLOSE | CAP_FLOWCONTROL | CAP_QOS_VIP;
        let h = Hello::new(1, 1, caps);
        let (in_tx, in_rx) = mpsc::channel::<Frame>(32);
        in_tx.send(hello_frame(h)).await.unwrap();

        let mut mux = Mux::start_with_options(
            ChannelReader { rx: in_rx },
            RecordingWriter {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            h,
            Role::Server,
            MuxOptions::default(),
        )
        .await
        .unwrap();

        // Part A: Wire FIN arrives while buffered DATA chunks remain unread in RxBuffer.
        in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"fin-at-wire.test:443"),
            })
            .await
            .unwrap();
        let stream = Arc::new(mux.accept().await.unwrap());
        assert!(stream.remote_fin_at().is_none());

        for payload in [&b"chunk-1"[..], &b"chunk-2"[..], &b"chunk-3"[..]] {
            in_tx
                .send(Frame {
                    stream_id: 1,
                    ftype: FrameType::Data as u8,
                    payload: Bytes::copy_from_slice(payload),
                })
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while stream.buffered_bytes() < 21 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all 3 DATA chunks must buffer unread in RxBuffer");
        assert!(stream.remote_fin_at().is_none());

        // Start waiting for wire FIN before it arrives, advance paused clock, then inject wire FIN.
        let waiter_stream = Arc::clone(&stream);
        let fin_waiter = tokio::spawn(async move { waiter_stream.wait_remote_fin().await });
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!fin_waiter.is_finished());

        let t_wire_fin = tokio::time::Instant::now();
        in_tx
            .send(Frame {
                stream_id: 1,
                ftype: FrameType::Fin as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();

        let observed_fin_at = tokio::time::timeout(Duration::from_secs(1), fin_waiter)
            .await
            .expect("wait_remote_fin must resolve immediately on wire FIN even with unread DATA")
            .unwrap()
            .expect("wire FIN must resolve to Some(instant)");
        assert_eq!(observed_fin_at, t_wire_fin);
        assert_eq!(stream.remote_fin_at(), Some(t_wire_fin));
        assert_eq!(
            stream.buffered_bytes(),
            21,
            "wait_remote_fin must NOT consume buffered DATA chunks"
        );

        // Advance paused clock by 10s before draining: remote_fin_at must stay anchored at wire FIN.
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(stream.remote_fin_at(), Some(t_wire_fin));

        assert_eq!(
            stream.recv_chunk().await.unwrap().as_deref(),
            Some(&b"chunk-1"[..])
        );
        assert_eq!(
            stream.recv_chunk().await.unwrap().as_deref(),
            Some(&b"chunk-2"[..])
        );
        assert_eq!(
            stream.recv_chunk().await.unwrap().as_deref(),
            Some(&b"chunk-3"[..])
        );
        assert_eq!(stream.recv_chunk().await.unwrap(), None);
        assert_eq!(stream.buffered_bytes(), 0);
        assert_eq!(stream.remote_fin_at(), Some(t_wire_fin));

        // Part B: Peer reset (CLOSE without FIN) must wake wait_remote_fin with None without
        // consuming buffered DATA chunks or stamping remote_fin_at.
        in_tx
            .send(Frame {
                stream_id: 3,
                ftype: FrameType::Open as u8,
                payload: Bytes::from_static(b"reset-no-fin.test:443"),
            })
            .await
            .unwrap();
        let reset_stream = Arc::new(mux.accept().await.unwrap());
        in_tx
            .send(Frame {
                stream_id: 3,
                ftype: FrameType::Data as u8,
                payload: Bytes::from_static(b"before-reset"),
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while reset_stream.buffered_bytes() < 12 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let reset_waiter_stream = Arc::clone(&reset_stream);
        let reset_waiter = tokio::spawn(async move { reset_waiter_stream.wait_remote_fin().await });
        tokio::task::yield_now().await;
        in_tx
            .send(Frame {
                stream_id: 3,
                ftype: FrameType::Close as u8,
                payload: Bytes::new(),
            })
            .await
            .unwrap();

        let reset_fin = tokio::time::timeout(Duration::from_secs(1), reset_waiter)
            .await
            .expect("wait_remote_fin must resolve on peer CLOSE")
            .unwrap();
        assert_eq!(reset_fin, None);
        assert_eq!(reset_stream.remote_fin_at(), None);
        assert_eq!(reset_stream.buffered_bytes(), 12);
    }

    #[tokio::test(start_paused = true)]
    async fn r5_r402_direct_vip_and_bulk_close_stalled_writer_trips_watchdog_without_pending_closes()
     {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }
        struct WedgeOnCloseWriter {
            target_stream_id: u32,
            data_delay: Duration,
            wedged: Arc<Notify>,
        }
        impl FrameWrite for WedgeOnCloseWriter {
            async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                let bt = base_type(frame.ftype);
                if bt == FrameType::Data as u8 && !self.data_delay.is_zero() {
                    tokio::time::sleep(self.data_delay).await;
                }
                if bt == FrameType::Close as u8 && frame.stream_id == self.target_stream_id {
                    self.wedged.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum DirectCloseCase {
            VipReset,
            VipDrop,
            BulkGracefulClose,
            VipReaderRejection,
        }

        // Subcases 1-4: Keepalive OFF, Mux owner kept alive, PendingCloses EMPTY, VIP OPEN —
        // stalling `write_frame` on a single direct terminal CLOSE MUST trip the 5s watchdog!
        for case in [
            DirectCloseCase::VipReset,
            DirectCloseCase::VipDrop,
            DirectCloseCase::BulkGracefulClose,
            DirectCloseCase::VipReaderRejection,
        ] {
            let caps = CAP_QOS_VIP | CAP_FLOWCONTROL | crate::version::CAP_DATAGRAM;
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(16);
            in_tx.send(hello_frame(h)).await.unwrap();

            let target_stream_id = match case {
                DirectCloseCase::VipReaderRejection => 3,
                _ => 1,
            };
            let wedged = Arc::new(Notify::new());
            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                WedgeOnCloseWriter {
                    target_stream_id,
                    data_delay: Duration::ZERO,
                    wedged: wedged.clone(),
                },
                h,
                match case {
                    DirectCloseCase::VipReaderRejection => Role::Server,
                    _ => Role::Client,
                },
                MuxOptions {
                    qos_vip: true,
                    max_concurrent_peer_streams: 1,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let mut closed = mux.closed_receiver();

            let _held_stream = match case {
                DirectCloseCase::VipReset => {
                    let s = mux.open("r402-vip-reset.test:443").await.unwrap();
                    assert_eq!(s.id(), target_stream_id);
                    s.reset().await.unwrap();
                    Some(s)
                }
                DirectCloseCase::VipDrop => {
                    let s = mux.open_datagram("198.51.100.201:53").await.unwrap();
                    assert_eq!(s.id(), target_stream_id);
                    // Wait until OPEN is registered in `streams` so Drop emits a wire CLOSE
                    // (rather than suppressing an unsent PendingOpen).
                    tokio::time::timeout(Duration::from_secs(1), async {
                        while !mux.contains_stream(target_stream_id) {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                    drop(s);
                    None
                }
                DirectCloseCase::BulkGracefulClose => {
                    let s = mux.open("r402-bulk-close.test:443").await.unwrap();
                    assert_eq!(s.id(), target_stream_id);
                    s.close().await.unwrap();
                    Some(s)
                }
                DirectCloseCase::VipReaderRejection => {
                    // Fill single peer-stream slot with stream 1, then send stream 3 -> reader
                    // rejects stream 3 via direct VIP path (`enqueue_reliable_close_async`).
                    in_tx
                        .send(Frame {
                            stream_id: 1,
                            ftype: FrameType::Open as u8,
                            payload: Bytes::from_static(b"r402-slot-holder.test:443"),
                        })
                        .await
                        .unwrap();
                    let holder = mux.accept().await.unwrap();
                    in_tx
                        .send(Frame {
                            stream_id: target_stream_id,
                            ftype: FrameType::Open as u8,
                            payload: Bytes::from_static(b"r402-rejected.test:443"),
                        })
                        .await
                        .unwrap();
                    Some(holder)
                }
            };

            tokio::time::timeout(Duration::from_secs(1), wedged.notified())
                .await
                .unwrap_or_else(|_| panic!("writer must wedge inside write_frame ({case:?})"));

            assert_eq!(
                mux.pending_close_len(),
                0,
                "PendingCloses overflow queue must be empty ({case:?})"
            );
            assert_eq!(
                mux.active_direct_close_len(),
                1,
                "stalled direct CLOSE must be tracked by watchdog ({case:?})"
            );

            // Must NOT fire early before DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT.
            tokio::time::sleep(DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT - Duration::from_secs(1))
                .await;
            assert!(
                !*closed.borrow(),
                "watchdog must not fire prematurely ({case:?})"
            );

            // Keep `mux` owner alive; watchdog MUST tear down session right at deadline.
            tokio::time::timeout(Duration::from_secs(2), closed.wait_for(|v| *v))
                .await
                .unwrap_or_else(|_| panic!("direct CLOSE stall must trip watchdog ({case:?})"))
                .unwrap();

            let snap = mux.diagnostics().snapshot();
            assert_eq!(
                snap.pending_close_backpressure_timeouts, 1,
                "watchdog timeout counter must increment ({case:?})"
            );
            assert_eq!(snap.pending_close_backpressure_waits, 0);
            drop(_held_stream);
            drop(mux);
        }

        // Subcase 5: Healthy forward write progress ahead of a direct bulk `Stream::close()` MUST
        // NOT falsely trip the watchdog (6 DATA frames * 1s = 6s > 5s deadline), and once the
        // writer stalls on the bulk `CLOSE` itself, the watchdog trips after 5s!
        {
            let caps = CAP_QOS_VIP | CAP_FLOWCONTROL;
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(8);
            in_tx.send(hello_frame(h)).await.unwrap();

            let wedged = Arc::new(Notify::new());
            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                WedgeOnCloseWriter {
                    target_stream_id: 1,
                    data_delay: Duration::from_secs(1),
                    wedged: wedged.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    qos_vip: true,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let mut closed = mux.closed_receiver();

            let s = mux.open("r402-healthy-bulk.test:443").await.unwrap();
            for _ in 0..6 {
                s.send(Bytes::from_static(b"bulk-payload")).await.unwrap();
            }
            s.close().await.unwrap();
            assert_eq!(mux.pending_close_len(), 0);
            assert_eq!(mux.active_direct_close_len(), 1);

            // All 6 DATA frames take 6s (> 5s watchdog), yet healthy write progress must keep the
            // session alive until the writer reaches and stalls on the CLOSE frame at t = 6s!
            tokio::time::timeout(Duration::from_secs(8), wedged.notified())
                .await
                .expect(
                    "healthy bulk DATA frames must drain and reach CLOSE without false timeout",
                );
            assert!(
                !*closed.borrow(),
                "healthy forward write progress ahead of bulk CLOSE must not trip watchdog"
            );

            // Now writer is stalled inside write_frame(&close): must survive +4s and trip by +5s!
            tokio::time::sleep(DEFAULT_PENDING_CLOSE_BACKPRESSURE_TIMEOUT - Duration::from_secs(1))
                .await;
            assert!(!*closed.borrow());

            tokio::time::timeout(Duration::from_secs(2), closed.wait_for(|v| *v))
                .await
                .expect("stalled bulk CLOSE after healthy DATA must trip watchdog")
                .unwrap();
            assert_eq!(
                mux.diagnostics()
                    .snapshot()
                    .pending_close_backpressure_timeouts,
                1
            );
            drop(s);
            drop(mux);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn r5_r409_open_vip_stalled_writer_returns_enqueue_congested_cancels_unsent_ping_and_guards_legacy_peer()
     {
        struct ChannelReader {
            rx: mpsc::Receiver<Frame>,
        }
        impl FrameRead for ChannelReader {
            async fn read_frame(&mut self) -> crate::Result<Frame> {
                self.rx.recv().await.ok_or(Error::Closed)
            }
        }

        // Part 1 & 2: Open VIP queue + writer blocked on a previous frame -> probe times out during
        // local write phase, returns `EnqueueCongested` (NOT `Dead`), cancels the unsent Ping so
        // ZERO stale Ping hits the wire upon writer unblock, and against a legacy peer (empty
        // Pong) a subsequent probe against a dead/silent link cannot be falsely satisfied!
        {
            struct ControlledLegacyWriter {
                peer_in_tx: mpsc::Sender<Frame>,
                sent: Arc<Mutex<Vec<Frame>>>,
                arm_pause_any: Arc<AtomicBool>,
                paused: Arc<Notify>,
                release: Arc<Notify>,
                echo_empty_pong_for_first_ping: Arc<AtomicBool>,
            }
            impl FrameWrite for ControlledLegacyWriter {
                async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                    if self
                        .arm_pause_any
                        .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        self.paused.notify_one();
                        self.release.notified().await;
                    }
                    self.sent.lock().unwrap().push(frame.clone());
                    if base_type(frame.ftype) == FrameType::Ping as u8
                        && self
                            .echo_empty_pong_for_first_ping
                            .swap(false, Ordering::AcqRel)
                    {
                        // Simulates a legacy peer stripping Ping nonce and echoing empty Pong
                        // for the first wire Ping (if a cancelled Ping leaked, it would trigger
                        // this stale empty Pong and falsely satisfy probe #2!).
                        let _ = self.peer_in_tx.try_send(Frame {
                            stream_id: 0,
                            ftype: FrameType::Pong as u8,
                            payload: Bytes::new(),
                        });
                    }
                    Ok(())
                }
            }

            let caps = CAP_QOS_VIP | crate::version::CAP_DATAGRAM;
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(32);
            in_tx.send(hello_frame(h)).await.unwrap();

            let sent = Arc::new(Mutex::new(Vec::<Frame>::new()));
            let arm_pause_any = Arc::new(AtomicBool::new(false));
            let paused = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let echo_first_ping = Arc::new(AtomicBool::new(true));

            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                ControlledLegacyWriter {
                    peer_in_tx: in_tx.clone(),
                    sent: sent.clone(),
                    arm_pause_any: arm_pause_any.clone(),
                    paused: paused.clone(),
                    release: release.clone(),
                    echo_empty_pong_for_first_ping: echo_first_ping.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    qos_vip: true,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let liveness = mux.liveness_handle();

            let s_vip = mux.open_datagram("198.51.100.202:53").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !mux.contains_stream(s_vip.id()) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            // Block writer on a single previous Datagram frame while VIP queue remains 99% OPEN!
            arm_pause_any.store(true, Ordering::Release);
            s_vip.send(Bytes::from_static(b"prev-frame")).await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), paused.notified())
                .await
                .expect("writer must pause on previous Datagram frame");

            // Probe #1: VIP enqueue succeeds immediately, but local write never starts -> MUST
            // return EnqueueCongested (NOT Dead) and cancel the unsent Ping!
            assert_eq!(
                liveness
                    .probe_liveness_detailed(Duration::from_millis(50))
                    .await,
                LivenessProbeOutcome::EnqueueCongested,
                "open VIP with writer stalled on prior frame must return EnqueueCongested"
            );

            // Unblock writer and send a sentinel Datagram to prove writer drained past probe #1.
            release.notify_one();
            s_vip
                .send(Bytes::from_static(b"drain-sentinel"))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if sent
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|f| f.payload.as_ref() == b"drain-sentinel")
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("writer must drain past cancelled probe #1 to sentinel");

            let pings_after_unblock: usize = sent
                .lock()
                .unwrap()
                .iter()
                .filter(|f| base_type(f.ftype) == FrameType::Ping as u8)
                .count();
            assert_eq!(
                pings_after_unblock, 0,
                "cancelled unsent probe #1 Ping must NEVER hit the wire after writer unblocks"
            );

            // Disable legacy echo so probe #2 sees a genuinely silent/dead legacy peer; confirm
            // no stale empty Pong leaked from probe #1 and probe #2 returns Dead!
            echo_first_ping.store(false, Ordering::Release);
            assert_eq!(
                liveness
                    .probe_liveness_detailed(Duration::from_millis(50))
                    .await,
                LivenessProbeOutcome::Dead,
                "probe #2 against silent legacy peer must return Dead with zero stale Pong leak"
            );
            let pings_after_probe2: usize = sent
                .lock()
                .unwrap()
                .iter()
                .filter(|f| base_type(f.ftype) == FrameType::Ping as u8)
                .count();
            assert_eq!(pings_after_probe2, 1);
            drop(s_vip);
        }

        // Part 3: Legacy peer + writer blocked MID-`write_frame(&ping1)` -> probe #1 times out
        // with `EnqueueCongested` AND accounts for the mid-write Ping in
        // `expired_probe_pings_in_flight`, so its late empty Pong cannot falsely satisfy probe #2!
        {
            struct MidWritePingStallWriter {
                peer_in_tx: mpsc::Sender<Frame>,
                ping_count: Arc<AtomicUsize>,
                ping1_entered: Arc<Notify>,
                ping1_release: Arc<Notify>,
                ping1_finished: Arc<Notify>,
            }
            impl FrameWrite for MidWritePingStallWriter {
                async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                    if base_type(frame.ftype) == FrameType::Ping as u8 {
                        let idx = self.ping_count.fetch_add(1, Ordering::AcqRel);
                        if idx == 0 {
                            self.ping1_entered.notify_one();
                            self.ping1_release.notified().await;
                            // Legacy peer sends late empty Pong after mid-write Ping finishes.
                            let _ = self.peer_in_tx.try_send(Frame {
                                stream_id: 0,
                                ftype: FrameType::Pong as u8,
                                payload: Bytes::new(),
                            });
                            self.ping1_finished.notify_one();
                        }
                        // idx == 1 (probe #2): peer is silent, sends NO Pong!
                    }
                    Ok(())
                }
            }

            let h = Hello::new(1, 1, CAP_QOS_VIP);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(16);
            in_tx.send(hello_frame(h)).await.unwrap();

            let ping_count = Arc::new(AtomicUsize::new(0));
            let ping1_entered = Arc::new(Notify::new());
            let ping1_release = Arc::new(Notify::new());
            let ping1_finished = Arc::new(Notify::new());

            let mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                MidWritePingStallWriter {
                    peer_in_tx: in_tx.clone(),
                    ping_count: ping_count.clone(),
                    ping1_entered: ping1_entered.clone(),
                    ping1_release: ping1_release.clone(),
                    ping1_finished: ping1_finished.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    qos_vip: true,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let liveness = mux.liveness_handle();

            let l1 = liveness.clone();
            let probe1 =
                tokio::spawn(
                    async move { l1.probe_liveness_detailed(Duration::from_millis(50)).await },
                );
            tokio::time::timeout(Duration::from_secs(1), ping1_entered.notified())
                .await
                .expect("writer must enter write_frame for probe #1 Ping");

            // Advance clock past probe #1's local write budget while stuck mid-`write_frame`.
            assert_eq!(
                probe1.await.unwrap(),
                LivenessProbeOutcome::EnqueueCongested,
                "mid-write Ping stall must return EnqueueCongested"
            );

            // Let ping #1 finish and inject its late empty Pong, then run probe #2 (silent peer).
            ping1_release.notify_one();
            tokio::time::timeout(Duration::from_secs(1), ping1_finished.notified())
                .await
                .unwrap();

            assert_eq!(
                liveness
                    .probe_liveness_detailed(Duration::from_millis(50))
                    .await,
                LivenessProbeOutcome::Dead,
                "late empty Pong from mid-write expired probe #1 must be absorbed, NOT satisfy probe #2"
            );
            assert_eq!(ping_count.load(Ordering::Acquire), 2);
        }

        // Part 4: Split local-write vs remote-Pong wait budget — a 80ms local writer delay on a
        // prior frame (within 100ms local budget) still grants a full 100ms remote Pong budget
        // after `write_frame(&ping)` completes (so a Pong arriving 70ms after wire send = 150ms
        // total succeeds as Alive!), whereas missing Pong after wire send returns Dead at 100ms!
        {
            struct DelayedOnceWriter {
                arm_delay: Arc<AtomicBool>,
                delay: Duration,
                last_ping_nonce: Arc<Mutex<Option<Bytes>>>,
                ping_sent: Arc<Notify>,
            }
            impl FrameWrite for DelayedOnceWriter {
                async fn write_frame(&mut self, frame: &Frame) -> crate::Result<()> {
                    if self
                        .arm_delay
                        .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        tokio::time::sleep(self.delay).await;
                    }
                    if base_type(frame.ftype) == FrameType::Ping as u8 && frame.payload.len() == 8 {
                        *self.last_ping_nonce.lock().unwrap() = Some(frame.payload.clone());
                        self.ping_sent.notify_one();
                    }
                    Ok(())
                }
            }

            let caps = CAP_QOS_VIP | crate::version::CAP_DATAGRAM;
            let h = Hello::new(1, 1, caps);
            let (in_tx, in_rx) = mpsc::channel::<Frame>(16);
            in_tx.send(hello_frame(h)).await.unwrap();

            let arm_delay = Arc::new(AtomicBool::new(false));
            let last_ping_nonce = Arc::new(Mutex::new(None::<Bytes>));
            let ping_sent = Arc::new(Notify::new());

            let mut mux = Mux::start_with_options(
                ChannelReader { rx: in_rx },
                DelayedOnceWriter {
                    arm_delay: arm_delay.clone(),
                    delay: Duration::from_millis(80),
                    last_ping_nonce: last_ping_nonce.clone(),
                    ping_sent: ping_sent.clone(),
                },
                h,
                Role::Client,
                MuxOptions {
                    qos_vip: true,
                    ..MuxOptions::default()
                },
            )
            .await
            .unwrap();
            let liveness = mux.liveness_handle();
            let s_vip = mux.open_datagram("198.51.100.203:53").await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                while !mux.contains_stream(s_vip.id()) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            // Queue a prior frame delayed by 80ms, then immediately start probe(100ms).
            arm_delay.store(true, Ordering::Release);
            s_vip
                .send(Bytes::from_static(b"slow-prior-frame"))
                .await
                .unwrap();

            let l1 = liveness.clone();
            let probe1 = tokio::spawn(async move {
                l1.probe_liveness_detailed(Duration::from_millis(100)).await
            });

            // Wait for Ping to finish local write (at t = 80ms).
            tokio::time::timeout(Duration::from_secs(1), ping_sent.notified())
                .await
                .expect("probe Ping must finish writing after 80ms prior-frame delay");
            let nonce1 = last_ping_nonce.lock().unwrap().clone().unwrap();

            // Wait 70ms AFTER Ping finished writing (total elapsed 150ms > 100ms, but remote RTT
            // wait 70ms < 100ms!), then echo matching Pong -> MUST still be alive!
            tokio::time::sleep(Duration::from_millis(70)).await;
            assert!(
                !probe1.is_finished(),
                "probe must still wait for full 100ms remote Pong budget after local write completes"
            );
            in_tx
                .send(Frame {
                    stream_id: 0,
                    ftype: FrameType::Pong as u8,
                    payload: nonce1,
                })
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), probe1)
                    .await
                    .unwrap()
                    .unwrap(),
                LivenessProbeOutcome::Alive
            );

            // Finally confirm that once Ping finishes writing with NO Pong reply, probe returns
            // Dead after the full 100ms remote wait budget.
            let l2 = liveness.clone();
            let probe2 = tokio::spawn(async move {
                l2.probe_liveness_detailed(Duration::from_millis(100)).await
            });
            tokio::time::timeout(Duration::from_secs(1), ping_sent.notified())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(!probe2.is_finished());
            assert_eq!(
                probe2.await.unwrap(),
                LivenessProbeOutcome::Dead,
                "missing Pong after Ping wire completion must return Dead"
            );
            drop(s_vip);
        }
    }
}
