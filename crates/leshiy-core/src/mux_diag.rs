//! Lightweight, zero-disk-I/O diagnostic counters and bounded ring event log for [`crate::mux::Mux`].
//!
//! By default only cheap relaxed atomics are updated on the hot path. Detailed per-event ring
//! recording is opt-in (for controlled lab/bench runs) and strictly bounded so memory stays fixed.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

/// Default capacity of the bounded in-memory diagnostic ring log when detailed tracing is enabled.
pub const DEFAULT_EVENT_RING_CAP: usize = 512;

/// Coarse payload-size bucket boundaries for `DATA` frames (bytes).
pub const DATA_SIZE_BUCKET_LABELS: [&str; 6] = [
    "<=512",
    "513..=1400",
    "1401..=4096",
    "4097..=8192",
    "8193..=16377",
    ">=16378",
];

/// Coarse credit-size bucket boundaries for `WindowUpdate` frames (bytes).
pub const WU_SIZE_BUCKET_LABELS: [&str; 5] = [
    "<=32KiB",
    "32..=64KiB",
    "64..=128KiB",
    "128..=256KiB",
    ">256KiB",
];

/// Kind of event captured in [`MuxDiagnostics`]'s bounded ring log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MuxEventKind {
    OpenQueued,
    OpenRejectedCapacity,
    RejectCloseOverflowDropped,
    PendingCloseBackpressureWait,
    PendingCloseBackpressureTimeout,
    PendingCloseUrgentFailClosed,
    MalformedControlFrameDropped,
    DataQueued,
    DataWritten,
    DataReceived,
    AppRead,
    WindowUpdateQueued,
    WindowUpdateWritten,
    WindowUpdateReceived,
    WindowUpdateClamped,
    CreditWaitStart,
    CreditWaitDone,
    CloseQueued,
    CloseWritten,
    CloseReceived,
    FinQueued,
    FinWritten,
    FinReceived,
    StreamRemoved,
    LateDataDropped,
    RxTrySendFailed,
    RxBufferOverflowReset,
    CancelOrAbort,
}

/// One entry in the bounded diagnostic ring buffer. Uses monotonic microseconds relative to the
/// local [`MuxDiagnostics`] start instant (never subtracting unsynchronized wall clocks).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuxDiagEvent {
    pub elapsed_us: u64,
    pub stream_id: u32,
    pub kind: MuxEventKind,
    pub bytes: usize,
    pub queued_data_approx: usize,
    pub available_credit: usize,
}

/// Immutable point-in-time snapshot of [`MuxDiagnostics`] counters and (if enabled) recent events.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuxDiagSnapshot {
    pub elapsed_us: u64,
    pub data_frames_queued: u64,
    pub data_bytes_queued: u64,
    pub data_frames_written: u64,
    pub data_bytes_written: u64,
    pub data_frames_received: u64,
    pub data_bytes_received: u64,
    pub app_bytes_read: u64,
    pub window_updates_queued: u64,
    pub window_updates_written: u64,
    pub window_updates_received: u64,
    pub window_update_bytes_sent: u64,
    pub window_update_bytes_received: u64,
    pub window_update_credit_clamped: u64,
    pub window_update_bytes_clamped: u64,
    pub close_frames_queued: u64,
    pub close_frames_written: u64,
    pub close_frames_received: u64,
    pub fin_frames_queued: u64,
    pub fin_frames_written: u64,
    pub fin_frames_received: u64,
    pub late_data_after_close_dropped: u64,
    pub rx_try_send_failed: u64,
    pub rx_buffer_overflow_resets: u64,
    pub credit_wait_events: u64,
    pub credit_wait_micros: u64,
    pub writer_queue_wait_micros: u64,
    pub writer_write_micros: u64,
    pub last_tx_offset_us: u64,
    pub last_rx_offset_us: u64,
    pub active_streams_peak: usize,
    pub open_rejected_capacity: u64,
    pub reject_close_overflow_dropped: u64,
    #[serde(default)]
    pub pending_close_depth: usize,
    #[serde(default)]
    pub pending_close_peak: usize,
    #[serde(default)]
    pub oldest_pending_close_age_us: u64,
    #[serde(default)]
    pub max_pending_close_age_us: u64,
    #[serde(default)]
    pub pending_close_backpressure_waits: u64,
    #[serde(default)]
    pub pending_close_backpressure_timeouts: u64,
    #[serde(default)]
    pub pending_close_urgent_fail_closed: u64,
    pub malformed_control_frames_dropped: u64,
    pub data_size_buckets: [u64; 6],
    pub wu_size_buckets: [u64; 5],
    pub events: Vec<MuxDiagEvent>,
}

/// Shared, lock-free-on-hot-path diagnostic state owned by one [`crate::mux::Mux`].
pub struct MuxDiagnostics {
    started_at: Instant,
    events_enabled: AtomicBool,
    ring_cap: usize,
    events: Mutex<VecDeque<MuxDiagEvent>>,

    data_frames_queued: AtomicU64,
    data_bytes_queued: AtomicU64,
    data_frames_written: AtomicU64,
    data_bytes_written: AtomicU64,
    data_frames_received: AtomicU64,
    data_bytes_received: AtomicU64,
    app_bytes_read: AtomicU64,
    window_updates_queued: AtomicU64,
    window_updates_written: AtomicU64,
    window_updates_received: AtomicU64,
    window_update_bytes_sent: AtomicU64,
    window_update_bytes_received: AtomicU64,
    window_update_credit_clamped: AtomicU64,
    window_update_bytes_clamped: AtomicU64,
    close_frames_queued: AtomicU64,
    close_frames_written: AtomicU64,
    close_frames_received: AtomicU64,
    fin_frames_queued: AtomicU64,
    fin_frames_written: AtomicU64,
    fin_frames_received: AtomicU64,
    late_data_after_close_dropped: AtomicU64,
    rx_try_send_failed: AtomicU64,
    rx_buffer_overflow_resets: AtomicU64,
    credit_wait_events: AtomicU64,
    credit_wait_micros: AtomicU64,
    writer_queue_wait_micros: AtomicU64,
    writer_write_micros: AtomicU64,
    last_tx_offset_us: AtomicU64,
    last_rx_offset_us: AtomicU64,
    active_streams_peak: AtomicUsize,
    open_rejected_capacity: AtomicU64,
    reject_close_overflow_dropped: AtomicU64,
    pending_close_depth: AtomicUsize,
    pending_close_peak: AtomicUsize,
    /// `0` when the pending-close queue is empty; otherwise `oldest_enqueued_offset_us + 1`
    /// relative to `self.started_at`, enabling lock-free live oldest-age calculation in `snapshot()`.
    pending_close_oldest_enqueued_us: AtomicU64,
    pending_close_max_age_us: AtomicU64,
    pending_close_backpressure_waits: AtomicU64,
    pending_close_backpressure_timeouts: AtomicU64,
    pending_close_urgent_fail_closed: AtomicU64,
    malformed_control_frames_dropped: AtomicU64,
    data_size_buckets: [AtomicU64; 6],
    wu_size_buckets: [AtomicU64; 5],
}

impl MuxDiagnostics {
    /// Create a new diagnostics recorder with detailed ring logging disabled by default.
    pub fn new(events_enabled: bool) -> Self {
        Self::with_ring_cap(events_enabled, DEFAULT_EVENT_RING_CAP)
    }

    /// Create a diagnostics recorder with an explicit bounded ring capacity.
    pub fn with_ring_cap(events_enabled: bool, ring_cap: usize) -> Self {
        let cap = ring_cap.max(1);
        Self {
            started_at: Instant::now(),
            events_enabled: AtomicBool::new(events_enabled),
            ring_cap: cap,
            events: Mutex::new(VecDeque::with_capacity(if events_enabled {
                cap
            } else {
                0
            })),
            data_frames_queued: AtomicU64::new(0),
            data_bytes_queued: AtomicU64::new(0),
            data_frames_written: AtomicU64::new(0),
            data_bytes_written: AtomicU64::new(0),
            data_frames_received: AtomicU64::new(0),
            data_bytes_received: AtomicU64::new(0),
            app_bytes_read: AtomicU64::new(0),
            window_updates_queued: AtomicU64::new(0),
            window_updates_written: AtomicU64::new(0),
            window_updates_received: AtomicU64::new(0),
            window_update_bytes_sent: AtomicU64::new(0),
            window_update_bytes_received: AtomicU64::new(0),
            window_update_credit_clamped: AtomicU64::new(0),
            window_update_bytes_clamped: AtomicU64::new(0),
            close_frames_queued: AtomicU64::new(0),
            close_frames_written: AtomicU64::new(0),
            close_frames_received: AtomicU64::new(0),
            fin_frames_queued: AtomicU64::new(0),
            fin_frames_written: AtomicU64::new(0),
            fin_frames_received: AtomicU64::new(0),
            late_data_after_close_dropped: AtomicU64::new(0),
            rx_try_send_failed: AtomicU64::new(0),
            rx_buffer_overflow_resets: AtomicU64::new(0),
            credit_wait_events: AtomicU64::new(0),
            credit_wait_micros: AtomicU64::new(0),
            writer_queue_wait_micros: AtomicU64::new(0),
            writer_write_micros: AtomicU64::new(0),
            last_tx_offset_us: AtomicU64::new(0),
            last_rx_offset_us: AtomicU64::new(0),
            active_streams_peak: AtomicUsize::new(0),
            open_rejected_capacity: AtomicU64::new(0),
            reject_close_overflow_dropped: AtomicU64::new(0),
            pending_close_depth: AtomicUsize::new(0),
            pending_close_peak: AtomicUsize::new(0),
            pending_close_oldest_enqueued_us: AtomicU64::new(0),
            pending_close_max_age_us: AtomicU64::new(0),
            pending_close_backpressure_waits: AtomicU64::new(0),
            pending_close_backpressure_timeouts: AtomicU64::new(0),
            pending_close_urgent_fail_closed: AtomicU64::new(0),
            malformed_control_frames_dropped: AtomicU64::new(0),
            data_size_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            wu_size_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Monotonic microseconds elapsed since this mux started.
    #[inline]
    pub fn elapsed_us(&self) -> u64 {
        self.started_at.elapsed().as_micros().min(u64::MAX as u128) as u64
    }

    /// Toggle detailed ring-buffer event recording at runtime.
    pub fn set_events_enabled(&self, enabled: bool) {
        self.events_enabled.store(enabled, Ordering::Relaxed);
    }

    #[inline]
    fn record_event(
        &self,
        stream_id: u32,
        kind: MuxEventKind,
        bytes: usize,
        queued_data_approx: usize,
        available_credit: usize,
    ) {
        if !self.events_enabled.load(Ordering::Relaxed) {
            return;
        }
        let ev = MuxDiagEvent {
            elapsed_us: self.elapsed_us(),
            stream_id,
            kind,
            bytes,
            queued_data_approx,
            available_credit,
        };
        let mut ring = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if ring.len() >= self.ring_cap {
            ring.pop_front();
        }
        ring.push_back(ev);
    }

    #[inline]
    fn data_size_bucket(len: usize) -> usize {
        match len {
            0..=512 => 0,
            513..=1400 => 1,
            1401..=4096 => 2,
            4097..=8192 => 3,
            8193..=16377 => 4,
            _ => 5,
        }
    }

    #[inline]
    fn wu_size_bucket(credit: usize) -> usize {
        match credit {
            0..=32_768 => 0,
            32_769..=65_536 => 1,
            65_537..=131_072 => 2,
            131_073..=262_144 => 3,
            _ => 4,
        }
    }

    #[inline]
    pub fn note_active_streams(&self, count: usize) {
        self.active_streams_peak.fetch_max(count, Ordering::Relaxed);
    }

    #[inline]
    pub fn note_open_queued(&self, stream_id: u32) {
        self.record_event(stream_id, MuxEventKind::OpenQueued, 0, 0, 0);
    }

    #[inline]
    pub fn note_open_rejected_capacity(&self, stream_id: u32) {
        self.open_rejected_capacity.fetch_add(1, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::OpenRejectedCapacity, 0, 0, 0);
    }

    #[inline]
    pub fn note_reject_close_overflow_dropped(&self, stream_id: u32) {
        self.reject_close_overflow_dropped
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::RejectCloseOverflowDropped, 0, 0, 0);
    }

    /// Update pending-close queue depth, peak, and oldest enqueued offset (purely atomic, zero
    /// mutexes — safe to invoke while holding the pending-close state lock).
    #[inline]
    pub fn note_pending_close_pushed(&self, depth: usize, oldest_enqueued_offset_us: u64) {
        self.pending_close_depth.store(depth, Ordering::Relaxed);
        self.pending_close_peak.fetch_max(depth, Ordering::Relaxed);
        self.pending_close_oldest_enqueued_us.store(
            oldest_enqueued_offset_us.saturating_add(1),
            Ordering::Relaxed,
        );
    }

    /// Update pending-close queue depth, next oldest enqueued offset, and high-water max age
    /// when an entry is popped (purely atomic, zero mutexes).
    #[inline]
    pub fn note_pending_close_popped(
        &self,
        remaining_depth: usize,
        next_oldest_enqueued_offset_us: Option<u64>,
        popped_age_us: u64,
    ) {
        self.pending_close_depth
            .store(remaining_depth, Ordering::Relaxed);
        self.pending_close_oldest_enqueued_us.store(
            next_oldest_enqueued_offset_us.map_or(0, |offset| offset.saturating_add(1)),
            Ordering::Relaxed,
        );
        self.pending_close_max_age_us
            .fetch_max(popped_age_us, Ordering::Relaxed);
    }

    /// Reset live pending-close queue depth and oldest-age tracking when the queue is cleared.
    #[inline]
    pub fn note_pending_close_cleared(&self) {
        self.pending_close_depth.store(0, Ordering::Relaxed);
        self.pending_close_oldest_enqueued_us
            .store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn note_pending_close_backpressure_wait(&self, stream_id: u32, depth: usize) {
        self.pending_close_backpressure_waits
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::PendingCloseBackpressureWait,
            0,
            depth,
            0,
        );
    }

    /// Record a terminal-`CLOSE` watchdog/backpressure timeout (covers overflow `PendingCloses`
    /// backpressure/oldest-age timeouts as well as stalled direct VIP/bulk terminal `CLOSE` writes).
    #[inline]
    pub fn note_pending_close_backpressure_timeout(&self, stream_id: u32, depth: usize) {
        self.pending_close_backpressure_timeouts
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::PendingCloseBackpressureTimeout,
            0,
            depth,
            0,
        );
    }

    #[inline]
    pub fn note_pending_close_urgent_fail_closed(&self, stream_id: u32, depth: usize) {
        self.pending_close_urgent_fail_closed
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::PendingCloseUrgentFailClosed,
            0,
            depth,
            0,
        );
    }

    #[inline]
    pub fn note_malformed_control_frame_dropped(&self, stream_id: u32, payload_len: usize) {
        self.malformed_control_frames_dropped
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::MalformedControlFrameDropped,
            payload_len,
            0,
            0,
        );
    }

    #[inline]
    pub fn note_data_queued(&self, stream_id: u32, len: usize, available_credit: usize) {
        self.data_frames_queued.fetch_add(1, Ordering::Relaxed);
        self.data_bytes_queued
            .fetch_add(len as u64, Ordering::Relaxed);
        self.data_size_buckets[Self::data_size_bucket(len)].fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::DataQueued,
            len,
            0,
            available_credit,
        );
    }

    #[inline]
    pub fn note_data_written(&self, stream_id: u32, len: usize, write_us: u64) {
        self.data_frames_written.fetch_add(1, Ordering::Relaxed);
        self.data_bytes_written
            .fetch_add(len as u64, Ordering::Relaxed);
        self.writer_write_micros
            .fetch_add(write_us, Ordering::Relaxed);
        self.last_tx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::DataWritten, len, 0, 0);
    }

    #[inline]
    pub fn note_writer_queue_wait(&self, wait_us: u64) {
        self.writer_queue_wait_micros
            .fetch_add(wait_us, Ordering::Relaxed);
    }

    #[inline]
    pub fn note_data_received(&self, stream_id: u32, len: usize, buffered_after: usize) {
        self.data_frames_received.fetch_add(1, Ordering::Relaxed);
        self.data_bytes_received
            .fetch_add(len as u64, Ordering::Relaxed);
        self.last_rx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::DataReceived,
            len,
            buffered_after,
            0,
        );
    }

    #[inline]
    pub fn note_app_read(&self, stream_id: u32, len: usize, buffered_after: usize) {
        self.app_bytes_read.fetch_add(len as u64, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::AppRead, len, buffered_after, 0);
    }

    #[inline]
    pub fn note_window_update_queued(&self, stream_id: u32, credit: usize) {
        self.window_updates_queued.fetch_add(1, Ordering::Relaxed);
        self.window_update_bytes_sent
            .fetch_add(credit as u64, Ordering::Relaxed);
        self.wu_size_buckets[Self::wu_size_bucket(credit)].fetch_add(1, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::WindowUpdateQueued, credit, 0, 0);
    }

    #[inline]
    pub fn note_window_update_written(&self, stream_id: u32, credit: usize) {
        self.window_updates_written.fetch_add(1, Ordering::Relaxed);
        self.last_tx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::WindowUpdateWritten, credit, 0, 0);
    }

    #[inline]
    pub fn note_window_update_received(
        &self,
        stream_id: u32,
        credit: usize,
        available_credit: usize,
    ) {
        self.window_updates_received.fetch_add(1, Ordering::Relaxed);
        self.window_update_bytes_received
            .fetch_add(credit as u64, Ordering::Relaxed);
        self.last_rx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::WindowUpdateReceived,
            credit,
            0,
            available_credit,
        );
    }

    #[inline]
    pub fn note_window_update_clamped(
        &self,
        stream_id: u32,
        excess_bytes: usize,
        available_credit: usize,
    ) {
        self.window_update_credit_clamped
            .fetch_add(1, Ordering::Relaxed);
        self.window_update_bytes_clamped
            .fetch_add(excess_bytes as u64, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::WindowUpdateClamped,
            excess_bytes,
            0,
            available_credit,
        );
    }

    #[inline]
    pub fn note_credit_wait_start(&self, stream_id: u32, requested: usize, available: usize) {
        self.record_event(
            stream_id,
            MuxEventKind::CreditWaitStart,
            requested,
            0,
            available,
        );
    }

    #[inline]
    pub fn note_credit_wait_done(
        &self,
        stream_id: u32,
        requested: usize,
        wait_us: u64,
        available_after: usize,
    ) {
        self.credit_wait_events.fetch_add(1, Ordering::Relaxed);
        self.credit_wait_micros
            .fetch_add(wait_us, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::CreditWaitDone,
            requested,
            0,
            available_after,
        );
    }

    #[inline]
    pub fn note_close_queued(&self, stream_id: u32, queued_data_approx: usize) {
        self.close_frames_queued.fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::CloseQueued,
            0,
            queued_data_approx,
            0,
        );
    }

    #[inline]
    pub fn note_close_written(&self, stream_id: u32, queued_data_approx: usize) {
        self.close_frames_written.fetch_add(1, Ordering::Relaxed);
        self.last_tx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::CloseWritten,
            0,
            queued_data_approx,
            0,
        );
    }

    #[inline]
    pub fn note_close_received(&self, stream_id: u32) {
        self.close_frames_received.fetch_add(1, Ordering::Relaxed);
        self.last_rx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::CloseReceived, 0, 0, 0);
    }

    #[inline]
    pub fn note_fin_queued(&self, stream_id: u32) {
        self.fin_frames_queued.fetch_add(1, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::FinQueued, 0, 0, 0);
    }

    #[inline]
    pub fn note_fin_written(&self, stream_id: u32) {
        self.fin_frames_written.fetch_add(1, Ordering::Relaxed);
        self.last_tx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::FinWritten, 0, 0, 0);
    }

    #[inline]
    pub fn note_fin_received(&self, stream_id: u32) {
        self.fin_frames_received.fetch_add(1, Ordering::Relaxed);
        self.last_rx_offset_us
            .store(self.elapsed_us(), Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::FinReceived, 0, 0, 0);
    }

    #[inline]
    pub fn note_stream_removed(&self, stream_id: u32) {
        self.record_event(stream_id, MuxEventKind::StreamRemoved, 0, 0, 0);
    }

    #[inline]
    pub fn note_late_data_dropped(&self, stream_id: u32, len: usize) {
        self.late_data_after_close_dropped
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::LateDataDropped, len, 0, 0);
    }

    #[inline]
    pub fn note_rx_try_send_failed(&self, stream_id: u32, len: usize, buffered: usize) {
        self.rx_try_send_failed.fetch_add(1, Ordering::Relaxed);
        self.record_event(stream_id, MuxEventKind::RxTrySendFailed, len, buffered, 0);
    }

    #[inline]
    pub fn note_rx_buffer_overflow_reset(&self, stream_id: u32, len: usize, buffered: usize) {
        self.rx_buffer_overflow_resets
            .fetch_add(1, Ordering::Relaxed);
        self.record_event(
            stream_id,
            MuxEventKind::RxBufferOverflowReset,
            len,
            buffered,
            0,
        );
    }

    #[inline]
    pub fn note_cancel_or_abort(&self, stream_id: u32) {
        self.record_event(stream_id, MuxEventKind::CancelOrAbort, 0, 0, 0);
    }

    /// Capture an immutable snapshot of all counters and (when enabled) the bounded event ring.
    pub fn snapshot(&self) -> MuxDiagSnapshot {
        let events = if self.events_enabled.load(Ordering::Relaxed) {
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let elapsed_us = self.elapsed_us();
        let oldest_encoded = self
            .pending_close_oldest_enqueued_us
            .load(Ordering::Relaxed);
        let oldest_pending_close_age_us = if oldest_encoded == 0 {
            0
        } else {
            elapsed_us.saturating_sub(oldest_encoded - 1)
        };
        let max_pending_close_age_us = self
            .pending_close_max_age_us
            .load(Ordering::Relaxed)
            .max(oldest_pending_close_age_us);
        MuxDiagSnapshot {
            elapsed_us,
            data_frames_queued: self.data_frames_queued.load(Ordering::Relaxed),
            data_bytes_queued: self.data_bytes_queued.load(Ordering::Relaxed),
            data_frames_written: self.data_frames_written.load(Ordering::Relaxed),
            data_bytes_written: self.data_bytes_written.load(Ordering::Relaxed),
            data_frames_received: self.data_frames_received.load(Ordering::Relaxed),
            data_bytes_received: self.data_bytes_received.load(Ordering::Relaxed),
            app_bytes_read: self.app_bytes_read.load(Ordering::Relaxed),
            window_updates_queued: self.window_updates_queued.load(Ordering::Relaxed),
            window_updates_written: self.window_updates_written.load(Ordering::Relaxed),
            window_updates_received: self.window_updates_received.load(Ordering::Relaxed),
            window_update_bytes_sent: self.window_update_bytes_sent.load(Ordering::Relaxed),
            window_update_bytes_received: self.window_update_bytes_received.load(Ordering::Relaxed),
            window_update_credit_clamped: self.window_update_credit_clamped.load(Ordering::Relaxed),
            window_update_bytes_clamped: self.window_update_bytes_clamped.load(Ordering::Relaxed),
            close_frames_queued: self.close_frames_queued.load(Ordering::Relaxed),
            close_frames_written: self.close_frames_written.load(Ordering::Relaxed),
            close_frames_received: self.close_frames_received.load(Ordering::Relaxed),
            fin_frames_queued: self.fin_frames_queued.load(Ordering::Relaxed),
            fin_frames_written: self.fin_frames_written.load(Ordering::Relaxed),
            fin_frames_received: self.fin_frames_received.load(Ordering::Relaxed),
            late_data_after_close_dropped: self
                .late_data_after_close_dropped
                .load(Ordering::Relaxed),
            rx_try_send_failed: self.rx_try_send_failed.load(Ordering::Relaxed),
            rx_buffer_overflow_resets: self.rx_buffer_overflow_resets.load(Ordering::Relaxed),
            credit_wait_events: self.credit_wait_events.load(Ordering::Relaxed),
            credit_wait_micros: self.credit_wait_micros.load(Ordering::Relaxed),
            writer_queue_wait_micros: self.writer_queue_wait_micros.load(Ordering::Relaxed),
            writer_write_micros: self.writer_write_micros.load(Ordering::Relaxed),
            last_tx_offset_us: self.last_tx_offset_us.load(Ordering::Relaxed),
            last_rx_offset_us: self.last_rx_offset_us.load(Ordering::Relaxed),
            active_streams_peak: self.active_streams_peak.load(Ordering::Relaxed),
            open_rejected_capacity: self.open_rejected_capacity.load(Ordering::Relaxed),
            reject_close_overflow_dropped: self
                .reject_close_overflow_dropped
                .load(Ordering::Relaxed),
            pending_close_depth: self.pending_close_depth.load(Ordering::Relaxed),
            pending_close_peak: self.pending_close_peak.load(Ordering::Relaxed),
            oldest_pending_close_age_us,
            max_pending_close_age_us,
            pending_close_backpressure_waits: self
                .pending_close_backpressure_waits
                .load(Ordering::Relaxed),
            pending_close_backpressure_timeouts: self
                .pending_close_backpressure_timeouts
                .load(Ordering::Relaxed),
            pending_close_urgent_fail_closed: self
                .pending_close_urgent_fail_closed
                .load(Ordering::Relaxed),
            malformed_control_frames_dropped: self
                .malformed_control_frames_dropped
                .load(Ordering::Relaxed),
            data_size_buckets: std::array::from_fn(|i| {
                self.data_size_buckets[i].load(Ordering::Relaxed)
            }),
            wu_size_buckets: std::array::from_fn(|i| {
                self.wu_size_buckets[i].load(Ordering::Relaxed)
            }),
            events,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_is_bounded_and_disabled_by_default() {
        let off = MuxDiagnostics::new(false);
        off.note_data_queued(1, 1024, 100);
        let snap = off.snapshot();
        assert_eq!(snap.data_frames_queued, 1);
        assert_eq!(snap.data_bytes_queued, 1024);
        assert!(snap.events.is_empty(), "ring must stay empty when disabled");

        let on = MuxDiagnostics::with_ring_cap(true, 4);
        for i in 0..10u32 {
            on.note_data_queued(i, 512, 0);
        }
        let snap = on.snapshot();
        assert_eq!(snap.data_frames_queued, 10);
        assert_eq!(snap.events.len(), 4);
        assert_eq!(snap.events.first().unwrap().stream_id, 6);
        assert_eq!(snap.events.last().unwrap().stream_id, 9);
    }

    #[test]
    fn size_buckets_cover_boundary_sizes() {
        let d = MuxDiagnostics::new(false);
        for &sz in &[1usize, 512, 513, 1400, 1401, 4096, 8192, 16377, 16378] {
            d.note_data_queued(1, sz, 0);
        }
        let snap = d.snapshot();
        assert_eq!(snap.data_size_buckets, [2, 2, 2, 1, 1, 1]);

        for &wu in &[32_768usize, 65_536, 131_072, 262_144, 524_288] {
            d.note_window_update_queued(1, wu);
        }
        let snap = d.snapshot();
        assert_eq!(snap.wu_size_buckets, [1, 1, 1, 1, 1]);
    }

    #[test]
    fn capacity_rejection_and_window_clamp_counters_and_events_record_cleanly() {
        let d = MuxDiagnostics::with_ring_cap(true, 8);
        d.note_open_rejected_capacity(99);
        d.note_reject_close_overflow_dropped(101);
        d.note_malformed_control_frame_dropped(103, 5);
        d.note_window_update_clamped(7, 150_000, 262_144);
        d.note_window_update_clamped(7, 50_000, 262_144);
        let snap = d.snapshot();
        assert_eq!(snap.open_rejected_capacity, 1);
        assert_eq!(snap.reject_close_overflow_dropped, 1);
        assert_eq!(snap.malformed_control_frames_dropped, 1);
        assert_eq!(snap.window_update_credit_clamped, 2);
        assert_eq!(snap.window_update_bytes_clamped, 200_000);
        assert_eq!(snap.events.len(), 5);
        assert_eq!(snap.events[0].kind, MuxEventKind::OpenRejectedCapacity);
        assert_eq!(snap.events[0].stream_id, 99);
        assert_eq!(
            snap.events[1].kind,
            MuxEventKind::RejectCloseOverflowDropped
        );
        assert_eq!(snap.events[1].stream_id, 101);
        assert_eq!(
            snap.events[2].kind,
            MuxEventKind::MalformedControlFrameDropped
        );
        assert_eq!(snap.events[2].stream_id, 103);
        assert_eq!(snap.events[2].bytes, 5);
        assert_eq!(snap.events[3].kind, MuxEventKind::WindowUpdateClamped);
        assert_eq!(snap.events[3].bytes, 150_000);
        assert_eq!(snap.events[3].available_credit, 262_144);
    }

    #[test]
    fn pending_close_age_and_backpressure_metrics_track_live_and_peak_values() {
        let d = MuxDiagnostics::with_ring_cap(true, 8);
        let t0 = d.elapsed_us();
        d.note_pending_close_pushed(1, t0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let snap_live = d.snapshot();
        assert_eq!(snap_live.pending_close_depth, 1);
        assert_eq!(snap_live.pending_close_peak, 1);
        assert!(
            snap_live.oldest_pending_close_age_us >= 1000,
            "live oldest age should advance while queued, got {}us",
            snap_live.oldest_pending_close_age_us
        );
        assert!(snap_live.max_pending_close_age_us >= snap_live.oldest_pending_close_age_us);

        d.note_pending_close_backpressure_wait(515, 256);
        d.note_pending_close_backpressure_timeout(515, 256);
        d.note_pending_close_urgent_fail_closed(517, 448);
        d.note_pending_close_popped(0, None, 42_000);
        let snap_after = d.snapshot();
        assert_eq!(snap_after.pending_close_depth, 0);
        assert_eq!(snap_after.pending_close_peak, 1);
        assert_eq!(snap_after.oldest_pending_close_age_us, 0);
        assert!(snap_after.max_pending_close_age_us >= 42_000);
        assert_eq!(snap_after.pending_close_backpressure_waits, 1);
        assert_eq!(snap_after.pending_close_backpressure_timeouts, 1);
        assert_eq!(snap_after.pending_close_urgent_fail_closed, 1);
        assert_eq!(snap_after.events.len(), 3);
        assert_eq!(
            snap_after.events[0].kind,
            MuxEventKind::PendingCloseBackpressureWait
        );
        assert_eq!(
            snap_after.events[1].kind,
            MuxEventKind::PendingCloseBackpressureTimeout
        );
        assert_eq!(
            snap_after.events[2].kind,
            MuxEventKind::PendingCloseUrgentFailClosed
        );
        assert_eq!(snap_after.events[2].stream_id, 517);
        assert_eq!(snap_after.events[2].queued_data_approx, 448);
    }
}
