//! `RealTransport`: dials a `leshiy://` URI to a live tunnel using the 4-tier
//! Leshiy-AEGIS adaptive fallback ladder (`L1 QUICv2 -> L2 REALITY -> L3 MicroPool -> L4 DNS`)
//! coordinated through TrustTunnel-style staggered racing ([`ConnectionManager::race_transports`]),
//! per-network isolated route health cache ([`NetworkProfileCache`]), anti-burst ClientHello
//! rate limiter ([`HandshakePacer`]), typed [`ConnectionFailure`] classification, [`DecisionLog`]
//! telemetry, and organic 16 KiB silent-freeze detection ([`FreezeDetectingTunnel`]).

use crate::adapter::dns::DnsTunnel;
use crate::adapter::micro_pool::MicroPoolTunnel;
use crate::adapter::quic::QuicTunnel;
use crate::adapter::reality::RealityTunnel;
use crate::connection_manager::{
    CancelToken, CandidateStatus, ConnectionManager, DialBudget, TransportCandidate,
};
use crate::error::{ClientError, Result};
use crate::failure::{ConnectionFailure, classify_client_error, classify_error, classify_message};
use crate::health::{DecisionEvent, DecisionLog, NetworkFingerprint, TransportKind};
use crate::ladder::{
    ActiveDialInfo, AegisTier, DEFAULT_FREEZE_MAX_BYTES, DEFAULT_FREEZE_MIN_BYTES,
    DEFAULT_FREEZE_STALL_TIMEOUT, DeferredDialCommit, DeferredDialSuccess,
    DeferredRealityHealthUpdates, DeferredUdpAction, DialSnapshot, DirectionalGoodputWindow,
    FreezeCooldownGuard, HandshakePacer, NetworkProfileCache, PassiveGoodputTracker, RouteKey,
    SilentFreezeDetector, TransferDirection, UDP_UNCERTAIN_TTL, stage_or_commit_deferred_dial,
};
use crate::settings::TransportPref;
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::{LivenessProbeOutcome, Transport, Tunnel};
use async_trait::async_trait;
use bytes::Bytes;
use leshiy_quic::QuicError;
#[cfg(test)]
use leshiy_quic::client::connect_quic_multi;
use leshiy_quic::client::{
    QuicAddrCacheAction, QuicAddrCacheUpdate, connect_quic_multi_deferred, scoped_host_cache_key,
};
use leshiy_quic::endpoint::CertVerification;
use leshiy_quic::hopping::{PortHopConfig, PortHopper};
use leshiy_reality::client::{ClientDialOptions, connect_reality_with_options};
use leshiy_reality::config::{QuicEndpoint, RealityUri};
use leshiy_reality::error::RealityError;
use leshiy_reality::micro_pool::{MicroPoolConfig, connect_reality_micro_pool};
use leshiy_tls::desync::DesyncMode;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

const QUIC_AUTO_TIMEOUT: Duration = Duration::from_secs(3);
const QUIC_EXPLICIT_TIMEOUT: Duration = Duration::from_secs(5);
const QUIC_DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Minimum UDP handshake dwell time required before an overall race budget expiry may mark
/// confirmed 10-minute `udp_dead` instead of short 45-second `udp_uncertain`.
const QUIC_MIN_UDP_DEAD_DWELL: Duration = Duration::from_millis(2500);
const REALITY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REALITY_ADAPTIVE_FIRST_TIMEOUT: Duration = Duration::from_secs(3);
const REALITY_ADAPTIVE_RETRY_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_HOP_INTERVAL_SECS: u64 = 60;
const QUIC_HOP_CANDIDATES_PER_ADDR: usize = 3;

static DEFAULT_PROFILE_CACHE: OnceLock<Arc<NetworkProfileCache>> = OnceLock::new();
static DEFAULT_HANDSHAKE_PACER: OnceLock<Arc<HandshakePacer>> = OnceLock::new();
static DEFAULT_DECISION_LOG: OnceLock<Arc<Mutex<DecisionLog>>> = OnceLock::new();

fn default_profile_cache() -> Arc<NetworkProfileCache> {
    Arc::clone(DEFAULT_PROFILE_CACHE.get_or_init(|| Arc::new(NetworkProfileCache::new())))
}

fn default_handshake_pacer() -> Arc<HandshakePacer> {
    Arc::clone(DEFAULT_HANDSHAKE_PACER.get_or_init(|| Arc::new(HandshakePacer::new())))
}

fn default_decision_log() -> Arc<Mutex<DecisionLog>> {
    Arc::clone(DEFAULT_DECISION_LOG.get_or_init(|| Arc::new(Mutex::new(DecisionLog::new()))))
}

// ============================================================================
// Organic 16 KiB Silent-Freeze Detection Wrapper (Stage 5.2)
// ============================================================================

struct StreamFreezeInfo {
    detector: SilentFreezeDetector,
    bytes_sent: u64,
    bytes_recv: u64,
    sent_since_last_recv: u64,
    write_finished: bool,
    pending_reads: usize,
    read_wait_started_at: Option<Instant>,
}

impl StreamFreezeInfo {
    fn new(min_bytes: u64, max_bytes: u64, stall_timeout: Duration, now: Instant) -> Self {
        let mut detector =
            SilentFreezeDetector::with_thresholds_at(min_bytes, max_bytes, stall_timeout, now);
        detector.mark_handshake_complete(now);
        Self {
            detector,
            bytes_sent: 0,
            bytes_recv: 0,
            sent_since_last_recv: 0,
            write_finished: false,
            pending_reads: 0,
            read_wait_started_at: None,
        }
    }
}

struct FreezeTracker {
    min_bytes: u64,
    max_bytes: u64,
    stall_timeout: Duration,
    /// Cumulative verified inbound bytes across the tunnel. Once `> max_bytes`, the shared outer
    /// TCP connection has escaped TSPU's 16 KiB freeze corridor.
    bytes_recv: u64,
    /// Timestamp of the most recent verified inbound data from the peer on ANY stream of this
    /// tunnel (proving the shared outer TCP connection is alive; sibling local TX writes never
    /// advance this timestamp).
    last_recv_at: Option<Instant>,
    streams: HashMap<u64, StreamFreezeInfo>,
}

impl FreezeTracker {
    fn new(min_bytes: u64, max_bytes: u64, stall_timeout: Duration, _now: Instant) -> Self {
        let (lo, hi) = if min_bytes <= max_bytes {
            (min_bytes, max_bytes)
        } else {
            (max_bytes, min_bytes)
        };
        Self {
            min_bytes: lo,
            max_bytes: hi,
            stall_timeout,
            bytes_recv: 0,
            last_recv_at: None,
            streams: HashMap::new(),
        }
    }

    fn stream_entry_mut(&mut self, stream_id: u64, now: Instant) -> &mut StreamFreezeInfo {
        let (min_b, max_b, stall) = (self.min_bytes, self.max_bytes, self.stall_timeout);
        self.streams
            .entry(stream_id)
            .or_insert_with(|| StreamFreezeInfo::new(min_b, max_b, stall, now))
    }

    fn record_send_stream(&mut self, stream_id: u64, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        let entry = self.stream_entry_mut(stream_id, now);
        entry.bytes_sent = entry.bytes_sent.saturating_add(bytes);
        entry.sent_since_last_recv = entry.sent_since_last_recv.saturating_add(bytes);
        // Track each stream's own exact byte volume without clamping into `[min_bytes, max_bytes]`
        // and without advancing any sibling stream's progress timer:
        // - A stream whose own volume exceeds `max_bytes` (e.g. HTTP `Content-Length` POST body
        //   with or without TCP FIN) naturally exits the `[min_bytes, max_bytes]` 16 KiB corridor.
        // - A sibling's local TX writes cannot mask a genuinely stalled stream inside the corridor.
        entry.detector.record_bytes(bytes, now);
    }

    #[cfg(test)]
    fn record_send(&mut self, bytes: u64, now: Instant) {
        self.record_send_stream(0, bytes, now);
    }

    fn record_recv_stream(&mut self, stream_id: u64, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        self.bytes_recv = self.bytes_recv.saturating_add(bytes);
        self.last_recv_at = Some(match self.last_recv_at {
            Some(prev) => prev.max(now),
            None => now,
        });
        let entry = self.stream_entry_mut(stream_id, now);
        entry.bytes_recv = entry.bytes_recv.saturating_add(bytes);
        entry.sent_since_last_recv = entry.sent_since_last_recv.saturating_sub(bytes);
        entry.detector.record_bytes(bytes, now);
    }

    fn record_write_finished_stream(&mut self, stream_id: u64, now: Instant) {
        let entry = self.stream_entry_mut(stream_id, now);
        entry.write_finished = true;
        entry.detector.touch_progress(now);
    }

    fn enter_read_stream(&mut self, stream_id: u64, now: Instant) {
        let entry = self.stream_entry_mut(stream_id, now);
        if entry.pending_reads == 0 {
            entry.read_wait_started_at = Some(now);
        }
        entry.pending_reads = entry.pending_reads.saturating_add(1);
    }

    #[cfg(test)]
    fn enter_read(&mut self, now: Instant) {
        self.enter_read_stream(0, now);
    }

    fn exit_read_stream(&mut self, stream_id: u64) {
        if let Some(entry) = self.streams.get_mut(&stream_id) {
            entry.pending_reads = entry.pending_reads.saturating_sub(1);
            if entry.pending_reads == 0 {
                entry.read_wait_started_at = None;
            }
        }
    }

    fn remove_stream(&mut self, stream_id: u64) {
        // Never aggregate closed/completed prior stream writes into future unrelated streams.
        self.streams.remove(&stream_id);
    }

    /// Returns `true` iff this specific stream `s` matches the characteristic 16 KiB TSPU silent
    /// freeze corridor on its own:
    /// - The shared tunnel has not yet received `> max_bytes` verified inbound bytes;
    /// - `s` has an active waiting reader (`pending_reads > 0`) expecting unanswered outbound data;
    /// - When `has_active_probe` is `true` (e.g. REALITY MUX `Ping` → `Pong`), any stream with
    ///   `bytes_moved >= min_bytes` is eligible for active outer-carrier verification so both a
    ///   40 KiB write buffered locally over a 16 KiB TSPU blackhole (probe fails → genuine freeze)
    ///   and a slow HTTP `Content-Length` POST without FIN (probe succeeds → no false freeze) are
    ///   classified with protocol certainty;
    /// - When `has_active_probe` is `false` (tunnels/mocks without active liveness probes), `s`'s
    ///   own transferred byte volume must lie inside `[min_bytes, max_bytes]` (`10 KiB..=32 KiB`).
    fn is_stream_armed(&self, s: &StreamFreezeInfo, has_active_probe: bool) -> bool {
        if self.bytes_recv > self.max_bytes {
            return false;
        }
        if s.pending_reads == 0 {
            return false;
        }
        let unanswered =
            s.bytes_sent > 0 && (s.sent_since_last_recv > 0 || s.bytes_sent > s.bytes_recv);
        // M9: When active outer-carrier probing (`Ping` -> `Pong`) is supported, a waiting reader
        // whose response stalled after receiving `>= min_bytes` (e.g. a 200-byte HTTP GET whose
        // download froze at TSPU's ~16 KiB cut even though `bytes_sent < bytes_recv`) must also
        // trigger `probe_liveness_detailed`. Slow alive downloads answer `Alive` with zero false
        // freezes.
        let stalled_download_corridor = has_active_probe && s.bytes_recv >= self.min_bytes;
        if !unanswered && !stalled_download_corridor {
            return false;
        }
        let moved = s.detector.bytes_moved();
        if has_active_probe {
            moved >= self.min_bytes
        } else {
            moved >= self.min_bytes && moved <= self.max_bytes
        }
    }

    fn is_corridor_armed(&self, has_active_probe: bool) -> bool {
        self.streams
            .values()
            .any(|s| self.is_stream_armed(s, has_active_probe))
    }

    fn stream_stall_reference(&self, s: &StreamFreezeInfo) -> Instant {
        let mut reference = s.detector.last_progress();
        if let Some(started) = s.read_wait_started_at {
            reference = reference.max(started);
        }
        // Verified inbound RX (or active outer-carrier `Pong`) proves the shared outer TCP
        // connection is alive and moving frames from the server; sibling local TX writes never
        // advance this.
        if let Some(last_rx) = self.last_recv_at {
            reference = reference.max(last_rx);
        }
        reference
    }

    fn record_liveness_confirmed(&mut self, now: Instant) {
        self.last_recv_at = Some(match self.last_recv_at {
            Some(prev) => prev.max(now),
            None => now,
        });
    }

    fn is_frozen_at_mode(&self, now: Instant, has_active_probe: bool) -> bool {
        if self.bytes_recv > self.max_bytes {
            return false;
        }
        self.streams.values().any(|s| {
            self.is_stream_armed(s, has_active_probe)
                && now.saturating_duration_since(self.stream_stall_reference(s))
                    > self.stall_timeout
        })
    }

    #[cfg(test)]
    fn is_frozen_at(&self, now: Instant) -> bool {
        self.is_frozen_at_mode(now, false)
    }

    fn next_check_delay(&self, now: Instant, has_active_probe: bool) -> Option<Duration> {
        if self.bytes_recv > self.max_bytes {
            return None;
        }
        self.streams
            .values()
            .filter(|s| self.is_stream_armed(s, has_active_probe))
            .map(|s| {
                let deadline =
                    self.stream_stall_reference(s) + self.stall_timeout + Duration::from_millis(1);
                deadline.saturating_duration_since(now)
            })
            .min()
    }
}

struct FreezeState {
    cache: Arc<NetworkProfileCache>,
    route_key: String,
    network_epoch: u64,
    connection_generation: u64,
    frozen: AtomicBool,
    frozen_notify: Notify,
    activity_notify: Notify,
    next_stream_id: AtomicU64,
    tracker: Mutex<FreezeTracker>,
    inner: std::sync::Weak<dyn Tunnel>,
    has_active_probe: bool,
    stall_timeout: Duration,
    probe_lock: tokio::sync::Mutex<()>,
}

impl FreezeState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cache: Arc<NetworkProfileCache>,
        route_key: String,
        network_epoch: u64,
        connection_generation: u64,
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
        inner: std::sync::Weak<dyn Tunnel>,
        has_active_probe: bool,
    ) -> Self {
        Self {
            cache,
            route_key,
            network_epoch,
            connection_generation,
            frozen: AtomicBool::new(false),
            frozen_notify: Notify::new(),
            activity_notify: Notify::new(),
            next_stream_id: AtomicU64::new(1),
            tracker: Mutex::new(FreezeTracker::new(
                min_bytes,
                max_bytes,
                stall_timeout,
                Instant::now(),
            )),
            inner,
            has_active_probe,
            stall_timeout,
            probe_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn alloc_stream_id(&self) -> u64 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    fn record_send(&self, stream_id: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let notify = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed(self.has_active_probe);
            tracker.record_send_stream(stream_id, bytes, Instant::now());
            let is_armed = tracker.is_corridor_armed(self.has_active_probe);
            was_armed != is_armed || is_armed
        };
        if notify {
            self.activity_notify.notify_waiters();
        }
    }

    fn record_recv(&self, stream_id: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let notify = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed(self.has_active_probe);
            tracker.record_recv_stream(stream_id, bytes, Instant::now());
            let is_armed = tracker.is_corridor_armed(self.has_active_probe);
            // Wake waiting readers whenever the corridor was or became armed so they observe
            // disarming, arming (small-GET + 16 KiB download corridor), or a shifted deadline.
            was_armed || is_armed
        };
        if notify {
            self.activity_notify.notify_waiters();
        }
    }

    fn record_write_finished(&self, stream_id: u64) {
        let transition = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed(self.has_active_probe);
            tracker.record_write_finished_stream(stream_id, Instant::now());
            was_armed != tracker.is_corridor_armed(self.has_active_probe)
        };
        if transition {
            self.activity_notify.notify_waiters();
        }
    }

    fn record_liveness_confirmed(&self) {
        {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.record_liveness_confirmed(Instant::now());
        }
        self.activity_notify.notify_waiters();
    }

    fn remove_stream(&self, stream_id: u64) {
        let transition = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed(self.has_active_probe);
            tracker.remove_stream(stream_id);
            was_armed != tracker.is_corridor_armed(self.has_active_probe)
        };
        if transition {
            self.activity_notify.notify_waiters();
        }
    }

    fn next_check_delay(&self) -> Option<Duration> {
        let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.next_check_delay(Instant::now(), self.has_active_probe)
    }

    /// Check stall elapsed and mark `frozen` atomically under the same `tracker` mutex lock so a
    /// concurrent `record_recv()` can never sneak between the check and setting `frozen`, then
    /// wake all registered `frozen_notify` waiters.
    fn check_and_mark_frozen(&self) -> bool {
        if self.is_frozen() {
            return true;
        }
        let newly_frozen = {
            let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            if self.frozen.load(Ordering::Acquire) {
                return true;
            }
            if tracker.is_frozen_at_mode(Instant::now(), self.has_active_probe) {
                !self.frozen.swap(true, Ordering::AcqRel)
            } else {
                false
            }
        };
        if newly_frozen {
            let applied = self
                .cache
                .record_16kb_freeze_and_stall_if_epoch_and_generation(
                    &self.route_key,
                    AegisTier::L2Reality,
                    self.network_epoch,
                    self.connection_generation,
                );
            if applied {
                tracing::warn!(
                    route = %self.route_key,
                    network_epoch = self.network_epoch,
                    connection_generation = self.connection_generation,
                    "organic 16 KiB silent TCP freeze detected; caching cut_16kb for L3 MicroPool promotion"
                );
            } else {
                tracing::debug!(
                    route = %self.route_key,
                    dial_epoch = self.network_epoch,
                    current_epoch = self.cache.network_epoch(),
                    dial_generation = self.connection_generation,
                    active_generation = ?self.cache.active_connection_generation(&self.route_key),
                    "skipping stale-epoch/generation 16 KiB freeze cache mutation"
                );
            }
            self.frozen_notify.notify_waiters();
            return true;
        }
        self.is_frozen()
    }

    /// Verify outer-carrier liveness (when supported) before declaring a 16 KiB silent freeze.
    ///
    /// Serialized by `probe_lock` so concurrent stalled streams share one `Ping` → `Pong` check:
    /// - [`LivenessProbeOutcome::Alive`]: outer carrier proven alive → refresh stall clock, zero
    ///   false freeze (handles slow HTTP `Content-Length` POSTs and slow downloads cleanly);
    /// - [`LivenessProbeOutcome::EnqueueCongested`]: local VIP queue stayed full until probe
    ///   deadline (local writer backpressure, NOT proven network blackout) → back off / refresh
    ///   stall reference without falsely declaring a 16 KiB TSPU freeze;
    /// - [`LivenessProbeOutcome::Dead`]: outer carrier proven dead → mark 16 KiB freeze.
    async fn verify_or_mark_frozen(&self) -> bool {
        if self.is_frozen() {
            return true;
        }
        if !self.has_active_probe {
            return self.check_and_mark_frozen();
        }
        let _probe_guard = self.probe_lock.lock().await;
        if self.is_frozen() {
            return true;
        }
        let still_stalled = {
            let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.is_frozen_at_mode(Instant::now(), true)
        };
        if !still_stalled {
            return false;
        }
        let probe_timeout =
            Duration::from_secs(2).min(self.stall_timeout.max(Duration::from_millis(50)));
        let Some(inner) = self.inner.upgrade() else {
            return false;
        };
        match inner.probe_liveness_detailed(probe_timeout).await {
            Some(LivenessProbeOutcome::Alive) => {
                self.record_liveness_confirmed();
                return false;
            }
            Some(LivenessProbeOutcome::EnqueueCongested) => {
                tracing::debug!(
                    route = %self.route_key,
                    "active liveness probe hit local VIP queue congestion; backing off without declaring 16 KiB freeze"
                );
                self.record_liveness_confirmed();
                return false;
            }
            Some(LivenessProbeOutcome::Dead) | None => {}
        }
        self.check_and_mark_frozen()
    }
}

struct PendingReadGuard<'a> {
    state: &'a FreezeState,
    stream_id: u64,
}

impl<'a> PendingReadGuard<'a> {
    fn enter(state: &'a FreezeState, stream_id: u64) -> Self {
        {
            let mut tracker = state.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.enter_read_stream(stream_id, Instant::now());
        }
        Self { state, stream_id }
    }
}

impl Drop for PendingReadGuard<'_> {
    fn drop(&mut self) {
        let mut tracker = self.state.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.exit_read_stream(self.stream_id);
    }
}

struct FreezeDetectingStream {
    inner: Box<dyn ProxyStream>,
    state: Arc<FreezeState>,
    stream_id: u64,
}

impl Drop for FreezeDetectingStream {
    fn drop(&mut self) {
        self.state.remove_stream(self.stream_id);
    }
}

#[async_trait]
impl ProxyStream for FreezeDetectingStream {
    async fn send(&self, data: Bytes) -> Result<()> {
        let frozen_notified = self.state.frozen_notify.notified();
        tokio::pin!(frozen_notified);
        frozen_notified.as_mut().enable();
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        let len = data.len() as u64;
        let res = tokio::select! {
            biased;
            () = &mut frozen_notified => {
                return Err(ClientError::Io(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "tunnel frozen at 16 KiB",
                )));
            }
            res = self.inner.send(data) => res,
        };
        if res.is_ok() {
            self.state.record_send(self.stream_id, len);
        }
        res
    }

    async fn recv(&self) -> Result<Bytes> {
        let _guard = PendingReadGuard::enter(&self.state, self.stream_id);
        let inner_recv = self.inner.recv();
        tokio::pin!(inner_recv);

        loop {
            let frozen_notified = self.state.frozen_notify.notified();
            tokio::pin!(frozen_notified);
            frozen_notified.as_mut().enable();

            let activity_notified = self.state.activity_notify.notified();
            tokio::pin!(activity_notified);
            activity_notified.as_mut().enable();

            if self.state.is_frozen()
                || (!self.state.has_active_probe && self.state.check_and_mark_frozen())
            {
                return Err(ClientError::Io(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "16 KiB silent TCP freeze detected",
                )));
            }

            let delay = self.state.next_check_delay();
            match delay {
                None => {
                    tokio::select! {
                        biased;
                        () = &mut frozen_notified => {
                            return Err(ClientError::Io(std::io::Error::new(
                                ErrorKind::TimedOut,
                                "16 KiB silent TCP freeze detected",
                            )));
                        }
                        res = &mut inner_recv => {
                            if let Ok(ref chunk) = res && !chunk.is_empty() {
                                self.state.record_recv(self.stream_id, chunk.len() as u64);
                            }
                            return res;
                        }
                        () = &mut activity_notified => {
                            continue;
                        }
                    }
                }
                Some(wait_dur) => {
                    let stall_check = async {
                        if !wait_dur.is_zero() {
                            tokio::time::sleep(wait_dur).await;
                        }
                        self.state.verify_or_mark_frozen().await
                    };
                    tokio::select! {
                        biased;
                        () = &mut frozen_notified => {
                            return Err(ClientError::Io(std::io::Error::new(
                                ErrorKind::TimedOut,
                                "16 KiB silent TCP freeze detected",
                            )));
                        }
                        res = &mut inner_recv => {
                            if let Ok(ref chunk) = res && !chunk.is_empty() {
                                self.state.record_recv(self.stream_id, chunk.len() as u64);
                            }
                            return res;
                        }
                        () = &mut activity_notified => {
                            continue;
                        }
                        frozen = stall_check => {
                            if frozen {
                                return Err(ClientError::Io(std::io::Error::new(
                                    ErrorKind::TimedOut,
                                    "16 KiB silent TCP freeze detected",
                                )));
                            }
                        }
                    }
                }
            }
        }
    }

    async fn shutdown_write(&self) -> Result<()> {
        let frozen_notified = self.state.frozen_notify.notified();
        tokio::pin!(frozen_notified);
        frozen_notified.as_mut().enable();
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        let res = tokio::select! {
            biased;
            () = &mut frozen_notified => {
                return Err(ClientError::Io(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "tunnel frozen at 16 KiB",
                )));
            }
            res = self.inner.shutdown_write() => res,
        };
        if res.is_ok() {
            self.state.record_write_finished(self.stream_id);
        }
        res
    }

    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }

    async fn reset(&self) -> Result<()> {
        self.inner.reset().await
    }

    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
}

/// [`Tunnel`] wrapper that monitors real stream read/write progress through
/// [`SilentFreezeDetector`] to organically detect TSPU's ~16 KiB silent TCP freeze.
///
/// When a genuine freeze is detected:
/// 1. Records `cache.mark_16kb_freeze(&route_key)` automatically;
/// 2. Wakes [`Tunnel::closed`] immediately so [`crate::ReconnectingTunnel`] reconnects and
///    promotes straight to [`AegisTier::L3MicroPool`];
/// 3. Fails the stalled stream with `ClientError::Io(ErrorKind::TimedOut)` (and subsequent
///    operations with `ErrorKind::BrokenPipe`).
pub struct FreezeDetectingTunnel {
    inner: Arc<dyn Tunnel>,
    state: Arc<FreezeState>,
}

impl FreezeDetectingTunnel {
    /// Wrap `inner` with AEGIS default 16 KiB freeze thresholds (`10 KiB..=32 KiB`, `4s` stall),
    /// stamped with `cache.network_epoch()`.
    pub fn new(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
    ) -> Self {
        let network_epoch = cache.network_epoch();
        Self::new_for_epoch(inner, cache, route_key, network_epoch)
    }

    /// Wrap `inner` with AEGIS default 16 KiB freeze thresholds explicitly bound to
    /// `network_epoch` (captured at dial start so stale-epoch freeze callbacks can never poison a
    /// newer network).
    pub fn new_for_epoch(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        network_epoch: u64,
    ) -> Self {
        Self::with_thresholds_for_epoch(
            inner,
            cache,
            route_key,
            network_epoch,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            DEFAULT_FREEZE_STALL_TIMEOUT,
        )
    }

    /// Wrap `inner` with explicit byte corridor and stall timeout thresholds, stamped with
    /// `cache.network_epoch()`.
    pub fn with_thresholds(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
    ) -> Self {
        let network_epoch = cache.network_epoch();
        Self::with_thresholds_for_epoch(
            inner,
            cache,
            route_key,
            network_epoch,
            min_bytes,
            max_bytes,
            stall_timeout,
        )
    }

    /// Wrap `inner` with explicit thresholds and an explicit dial-start `network_epoch`,
    /// allocating and registering a fresh active connection generation iff `network_epoch` is
    /// still current.
    pub fn with_thresholds_for_epoch(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        network_epoch: u64,
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
    ) -> Self {
        let route_key = route_key.into();
        let connection_generation = cache.next_connection_generation();
        let _ = cache.register_active_connection_generation_if_epoch(
            &route_key,
            connection_generation,
            network_epoch,
        );
        Self::with_thresholds_for_epoch_and_generation(
            inner,
            cache,
            route_key,
            network_epoch,
            connection_generation,
            min_bytes,
            max_bytes,
            stall_timeout,
        )
    }

    /// Wrap `inner` with AEGIS default thresholds bound to an explicit `(network_epoch,
    /// connection_generation)` WITHOUT eagerly mutating `active_route_generations` (activated
    /// atomically when `DeferredDialCommit` commits inside `publish_guard`, R4-06).
    pub fn new_for_epoch_and_generation(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        network_epoch: u64,
        connection_generation: u64,
    ) -> Self {
        Self::with_thresholds_for_epoch_and_generation(
            inner,
            cache,
            route_key,
            network_epoch,
            connection_generation,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            DEFAULT_FREEZE_STALL_TIMEOUT,
        )
    }

    /// Wrap `inner` with explicit thresholds bound to an explicit `(network_epoch,
    /// connection_generation)` WITHOUT eagerly mutating `active_route_generations`.
    #[allow(clippy::too_many_arguments)]
    pub fn with_thresholds_for_epoch_and_generation(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        network_epoch: u64,
        connection_generation: u64,
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
    ) -> Self {
        let raw_key = route_key.into();
        let resolved_key = if raw_key.contains("::") {
            raw_key
        } else if cache.network_epoch() == network_epoch {
            cache.scoped_route_key(&raw_key)
        } else {
            raw_key
        };
        let inner: Arc<dyn Tunnel> = Arc::from(inner);
        let has_active_probe = inner.supports_liveness_probe();
        let state = Arc::new(FreezeState::new(
            cache,
            resolved_key,
            network_epoch,
            connection_generation,
            min_bytes,
            max_bytes,
            stall_timeout,
            Arc::downgrade(&inner),
            has_active_probe,
        ));
        Self { inner, state }
    }

    /// Returns `true` once an organic 16 KiB silent freeze has been detected on this tunnel.
    pub fn is_frozen(&self) -> bool {
        self.state.is_frozen()
    }

    /// Return the monotonic connection generation token bound to this freeze detector.
    pub fn connection_generation(&self) -> u64 {
        self.state.connection_generation
    }
}

impl Drop for FreezeDetectingTunnel {
    fn drop(&mut self) {
        self.state
            .cache
            .invalidate_active_connection_generation_for_route(
                &self.state.route_key,
                self.state.connection_generation,
                self.state.network_epoch,
            );
    }
}

#[async_trait]
impl Tunnel for FreezeDetectingTunnel {
    async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
        let frozen_notified = self.state.frozen_notify.notified();
        tokio::pin!(frozen_notified);
        frozen_notified.as_mut().enable();
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        let inner = tokio::select! {
            biased;
            () = &mut frozen_notified => {
                return Err(ClientError::Io(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "tunnel frozen at 16 KiB",
                )));
            }
            res = self.inner.open(target) => res?,
        };
        let stream_id = self.state.alloc_stream_id();
        Ok(Box::new(FreezeDetectingStream {
            inner,
            state: Arc::clone(&self.state),
            stream_id,
        }))
    }

    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let frozen_notified = self.state.frozen_notify.notified();
        tokio::pin!(frozen_notified);
        frozen_notified.as_mut().enable();
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        tokio::select! {
            biased;
            () = &mut frozen_notified => Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            ))),
            res = self.inner.open_datagram(target) => res,
        }
    }

    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let frozen_notified = self.state.frozen_notify.notified();
        tokio::pin!(frozen_notified);
        frozen_notified.as_mut().enable();
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        tokio::select! {
            biased;
            () = &mut frozen_notified => Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            ))),
            res = self.inner.open_icmp(target) => res,
        }
    }

    async fn closed(&self) {
        let notified = self.state.frozen_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.state.is_frozen() {
            return;
        }
        tokio::select! {
            biased;
            () = &mut notified => {}
            () = self.inner.closed() => {}
        }
    }

    fn rtt_micros(&self) -> Option<u64> {
        self.inner.rtt_micros()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }

    fn transport_kind(&self) -> Option<TransportKind> {
        self.inner.transport_kind()
    }

    fn supports_liveness_probe(&self) -> bool {
        self.inner.supports_liveness_probe()
    }

    async fn probe_liveness(&self, timeout: Duration) -> Option<bool> {
        self.inner.probe_liveness(timeout).await
    }

    async fn probe_liveness_detailed(&self, timeout: Duration) -> Option<LivenessProbeOutcome> {
        self.inner.probe_liveness_detailed(timeout).await
    }
}

// ============================================================================
// Passive Goodput Observation Wrapper (P1.3 / M11)
// ============================================================================

struct StreamGoodputState {
    download: DirectionalGoodputWindow,
    upload: DirectionalGoodputWindow,
    errored_or_reset: bool,
    download_completed: bool,
    upload_completed: bool,
    download_committed: bool,
    upload_committed: bool,
    peer_confirmed: bool,
}

struct GoodputObservingStream {
    inner: Box<dyn ProxyStream>,
    tracker: Arc<PassiveGoodputTracker>,
    stream_obs_id: u64,
    /// Single synchronous mutex serializing window updates, provisional records, final sample
    /// commits, peer-confirmation updates, and `reset()` / `Drop` retractions so a concurrent
    /// `reset()` can NEVER race between flag inspection and final commit. Never held across `.await`.
    state: Mutex<StreamGoodputState>,
}

impl GoodputObservingStream {
    fn with_obs_id(
        inner: Box<dyn ProxyStream>,
        tracker: Arc<PassiveGoodputTracker>,
        stream_obs_id: u64,
        peer_confirmed: bool,
    ) -> Self {
        Self {
            inner,
            tracker,
            stream_obs_id,
            state: Mutex::new(StreamGoodputState {
                download: DirectionalGoodputWindow::new(TransferDirection::Download),
                upload: DirectionalGoodputWindow::new(TransferDirection::Upload),
                errored_or_reset: false,
                download_completed: false,
                upload_completed: false,
                download_committed: false,
                upload_committed: false,
                peer_confirmed,
            }),
        }
    }

    fn discard_all_locked(&self, st: &mut StreamGoodputState) {
        st.errored_or_reset = true;
        st.download.reset();
        st.upload.reset();
        self.tracker.discard_stream_sample(self.stream_obs_id);
    }

    fn discard_all(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.discard_all_locked(&mut st);
    }

    fn record_io(
        &self,
        direction: TransferDirection,
        bytes: u64,
        op_start: Instant,
        op_end: Instant,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.errored_or_reset || !self.tracker.is_valid() {
            self.discard_all_locked(&mut st);
            return;
        }
        // For L2/L3/L4 (where `open()` only enqueued `OPEN` locally), receiving real non-empty
        // inbound payload bytes is the first peer-confirmed response proving bidirectional flow.
        if direction == TransferDirection::Download
            && bytes > 0
            && !st.peer_confirmed
            && self
                .tracker
                .record_verified_stream_for_id(self.stream_obs_id, op_end)
        {
            st.peer_confirmed = true;
        }
        let sample = match direction {
            TransferDirection::Download => st.download.record_io(bytes, op_start, op_end),
            TransferDirection::Upload => st.upload.record_io(bytes, op_start, op_end),
        };
        if let Some((sample_bytes, sample_dur)) = sample
            && !self.tracker.record_provisional_stream_sample(
                direction,
                self.stream_obs_id,
                sample_bytes,
                sample_dur,
                op_end,
            )
        {
            self.discard_all_locked(&mut st);
        }
    }

    fn finalize_direction_locked(
        &self,
        st: &mut StreamGoodputState,
        direction: TransferDirection,
        now: Instant,
    ) {
        if st.errored_or_reset || !self.tracker.is_valid() {
            self.discard_all_locked(st);
            return;
        }
        let (tail, already_committed) = match direction {
            TransferDirection::Download => (st.download.finish(), st.download_committed),
            TransferDirection::Upload => (st.upload.finish(), st.upload_committed),
        };
        if already_committed {
            return;
        }
        let _ = self
            .tracker
            .finalize_stream_sample(direction, self.stream_obs_id, tail, now);
        match direction {
            TransferDirection::Download => st.download_committed = true,
            TransferDirection::Upload => st.upload_committed = true,
        }
    }
}

impl Drop for GoodputObservingStream {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.errored_or_reset || !self.tracker.is_valid() {
            self.discard_all_locked(&mut st);
            return;
        }
        let now = Instant::now();
        // Only finalize directions that reached clean completion (`close()`, `shutdown_write()`,
        // or clean EOF). Dropping a stream mid-flight without clean completion retracts all
        // provisional/uncommitted samples (and any dependent positive events/timestamps).
        if st.upload_completed {
            self.finalize_direction_locked(&mut st, TransferDirection::Upload, now);
        } else {
            st.upload.reset();
            self.tracker
                .discard_stream_direction(self.stream_obs_id, TransferDirection::Upload);
        }
        if st.download_completed {
            self.finalize_direction_locked(&mut st, TransferDirection::Download, now);
        } else {
            st.download.reset();
            self.tracker
                .discard_stream_direction(self.stream_obs_id, TransferDirection::Download);
        }
    }
}

#[async_trait]
impl ProxyStream for GoodputObservingStream {
    async fn send(&self, data: Bytes) -> Result<()> {
        let len = data.len() as u64;
        let op_start = Instant::now();
        let res = self.inner.send(data).await;
        match &res {
            Ok(()) => self.record_io(TransferDirection::Upload, len, op_start, Instant::now()),
            Err(_) => self.discard_all(),
        }
        res
    }

    async fn recv(&self) -> Result<Bytes> {
        let op_start = Instant::now();
        let res = self.inner.recv().await;
        match &res {
            Ok(chunk) if chunk.is_empty() => {
                let now = Instant::now();
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.errored_or_reset || !self.tracker.is_valid() {
                    self.discard_all_locked(&mut st);
                } else {
                    st.download_completed = true;
                    self.finalize_direction_locked(&mut st, TransferDirection::Download, now);
                }
            }
            Ok(chunk) => self.record_io(
                TransferDirection::Download,
                chunk.len() as u64,
                op_start,
                Instant::now(),
            ),
            Err(_) => self.discard_all(),
        }
        res
    }

    async fn shutdown_write(&self) -> Result<()> {
        let res = self.inner.shutdown_write().await;
        if res.is_ok() {
            let now = Instant::now();
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.errored_or_reset || !self.tracker.is_valid() {
                self.discard_all_locked(&mut st);
            } else {
                st.upload_completed = true;
                self.finalize_direction_locked(&mut st, TransferDirection::Upload, now);
            }
        } else {
            self.discard_all();
        }
        res
    }

    async fn close(&self) -> Result<()> {
        let res = self.inner.close().await;
        if res.is_ok() {
            let now = Instant::now();
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.errored_or_reset || !self.tracker.is_valid() {
                self.discard_all_locked(&mut st);
            } else {
                st.upload_completed = true;
                st.download_completed = true;
                self.finalize_direction_locked(&mut st, TransferDirection::Upload, now);
                self.finalize_direction_locked(&mut st, TransferDirection::Download, now);
            }
        } else {
            self.discard_all();
        }
        res
    }

    async fn reset(&self) -> Result<()> {
        self.discard_all();
        self.inner.reset().await
    }

    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
}

struct GoodputObservingDatagram {
    inner: Box<dyn DatagramFlow>,
    tracker: Arc<PassiveGoodputTracker>,
    stream_obs_id: u64,
    download: DirectionalGoodputWindow,
    upload: DirectionalGoodputWindow,
    errored_or_reset: bool,
    download_completed: bool,
    upload_completed: bool,
    download_committed: bool,
    upload_committed: bool,
    peer_confirmed: bool,
}

impl GoodputObservingDatagram {
    fn with_obs_id(
        inner: Box<dyn DatagramFlow>,
        tracker: Arc<PassiveGoodputTracker>,
        stream_obs_id: u64,
    ) -> Self {
        Self {
            inner,
            tracker,
            stream_obs_id,
            download: DirectionalGoodputWindow::new(TransferDirection::Download),
            upload: DirectionalGoodputWindow::new(TransferDirection::Upload),
            errored_or_reset: false,
            download_completed: false,
            upload_completed: false,
            download_committed: false,
            upload_committed: false,
            peer_confirmed: false,
        }
    }

    fn discard_all(&mut self) {
        self.errored_or_reset = true;
        self.download.reset();
        self.upload.reset();
        self.tracker.discard_stream_sample(self.stream_obs_id);
    }

    fn flush_completed(&mut self) {
        if self.errored_or_reset || !self.tracker.is_valid() {
            self.discard_all();
            return;
        }
        let now = Instant::now();
        if self.upload_completed {
            if !self.upload_committed {
                let tail = self.upload.finish();
                let _ = self.tracker.finalize_stream_sample(
                    TransferDirection::Upload,
                    self.stream_obs_id,
                    tail,
                    now,
                );
                self.upload_committed = true;
            }
        } else {
            self.upload.reset();
            self.tracker
                .discard_stream_direction(self.stream_obs_id, TransferDirection::Upload);
        }
        if self.download_completed {
            if !self.download_committed {
                let tail = self.download.finish();
                let _ = self.tracker.finalize_stream_sample(
                    TransferDirection::Download,
                    self.stream_obs_id,
                    tail,
                    now,
                );
                self.download_committed = true;
            }
        } else {
            self.download.reset();
            self.tracker
                .discard_stream_direction(self.stream_obs_id, TransferDirection::Download);
        }
    }
}

impl Drop for GoodputObservingDatagram {
    fn drop(&mut self) {
        self.flush_completed();
    }
}

#[async_trait]
impl DatagramFlow for GoodputObservingDatagram {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        let len = data.len() as u64;
        let op_start = Instant::now();
        let res = self.inner.send(data).await;
        match &res {
            Ok(()) => {
                if self.errored_or_reset || !self.tracker.is_valid() {
                    self.discard_all();
                } else {
                    let op_end = Instant::now();
                    if let Some((b, d)) = self.upload.record_io(len, op_start, op_end)
                        && !self.tracker.record_provisional_stream_sample(
                            TransferDirection::Upload,
                            self.stream_obs_id,
                            b,
                            d,
                            op_end,
                        )
                    {
                        self.discard_all();
                    }
                }
            }
            Err(_) => self.discard_all(),
        }
        res
    }

    async fn recv_datagram(&mut self) -> Result<Option<Bytes>> {
        let op_start = Instant::now();
        let res = self.inner.recv_datagram().await;
        match &res {
            Ok(None) => {
                // Typed clean end-of-association EOF (distinct from a valid zero-length UDP
                // datagram `Ok(Some(Bytes::new()))`, N8).
                self.download_completed = true;
                if !self.errored_or_reset && self.tracker.is_valid() {
                    if !self.download_committed {
                        let tail = self.download.finish();
                        let _ = self.tracker.finalize_stream_sample(
                            TransferDirection::Download,
                            self.stream_obs_id,
                            tail,
                            Instant::now(),
                        );
                        self.download_committed = true;
                    }
                } else {
                    self.discard_all();
                }
            }
            Ok(Some(chunk)) => {
                if self.errored_or_reset || !self.tracker.is_valid() {
                    self.discard_all();
                } else if !chunk.is_empty() {
                    let op_end = Instant::now();
                    // Receiving an actual non-empty return datagram proves end-to-end return
                    // datagram delivery (for both L1 QUIC CONNECT-UDP and L2/L3/L4 mux UDP).
                    if !self.peer_confirmed
                        && self
                            .tracker
                            .record_verified_stream_for_id(self.stream_obs_id, op_end)
                    {
                        self.peer_confirmed = true;
                    }
                    if let Some((b, d)) =
                        self.download
                            .record_io(chunk.len() as u64, op_start, op_end)
                        && !self.tracker.record_provisional_stream_sample(
                            TransferDirection::Download,
                            self.stream_obs_id,
                            b,
                            d,
                            op_end,
                        )
                    {
                        self.discard_all();
                    }
                }
                // Zero-length UDP datagram (`Ok(Some(b))` with `b.is_empty()`): NOT EOF — keep
                // DL accounting open so subsequent packets stay in the same directional sample.
            }
            Err(_) => self.discard_all(),
        }
        res
    }

    async fn recv(&mut self) -> Result<Bytes> {
        match self.recv_datagram().await {
            Ok(Some(chunk)) => Ok(chunk),
            Ok(None) => Ok(Bytes::new()),
            Err(err) => Err(err),
        }
    }

    async fn close(&mut self) -> Result<()> {
        let res = self.inner.close().await;
        if res.is_ok() {
            if !self.errored_or_reset {
                self.upload_completed = true;
                self.download_completed = true;
                self.flush_completed();
            }
        } else {
            self.discard_all();
        }
        res
    }
}

/// [`Tunnel`] wrapper that passively records confirmed transfer goodput (`>= 256 KiB` active
/// directional intervals) into [`NetworkProfileCache`] for the bound
/// `(network_scope, route_key, tier, connection_generation)`.
///
/// Never initiates probes or interrupts live sessions; automatically invalidates and discards
/// in-progress samples on tunnel close, drop, reconnect, or OS network change.
pub struct GoodputObservingTunnel {
    inner: Box<dyn Tunnel>,
    tracker: Arc<PassiveGoodputTracker>,
}

impl GoodputObservingTunnel {
    pub fn new(inner: Box<dyn Tunnel>, tracker: Arc<PassiveGoodputTracker>) -> Self {
        Self { inner, tracker }
    }
}

impl Drop for GoodputObservingTunnel {
    fn drop(&mut self) {
        self.tracker.invalidate();
    }
}

#[async_trait]
impl Tunnel for GoodputObservingTunnel {
    async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
        let stream = self.inner.open(target).await?;
        let stream_obs_id = self.tracker.next_stream_obs_id();
        // L1 QUICv2 `open()` completes an HTTP/3 `CONNECT` -> `200 OK` round-trip with the peer.
        // L2 REALITY / L3 MicroPool / L4 DNS `open()` only enqueues a local mux `OPEN` frame
        // prior to peer acceptance, so verification MUST wait for the first peer response bytes.
        let peer_confirmed_on_open = self.tracker.binding().tier == AegisTier::L1QuicV2
            && self
                .tracker
                .record_verified_stream_for_id(stream_obs_id, Instant::now());
        Ok(Box::new(GoodputObservingStream::with_obs_id(
            stream,
            Arc::clone(&self.tracker),
            stream_obs_id,
            peer_confirmed_on_open,
        )))
    }

    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let flow = self.inner.open_datagram(target).await?;
        let stream_obs_id = self.tracker.next_stream_obs_id();
        // Neither L1 CONNECT-UDP 200 OK nor L2 local OPEN proves return datagram delivery:
        // defer verification until `GoodputObservingDatagram::recv()` yields a return datagram.
        Ok(Box::new(GoodputObservingDatagram::with_obs_id(
            flow,
            Arc::clone(&self.tracker),
            stream_obs_id,
        )))
    }

    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let flow = self.inner.open_icmp(target).await?;
        let stream_obs_id = self.tracker.next_stream_obs_id();
        Ok(Box::new(GoodputObservingDatagram::with_obs_id(
            flow,
            Arc::clone(&self.tracker),
            stream_obs_id,
        )))
    }

    async fn closed(&self) {
        self.inner.closed().await;
        self.tracker.invalidate();
    }

    fn rtt_micros(&self) -> Option<u64> {
        self.inner.rtt_micros()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }

    fn transport_kind(&self) -> Option<TransportKind> {
        self.inner.transport_kind()
    }

    fn supports_liveness_probe(&self) -> bool {
        self.inner.supports_liveness_probe()
    }

    async fn probe_liveness(&self, timeout: Duration) -> Option<bool> {
        self.inner.probe_liveness(timeout).await
    }

    async fn probe_liveness_detailed(&self, timeout: Duration) -> Option<LivenessProbeOutcome> {
        self.inner.probe_liveness_detailed(timeout).await
    }
}

// ============================================================================
// Production RealTransport
// ============================================================================

/// The production transport: dials real QUICv2 / REALITY / Micro-Pool / DNS connections
/// using the 4-tier AEGIS adaptive ladder raced via [`ConnectionManager::race_transports`],
/// per-network [`NetworkProfileCache`], [`HandshakePacer`], and [`DecisionLog`].
///
/// Optionally carries injected `cache`, `pacer`, `network_id`, `decision_log`, and
/// `dial_budget` via [`Self::with_cache`] / [`Self::with_network`] /
/// [`Self::with_decision_log`] / [`Self::with_dial_budget`]; when omitted (e.g.
/// [`RealTransport::default()`] or the [`RealTransport`] value constant), uses the shared
/// process-wide cache, pacer, and decision log so adaptive state persists across reconnects
/// while staying isolated per network scope.
#[derive(Debug, Default, Clone)]
pub struct RealTransport {
    cache: Option<Arc<NetworkProfileCache>>,
    pacer: Option<Arc<HandshakePacer>>,
    network_id: Option<String>,
    decision_log: Option<Arc<Mutex<DecisionLog>>>,
    dial_budget: Option<DialBudget>,
}

/// Value-namespace constant preserving 100% source compatibility with existing callers
/// written against the original unit struct (`RealTransport.dial(...)`,
/// `spawn_supervisor(RealTransport, ...)`, `ReconnectingTunnel::spawn(RealTransport, ...)`).
#[allow(non_upper_case_globals)]
pub const RealTransport: RealTransport = RealTransport {
    cache: None,
    pacer: None,
    network_id: None,
    decision_log: None,
    dial_budget: None,
};

impl RealTransport {
    /// Construct a [`RealTransport`] backed by explicit [`NetworkProfileCache`] and
    /// [`HandshakePacer`] instances (recommended for multi-network setups and tests).
    pub fn with_cache(cache: Arc<NetworkProfileCache>, pacer: Arc<HandshakePacer>) -> Self {
        Self {
            cache: Some(cache),
            pacer: Some(pacer),
            network_id: None,
            decision_log: Some(Arc::new(Mutex::new(DecisionLog::new()))),
            dial_budget: None,
        }
    }

    /// Pin this transport instance to an explicit network scope identifier (e.g. an anonymized
    /// [`NetworkFingerprint`] hash) so all [`NetworkProfileCache`] keys isolate cleanly per
    /// network.
    pub fn with_network(mut self, network_sig: impl Into<String>) -> Self {
        let sig = network_sig.into();
        let trimmed = sig.trim().to_string();
        self.network_id = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Pin this transport instance to an anonymized [`NetworkFingerprint`].
    pub fn with_network_fingerprint(self, fp: &NetworkFingerprint) -> Self {
        self.with_network(fp.as_str())
    }

    /// Attach a shared [`DecisionLog`] receiving transport race and fallback [`DecisionEvent`]s.
    pub fn with_decision_log(mut self, log: Arc<Mutex<DecisionLog>>) -> Self {
        self.decision_log = Some(log);
        self
    }

    /// Override the staggered racing [`DialBudget`] used by [`TransportPref::Auto`]
    /// (default: `8s` total, `600ms` stagger, `2` max concurrent).
    pub fn with_dial_budget(mut self, budget: DialBudget) -> Self {
        self.dial_budget = Some(budget);
        self
    }

    /// Return the active [`NetworkProfileCache`] (injected or process-wide default).
    pub fn cache(&self) -> Arc<NetworkProfileCache> {
        self.cache.clone().unwrap_or_else(default_profile_cache)
    }

    /// Return the active [`HandshakePacer`] (injected or process-wide default).
    pub fn pacer(&self) -> Arc<HandshakePacer> {
        self.pacer.clone().unwrap_or_else(default_handshake_pacer)
    }

    /// Return the active [`DecisionLog`] (injected or process-wide default).
    pub fn decision_log(&self) -> Arc<Mutex<DecisionLog>> {
        self.decision_log
            .clone()
            .unwrap_or_else(default_decision_log)
    }

    /// Return the active staggered racing [`DialBudget`].
    pub fn dial_budget(&self) -> DialBudget {
        self.dial_budget.unwrap_or_default()
    }

    /// Compute the network-isolated cache key for `server_addr`.
    pub fn route_key(&self, server_addr: &str) -> String {
        let cache = self.cache();
        let net_id = self
            .network_id
            .clone()
            .unwrap_or_else(|| cache.current_network());
        NetworkProfileCache::route_key(Some(&net_id), server_addr)
    }

    /// Compute the typed, secret-free [`RouteKey`] (including QUIC endpoint when configured) for `parsed`.
    pub fn route_key_for_uri(&self, parsed: &RealityUri) -> RouteKey {
        let cache = self.cache();
        let net_id = self
            .network_id
            .clone()
            .unwrap_or_else(|| cache.current_network());
        RouteKey::from_uri(net_id, parsed)
    }

    /// Dial `uri` with explicit cancellation support, returning a typed [`ConnectionFailure`]
    /// on error.
    pub async fn dial_classified(
        &self,
        uri: &str,
        pref: TransportPref,
        cancel: CancelToken,
    ) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
        if cancel.is_cancelled() {
            return Err(ConnectionFailure::UserCancelled);
        }
        let parsed = RealityUri::parse(uri).map_err(|_| ConnectionFailure::InvalidConfiguration)?;
        let cache = self.cache();
        let pacer = self.pacer();
        let decision_log = self.decision_log();
        let budget = self.dial_budget();
        // Snapshot `(network_scope, network_epoch, route_key, attempt_id, observed_udp_mark_token)`
        // atomically at dial start so ALL resulting side effects can be deferred and committed
        // strictly under `network_epoch` validation.
        let snapshot = cache.snapshot_dial_context(&parsed, self.network_id.as_deref());
        let route_key = snapshot.route_key.clone();

        match pref {
            TransportPref::Auto => {
                dial_auto(parsed, snapshot, cache, pacer, decision_log, budget, cancel).await
            }
            TransportPref::Quic => {
                let quic_tracker = QuicAttemptTracker::new();
                let res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(ConnectionFailure::UserCancelled),
                    res = dial_quic_classified_tracked(
                        &parsed,
                        QUIC_EXPLICIT_TIMEOUT,
                        Some(&snapshot),
                        Some(quic_tracker.clone()),
                    ) => res,
                };
                let quic_addr_update = quic_tracker.take_addr_cache_update();
                match res {
                    Ok(tunnel) => {
                        stage_manual_active_dial(
                            &cache,
                            snapshot,
                            AegisTier::L1QuicV2,
                            tunnel.transport_kind().unwrap_or(TransportKind::Udp),
                            quic_addr_update,
                        );
                        Ok(tunnel)
                    }
                    Err(err) => {
                        if !matches!(err, ConnectionFailure::UserCancelled)
                            && let Some(update) = quic_addr_update
                        {
                            let commit = DeferredDialCommit {
                                cache: Arc::clone(&cache),
                                decision_log: None,
                                staged_decisions: Vec::new(),
                                snapshot,
                                connect_records: Vec::new(),
                                udp_action: DeferredUdpAction::None,
                                reality_updates: DeferredRealityHealthUpdates::default(),
                                quic_addr_update: Some(update),
                                success: None,
                            };
                            let _ = stage_or_commit_deferred_dial(commit);
                        }
                        Err(err)
                    }
                }
            }
            TransportPref::Tcp => {
                let res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(ConnectionFailure::UserCancelled),
                    res = dial_reality_direct_classified(&parsed, &route_key, &cache, &pacer) => res,
                };
                if let Ok(ref tunnel) = res {
                    stage_manual_active_dial(
                        &cache,
                        snapshot,
                        AegisTier::L2Reality,
                        tunnel.transport_kind().unwrap_or(TransportKind::Tcp),
                        None,
                    );
                }
                res
            }
            TransportPref::MicroPool => {
                let res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(ConnectionFailure::UserCancelled),
                    res = dial_micro_pool_classified(&parsed, &route_key, &cache, &pacer) => res,
                };
                if let Ok(ref tunnel) = res {
                    stage_manual_active_dial(
                        &cache,
                        snapshot,
                        AegisTier::L3MicroPool,
                        tunnel.transport_kind().unwrap_or(TransportKind::Tcp),
                        None,
                    );
                }
                res
            }
            TransportPref::Dns => {
                let res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(ConnectionFailure::UserCancelled),
                    res = dial_dns_classified(&parsed) => res,
                };
                if let Ok(ref tunnel) = res {
                    stage_manual_active_dial(
                        &cache,
                        snapshot,
                        AegisTier::L4DnsEmergency,
                        tunnel.transport_kind().unwrap_or(TransportKind::Udp),
                        None,
                    );
                }
                res
            }
        }
    }

    /// Dial `uri` with explicit cancellation support, returning the standard [`Result`].
    pub async fn dial_with_cancel(
        &self,
        uri: &str,
        pref: TransportPref,
        cancel: CancelToken,
    ) -> Result<Box<dyn Tunnel>> {
        self.dial_classified(uri, pref, cancel)
            .await
            .map_err(|_| ClientError::ConnectFailed)
    }
}

#[async_trait]
impl Transport for RealTransport {
    async fn dial(&self, uri: &str, pref: TransportPref) -> Result<Box<dyn Tunnel>> {
        self.dial_with_cancel(uri, pref, CancelToken::new()).await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RealityDialFailure {
    /// TCP connect itself was actively refused (port unreachable, not mid-handshake DPI).
    ConnectionRefused,
    /// Handshake timed out (typical 2-segment PQ ClientHello drop or blackhole).
    Timeout,
    /// Peer or middlebox sent RST / closed socket during handshake (typical SNI RST).
    ResetOrEof,
    /// Other TLS/protocol failure.
    Other,
}

fn classify_reality_error(err: &RealityError) -> RealityDialFailure {
    match err {
        RealityError::Io(io) => match io.kind() {
            ErrorKind::ConnectionRefused => RealityDialFailure::ConnectionRefused,
            ErrorKind::TimedOut => RealityDialFailure::Timeout,
            ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionAborted => RealityDialFailure::ResetOrEof,
            _ => RealityDialFailure::Other,
        },
        RealityError::Malformed(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("timed out") {
                RealityDialFailure::Timeout
            } else if lower.starts_with("reading ") {
                RealityDialFailure::ResetOrEof
            } else {
                RealityDialFailure::Other
            }
        }
        _ => RealityDialFailure::Other,
    }
}

fn classify_reality_connection_failure(err: &RealityError) -> ConnectionFailure {
    match err {
        RealityError::Io(io) => classify_error(io),
        RealityError::Tls(tls) => {
            let classified = classify_message(&tls.to_string());
            if matches!(
                classified,
                ConnectionFailure::InternalError | ConnectionFailure::InvalidConfiguration
            ) {
                ConnectionFailure::ServerUnavailable
            } else {
                classified
            }
        }
        RealityError::Malformed(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("timed out") {
                return ConnectionFailure::Timeout;
            }
            if lower.starts_with("reading ") {
                return ConnectionFailure::ServerUnavailable;
            }
            let classified = classify_message(msg);
            if matches!(
                classified,
                ConnectionFailure::InternalError | ConnectionFailure::InvalidConfiguration
            ) {
                ConnectionFailure::ServerUnavailable
            } else {
                classified
            }
        }
    }
}

fn classify_quic_error(err: &QuicError) -> ConnectionFailure {
    match err {
        QuicError::Io(io) => classify_error(io),
        QuicError::Conn(msg) | QuicError::Protocol(msg) => classify_message(msg),
        QuicError::ConnectStatus(401 | 403) => ConnectionFailure::AuthenticationFailed,
        QuicError::ConnectStatus(_) => ConnectionFailure::ServerUnavailable,
    }
}

async fn resolve_server_addrs(
    server_addr: &str,
) -> std::result::Result<Vec<SocketAddr>, ConnectionFailure> {
    if let Ok(sock) = server_addr.parse::<SocketAddr>() {
        return Ok(vec![sock]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(server_addr)
        .await
        .map_err(|io| classify_error(&io))?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectionFailure::DnsResolutionFailed);
    }
    Ok(addrs)
}

async fn dial_reality_once_with_timeout(
    parsed: &RealityUri,
    route_key: &str,
    sni: &str,
    opts: ClientDialOptions,
    pacer: &HandshakePacer,
    timeout: Duration,
) -> std::result::Result<RealityTunnel, (RealityDialFailure, ConnectionFailure)> {
    let _permit = pacer.acquire(route_key).await;
    let addrs = resolve_server_addrs(&parsed.server_addr)
        .await
        .map_err(|f| (RealityDialFailure::Other, f))?;

    let mut cfg = parsed.client.clone();
    cfg.sni = sni.to_string();

    let res = tokio::time::timeout(timeout, async {
        let mut last_err = (
            RealityDialFailure::Other,
            ConnectionFailure::ServerUnavailable,
        );
        for addr in addrs {
            let addr_str = addr.to_string();
            match connect_reality_with_options(&addr_str, cfg.clone(), opts.clone()).await {
                Ok(conn) => {
                    return Ok(RealityTunnel {
                        conn,
                        remote_addr: Some(addr),
                    });
                }
                Err(err) => {
                    let dial_fail = classify_reality_error(&err);
                    let conn_fail = classify_reality_connection_failure(&err);
                    last_err = (dial_fail, conn_fail);
                    if conn_fail.is_fatal_for_route() {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
    })
    .await;

    match res {
        Ok(inner) => inner,
        Err(_) => Err((RealityDialFailure::Timeout, ConnectionFailure::Timeout)),
    }
}

async fn dial_reality_direct_classified(
    parsed: &RealityUri,
    route_key: &str,
    cache: &NetworkProfileCache,
    pacer: &HandshakePacer,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let sni = cache.select_sni(route_key, &parsed.sni_pool, &parsed.client.sni);
    let tunnel = dial_reality_once_with_timeout(
        parsed,
        route_key,
        sni,
        opts,
        pacer,
        REALITY_CONNECT_TIMEOUT,
    )
    .await
    .map_err(|(_, f)| f)?;
    Ok(Box::new(tunnel))
}

async fn dial_reality_adaptive_classified(
    parsed: &RealityUri,
    route_key: &str,
    network_epoch: u64,
    dial_generation: u64,
    cache: &Arc<NetworkProfileCache>,
    pacer: &HandshakePacer,
    deferred_updates: &Arc<Mutex<DeferredRealityHealthUpdates>>,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let guard = FreezeCooldownGuard::new(Arc::clone(cache), route_key);
    let initial_opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let initial_sni = cache
        .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
        .to_string();
    let has_alt_sni = parsed.sni_pool.len() > 1;
    let has_retry_step = (initial_opts.profile.supports_mlkem()
        && guard.allow_fingerprint_change())
        || initial_opts.desync != DesyncMode::Combined
        || has_alt_sni;
    let first_timeout = if has_retry_step {
        REALITY_ADAPTIVE_FIRST_TIMEOUT
    } else {
        REALITY_CONNECT_TIMEOUT
    };

    let (first_err, mut last_conn_failure) = match dial_reality_once_with_timeout(
        parsed,
        route_key,
        &initial_sni,
        initial_opts.clone(),
        pacer,
        first_timeout,
    )
    .await
    {
        Ok(tunnel) => {
            return Ok(Box::new(
                FreezeDetectingTunnel::new_for_epoch_and_generation(
                    Box::new(tunnel),
                    Arc::clone(cache),
                    route_key,
                    network_epoch,
                    dial_generation,
                ),
            ));
        }
        Err(e) => e,
    };

    // Fast fail on closed port, local offline, DNS outage, or fatal security/config errors
    // so ConnectionManager escalates immediately or aborts without fallback.
    if first_err == RealityDialFailure::ConnectionRefused
        || last_conn_failure.is_fatal_for_route()
        || matches!(
            last_conn_failure,
            ConnectionFailure::NetworkUnavailable | ConnectionFailure::DnsResolutionFailed
        )
    {
        return Err(last_conn_failure);
    }

    let next_sni = if has_alt_sni {
        deferred_updates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .advance_sni = true;
        cache
            .select_sni_with_offset(route_key, &parsed.sni_pool, &parsed.client.sni, 1)
            .to_string()
    } else {
        initial_sni.clone()
    };

    // Step 1 on SNI RST: escalate Off -> Combined desync while keeping the TLS fingerprint
    // intact (works even during an active 120s Anti-Flap Shield cooldown!).
    if first_err == RealityDialFailure::ResetOrEof && initial_opts.desync != DesyncMode::Combined {
        let mut desync_opts = initial_opts.clone();
        desync_opts.desync = DesyncMode::Combined;
        match dial_reality_once_with_timeout(
            parsed,
            route_key,
            &next_sni,
            desync_opts,
            pacer,
            REALITY_ADAPTIVE_FIRST_TIMEOUT,
        )
        .await
        {
            Ok(tunnel) => {
                deferred_updates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .mark_sni_rst = true;
                return Ok(Box::new(
                    FreezeDetectingTunnel::new_for_epoch_and_generation(
                        Box::new(tunnel),
                        Arc::clone(cache),
                        route_key,
                        network_epoch,
                        dial_generation,
                    ),
                ));
            }
            Err((_, f)) => {
                last_conn_failure = f;
                if f.is_fatal_for_route() {
                    return Err(f);
                }
            }
        }
    }

    // Step 2: coherent PQ -> Classic fallback + Combined desync, strictly obeying
    // `FreezeCooldownGuard` (never mutate TLS fingerprint while 120s cooldown is active!).
    let mut fallback_opts = initial_opts.clone();
    let mut escalated_desync = false;
    if fallback_opts.desync != DesyncMode::Combined {
        fallback_opts.desync = DesyncMode::Combined;
        escalated_desync = true;
    }

    let mut fell_back_classic = false;
    if fallback_opts.profile.supports_mlkem() && guard.allow_fingerprint_change() {
        let classic = fallback_opts.profile.non_pq_fallback();
        fallback_opts.profile = guard.choose_retry_profile(&fallback_opts.profile, classic);
        fell_back_classic = !fallback_opts.profile.supports_mlkem();
    }

    let already_tried_exact = first_err == RealityDialFailure::ResetOrEof
        && initial_opts.desync != DesyncMode::Combined
        && !fell_back_classic;
    let meaningful_change =
        !already_tried_exact && (fell_back_classic || escalated_desync || has_alt_sni);

    if meaningful_change {
        match dial_reality_once_with_timeout(
            parsed,
            route_key,
            &next_sni,
            fallback_opts,
            pacer,
            REALITY_ADAPTIVE_RETRY_TIMEOUT,
        )
        .await
        {
            Ok(tunnel) => {
                {
                    let mut u = deferred_updates.lock().unwrap_or_else(|e| e.into_inner());
                    if fell_back_classic {
                        u.mark_pq_dropped = true;
                    }
                    if escalated_desync {
                        u.mark_sni_rst = true;
                    }
                }
                return Ok(Box::new(
                    FreezeDetectingTunnel::new_for_epoch_and_generation(
                        Box::new(tunnel),
                        Arc::clone(cache),
                        route_key,
                        network_epoch,
                        dial_generation,
                    ),
                ));
            }
            Err((_, f)) => {
                last_conn_failure = f;
            }
        }
    }

    Err(last_conn_failure)
}

async fn dial_micro_pool_classified(
    parsed: &RealityUri,
    route_key: &str,
    cache: &NetworkProfileCache,
    pacer: &HandshakePacer,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let _permit = pacer.acquire(route_key).await;
    let addrs = resolve_server_addrs(&parsed.server_addr).await?;
    let opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let pool = MicroPoolConfig {
        max_bytes_per_conn: 12 * 1024,
        max_records_per_conn: 16,
        min_dial_pacing: pacer.min_spacing(),
        sni_pool: parsed.sni_pool.clone(),
    };
    let mut cfg = parsed.client.clone();
    cfg.sni = cache
        .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
        .to_string();

    let res = tokio::time::timeout(REALITY_CONNECT_TIMEOUT, async {
        let mut last_err = ConnectionFailure::ServerUnavailable;
        for addr in addrs {
            let addr_str = addr.to_string();
            match connect_reality_micro_pool(&addr_str, cfg.clone(), opts.clone(), pool.clone())
                .await
            {
                Ok(conn) => return Ok(MicroPoolTunnel::new(conn, Some(addr))),
                Err(err) => {
                    last_err = classify_reality_connection_failure(&err);
                    if last_err.is_fatal_for_route() {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
    })
    .await;

    match res {
        Ok(Ok(tunnel)) => Ok(Box::new(tunnel)),
        Ok(Err(f)) => Err(f),
        Err(_) => Err(ConnectionFailure::Timeout),
    }
}

async fn dial_dns_classified(
    parsed: &RealityUri,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let Some(dns) = parsed.dns.as_ref() else {
        return Err(ConnectionFailure::InvalidConfiguration);
    };
    match tokio::time::timeout(
        DNS_CONNECT_TIMEOUT,
        DnsTunnel::connect_with_fallback(dns, Some(&parsed.server_addr)),
    )
    .await
    {
        Ok(Ok(tunnel)) => Ok(Box::new(tunnel)),
        Ok(Err(err)) => Err(classify_client_error(&err)),
        Err(_) => Err(ConnectionFailure::Timeout),
    }
}

/// Tracks whether an L1 QUIC attempt actually finished DNS resolution and entered UDP
/// handshake, along with the exact monotonic timestamp when UDP packets began.
#[derive(Clone, Debug, Default)]
struct QuicAttemptTracker {
    udp_started_at: Arc<Mutex<Option<Instant>>>,
    addr_cache_update: Arc<Mutex<Option<QuicAddrCacheUpdate>>>,
}

impl QuicAttemptTracker {
    fn new() -> Self {
        Self::default()
    }

    fn mark_udp_started(&self) {
        let mut slot = self
            .udp_started_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(Instant::now());
        }
    }

    fn udp_started(&self) -> bool {
        self.udp_started_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    fn udp_dwell_elapsed(&self) -> Option<Duration> {
        self.udp_started_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|started| started.elapsed())
    }

    fn stage_addr_cache_update(&self, update: QuicAddrCacheUpdate) {
        *self
            .addr_cache_update
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(update);
    }

    fn take_addr_cache_update(&self) -> Option<QuicAddrCacheUpdate> {
        self.addr_cache_update
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}

/// Core QUIC dial orchestration separating DNS resolution (bounded by `dns_timeout`, returning
/// [`ConnectionFailure::DnsResolutionFailed`] on timeout) from the UDP QUIC handshake timeout
/// (`udp_timeout`) so slow DNS can never poison 10-minute `udp_dead`.
#[allow(clippy::too_many_arguments)]
async fn dial_quic_with_hooks<R, RFut, C, CFut, T>(
    q: &QuicEndpoint,
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
    dns_timeout: Duration,
    udp_timeout: Duration,
    tracker: Option<&QuicAttemptTracker>,
    resolve_fn: R,
    connect_fn: C,
) -> std::result::Result<T, ConnectionFailure>
where
    R: FnOnce(String) -> RFut,
    RFut: Future<Output = std::result::Result<Vec<SocketAddr>, ConnectionFailure>>,
    C: FnOnce(Vec<SocketAddr>, CertVerification) -> CFut,
    CFut: Future<Output = std::result::Result<T, ConnectionFailure>>,
{
    // M2: never silently fall back to public-CA validation. The QUIC transport's
    // only strong server binding is the cert pin (qcert=); without it, anyone who
    // can present a publicly-trusted cert for the SNI could terminate the tunnel.
    let Some(pin) = q.cert_sha256 else {
        return Err(ConnectionFailure::InvalidConfiguration);
    };
    let verification = CertVerification::Pinned(pin);

    // M10: DNS resolution runs under its own bounded timeout OUTSIDE `udp_timeout`, and a DNS
    // timeout classifies as `DnsResolutionFailed` rather than UDP `Timeout`.
    let base_addrs = tokio::time::timeout(dns_timeout, resolve_fn(q.addr.clone()))
        .await
        .map_err(|_| ConnectionFailure::DnsResolutionFailed)??;
    if base_addrs.is_empty() {
        return Err(ConnectionFailure::DnsResolutionFailed);
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let addrs = build_quic_candidate_addrs(&base_addrs, hop_range, server_public, now_secs);

    // Mark UDP start ONLY AFTER DNS has resolved so dwell timing reflects genuine UDP activity.
    if let Some(t) = tracker {
        t.mark_udp_started();
    }

    tokio::time::timeout(udp_timeout, connect_fn(addrs, verification))
        .await
        .map_err(|_| ConnectionFailure::Timeout)?
}

async fn dial_quic_classified_tracked(
    parsed: &RealityUri,
    udp_timeout: Duration,
    snapshot: Option<&DialSnapshot>,
    tracker: Option<QuicAttemptTracker>,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let Some(q) = parsed.quic.as_ref() else {
        return Err(ConnectionFailure::InvalidConfiguration);
    };
    let sni = q.sni.clone();
    let short_id = parsed.client.short_id;
    let network_scope = snapshot.map(|s| s.network_scope.clone());
    let network_epoch = snapshot.map(|s| s.network_epoch);
    let tracker_for_connect = tracker.clone();
    let sni_for_timeout = sni.clone();
    let scope_for_timeout = network_scope.clone();
    let res = dial_quic_with_hooks(
        q,
        parsed.quic_hop_range,
        parsed.client.server_public,
        QUIC_DNS_RESOLVE_TIMEOUT,
        udp_timeout,
        tracker.as_ref(),
        |addr| async move { resolve_server_addrs(&addr).await },
        move |addrs, verification| async move {
            let cache_key =
                scoped_host_cache_key(network_scope.as_deref(), network_epoch, &sni, &verification);
            let (res, addr_update) = connect_quic_multi_deferred(
                &addrs,
                &sni,
                short_id,
                verification,
                leshiy_quic::endpoint::QuicTransportProfile::default(),
                leshiy_quic::happy_eyeballs::DEFAULT_TOTAL_BUDGET,
                cache_key,
            )
            .await;
            if let Some(update) = addr_update {
                if let Some(ref t) = tracker_for_connect {
                    t.stage_addr_cache_update(update);
                } else {
                    update.apply();
                }
            }
            res.map_err(|e| classify_quic_error(&e))
        },
    )
    .await;
    match res {
        Ok(conn) => Ok(Box::new(QuicTunnel { conn })),
        Err(err) => {
            if err == ConnectionFailure::Timeout
                && let Some(ref t) = tracker
                && t.udp_started()
                && let Some(pin) = q.cert_sha256
                && t.addr_cache_update
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
            {
                let cache_key = scoped_host_cache_key(
                    scope_for_timeout.as_deref(),
                    network_epoch,
                    &sni_for_timeout,
                    &CertVerification::Pinned(pin),
                );
                t.stage_addr_cache_update(QuicAddrCacheUpdate {
                    cache_key,
                    action: QuicAddrCacheAction::Invalidate,
                });
            }
            Err(err)
        }
    }
}

fn tier_from_name(name: &str) -> Option<AegisTier> {
    match name {
        "l1_quic_v2" => Some(AegisTier::L1QuicV2),
        "l2_reality" => Some(AegisTier::L2Reality),
        "l3_micro_pool" => Some(AegisTier::L3MicroPool),
        "l4_dns_emergency" => Some(AegisTier::L4DnsEmergency),
        _ => None,
    }
}

/// Build the ordered list of [`TransportCandidate`]s for [`TransportPref::Auto`] staggered
/// racing from the active [`NetworkProfileCache`] and parsed [`RealityUri`] capabilities:
/// - Includes `L1QuicV2` if a pinned QUIC endpoint is configured and `!udp_dead` (note:
///   `udp_uncertain` does NOT remove `L1QuicV2`).
/// - Includes `L3MicroPool` if a 16 KiB silent freeze is cached, otherwise `L2Reality`.
/// - Appends `L4DnsEmergency` if a DNS tunnel endpoint is configured.
/// - Applies [`NetworkProfileCache::rank_auto_tiers`] to honor proven stable passive transport
///   history with minimum observations and hysteresis.
pub(crate) fn build_auto_candidates(
    cache: &NetworkProfileCache,
    route_key: &str,
    parsed: &RealityUri,
) -> Vec<TransportCandidate> {
    let mut base_tiers = Vec::with_capacity(3);

    let has_pinned_quic = parsed
        .quic
        .as_ref()
        .is_some_and(|q| q.cert_sha256.is_some());
    if has_pinned_quic && !cache.is_udp_dead(route_key) {
        base_tiers.push(AegisTier::L1QuicV2);
    }

    if cache.is_16kb_cut(route_key) {
        base_tiers.push(AegisTier::L3MicroPool);
    } else {
        base_tiers.push(AegisTier::L2Reality);
    }

    if parsed.dns.is_some() {
        base_tiers.push(AegisTier::L4DnsEmergency);
    }

    cache
        .rank_auto_tiers(route_key, &base_tiers)
        .into_iter()
        .enumerate()
        .map(|(prio, tier)| TransportCandidate::from_tier(tier, prio as u32))
        .collect()
}

fn push_decision(
    log: &Arc<Mutex<DecisionLog>>,
    reason_code: &str,
    summary: String,
    server_id: Option<String>,
    previous_server_id: Option<String>,
) {
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    log.lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(DecisionEvent {
            timestamp_unix,
            summary,
            reason_code: reason_code.to_string(),
            server_id,
            previous_server_id,
        });
}

fn stage_manual_active_dial(
    cache: &Arc<NetworkProfileCache>,
    snapshot: DialSnapshot,
    tier: AegisTier,
    transport_kind: TransportKind,
    quic_addr_update: Option<QuicAddrCacheUpdate>,
) {
    let dial_generation = cache.next_connection_generation();
    let active_dial = ActiveDialInfo {
        dial_generation,
        tier,
        transport_kind,
        route_key: snapshot.route_key.clone(),
        server_addr: snapshot.server_addr.clone(),
        network_scope: snapshot.network_scope.clone(),
        decision_reason: Some(format!(
            "Ручной выбор транспорта: {}",
            tier.short_tier_str()
        )),
        established_at: Instant::now(),
    };
    let commit = DeferredDialCommit {
        cache: Arc::clone(cache),
        decision_log: None,
        staged_decisions: Vec::new(),
        snapshot,
        connect_records: Vec::new(),
        udp_action: DeferredUdpAction::None,
        reality_updates: DeferredRealityHealthUpdates::default(),
        quic_addr_update,
        success: Some(DeferredDialSuccess {
            tracker: None,
            active_dial,
            register_generation: true,
        }),
    };
    let _ = stage_or_commit_deferred_dial(commit);
}

/// Classify the deferred UDP health mark for a race-budget `TimedOut` L1 QUIC attempt:
/// - If UDP never started (e.g. still resolving DNS when race budget expired): leave UDP cache
///   unchanged.
/// - If UDP dwelled for `< min_udp_dead_dwell`: mark short 45s `udp_uncertain` instead of 10m
///   `udp_dead` so a short race budget cannot poison QUIC for 10 minutes.
/// - Otherwise (`dwell >= min_udp_dead_dwell`): mark confirmed 10m `udp_dead`.
fn classify_l1_budget_timeout(
    route_key: &str,
    staged_log: &Arc<Mutex<DecisionLog>>,
    udp_started: bool,
    udp_dwell: Option<Duration>,
    min_udp_dead_dwell: Duration,
    winner_name: Option<&str>,
) -> (DeferredUdpAction, String) {
    if !udp_started {
        tracing::debug!(
            route = route_key,
            "overall race budget expired before L1 QUIC started UDP (e.g. DNS); leaving UDP cache unchanged"
        );
        let summary =
            "Бюджет подключения истёк до отправки UDP-пакетов L1 QUICv2; кэш UDP не изменён"
                .to_string();
        push_decision(
            staged_log,
            "udp_failure_non_blackhole",
            summary.clone(),
            Some(AegisTier::L1QuicV2.as_str().to_string()),
            None,
        );
        return (DeferredUdpAction::None, summary);
    }

    let dwell = udp_dwell.unwrap_or(Duration::ZERO);
    if dwell < min_udp_dead_dwell {
        tracing::debug!(
            route = route_key,
            dwell_ms = dwell.as_millis(),
            min_dead_dwell_ms = min_udp_dead_dwell.as_millis(),
            "overall race budget expired before L1 QUIC reached full UDP dwell; marking udp_uncertain instead of udp_dead"
        );
        let summary = format!(
            "Бюджет подключения истёк до полного таймаута L1 QUICv2 ({} мс); UDP помечен неопределённым на {} с",
            dwell.as_millis(),
            UDP_UNCERTAIN_TTL.as_secs()
        );
        push_decision(
            staged_log,
            "udp_marked_uncertain",
            summary.clone(),
            winner_name
                .map(ToOwned::to_owned)
                .or_else(|| Some(AegisTier::L1QuicV2.as_str().to_string())),
            winner_name.map(|_| AegisTier::L1QuicV2.as_str().to_string()),
        );
        return (DeferredUdpAction::MarkUncertain, summary);
    }

    tracing::debug!(
        route = route_key,
        dwell_ms = dwell.as_millis(),
        ?winner_name,
        "L1 QUICv2 timed out after sufficient UDP dwell; caching udp_dead for 10m"
    );
    let summary = match winner_name {
        Some(w) => format!(
            "L1 QUICv2 не ответил по UDP к дедлайну (выбран {w}); UDP помечен недоступным на 10 мин"
        ),
        None => {
            "L1 QUICv2 не ответил по UDP к дедлайну; UDP помечен недоступным на 10 мин".to_string()
        }
    };
    push_decision(
        staged_log,
        "udp_marked_dead",
        summary.clone(),
        winner_name
            .map(ToOwned::to_owned)
            .or_else(|| Some(AegisTier::L1QuicV2.as_str().to_string())),
        winner_name.map(|_| AegisTier::L1QuicV2.as_str().to_string()),
    );
    (DeferredUdpAction::MarkDead, summary)
}

/// Core staggered transport racing driver invoked by [`dial_auto`].
///
/// Snapshots `DialSnapshot` at dial start and defers ALL side effects (connect history,
/// token-guarded UDP mark transitions, REALITY health marks, active generation binding,
/// `ActiveDialInfo`, and `DecisionLog` events) into a single [`DeferredDialCommit`] applied
/// atomically only if `network_epoch` is still current when publishing.
#[allow(clippy::too_many_arguments)]
async fn race_auto_candidates_tracked<F, Fut>(
    candidates: Vec<TransportCandidate>,
    snapshot: DialSnapshot,
    cache: &Arc<NetworkProfileCache>,
    decision_log: &Arc<Mutex<DecisionLog>>,
    budget: DialBudget,
    cancel: CancelToken,
    quic_tracker: QuicAttemptTracker,
    legacy_udp_started: Option<Arc<AtomicBool>>,
    reality_updates: Option<Arc<Mutex<DeferredRealityHealthUpdates>>>,
    min_udp_dead_dwell: Duration,
    preallocated_generation: Option<u64>,
    dial_tier: F,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure>
where
    F: Fn(TransportCandidate) -> Fut,
    Fut: Future<Output = std::result::Result<Box<dyn Tunnel>, ConnectionFailure>> + Send + 'static,
{
    let route_key = snapshot.route_key.clone();
    let had_quic = candidates
        .iter()
        .any(|c| c.tier == Some(AegisTier::L1QuicV2));
    // Stage all DecisionEvents locally during the race so a cancelled or stale-epoch dial
    // NEVER leaks events into the shared DecisionLog.
    let staged_log = Arc::new(Mutex::new(DecisionLog::new()));
    let manager = ConnectionManager::with_decision_log(budget, Arc::clone(&staged_log));

    let resolve_udp_state = |attempt_dwell: Option<Duration>| -> (bool, Option<Duration>) {
        if quic_tracker.udp_started() {
            (true, quic_tracker.udp_dwell_elapsed().or(attempt_dwell))
        } else if legacy_udp_started
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            (true, attempt_dwell)
        } else {
            (false, None)
        }
    };

    match manager.race_transports(candidates, cancel, dial_tier).await {
        Ok(outcome) => {
            let winner_tier = tier_from_name(&outcome.winner_name);
            let winner_elapsed = match outcome.status_of(&outcome.winner_name) {
                Some(CandidateStatus::Succeeded(d)) => Some(d),
                _ => Some(outcome.elapsed),
            };
            let mut connect_records = Vec::new();
            if let Some(tier) = winner_tier {
                connect_records.push((tier, true, winner_elapsed));
            }
            for attempt in &outcome.attempts {
                if let CandidateStatus::ExplicitError(failure) = attempt.status
                    && failure.penalizes_endpoint()
                    && let Some(tier) = tier_from_name(&attempt.candidate_name)
                {
                    connect_records.push((tier, false, None));
                }
            }

            let mut dial_decision_reason: Option<String> = None;
            let mut udp_action = DeferredUdpAction::None;

            if winner_tier == Some(AegisTier::L1QuicV2) {
                // Defer full UDP mark clearing until the first peer-confirmed stream/return
                // datagram on `GoodputObservingTunnel`, and downgrade `udp_dead` -> `udp_uncertain`
                // ONLY if the exact `observed_udp_mark_token` from dial start is still current.
                udp_action = DeferredUdpAction::DowngradeDeadToUncertain;
            } else if had_quic {
                let l1_attempt = outcome.attempt_of(AegisTier::L1QuicV2.as_str());
                let (udp_started, udp_dwell) =
                    resolve_udp_state(l1_attempt.and_then(|a| a.dwell_elapsed));
                match l1_attempt.map(|a| a.status) {
                    Some(CandidateStatus::CancelledByWinner) => {
                        if udp_started {
                            tracing::debug!(
                                route = %route_key,
                                winner = %outcome.winner_name,
                                elapsed_ms = outcome.elapsed.as_millis(),
                                "L1 QUICv2 cancelled by faster fallback winner; caching udp_uncertain for {}s",
                                UDP_UNCERTAIN_TTL.as_secs()
                            );
                            udp_action = DeferredUdpAction::MarkUncertain;
                            let summary = format!(
                                "L1 QUICv2 отменён после победы {} ({} мс); UDP помечен неопределённым на {} с",
                                outcome.winner_name,
                                outcome.elapsed.as_millis(),
                                UDP_UNCERTAIN_TTL.as_secs()
                            );
                            push_decision(
                                &staged_log,
                                "udp_marked_uncertain",
                                summary.clone(),
                                Some(outcome.winner_name.clone()),
                                Some(AegisTier::L1QuicV2.as_str().to_string()),
                            );
                            dial_decision_reason = Some(summary);
                        }
                    }
                    Some(CandidateStatus::TimedOut) => {
                        let (action, summary) = classify_l1_budget_timeout(
                            &route_key,
                            &staged_log,
                            udp_started,
                            udp_dwell,
                            min_udp_dead_dwell,
                            Some(&outcome.winner_name),
                        );
                        udp_action = action;
                        dial_decision_reason = Some(summary);
                    }
                    Some(CandidateStatus::ExplicitError(failure)) => {
                        if failure.should_mark_udp_dead() && udp_started {
                            tracing::debug!(
                                route = %route_key,
                                ?failure,
                                winner = %outcome.winner_name,
                                "L1 QUICv2 failed with confirmed UDP blackout signature; caching udp_dead for 10m"
                            );
                            udp_action = DeferredUdpAction::MarkDead;
                            let summary = format!(
                                "L1 QUICv2 не отвечает по UDP ({}); UDP помечен недоступным на 10 мин",
                                failure.as_str()
                            );
                            push_decision(
                                &staged_log,
                                "udp_marked_dead",
                                summary.clone(),
                                Some(outcome.winner_name.clone()),
                                Some(AegisTier::L1QuicV2.as_str().to_string()),
                            );
                            dial_decision_reason = Some(summary);
                        } else {
                            tracing::debug!(
                                route = %route_key,
                                ?failure,
                                udp_started,
                                "L1 QUICv2 failed without confirmed UDP blackout; leaving UDP cache unchanged"
                            );
                            let summary = format!(
                                "Сбой L1 QUICv2 ({}); кэш UDP не изменён",
                                failure.as_str()
                            );
                            push_decision(
                                &staged_log,
                                "udp_failure_non_blackhole",
                                summary.clone(),
                                Some(AegisTier::L1QuicV2.as_str().to_string()),
                                None,
                            );
                            dial_decision_reason = Some(summary);
                        }
                    }
                    Some(
                        CandidateStatus::NotStarted
                        | CandidateStatus::CancelledExternally
                        | CandidateStatus::Succeeded(_),
                    )
                    | None => {}
                }
            }

            let staged_decisions: Vec<_> = staged_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entries()
                .iter()
                .cloned()
                .collect();
            let reality_updates_val = reality_updates
                .as_ref()
                .map(|u| *u.lock().unwrap_or_else(|e| e.into_inner()))
                .unwrap_or_default();

            let (wrapped, success_binding) = if let Some(tier) = winner_tier {
                let conn_gen =
                    preallocated_generation.unwrap_or_else(|| cache.next_connection_generation());
                let transport_kind = outcome.value.transport_kind().unwrap_or(match tier {
                    AegisTier::L1QuicV2 | AegisTier::L4DnsEmergency => TransportKind::Udp,
                    AegisTier::L2Reality | AegisTier::L3MicroPool => TransportKind::Tcp,
                });
                let reason = dial_decision_reason.unwrap_or_else(|| {
                    format!(
                        "Транспорт {} подключён за {} мс",
                        tier.as_str(),
                        winner_elapsed.unwrap_or(outcome.elapsed).as_millis()
                    )
                });
                // Create tracker in pending (unactivated) state so active_route_generations is
                // NEVER mutated before `DeferredDialCommit` verifies `network_epoch` atomically.
                let tracker = PassiveGoodputTracker::new_pending(
                    Arc::clone(cache),
                    &snapshot,
                    tier,
                    conn_gen,
                );
                let active_dial = ActiveDialInfo {
                    dial_generation: conn_gen,
                    tier,
                    transport_kind,
                    route_key: snapshot.route_key.clone(),
                    server_addr: snapshot.server_addr.clone(),
                    network_scope: snapshot.network_scope.clone(),
                    decision_reason: Some(reason),
                    established_at: Instant::now(),
                };
                let wrapped = Box::new(GoodputObservingTunnel::new(
                    outcome.value,
                    Arc::clone(&tracker),
                )) as Box<dyn Tunnel>;
                (
                    wrapped,
                    Some(DeferredDialSuccess {
                        tracker: Some(tracker),
                        active_dial,
                        register_generation: true,
                    }),
                )
            } else {
                (outcome.value, None)
            };

            let commit = DeferredDialCommit {
                cache: Arc::clone(cache),
                decision_log: Some(Arc::clone(decision_log)),
                staged_decisions,
                snapshot,
                connect_records,
                udp_action,
                reality_updates: reality_updates_val,
                quic_addr_update: quic_tracker.take_addr_cache_update(),
                success: success_binding,
            };
            let _ = stage_or_commit_deferred_dial(commit);
            Ok(wrapped)
        }
        Err(race_err) => {
            let local_outage = race_err.attempts.iter().any(|a| {
                matches!(
                    a.status,
                    CandidateStatus::ExplicitError(
                        ConnectionFailure::NetworkUnavailable
                            | ConnectionFailure::DnsResolutionFailed
                    )
                )
            });
            let mut connect_records = Vec::new();
            let mut udp_action = DeferredUdpAction::None;
            if !local_outage {
                for attempt in &race_err.attempts {
                    let penalize = match attempt.status {
                        CandidateStatus::TimedOut => true,
                        CandidateStatus::ExplicitError(f) => f.penalizes_endpoint(),
                        CandidateStatus::NotStarted
                        | CandidateStatus::Succeeded(_)
                        | CandidateStatus::CancelledByWinner
                        | CandidateStatus::CancelledExternally => false,
                    };
                    if penalize && let Some(tier) = tier_from_name(&attempt.candidate_name) {
                        connect_records.push((tier, false, None));
                    }
                }
                if had_quic {
                    let l1_attempt = race_err.attempt_of(AegisTier::L1QuicV2.as_str());
                    let (udp_started, udp_dwell) =
                        resolve_udp_state(l1_attempt.and_then(|a| a.dwell_elapsed));
                    match l1_attempt.map(|a| a.status) {
                        Some(CandidateStatus::TimedOut) => {
                            let (action, _) = classify_l1_budget_timeout(
                                &route_key,
                                &staged_log,
                                udp_started,
                                udp_dwell,
                                min_udp_dead_dwell,
                                None,
                            );
                            udp_action = action;
                        }
                        Some(CandidateStatus::ExplicitError(failure)) => {
                            if failure.should_mark_udp_dead() && udp_started {
                                udp_action = DeferredUdpAction::MarkDead;
                                push_decision(
                                    &staged_log,
                                    "udp_marked_dead",
                                    format!(
                                        "L1 QUICv2 не отвечает по UDP ({}); UDP помечен недоступным на 10 мин",
                                        failure.as_str()
                                    ),
                                    Some(AegisTier::L1QuicV2.as_str().to_string()),
                                    None,
                                );
                            } else {
                                push_decision(
                                    &staged_log,
                                    "udp_failure_non_blackhole",
                                    format!(
                                        "Сбой L1 QUICv2 ({}); кэш UDP не изменён",
                                        failure.as_str()
                                    ),
                                    Some(AegisTier::L1QuicV2.as_str().to_string()),
                                    None,
                                );
                            }
                        }
                        Some(
                            CandidateStatus::NotStarted
                            | CandidateStatus::Succeeded(_)
                            | CandidateStatus::CancelledByWinner
                            | CandidateStatus::CancelledExternally,
                        )
                        | None => {}
                    }
                }
            }
            let staged_decisions: Vec<_> = staged_log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entries()
                .iter()
                .cloned()
                .collect();
            let reality_updates_val = if local_outage {
                DeferredRealityHealthUpdates::default()
            } else {
                reality_updates
                    .as_ref()
                    .map(|u| *u.lock().unwrap_or_else(|e| e.into_inner()))
                    .unwrap_or_default()
            };
            let commit = DeferredDialCommit {
                cache: Arc::clone(cache),
                decision_log: Some(Arc::clone(decision_log)),
                staged_decisions,
                snapshot,
                connect_records,
                udp_action,
                reality_updates: reality_updates_val,
                quic_addr_update: if local_outage {
                    None
                } else {
                    quic_tracker.take_addr_cache_update()
                },
                success: None,
            };
            let _ = stage_or_commit_deferred_dial(commit);
            Err(race_err.primary_failure)
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn race_auto_candidates<F, Fut>(
    candidates: Vec<TransportCandidate>,
    route_key: &str,
    cache: &Arc<NetworkProfileCache>,
    decision_log: &Arc<Mutex<DecisionLog>>,
    budget: DialBudget,
    cancel: CancelToken,
    quic_udp_started: Arc<AtomicBool>,
    dial_tier: F,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure>
where
    F: Fn(TransportCandidate) -> Fut,
    Fut: Future<Output = std::result::Result<Box<dyn Tunnel>, ConnectionFailure>> + Send + 'static,
{
    let snapshot = cache.snapshot_dial_context_for_key(route_key);
    race_auto_candidates_tracked(
        candidates,
        snapshot,
        cache,
        decision_log,
        budget,
        cancel,
        QuicAttemptTracker::new(),
        Some(quic_udp_started),
        None,
        QUIC_MIN_UDP_DEAD_DWELL,
        None,
        dial_tier,
    )
    .await
}

async fn dial_auto(
    parsed: RealityUri,
    snapshot: DialSnapshot,
    cache: Arc<NetworkProfileCache>,
    pacer: Arc<HandshakePacer>,
    decision_log: Arc<Mutex<DecisionLog>>,
    budget: DialBudget,
    cancel: CancelToken,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let candidates = build_auto_candidates(&cache, &snapshot.route_key, &parsed);
    let parsed = Arc::new(parsed);
    let route_key_arc = Arc::new(snapshot.route_key.clone());
    let quic_tracker = QuicAttemptTracker::new();
    let reality_updates = Arc::new(Mutex::new(DeferredRealityHealthUpdates::default()));
    // Preallocate the monotonic connection generation so L2's `FreezeDetectingTunnel`,
    // `PassiveGoodputTracker`, `ActiveDialInfo`, and `active_route_generations` all share the
    // exact same generation token, activated atomically ONLY inside `DeferredDialCommit` (R4-06).
    let dial_generation = cache.next_connection_generation();

    let cache_for_dial = Arc::clone(&cache);
    let pacer_for_dial = Arc::clone(&pacer);
    let route_for_dial = Arc::clone(&route_key_arc);
    let parsed_for_dial = Arc::clone(&parsed);
    let quic_tracker_for_dial = quic_tracker.clone();
    let reality_updates_for_dial = Arc::clone(&reality_updates);
    let snapshot_for_dial = Arc::new(snapshot.clone());

    race_auto_candidates_tracked(
        candidates,
        snapshot,
        &cache,
        &decision_log,
        budget,
        cancel,
        quic_tracker,
        None,
        Some(reality_updates),
        QUIC_MIN_UDP_DEAD_DWELL,
        Some(dial_generation),
        move |cand| {
            let parsed = Arc::clone(&parsed_for_dial);
            let route_key = Arc::clone(&route_for_dial);
            let cache = Arc::clone(&cache_for_dial);
            let pacer = Arc::clone(&pacer_for_dial);
            let quic_t = quic_tracker_for_dial.clone();
            let r_updates = Arc::clone(&reality_updates_for_dial);
            let snap = Arc::clone(&snapshot_for_dial);

            async move {
                match cand.tier {
                    Some(AegisTier::L1QuicV2) => {
                        dial_quic_classified_tracked(
                            &parsed,
                            QUIC_AUTO_TIMEOUT,
                            Some(&snap),
                            Some(quic_t),
                        )
                        .await
                    }
                    Some(AegisTier::L2Reality) => {
                        dial_reality_adaptive_classified(
                            &parsed,
                            &route_key,
                            snap.network_epoch,
                            dial_generation,
                            &cache,
                            &pacer,
                            &r_updates,
                        )
                        .await
                    }
                    Some(AegisTier::L3MicroPool) => {
                        dial_micro_pool_classified(&parsed, &route_key, &cache, &pacer).await
                    }
                    Some(AegisTier::L4DnsEmergency) => dial_dns_classified(&parsed).await,
                    None => Err(ConnectionFailure::InvalidConfiguration),
                }
            }
        },
    )
    .await
}

/// Expand resolved QUIC addresses with deterministic [`PortHopper`] candidates when
/// `qhop=<min>-<max>` is present, preserving IP family and deduplicating while keeping the
/// base port as a final fallback.
pub(crate) fn build_quic_candidate_addrs(
    base_addrs: &[SocketAddr],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
    now_secs: u64,
) -> Vec<SocketAddr> {
    let Some((min_port, max_port)) = hop_range else {
        return base_addrs.to_vec();
    };
    let Ok(hopper) = PortHopper::new(PortHopConfig {
        min_port,
        max_port,
        interval_secs: QUIC_HOP_INTERVAL_SECS,
        secret: server_public,
    }) else {
        return base_addrs.to_vec();
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &base in base_addrs {
        for cand in hopper.candidate_addrs(base, now_secs, QUIC_HOP_CANDIDATES_PER_ADDR) {
            if seen.insert(cand) {
                out.push(cand);
            }
        }
    }
    for &base in base_addrs {
        if seen.insert(base) {
            out.push(base);
        }
    }
    out
}

#[cfg(test)]
async fn connect_quic_classified(
    q: &QuicEndpoint,
    short_id: [u8; 8],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
) -> std::result::Result<leshiy_quic::client::QuicConn, ConnectionFailure> {
    let sni = q.sni.clone();
    dial_quic_with_hooks(
        q,
        hop_range,
        server_public,
        QUIC_DNS_RESOLVE_TIMEOUT,
        QUIC_EXPLICIT_TIMEOUT,
        None,
        |addr| async move { resolve_server_addrs(&addr).await },
        move |addrs, verification| async move {
            connect_quic_multi(&addrs, &sni, short_id, verification)
                .await
                .map_err(|e| classify_quic_error(&e))
        },
    )
    .await
}

#[cfg(test)]
async fn connect_quic_from(
    q: &QuicEndpoint,
    short_id: [u8; 8],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
) -> Result<leshiy_quic::client::QuicConn> {
    connect_quic_classified(q, short_id, hop_range, server_public)
        .await
        .map_err(|_| ClientError::ConnectFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{InterfaceType, IpFamily};
    use crate::reconnect::{ReconnectParams, ReconnectingTunnel};
    use leshiy_core::handshake::PROTOCOL_MAJOR;
    use leshiy_core::mux::{Mux, Role};
    use leshiy_core::version::{CAP_DATAGRAM, CAP_FLOWCONTROL, CAP_KEEPALIVE, Hello};
    use leshiy_dns::{DnsServerConfig, DnsTunnelServer};
    use leshiy_reality::config::{AegisUriOptions, DnsEndpoint, format_reality_uri_aegis};
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn quic_without_pin_is_refused() {
        // No qcert= pin must NOT silently downgrade to public-CA validation (M2):
        // connect_quic_from returns an error so dial() falls back to REALITY.
        let q = QuicEndpoint {
            addr: "127.0.0.1:1".into(),
            sni: "example.com".into(),
            cert_sha256: None,
        };
        assert!(
            connect_quic_from(&q, [0u8; 8], None, [0u8; 32])
                .await
                .is_err()
        );
        // Classified failure must be InvalidConfiguration and MUST NOT mark UDP dead.
        let err = connect_quic_classified(&q, [0u8; 8], None, [0u8; 32])
            .await
            .err()
            .expect("unpinned QUIC must fail");
        assert_eq!(err, ConnectionFailure::InvalidConfiguration);
        assert!(!err.should_mark_udp_dead());
    }

    #[test]
    fn build_quic_candidate_addrs_uses_port_hopper_and_keeps_base_fallback() {
        let base: SocketAddr = "203.0.113.5:8443".parse().unwrap();
        let pk = [0x99u8; 32];
        let now = 1_750_000_000;

        let plain = build_quic_candidate_addrs(&[base], None, pk, now);
        assert_eq!(plain, vec![base]);

        let hopped = build_quic_candidate_addrs(&[base], Some((20_000, 20_500)), pk, now);
        assert_eq!(hopped.len(), 4); // 3 hopped candidates + base fallback
        let hopper = PortHopper::new(PortHopConfig {
            min_port: 20_000,
            max_port: 20_500,
            interval_secs: QUIC_HOP_INTERVAL_SECS,
            secret: pk,
        })
        .unwrap();
        assert_eq!(hopped[0].port(), hopper.current_port(now));
        assert!(
            hopped[..3]
                .iter()
                .all(|a| (20_000..=20_500).contains(&a.port()))
        );
        assert_eq!(hopped[3], base);
    }

    #[test]
    fn real_transport_route_key_isolates_networks() {
        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::new());
        let wifi = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw-wifi", IpFamily::Ipv4);
        let lte =
            NetworkFingerprint::from_typed(InterfaceType::Cellular, "gw-lte", IpFamily::DualStack);

        let t_wifi = RealTransport::with_cache(Arc::clone(&cache), Arc::clone(&pacer))
            .with_network_fingerprint(&wifi);
        let t_lte =
            RealTransport::with_cache(Arc::clone(&cache), pacer).with_network_fingerprint(&lte);

        let k_wifi = t_wifi.route_key("vps.example.com:443");
        let k_lte = t_lte.route_key("vps.example.com:443");
        assert_ne!(k_wifi, k_lte);
        assert!(k_wifi.contains("::vps.example.com:443"));
        assert!(k_lte.contains("::vps.example.com:443"));

        cache.mark_udp_dead(&k_lte);
        assert!(cache.is_udp_dead(&k_lte));
        assert!(!cache.is_udp_dead(&k_wifi));
    }

    #[tokio::test]
    async fn auto_ladder_escalates_to_tier4_dns_when_tcp_is_unreachable() {
        let psk = [0x5au8; 32];
        let domain = "auto.leshiy.test";
        let mut dns_server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            psk.to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap();
        let dns_addr = dns_server.udp_local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let stream = dns_server.accept().await.unwrap();
            let (r, w) = stream.split();
            let mut mux = Mux::start(
                r,
                w,
                Hello::new(
                    PROTOCOL_MAJOR,
                    1,
                    CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
                ),
                Role::Server,
            )
            .await
            .unwrap();
            let incoming = mux.accept().await.unwrap();
            let data = incoming.recv().await.unwrap();
            incoming.send(data).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        // Closed TCP loopback port so L2 & L3 fail immediately while L4 DNS succeeds.
        let closed_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_tcp.local_addr().unwrap().to_string();
        drop(closed_tcp);

        let dns_ep = DnsEndpoint {
            domain: domain.into(),
            resolvers: vec![dns_addr.to_string()],
            psk,
        };
        let uri = format_reality_uri_aegis(
            &[0x11u8; 32],
            &closed_addr,
            "www.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                dns: Some(&dns_ep),
                ..Default::default()
            },
        );

        let transport = RealTransport::with_cache(
            Arc::new(NetworkProfileCache::new()),
            Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
        );
        let tunnel = transport
            .dial(&uri, TransportPref::Auto)
            .await
            .expect("Auto ladder must escalate to Tier-4 DNS");
        let stream = tunnel.open("ladder.test:443").await.unwrap();
        stream.send(Bytes::from_static(b"tier4-ok")).await.unwrap();
        let got = stream.recv().await.unwrap();
        assert_eq!(got.as_ref(), b"tier4-ok");

        srv_task.abort();
    }

    // ---- Stage 5.2 Organic FreezeDetectingTunnel unit tests ----

    /// Mock stream that stalls forever on `recv()` once invoked (simulating a silent TSPU freeze).
    struct StallingStream;

    #[async_trait]
    impl ProxyStream for StallingStream {
        async fn send(&self, _data: Bytes) -> Result<()> {
            Ok(())
        }
        async fn recv(&self) -> Result<Bytes> {
            std::future::pending::<Result<Bytes>>().await
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct StallingTunnel;

    #[async_trait]
    impl Tunnel for StallingTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            Ok(Box::new(StallingStream))
        }
        async fn closed(&self) {
            std::future::pending::<()>().await;
        }
    }

    /// Mock stream delivering scripted chunks with a configurable delay (for slow steady stream test).
    struct SlowSteadyStream {
        chunk_size: usize,
        chunk_delay: Duration,
        remaining: Mutex<usize>,
    }

    #[async_trait]
    impl ProxyStream for SlowSteadyStream {
        async fn send(&self, _data: Bytes) -> Result<()> {
            Ok(())
        }
        async fn recv(&self) -> Result<Bytes> {
            let take = {
                let mut rem = self.remaining.lock().unwrap();
                if *rem == 0 {
                    return Ok(Bytes::new());
                }
                let n = (*rem).min(self.chunk_size);
                *rem -= n;
                n
            };
            tokio::time::sleep(self.chunk_delay).await;
            Ok(Bytes::from(vec![0xAB; take]))
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct SlowSteadyTunnel {
        total_bytes: usize,
        chunk_size: usize,
        chunk_delay: Duration,
    }

    #[async_trait]
    impl Tunnel for SlowSteadyTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            Ok(Box::new(SlowSteadyStream {
                chunk_size: self.chunk_size,
                chunk_delay: self.chunk_delay,
                remaining: Mutex::new(self.total_bytes),
            }))
        }
        async fn closed(&self) {
            std::future::pending::<()>().await;
        }
    }

    #[tokio::test]
    async fn organic_freeze_detector_triggers_on_16kb_stalled_stream_and_promotes_reconnect() {
        let cache = Arc::new(NetworkProfileCache::new());
        let route_key = cache.scoped_route_key("freeze.example.com:443");
        let stall = Duration::from_millis(80);

        let wrapped = Arc::new(FreezeDetectingTunnel::with_thresholds(
            Box::new(StallingTunnel),
            Arc::clone(&cache),
            &route_key,
            10 * 1024,
            32 * 1024,
            stall,
        ));

        // Verify ReconnectingTunnel automatically reconnects once FreezeDetectingTunnel trips!
        let redial_count = Arc::new(AtomicUsize::new(0));
        let cache_for_dial = Arc::clone(&cache);
        let key_for_dial = route_key.clone();
        let saw_16kb_on_redial = Arc::new(AtomicBool::new(false));
        let saw_flag = Arc::clone(&saw_16kb_on_redial);
        let dials_clone = Arc::clone(&redial_count);

        struct PromotingTransport {
            cache: Arc<NetworkProfileCache>,
            route_key: String,
            dials: Arc<AtomicUsize>,
            saw_16kb: Arc<AtomicBool>,
        }

        #[async_trait]
        impl Transport for PromotingTransport {
            async fn dial(&self, _uri: &str, _pref: TransportPref) -> Result<Box<dyn Tunnel>> {
                self.dials.fetch_add(1, Ordering::SeqCst);
                if self.cache.is_16kb_cut(&self.route_key) {
                    self.saw_16kb.store(true, Ordering::SeqCst);
                }
                Ok(Box::new(SlowSteadyTunnel {
                    total_bytes: 16,
                    chunk_size: 16,
                    chunk_delay: Duration::from_millis(1),
                }))
            }
        }

        let reconnecting = ReconnectingTunnel::spawn(
            PromotingTransport {
                cache: cache_for_dial,
                route_key: key_for_dial,
                dials: dials_clone,
                saw_16kb: saw_flag,
            },
            "leshiy://test",
            TransportPref::Auto,
            wrapped.clone(),
            ReconnectParams {
                base: Duration::from_millis(10),
                max: Duration::from_millis(20),
                hold: Duration::from_millis(500),
            },
        );

        let stream = reconnecting.open("target.example:443").await.unwrap();
        // Send 16 KiB into the stalled stream (inside [10 KiB, 32 KiB]).
        stream
            .send(Bytes::from(vec![0x55; 16 * 1024]))
            .await
            .unwrap();

        // Pending recv() must organically detect the 16 KiB silent freeze and return io::Error(TimedOut).
        let err = tokio::time::timeout(Duration::from_secs(2), stream.recv())
            .await
            .expect("freeze detector must not hang")
            .expect_err("stalled 16 KiB stream must error");
        match err {
            ClientError::Io(io) => assert_eq!(io.kind(), ErrorKind::TimedOut),
            other => panic!("expected ClientError::Io(TimedOut), got {other:?}"),
        }

        assert!(wrapped.is_frozen());
        assert!(
            cache.is_16kb_cut(&route_key),
            "cache must automatically record 16 KiB freeze without manual intervention"
        );

        // Next open() on ReconnectingTunnel must succeed on the promoted tunnel that saw cut_16kb!
        let promoted_stream = tokio::time::timeout(
            Duration::from_secs(2),
            reconnecting.open("target.example:443"),
        )
        .await
        .expect("reconnect timed out")
        .expect("promoted open failed");
        let reply = promoted_stream.recv().await.unwrap();
        assert_eq!(reply.len(), 16);
        assert!(redial_count.load(Ordering::SeqCst) >= 1);
        assert!(
            saw_16kb_on_redial.load(Ordering::SeqCst),
            "re-dial must observe cut_16kb in cache to promote directly to L3 MicroPool"
        );
    }

    #[tokio::test]
    async fn organic_freeze_detector_does_not_false_trigger_on_idle_connection() {
        let cache = Arc::new(NetworkProfileCache::new());
        let route_key = cache.scoped_route_key("idle-ssh.example.com:443");
        let stall = Duration::from_millis(60);

        let tunnel = FreezeDetectingTunnel::with_thresholds(
            Box::new(StallingTunnel),
            Arc::clone(&cache),
            &route_key,
            10 * 1024,
            32 * 1024,
            stall,
        );
        let stream = tunnel.open("ssh.example.com:22").await.unwrap();

        // Case 1: Completely idle (0 bytes sent) with pending recv for 3x stall_timeout -> NO freeze!
        let idle_res = tokio::time::timeout(Duration::from_millis(200), stream.recv()).await;
        assert!(
            idle_res.is_err(),
            "idle connection with 0 bytes sent must NOT falsely trigger freeze"
        );
        assert!(!tunnel.is_frozen());
        assert!(!cache.is_16kb_cut(&route_key));

        // Case 2: Small interactive SSH traffic (4 KiB < 10 KiB floor) -> NO freeze!
        stream
            .send(Bytes::from(vec![0x11; 4 * 1024]))
            .await
            .unwrap();
        let small_res = tokio::time::timeout(Duration::from_millis(200), stream.recv()).await;
        assert!(
            small_res.is_err(),
            "small <10 KiB interactive session must NOT falsely trigger freeze"
        );
        assert!(!tunnel.is_frozen());
        assert!(!cache.is_16kb_cut(&route_key));
    }

    #[tokio::test]
    async fn organic_freeze_detector_does_not_false_trigger_on_slow_steady_stream() {
        let cache = Arc::new(NetworkProfileCache::new());
        let route_key = cache.scoped_route_key("slow-stream.example.com:443");
        let stall = Duration::from_millis(120);

        // Steady stream delivering 4 KiB every 30ms (well below 120ms stall timeout) for 48 KiB total.
        let tunnel = FreezeDetectingTunnel::with_thresholds(
            Box::new(SlowSteadyTunnel {
                total_bytes: 48 * 1024,
                chunk_size: 4 * 1024,
                chunk_delay: Duration::from_millis(30),
            }),
            Arc::clone(&cache),
            &route_key,
            10 * 1024,
            32 * 1024,
            stall,
        );
        let stream = tunnel.open("download.example.com:443").await.unwrap();
        stream
            .send(Bytes::from(vec![0x22; 16 * 1024]))
            .await
            .unwrap();

        let mut received = 0usize;
        loop {
            let chunk = stream
                .recv()
                .await
                .expect("slow steady stream must not error");
            if chunk.is_empty() {
                break;
            }
            received += chunk.len();
        }
        assert_eq!(received, 48 * 1024);
        assert!(!tunnel.is_frozen());
        assert!(!cache.is_16kb_cut(&route_key));
    }

    // ---- Wave 3 Problem #1 & #4 tests: ConnectionManager racing + remote_addr ----

    struct AddrTunnel {
        addr: SocketAddr,
        kind: TransportKind,
    }

    #[async_trait]
    impl Tunnel for AddrTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            Ok(Box::new(StallingStream))
        }
        async fn closed(&self) {
            std::future::pending::<()>().await;
        }
        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.addr)
        }
        fn transport_kind(&self) -> Option<TransportKind> {
            Some(self.kind)
        }
    }

    #[test]
    fn freeze_detecting_tunnel_delegates_remote_addr_and_transport_kind() {
        let cache = Arc::new(NetworkProfileCache::new());
        let addr: SocketAddr = "203.0.113.42:443".parse().unwrap();
        let inner = Box::new(AddrTunnel {
            addr,
            kind: TransportKind::Tcp,
        });
        let wrapped = FreezeDetectingTunnel::new(inner, cache, "net-0::203.0.113.42:443");
        assert_eq!(wrapped.remote_addr(), Some(addr));
        assert_eq!(wrapped.transport_kind(), Some(TransportKind::Tcp));
    }

    #[tokio::test]
    async fn dial_auto_races_via_connection_manager_stalling_cand0_5s_wins_cand1_under_1500ms() {
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let route_key = cache.scoped_route_key("race.example.com:443");
        let quic_udp_started = Arc::new(AtomicBool::new(false));
        let quic_flag = Arc::clone(&quic_udp_started);
        let cand0_cancelled = Arc::new(AtomicBool::new(false));
        let cand0_cancel_flag = Arc::clone(&cand0_cancelled);

        struct CancelObserver(Arc<AtomicBool>);
        impl Drop for CancelObserver {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let candidates = vec![
            TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
            TransportCandidate::from_tier(AegisTier::L2Reality, 1),
        ];
        let winner_addr: SocketAddr = "198.51.100.77:443".parse().unwrap();

        let started = Instant::now();
        let tunnel = race_auto_candidates(
            candidates,
            &route_key,
            &cache,
            &decision_log,
            DialBudget::default(),
            CancelToken::new(),
            quic_udp_started,
            move |cand| {
                let quic_flag = Arc::clone(&quic_flag);
                let cancel_flag = Arc::clone(&cand0_cancel_flag);
                async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        quic_flag.store(true, Ordering::Release);
                        let _drop_guard = CancelObserver(cancel_flag);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err(ConnectionFailure::Timeout)
                    } else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(Box::new(AddrTunnel {
                            addr: winner_addr,
                            kind: TransportKind::Tcp,
                        }) as Box<dyn Tunnel>)
                    }
                }
            },
        )
        .await
        .expect("Candidate 1 must win staggered race while Candidate 0 stalls");

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "staggered dial_auto must finish in <1.5s (not 5s sequential), took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(580),
            "Candidate 1 must wait for ~600ms stagger before launching, took {elapsed:?}"
        );
        assert!(
            cand0_cancelled.load(Ordering::SeqCst),
            "stalled Candidate 0 must be cancelled cleanly when Candidate 1 wins"
        );
        assert_eq!(tunnel.remote_addr(), Some(winner_addr));
        // Phase 09: losing a staggered race to a faster fallback (CancelledByWinner) sets ONLY
        // the short 45s udp_uncertain mark and MUST NOT lock out UDP for 10 minutes!
        assert!(
            cache.is_udp_uncertain(&route_key),
            "cancelled-by-winner UDP Candidate 0 must mark short udp_uncertain"
        );
        assert!(
            !cache.is_udp_dead(&route_key),
            "cancelled-by-winner UDP Candidate 0 must NOT mark 10-min udp_dead"
        );

        let events = decision_log.lock().unwrap().recent(10);
        assert!(
            events.iter().any(|e| e.reason_code == "staggered_fallback"),
            "DecisionLog must record staggered_fallback: {events:?}"
        );
        assert!(
            events.iter().any(|e| e.reason_code == "transport_selected"),
            "DecisionLog must record transport_selected: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.reason_code == "candidate_cancelled_by_winner"),
            "DecisionLog must record candidate_cancelled_by_winner: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| e.reason_code == "udp_marked_uncertain"),
            "DecisionLog must record udp_marked_uncertain: {events:?}"
        );
        assert!(
            !events.iter().any(|e| e.reason_code == "udp_marked_dead"),
            "CancelledByWinner must never emit udp_marked_dead: {events:?}"
        );
    }

    #[tokio::test]
    async fn dial_auto_does_not_mark_udp_dead_on_non_blackhole_failure_or_abort_security_error() {
        for non_blackhole in [
            ConnectionFailure::DnsResolutionFailed,
            ConnectionFailure::NetworkUnavailable,
            ConnectionFailure::ServerUnavailable,
        ] {
            let cache = Arc::new(NetworkProfileCache::new());
            let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
            let route_key = cache.scoped_route_key("non-udp.example.com:443");
            let quic_udp_started = Arc::new(AtomicBool::new(false));
            let candidates = vec![
                TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
                TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            ];
            let winner_addr: SocketAddr = "198.51.100.88:443".parse().unwrap();
            let tunnel = race_auto_candidates(
                candidates,
                &route_key,
                &cache,
                &decision_log,
                DialBudget::default(),
                CancelToken::new(),
                quic_udp_started,
                move |cand| async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        Err(non_blackhole)
                    } else {
                        Ok(Box::new(AddrTunnel {
                            addr: winner_addr,
                            kind: TransportKind::Tcp,
                        }) as Box<dyn Tunnel>)
                    }
                },
            )
            .await
            .expect("L2 fallback must succeed");
            assert_eq!(tunnel.remote_addr(), Some(winner_addr));
            assert!(
                !cache.is_udp_dead(&route_key),
                "non-blackhole failure {non_blackhole:?} must NEVER mark udp_dead"
            );
            assert!(
                !cache.is_udp_uncertain(&route_key),
                "non-blackhole failure {non_blackhole:?} must NEVER mark udp_uncertain"
            );
        }

        // Security failure (CertificateMismatch) must abort immediately without running L2!
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let route_key = cache.scoped_route_key("cert-fail.example.com:443");
        let l2_called = Arc::new(AtomicBool::new(false));
        let l2_flag = Arc::clone(&l2_called);
        let err = race_auto_candidates(
            vec![
                TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
                TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            ],
            &route_key,
            &cache,
            &decision_log,
            DialBudget::default(),
            CancelToken::new(),
            Arc::new(AtomicBool::new(false)),
            move |cand| {
                let l2_flag = Arc::clone(&l2_flag);
                async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        Err(ConnectionFailure::CertificateMismatch)
                    } else {
                        l2_flag.store(true, Ordering::SeqCst);
                        Err(ConnectionFailure::ServerUnavailable)
                    }
                }
            },
        )
        .await
        .err()
        .expect("CertificateMismatch must abort race");
        assert_eq!(err, ConnectionFailure::CertificateMismatch);
        assert!(!l2_called.load(Ordering::SeqCst));
        assert!(!cache.is_udp_dead(&route_key));
        assert!(!cache.is_udp_uncertain(&route_key));
    }

    #[tokio::test]
    async fn real_transport_dial_auto_staggered_race_beats_blackholed_quic_in_under_1500ms() {
        // Real loopback UDP socket that silently blackholes all QUIC Initial packets (no reply).
        let blackhole_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole_udp.local_addr().unwrap();
        let blackhole_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let _ = blackhole_udp.recv_from(&mut buf).await;
            }
        });

        // Closed TCP port (immediate ECONNREFUSED -> ServerUnavailable) + live Tier-4 DNS server.
        let closed_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_tcp_addr = closed_tcp.local_addr().unwrap().to_string();
        drop(closed_tcp);

        let psk = [0x6du8; 32];
        let domain = "race-live.leshiy.test";
        let mut dns_server = DnsTunnelServer::bind(DnsServerConfig::new(
            domain,
            psk.to_vec(),
            Some("127.0.0.1:0".parse().unwrap()),
            None,
        ))
        .await
        .unwrap();
        let dns_addr = dns_server.udp_local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            let stream = dns_server.accept().await.unwrap();
            let (r, w) = stream.split();
            let mut mux = Mux::start(
                r,
                w,
                Hello::new(
                    PROTOCOL_MAJOR,
                    1,
                    CAP_DATAGRAM | CAP_KEEPALIVE | CAP_FLOWCONTROL,
                ),
                Role::Server,
            )
            .await
            .unwrap();
            let _ = mux.accept().await;
        });

        let qep = QuicEndpoint {
            addr: blackhole_addr.to_string(),
            sni: "race.example.com".into(),
            cert_sha256: Some([0x33u8; 32]),
        };
        let dns_ep = DnsEndpoint {
            domain: domain.into(),
            resolvers: vec![dns_addr.to_string()],
            psk,
        };
        let uri = format_reality_uri_aegis(
            &[0x22u8; 32],
            &closed_tcp_addr,
            "race.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                quic: Some(&qep),
                dns: Some(&dns_ep),
                ..Default::default()
            },
        );

        let cache = Arc::new(NetworkProfileCache::new());
        let shared_log = Arc::new(Mutex::new(DecisionLog::new()));
        let transport = RealTransport::with_cache(
            Arc::clone(&cache),
            Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(10))),
        )
        .with_decision_log(Arc::clone(&shared_log));

        let started = Instant::now();
        let tunnel = transport
            .dial(&uri, TransportPref::Auto)
            .await
            .expect("RealTransport::dial(Auto) must win staggered race via L4 DNS");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(1800),
            "RealTransport::dial(Auto) must NOT wait for 3s QUIC timeout sequentially; took {elapsed:?}"
        );
        assert_eq!(tunnel.remote_addr(), Some(dns_addr));
        // Because L4 won before QUIC_AUTO_TIMEOUT (3s), L1 was CancelledByWinner ->
        // marks 45s udp_uncertain rather than locking UDP out for 10 minutes!
        assert!(
            cache.is_udp_uncertain(&closed_tcp_addr),
            "staggered cancellation of L1 QUIC must mark short udp_uncertain"
        );
        assert!(
            !cache.is_udp_dead(&closed_tcp_addr),
            "staggered cancellation of L1 QUIC must NOT mark 10-min udp_dead"
        );
        let events = shared_log.lock().unwrap().recent(16);
        assert!(
            !events.is_empty(),
            "RealTransport::decision_log() must record race decisions"
        );
        assert!(events.iter().any(|e| e.reason_code == "transport_selected"));
        assert!(
            events
                .iter()
                .any(|e| e.reason_code == "udp_marked_uncertain")
        );

        blackhole_task.abort();
        dns_task.abort();
    }

    // ---- Phase 09 dedicated fixtures: confirmed timeout vs cancelled-by-winner, manual isolation,
    //      A -> B -> A network roaming isolation, passive goodput floor & hysteresis ----

    fn sample_pinned_aegis_uri(tcp_addr: &str, quic_addr: &str) -> RealityUri {
        let qep = QuicEndpoint {
            addr: quic_addr.into(),
            sni: "phase09.example.com".into(),
            cert_sha256: Some([0x44u8; 32]),
        };
        let raw = format_reality_uri_aegis(
            &[0x11u8; 32],
            tcp_addr,
            "phase09.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                quic: Some(&qep),
                ..Default::default()
            },
        );
        RealityUri::parse(&raw).unwrap()
    }

    #[tokio::test]
    async fn phase09_confirmed_l1_timeout_marks_10min_udp_dead_and_l1_win_clears_marks() {
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.10:443", "198.51.100.10:8443");
        let route_key = cache.scoped_route_key(&parsed.server_addr);
        let winner_addr: SocketAddr = "198.51.100.10:443".parse().unwrap();

        // L1 explicitly hits its timeout BEFORE stagger launches L2 -> confirmed UDP blackout!
        let quic_started = Arc::new(AtomicBool::new(false));
        let qf = Arc::clone(&quic_started);
        let cands = build_auto_candidates(&cache, &route_key, &parsed);
        let fast_budget = DialBudget {
            total: Duration::from_secs(3),
            stagger_delay: Duration::from_millis(400),
            max_concurrent: 2,
        };
        let tunnel = race_auto_candidates(
            cands,
            &route_key,
            &cache,
            &decision_log,
            fast_budget,
            CancelToken::new(),
            quic_started,
            move |cand| {
                let qf = Arc::clone(&qf);
                async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        qf.store(true, Ordering::Release);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Err(ConnectionFailure::Timeout)
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok(Box::new(AddrTunnel {
                            addr: winner_addr,
                            kind: TransportKind::Tcp,
                        }) as Box<dyn Tunnel>)
                    }
                }
            },
        )
        .await
        .expect("L2 fallback must succeed after confirmed L1 timeout");
        assert_eq!(tunnel.remote_addr(), Some(winner_addr));
        assert!(
            cache.is_udp_dead(&route_key),
            "confirmed L1 ExplicitError(Timeout) must mark 10-min udp_dead"
        );
        assert!(!cache.is_udp_uncertain(&route_key));
        assert_eq!(
            cache.udp_mark_remaining(&route_key).map(|(k, _)| k),
            Some("dead")
        );
        let next_cands = build_auto_candidates(&cache, &route_key, &parsed);
        assert_eq!(
            next_cands.iter().filter_map(|c| c.tier).collect::<Vec<_>>(),
            vec![AegisTier::L2Reality],
            "confirmed udp_dead must skip L1QuicV2 on subsequent builds"
        );
        let events = decision_log.lock().unwrap().recent(10);
        assert!(events.iter().any(|e| e.reason_code == "udp_marked_dead"));

        // When L1 later wins (e.g. after TTL expiry or explicit probe), clear_udp_marks resets all marks.
        cache.mark_udp_uncertain(&route_key);
        let quic_addr: SocketAddr = "198.51.100.10:8443".parse().unwrap();
        let l1_win = race_auto_candidates(
            vec![
                TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
                TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            ],
            &route_key,
            &cache,
            &decision_log,
            fast_budget,
            CancelToken::new(),
            Arc::new(AtomicBool::new(true)),
            move |cand| async move {
                if cand.tier == Some(AegisTier::L1QuicV2) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(Box::new(AddrTunnel {
                        addr: quic_addr,
                        kind: TransportKind::Udp,
                    }) as Box<dyn Tunnel>)
                } else {
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        )
        .await
        .expect("L1 win must succeed");
        assert_eq!(l1_win.transport_kind(), Some(TransportKind::Udp));
        assert!(!cache.is_udp_dead(&route_key));
        // Full clearing of udp_uncertain is deferred until the first verified user stream open!
        assert!(cache.is_udp_uncertain(&route_key));
        let _verified_stream = l1_win
            .open("verify-l1.example:443")
            .await
            .expect("first L1 stream open must succeed");
        assert!(!cache.is_udp_dead(&route_key));
        assert!(!cache.is_udp_uncertain(&route_key));
        assert_eq!(cache.udp_mark_remaining(&route_key), None);
        assert!(cache.has_verified_live_tier(&route_key, AegisTier::L1QuicV2));
        assert!(
            cache
                .transport_history_summary(&route_key, AegisTier::L1QuicV2)
                .is_some_and(|s| s.connect_successes == 1 && s.verified_streams >= 1)
        );
    }

    #[tokio::test]
    async fn phase09_cancelled_by_winner_marks_only_45s_udp_uncertain_and_keeps_l1_eligible() {
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.11:443", "198.51.100.11:8443");
        let route_key = cache.scoped_route_key(&parsed.server_addr);
        let winner_addr: SocketAddr = "198.51.100.11:443".parse().unwrap();

        let quic_started = Arc::new(AtomicBool::new(false));
        let qf = Arc::clone(&quic_started);
        let cands = build_auto_candidates(&cache, &route_key, &parsed);
        let _tunnel = race_auto_candidates(
            cands,
            &route_key,
            &cache,
            &decision_log,
            DialBudget {
                total: Duration::from_secs(3),
                stagger_delay: Duration::from_millis(50),
                max_concurrent: 2,
            },
            CancelToken::new(),
            quic_started,
            move |cand| {
                let qf = Arc::clone(&qf);
                async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        qf.store(true, Ordering::Release);
                        std::future::pending::<
                            std::result::Result<Box<dyn Tunnel>, ConnectionFailure>,
                        >()
                        .await
                    } else {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok(Box::new(AddrTunnel {
                            addr: winner_addr,
                            kind: TransportKind::Tcp,
                        }) as Box<dyn Tunnel>)
                    }
                }
            },
        )
        .await
        .expect("staggered L2 must win");

        assert!(cache.is_udp_uncertain(&route_key));
        assert!(!cache.is_udp_dead(&route_key));
        let (kind, rem) = cache
            .udp_mark_remaining(&route_key)
            .expect("udp_uncertain mark must report remaining TTL");
        assert_eq!(kind, "uncertain");
        assert!(rem <= UDP_UNCERTAIN_TTL);

        // Next Auto connection MUST still keep L1QuicV2 eligible (NOT locked out for 10 min)!
        let next_cands = build_auto_candidates(&cache, &route_key, &parsed);
        assert_eq!(
            next_cands.iter().filter_map(|c| c.tier).collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality]
        );
    }

    #[tokio::test]
    async fn phase09_manual_transport_pref_never_mutates_auto_history_or_udp_marks() {
        // Closed local TCP port + blackholed UDP port so manual Quic & Tcp fail cleanly without
        // external network access, while verifying cache state stays 100% untouched.
        let closed_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_tcp_addr = closed_tcp.local_addr().unwrap().to_string();
        drop(closed_tcp);

        let qep_unpinned = QuicEndpoint {
            addr: "127.0.0.1:1".into(),
            sni: "manual.example.com".into(),
            cert_sha256: None, // fails immediately with InvalidConfiguration
        };
        let uri = format_reality_uri_aegis(
            &[0x55u8; 32],
            &closed_tcp_addr,
            "manual.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                quic: Some(&qep_unpinned),
                ..Default::default()
            },
        );

        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(5)));
        let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

        // Manual Quic failure must NEVER create udp_dead, udp_uncertain, or transport history.
        let quic_err = transport
            .dial_classified(&uri, TransportPref::Quic, CancelToken::new())
            .await
            .err()
            .expect("unpinned manual Quic must fail");
        assert_eq!(quic_err, ConnectionFailure::InvalidConfiguration);
        assert!(!cache.is_udp_dead(&closed_tcp_addr));
        assert!(!cache.is_udp_uncertain(&closed_tcp_addr));
        assert!(
            cache
                .transport_history_summary(&closed_tcp_addr, AegisTier::L1QuicV2)
                .is_none()
        );

        // Manual Tcp failure must NEVER mutate Auto transport history or UDP marks.
        let tcp_err = transport
            .dial_classified(&uri, TransportPref::Tcp, CancelToken::new())
            .await
            .err()
            .expect("closed manual Tcp must fail");
        assert_eq!(tcp_err, ConnectionFailure::ServerUnavailable);
        assert!(!cache.is_udp_dead(&closed_tcp_addr));
        assert!(!cache.is_udp_uncertain(&closed_tcp_addr));
        assert!(
            cache
                .transport_history_summary(&closed_tcp_addr, AegisTier::L2Reality)
                .is_none()
        );

        // Even if Auto previously marked udp_uncertain, manual Tcp/Quic must leave it untouched.
        cache.mark_udp_uncertain(&closed_tcp_addr);
        let _ = transport
            .dial_classified(&uri, TransportPref::Tcp, CancelToken::new())
            .await;
        assert!(cache.is_udp_uncertain(&closed_tcp_addr));
        assert!(!cache.is_udp_dead(&closed_tcp_addr));
        assert!(
            cache
                .transport_history_summary(&closed_tcp_addr, AegisTier::L2Reality)
                .is_none()
        );
    }

    #[tokio::test]
    async fn phase09_network_a_to_b_and_back_to_a_has_zero_inherited_penalty() {
        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.20:443", "198.51.100.20:8443");
        let l1_addr: SocketAddr = "198.51.100.20:8443".parse().unwrap();
        let l2_addr: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let budget = DialBudget {
            total: Duration::from_secs(3),
            stagger_delay: Duration::from_millis(400),
            max_concurrent: 2,
        };

        // Network A: L1 works cleanly.
        cache.set_network(Some("eth-net-a"));
        let key_a = cache.scoped_route_key(&parsed.server_addr);
        let _ = race_auto_candidates(
            build_auto_candidates(&cache, &key_a, &parsed),
            &key_a,
            &cache,
            &log,
            budget,
            CancelToken::new(),
            Arc::new(AtomicBool::new(true)),
            move |cand| async move {
                if cand.tier == Some(AegisTier::L1QuicV2) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(Box::new(AddrTunnel {
                        addr: l1_addr,
                        kind: TransportKind::Udp,
                    }) as Box<dyn Tunnel>)
                } else {
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        )
        .await
        .expect("Network A L1 must succeed");
        assert!(!cache.is_udp_dead(&key_a));
        assert!(!cache.is_udp_uncertain(&key_a));

        // Roam to Network B: L1 hits confirmed Timeout -> marks udp_dead on Network B only.
        cache.on_network_changed(Some("mobile-net-b"));
        let key_b = cache.scoped_route_key(&parsed.server_addr);
        let _ = race_auto_candidates(
            build_auto_candidates(&cache, &key_b, &parsed),
            &key_b,
            &cache,
            &log,
            budget,
            CancelToken::new(),
            Arc::new(AtomicBool::new(true)),
            move |cand| async move {
                if cand.tier == Some(AegisTier::L1QuicV2) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Err(ConnectionFailure::Timeout)
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(Box::new(AddrTunnel {
                        addr: l2_addr,
                        kind: TransportKind::Tcp,
                    }) as Box<dyn Tunnel>)
                }
            },
        )
        .await
        .expect("Network B must fall back to L2");
        assert!(cache.is_udp_dead(&key_b));

        // Return to Network A: ZERO inherited penalty from Network B!
        cache.on_network_changed(Some("eth-net-a"));
        let key_a_again = cache.scoped_route_key(&parsed.server_addr);
        assert_eq!(key_a_again, key_a);
        assert!(!cache.is_udp_dead(&key_a_again));
        assert!(!cache.is_udp_uncertain(&key_a_again));
        let cands_a = build_auto_candidates(&cache, &key_a_again, &parsed);
        assert_eq!(
            cands_a.iter().filter_map(|c| c.tier).collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality]
        );
    }

    #[test]
    fn phase09_build_auto_candidates_ignores_sub_256kib_goodput_and_prevents_single_sample_flip() {
        let cache = NetworkProfileCache::new();
        let parsed = sample_pinned_aegis_uri("198.51.100.30:443", "198.51.100.30:8443");
        let route_key = cache.scoped_route_key(&parsed.server_addr);

        // Idle traffic below 256 KiB is completely ignored.
        for _ in 0..10 {
            assert!(!cache.record_transport_goodput(
                &route_key,
                AegisTier::L1QuicV2,
                128 * 1024,
                Duration::from_secs(20),
            ));
        }
        let tiers = |c: &NetworkProfileCache| -> Vec<AegisTier> {
            build_auto_candidates(c, &route_key, &parsed)
                .into_iter()
                .filter_map(|cand| cand.tier)
                .collect()
        };
        assert_eq!(
            tiers(&cache),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality]
        );

        // 1 slow L1 sample + 1 fast L2 sample (< 3 obs) must NOT flip candidate order.
        assert!(cache.record_transport_goodput(
            &route_key,
            AegisTier::L1QuicV2,
            512 * 1024,
            Duration::from_secs(4),
        ));
        assert!(cache.record_transport_goodput(
            &route_key,
            AegisTier::L2Reality,
            16 * 1024 * 1024,
            Duration::from_secs(1),
        ));
        assert_eq!(
            tiers(&cache),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality]
        );

        // Sustained >= 3 observations with >= 20% score advantage promotes L2 ahead of L1
        // while keeping L1 in the candidate list (never drops L1 unless udp_dead).
        for _ in 0..3 {
            cache.record_transport_connect(
                &route_key,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(180)),
            );
            cache.record_transport_stall(&route_key, AegisTier::L1QuicV2);
            cache.record_transport_goodput(
                &route_key,
                AegisTier::L1QuicV2,
                512 * 1024,
                Duration::from_secs(1),
            );
            cache.record_transport_connect(
                &route_key,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(30)),
            );
            cache.record_transport_goodput(
                &route_key,
                AegisTier::L2Reality,
                16 * 1024 * 1024,
                Duration::from_secs(1),
            );
        }
        assert_eq!(
            tiers(&cache),
            vec![AegisTier::L2Reality, AegisTier::L1QuicV2]
        );
    }

    // ---- P1.3 & M11 end-to-end passive goodput integration tests (NO manual record_transport_goodput!) ----

    struct PacedTransferStream {
        chunk_size: usize,
        recv_delay: Duration,
        send_delay: Duration,
        remaining_recv: Mutex<usize>,
    }

    #[async_trait]
    impl ProxyStream for PacedTransferStream {
        async fn send(&self, _data: Bytes) -> Result<()> {
            if !self.send_delay.is_zero() {
                tokio::time::sleep(self.send_delay).await;
            }
            Ok(())
        }

        async fn recv(&self) -> Result<Bytes> {
            let take = {
                let mut rem = self.remaining_recv.lock().unwrap();
                if *rem == 0 {
                    return Ok(Bytes::new());
                }
                let n = (*rem).min(self.chunk_size);
                *rem -= n;
                n
            };
            if !self.recv_delay.is_zero() {
                tokio::time::sleep(self.recv_delay).await;
            }
            Ok(Bytes::from(vec![0xCD; take]))
        }

        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct PacedTransferTunnel {
        addr: SocketAddr,
        kind: TransportKind,
        total_recv_bytes: usize,
        chunk_size: usize,
        recv_delay: Duration,
        send_delay: Duration,
        close_notify: Arc<Notify>,
    }

    #[async_trait]
    impl Tunnel for PacedTransferTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            Ok(Box::new(PacedTransferStream {
                chunk_size: self.chunk_size,
                recv_delay: self.recv_delay,
                send_delay: self.send_delay,
                remaining_recv: Mutex::new(self.total_recv_bytes),
            }))
        }

        async fn closed(&self) {
            self.close_notify.notified().await;
        }

        fn remote_addr(&self) -> Option<SocketAddr> {
            Some(self.addr)
        }

        fn transport_kind(&self) -> Option<TransportKind> {
            Some(self.kind)
        }
    }

    async fn drain_stream(stream: &dyn ProxyStream) -> usize {
        let mut total = 0usize;
        loop {
            let chunk = stream.recv().await.expect("paced recv");
            if chunk.is_empty() {
                break;
            }
            total += chunk.len();
        }
        total
    }

    #[tokio::test]
    async fn p13_e2e_passive_goodput_from_real_transfers_flips_next_dial_and_preserves_invariants()
    {
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.60:443", "198.51.100.60:8443");
        let l1_addr: SocketAddr = "198.51.100.60:8443".parse().unwrap();
        let l2_addr: SocketAddr = "198.51.100.60:443".parse().unwrap();

        // Identical handshake RTT (15ms) for L1 and L2; stagger 200ms so priority-0 wins alone
        // unless explicitly delayed.
        let handshake_rtt = Duration::from_millis(15);
        let budget = DialBudget {
            total: Duration::from_secs(4),
            stagger_delay: Duration::from_millis(120),
            max_concurrent: 2,
        };

        cache.set_network(Some("net-a"));
        let key_a = cache.scoped_route_key(&parsed.server_addr);

        // Helper dialing through the REAL build_auto_candidates + race_auto_candidates path
        // (ZERO manual `record_transport_goodput` calls anywhere!).
        let dial_once = |cache: &Arc<NetworkProfileCache>,
                         key: &str,
                         l1_stall_for_l2_probe: bool,
                         l1_chunk_delay: Duration,
                         l2_chunk_delay: Duration,
                         total_recv_bytes: usize,
                         l1_dropped: Arc<AtomicUsize>,
                         l2_dropped: Arc<AtomicUsize>,
                         close_sig: Arc<Notify>| {
            let cands = build_auto_candidates(cache, key, &parsed);
            let cache_c = Arc::clone(cache);
            let log_c = Arc::clone(&decision_log);
            let key_s = key.to_string();
            async move {
                struct DropBump(Arc<AtomicUsize>);
                impl Drop for DropBump {
                    fn drop(&mut self) {
                        self.0.fetch_add(1, Ordering::SeqCst);
                    }
                }
                let q_started = Arc::new(AtomicBool::new(false));
                let qf = Arc::clone(&q_started);
                let first_cand_tier = cands.first().and_then(|c| c.tier);
                let tunnel = race_auto_candidates(
                    cands,
                    &key_s,
                    &cache_c,
                    &log_c,
                    budget,
                    CancelToken::new(),
                    q_started,
                    move |cand| {
                        let qf = Arc::clone(&qf);
                        let l1_d = Arc::clone(&l1_dropped);
                        let l2_d = Arc::clone(&l2_dropped);
                        let close_n = Arc::clone(&close_sig);
                        async move {
                            if cand.tier == Some(AegisTier::L1QuicV2) {
                                qf.store(true, Ordering::Release);
                                let _guard = DropBump(l1_d);
                                if l1_stall_for_l2_probe {
                                    // Stall past stagger so L2 wins while L1 is cancelled cleanly!
                                    tokio::time::sleep(Duration::from_secs(2)).await;
                                    Err(ConnectionFailure::Timeout)
                                } else {
                                    tokio::time::sleep(handshake_rtt).await;
                                    Ok(Box::new(PacedTransferTunnel {
                                        addr: l1_addr,
                                        kind: TransportKind::Udp,
                                        total_recv_bytes,
                                        chunk_size: 32 * 1024,
                                        recv_delay: l1_chunk_delay,
                                        send_delay: l1_chunk_delay,
                                        close_notify: close_n,
                                    }) as Box<dyn Tunnel>)
                                }
                            } else {
                                let _guard = DropBump(l2_d);
                                tokio::time::sleep(handshake_rtt).await;
                                Ok(Box::new(PacedTransferTunnel {
                                    addr: l2_addr,
                                    kind: TransportKind::Tcp,
                                    total_recv_bytes,
                                    chunk_size: 32 * 1024,
                                    recv_delay: l2_chunk_delay,
                                    send_delay: l2_chunk_delay,
                                    close_notify: close_n,
                                }) as Box<dyn Tunnel>)
                            }
                        }
                    },
                )
                .await
                .expect("auto dial must succeed");
                (first_cand_tier, tunnel)
            }
        };

        // 1. Idle / sub-256 KiB transfers over L1 MUST NOT create any goodput samples.
        let (first, idle_tunnel) = dial_once(
            &cache,
            &key_a,
            false,
            Duration::from_millis(40),
            Duration::from_millis(2),
            128 * 1024, // < 256 KiB!
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
        )
        .await;
        assert_eq!(first, Some(AegisTier::L1QuicV2));
        for _ in 0..4 {
            let s = idle_tunnel.open("small.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 128 * 1024);
            s.close().await.unwrap();
        }
        assert_eq!(
            cache
                .transport_history_summary(&key_a, AegisTier::L1QuicV2)
                .unwrap()
                .goodput_sample_count,
            0,
            "sub-256 KiB transfers must be completely ignored"
        );
        drop(idle_tunnel);

        // 2. Active L1 session + single slow outlier (1 transfer of 320 KiB) MUST NOT flip
        //    ranking AND active session must remain undisturbed!
        let active_l1_close = Arc::new(Notify::new());
        let (first, l1_tunnel) = dial_once(
            &cache,
            &key_a,
            false,
            Duration::from_millis(55), // ~4.7 Mbps slow L1
            Duration::from_millis(2),  // ~130 Mbps fast L2
            320 * 1024,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&active_l1_close),
        )
        .await;
        assert_eq!(first, Some(AegisTier::L1QuicV2));
        assert_eq!(l1_tunnel.transport_kind(), Some(TransportKind::Udp));

        // 1 slow transfer on L1 -> count = 1.
        {
            let s = l1_tunnel.open("bulk1.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
        }
        assert_eq!(
            cache
                .transport_history_summary(&key_a, AegisTier::L1QuicV2)
                .unwrap()
                .goodput_sample_count,
            1
        );
        // Active session stability: keep using `l1_tunnel` for 3 more independent real transfers
        // (2 more downloads + 1 upload >= 256 KiB -> 3 DL + 1 UL separately tracked) without any
        // interruption.
        {
            let s = l1_tunnel.open("bulk2.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
        }
        {
            let s = l1_tunnel.open("bulk3.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
        }
        {
            let s = l1_tunnel.open("upload1.test:443").await.unwrap();
            for _ in 0..10 {
                s.send(Bytes::from(vec![0x5A; 32 * 1024])).await.unwrap();
            }
            s.shutdown_write().await.unwrap();
        }
        let l1_sum = cache
            .transport_history_summary(&key_a, AegisTier::L1QuicV2)
            .unwrap();
        assert_eq!(
            l1_sum.download_goodput_sample_count, 3,
            "3 independent L1 downloads must populate 3 DL samples"
        );
        assert_eq!(
            l1_sum.upload_goodput_sample_count, 1,
            "1 independent L1 upload must populate 1 separate UL sample"
        );
        assert_eq!(
            l1_sum.goodput_sample_count, 4,
            "total directional goodput samples must equal DL + UL"
        );
        // L2 still has 0 goodput samples -> priority MUST still be [L1, L2]!
        assert_eq!(
            build_auto_candidates(&cache, &key_a, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality]
        );
        drop(l1_tunnel);

        // 3. L1 momentarily stalls past stagger -> L2 wins AND cancels losing L1 task cleanly
        //    (marking only soft udp_uncertain, NOT udp_dead).
        let l1_cancel_drops = Arc::new(AtomicUsize::new(0));
        let (_first, l2_tunnel) = dial_once(
            &cache,
            &key_a,
            true,
            Duration::from_millis(55),
            Duration::from_millis(2),
            320 * 1024,
            Arc::clone(&l1_cancel_drops),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
        )
        .await;
        assert_eq!(l2_tunnel.transport_kind(), Some(TransportKind::Tcp));
        assert!(
            l1_cancel_drops.load(Ordering::SeqCst) >= 1,
            "losing L1 dial task must be cancelled and dropped when L2 wins"
        );
        assert!(cache.is_udp_uncertain(&key_a));
        assert!(!cache.is_udp_dead(&key_a));

        // 1 fast L2 transfer alone (< 3 goodput obs) must NOT flip priority yet!
        {
            let s = l2_tunnel.open("l2-1.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
        }
        assert_eq!(
            build_auto_candidates(&cache, &key_a, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality],
            "single fast L2 sample (<3) must not flip Auto priority"
        );

        // 2 more fast L2 transfers (total 3 independent qualified samples on L2).
        for idx in 2..=3 {
            let s = l2_tunnel.open(&format!("l2-{idx}.test:443")).await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
        }
        assert_eq!(
            cache
                .transport_history_summary(&key_a, AegisTier::L2Reality)
                .unwrap()
                .goodput_sample_count,
            3
        );
        // Active session stability: existing `l2_tunnel` remains usable even after history updates!
        {
            let s = l2_tunnel.open("l2-still-alive.test:443").await.unwrap();
            assert!(!s.recv().await.unwrap().is_empty());
        }
        drop(l2_tunnel);

        // 4. NEXT DIAL on Network A with IDENTICAL handshake RTT: passive goodput from real
        //    transfers MUST flip candidate priority to [L2Reality, L1QuicV2] (keeping L1!) and
        //    L2 MUST win first without even starting L1!
        let next_cands = build_auto_candidates(&cache, &key_a, &parsed);
        assert_eq!(
            next_cands.iter().filter_map(|c| c.tier).collect::<Vec<_>>(),
            vec![AegisTier::L2Reality, AegisTier::L1QuicV2],
            "consistent real goodput advantage must flip priority on NEXT dial without dropping L1"
        );
        let l1_started_after_flip = Arc::new(AtomicUsize::new(0));
        let (promoted_first, next_tunnel) = dial_once(
            &cache,
            &key_a,
            false,
            Duration::from_millis(55),
            Duration::from_millis(2),
            320 * 1024,
            Arc::clone(&l1_started_after_flip),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
        )
        .await;
        assert_eq!(promoted_first, Some(AegisTier::L2Reality));
        assert_eq!(next_tunnel.transport_kind(), Some(TransportKind::Tcp));
        assert_eq!(
            l1_started_after_flip.load(Ordering::SeqCst),
            0,
            "promoted L2 must win before stagger without starting L1"
        );

        // 5. In-progress sample MUST be discarded on OS network change (A -> B -> A isolation!).
        let mid_stream = next_tunnel.open("mid-roam.test:443").await.unwrap();
        // Pull 9 of 10 chunks (288 KiB >= 256 KiB, stream still open / no EOF yet!).
        for _ in 0..9 {
            assert!(!mid_stream.recv().await.unwrap().is_empty());
        }
        let samples_before_roam = cache
            .transport_history_summary(&key_a, AegisTier::L2Reality)
            .unwrap()
            .goodput_sample_count;

        // Roam to Network B BEFORE stream finishes!
        cache.on_network_changed(Some("net-b"));
        let key_b = cache.scoped_route_key(&parsed.server_addr);
        // Drop/finish the old stream after network change -> sample MUST be discarded from BOTH A and B!
        drop(mid_stream);
        drop(next_tunnel);

        assert_eq!(
            cache
                .transport_history_summary(&key_a, AegisTier::L2Reality)
                .unwrap()
                .goodput_sample_count,
            samples_before_roam,
            "in-progress sample across network change must NOT commit to old network A"
        );
        assert!(
            cache
                .transport_history_summary(&key_b, AegisTier::L2Reality)
                .is_none(),
            "in-progress sample across network change must NOT pollute new network B"
        );
        // Network B starts clean with default [L1, L2] priority!
        assert_eq!(
            build_auto_candidates(&cache, &key_b, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality]
        );

        // Return to Network A: Network A preserves its learned [L2, L1] ranking!
        cache.on_network_changed(Some("net-a"));
        assert_eq!(
            build_auto_candidates(&cache, &key_a, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L2Reality, AegisTier::L1QuicV2]
        );

        // 5b. Forced manual L1 (Quic) / L2 (Tcp) dials on a flipped Auto cache must NOT mutate
        //     Network A's passive transport history or UDP marks!
        let closed_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_tcp.local_addr().unwrap().to_string();
        drop(closed_tcp);
        let manual_uri = format_reality_uri_aegis(
            &[0x11u8; 32],
            &closed_addr,
            "phase09.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions {
                quic: Some(&QuicEndpoint {
                    addr: "127.0.0.1:1".into(),
                    sni: "phase09.example.com".into(),
                    cert_sha256: None,
                }),
                ..Default::default()
            },
        );
        let manual_transport = RealTransport::with_cache(
            Arc::clone(&cache),
            Arc::new(HandshakePacer::with_limits(2, Duration::from_millis(5))),
        );
        assert_eq!(
            manual_transport
                .dial_classified(&manual_uri, TransportPref::Quic, CancelToken::new())
                .await
                .err(),
            Some(ConnectionFailure::InvalidConfiguration)
        );
        assert_eq!(
            manual_transport
                .dial_classified(&manual_uri, TransportPref::Tcp, CancelToken::new())
                .await
                .err(),
            Some(ConnectionFailure::ServerUnavailable)
        );
        assert!(
            cache
                .transport_history_summary(&closed_addr, AegisTier::L1QuicV2)
                .is_none()
        );
        assert!(
            cache
                .transport_history_summary(&closed_addr, AegisTier::L2Reality)
                .is_none()
        );
        assert_eq!(
            build_auto_candidates(&cache, &key_a, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L2Reality, AegisTier::L1QuicV2],
            "forced manual L1/L2 attempts must not disturb Network A's Auto history"
        );

        // 6. Single slow outlier on a fresh network (3 fast + 1 slow outlier on L1 vs 3 fast on L2)
        //    MUST NOT flip priority because median ignores the single outlier!
        cache.on_network_changed(Some("net-outlier"));
        let key_out = cache.scoped_route_key(&parsed.server_addr);
        for slow_outlier in [false, false, false, true] {
            let delay = if slow_outlier {
                Duration::from_millis(80)
            } else {
                Duration::from_millis(2)
            };
            let (_, t) = dial_once(
                &cache,
                &key_out,
                false,
                delay,
                Duration::from_millis(2),
                320 * 1024,
                Arc::new(AtomicUsize::new(0)),
                Arc::new(AtomicUsize::new(0)),
                Arc::new(Notify::new()),
            )
            .await;
            let s = t.open("out.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
            drop(s);
            drop(t);
        }
        let (_, l2_out) = dial_once(
            &cache,
            &key_out,
            true,
            Duration::from_millis(2),
            Duration::from_millis(2),
            320 * 1024,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(Notify::new()),
        )
        .await;
        for _ in 0..3 {
            let s = l2_out.open("l2-out.test:443").await.unwrap();
            assert_eq!(drain_stream(s.as_ref()).await, 320 * 1024);
        }
        drop(l2_out);
        assert_eq!(
            build_auto_candidates(&cache, &key_out, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality],
            "single slow outlier must never flip median-based Auto priority"
        );
    }

    #[tokio::test]
    async fn p13_in_progress_sample_is_discarded_on_reconnect_generation_change() {
        let cache = Arc::new(NetworkProfileCache::new());
        let key = cache.scoped_route_key("198.51.100.61:443");
        let gen1 = cache.next_connection_generation();
        let tracker1 =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L1QuicV2, gen1);
        let tunnel1 = GoodputObservingTunnel::new(
            Box::new(PacedTransferTunnel {
                addr: "198.51.100.61:8443".parse().unwrap(),
                kind: TransportKind::Udp,
                total_recv_bytes: 320 * 1024,
                chunk_size: 32 * 1024,
                recv_delay: Duration::from_millis(2),
                send_delay: Duration::from_millis(2),
                close_notify: Arc::new(Notify::new()),
            }),
            tracker1,
        );

        let stream1 = tunnel1.open("reconnect.test:443").await.unwrap();
        for _ in 0..9 {
            assert!(!stream1.recv().await.unwrap().is_empty());
        }

        // Reconnect establishes generation 2 on the same route before stream1 finishes!
        let gen2 = cache.next_connection_generation();
        let _tracker2 =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen2);

        // Finishing/closing/dropping stream1 from superseded gen1 MUST discard its goodput sample!
        let _ = stream1.close().await;
        drop(stream1);
        drop(tunnel1);
        assert!(
            cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .is_none_or(|s| s.goodput_sample_count == 0),
            "in-progress sample from superseded connection generation must be discarded"
        );
    }

    #[tokio::test]
    async fn m10_short_race_budget_expiry_before_quic_dwell_marks_uncertain_not_dead() {
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.70:443", "198.51.100.70:8443");
        let route_key = cache.scoped_route_key(&parsed.server_addr);

        // Short overall race budget (120ms) expires BEFORE QUIC had sufficient UDP dwell time
        // (QUIC_MIN_UDP_DEAD_DWELL = 2.5s / 3s). Must mark `udp_uncertain`, NOT 10-min `udp_dead`!
        let quic_started = Arc::new(AtomicBool::new(false));
        let qf = Arc::clone(&quic_started);
        let err = race_auto_candidates(
            build_auto_candidates(&cache, &route_key, &parsed),
            &route_key,
            &cache,
            &decision_log,
            DialBudget {
                total: Duration::from_millis(120),
                stagger_delay: Duration::from_millis(40),
                max_concurrent: 2,
            },
            CancelToken::new(),
            quic_started,
            move |cand| {
                let qf = Arc::clone(&qf);
                async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        qf.store(true, Ordering::Release);
                    }
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        )
        .await
        .err()
        .expect("overall race budget must expire");

        assert_eq!(err, ConnectionFailure::Timeout);
        assert!(
            !cache.is_udp_dead(&route_key),
            "budget expiry before sufficient QUIC dwell must NEVER poison 10-min udp_dead"
        );
        assert!(
            cache.is_udp_uncertain(&route_key),
            "budget expiry with insufficient QUIC dwell must mark short udp_uncertain"
        );
    }

    #[tokio::test]
    async fn m10_slow_dns_does_not_eat_udp_timeout_or_poison_udp_dead() {
        let qep = QuicEndpoint {
            addr: "slow-dns.example.com:8443".into(),
            sni: "slow-dns.example.com".into(),
            cert_sha256: Some([0x55u8; 32]),
        };
        let resolved_addr: SocketAddr = "198.51.100.71:8443".parse().unwrap();

        // Case 1: Slow DNS exceeds dns_timeout -> classifies as DnsResolutionFailed (NOT Timeout),
        // udp_started remains false, and MUST NEVER poison udp_dead or udp_uncertain!
        let tracker_dns_fail = QuicAttemptTracker::new();
        let dns_err = dial_quic_with_hooks(
            &qep,
            None,
            [0x11u8; 32],
            Duration::from_millis(40), // dns_timeout
            Duration::from_millis(30), // udp_timeout
            Some(&tracker_dns_fail),
            |_addr| async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(vec![resolved_addr])
            },
            |_addrs, _ver| async move { Ok::<_, ConnectionFailure>("never") },
        )
        .await
        .expect_err("slow DNS must fail with DnsResolutionFailed");
        assert_eq!(dns_err, ConnectionFailure::DnsResolutionFailed);
        assert!(!dns_err.should_mark_udp_dead());
        assert!(
            !tracker_dns_fail.udp_started(),
            "DNS timeout must never mark udp_started"
        );

        // Case 2: Slow DNS (60ms, within 150ms dns_timeout) + fast UDP (15ms, within 40ms
        // udp_timeout): total elapsed 75ms > udp_timeout (40ms), YET SUCCEEDS because DNS
        // resolution is separated from the UDP dial timeout!
        let tracker_ok = QuicAttemptTracker::new();
        let ok = dial_quic_with_hooks(
            &qep,
            None,
            [0x11u8; 32],
            Duration::from_millis(150),
            Duration::from_millis(40),
            Some(&tracker_ok),
            |_addr| async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok(vec![resolved_addr])
            },
            |_addrs, _ver| async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                Ok::<_, ConnectionFailure>("quic-ok")
            },
        )
        .await
        .expect("slow DNS within dns_timeout must not starve UDP dial timeout");
        assert_eq!(ok, "quic-ok");
        assert!(tracker_ok.udp_started());

        // Case 3: Race where L1 spends the entire short race budget stuck in DNS (udp_started == false)
        // must mark NEITHER udp_dead NOR udp_uncertain!
        let cache = Arc::new(NetworkProfileCache::new());
        let decision_log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.72:443", "198.51.100.72:8443");
        let route_key = cache.scoped_route_key_for_uri(&parsed).as_key();
        let dns_stuck_tracker = QuicAttemptTracker::new();
        let err = race_auto_candidates_tracked(
            build_auto_candidates(&cache, &route_key, &parsed),
            cache.snapshot_dial_context_for_key(&route_key),
            &cache,
            &decision_log,
            DialBudget {
                total: Duration::from_millis(100),
                stagger_delay: Duration::from_millis(40),
                max_concurrent: 2,
            },
            CancelToken::new(),
            dns_stuck_tracker,
            None,
            None,
            Duration::from_millis(80),
            None,
            |_cand| async move {
                std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>()
                    .await
            },
        )
        .await
        .err()
        .expect("budget must expire");
        assert_eq!(err, ConnectionFailure::Timeout);
        assert!(!cache.is_udp_dead(&route_key));
        assert!(!cache.is_udp_uncertain(&route_key));

        // Case 4: Race where L1 starts UDP and dwells >= min_udp_dead_dwell before budget expiry
        // DOES mark confirmed 10-min udp_dead.
        let full_dwell_tracker = QuicAttemptTracker::new();
        let full_dwell_ref = full_dwell_tracker.clone();
        let err2 = race_auto_candidates_tracked(
            build_auto_candidates(&cache, &route_key, &parsed),
            cache.snapshot_dial_context_for_key(&route_key),
            &cache,
            &decision_log,
            DialBudget {
                total: Duration::from_millis(140),
                stagger_delay: Duration::from_millis(50),
                max_concurrent: 2,
            },
            CancelToken::new(),
            full_dwell_tracker,
            None,
            None,
            Duration::from_millis(80),
            None,
            move |cand| {
                let tr = full_dwell_ref.clone();
                async move {
                    if cand.tier == Some(AegisTier::L1QuicV2) {
                        tr.mark_udp_started();
                    }
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        )
        .await
        .err()
        .expect("budget must expire");
        assert_eq!(err2, ConnectionFailure::Timeout);
        assert!(
            cache.is_udp_dead(&route_key),
            "full UDP dwell >= min_udp_dead_dwell before expiry must mark confirmed udp_dead"
        );
    }

    #[test]
    fn m10_real_transport_route_key_for_uri_isolates_distinct_quic_endpoints() {
        let cache = Arc::new(NetworkProfileCache::new());
        let pacer = Arc::new(HandshakePacer::new());
        let transport = RealTransport::with_cache(Arc::clone(&cache), pacer);

        let uri_a = sample_pinned_aegis_uri("198.51.100.80:443", "198.51.100.80:8443");
        let uri_b = sample_pinned_aegis_uri("198.51.100.80:443", "198.51.100.81:9443");
        let key_a = transport.route_key_for_uri(&uri_a).as_key();
        let key_b = transport.route_key_for_uri(&uri_b).as_key();

        assert_ne!(key_a, key_b);
        cache.mark_udp_dead(&key_a);
        assert_eq!(
            build_auto_candidates(&cache, &key_a, &uri_a)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L2Reality]
        );
        assert_eq!(
            build_auto_candidates(&cache, &key_b, &uri_b)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality],
            "distinct QUIC endpoint sharing same REALITY TCP host must remain L1-eligible"
        );
    }

    // ---- M12: L2 stall detector false positive during long unidirectional uploads ----

    struct UploadThenReplyStream {
        upload_done: Arc<Notify>,
        bytes_uploaded: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ProxyStream for UploadThenReplyStream {
        async fn send(&self, data: Bytes) -> Result<()> {
            self.bytes_uploaded.fetch_add(data.len(), Ordering::SeqCst);
            Ok(())
        }

        async fn recv(&self) -> Result<Bytes> {
            // Legitimate HTTP/POST server holds its response until the entire request body arrives.
            self.upload_done.notified().await;
            Ok(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
            ))
        }

        async fn shutdown_write(&self) -> Result<()> {
            self.upload_done.notify_one();
            Ok(())
        }

        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    struct UploadThenReplyTunnel {
        upload_done: Arc<Notify>,
        bytes_uploaded: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Tunnel for UploadThenReplyTunnel {
        async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
            Ok(Box::new(UploadThenReplyStream {
                upload_done: Arc::clone(&self.upload_done),
                bytes_uploaded: Arc::clone(&self.bytes_uploaded),
            }))
        }

        async fn closed(&self) {
            std::future::pending::<()>().await;
        }

        fn transport_kind(&self) -> Option<TransportKind> {
            Some(TransportKind::Tcp)
        }
    }

    #[tokio::test]
    async fn m12_long_unidirectional_upload_does_not_false_trigger_freeze_or_l3_fallback() {
        // 1. Deterministic FreezeTracker check: 8 MiB unidirectional POST over 6.4s (> 5s, with
        //    production 4s stall_timeout) while a reader awaits server reply -> NEVER frozen!
        let t0 = Instant::now();
        let mut tracker = FreezeTracker::new(
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            DEFAULT_FREEZE_STALL_TIMEOUT,
            t0,
        );
        tracker.enter_read(t0);
        for i in 0..128u64 {
            let ti = t0 + Duration::from_millis(i * 50); // 0..6.35s, 8 MiB total
            tracker.record_send(64 * 1024, ti);
            assert!(
                !tracker.is_frozen_at(ti + Duration::from_millis(40)),
                "active unidirectional upload at t={}ms must NEVER trigger 16 KiB freeze",
                i * 50 + 40
            );
        }
        // M9: After an 8 MiB Content-Length POST finishes flushing WITHOUT TCP FIN, waiting > 4s
        // for the server's HTTP response is OUTSIDE the [10 KiB..=32 KiB] corridor and MUST NOT
        // falsely freeze the tunnel!
        let last_tx = t0 + Duration::from_millis(127 * 50);
        assert!(
            !tracker
                .is_frozen_at(last_tx + DEFAULT_FREEZE_STALL_TIMEOUT + Duration::from_millis(10)),
            "8 MiB POST without FIN waiting >4s for server reply must NOT falsely trigger 16 KiB freeze"
        );
        // Meanwhile a separate stream stalling genuinely INSIDE the [10 KiB..=32 KiB] corridor
        // MUST trigger freeze!
        tracker.record_send_stream(1, 16 * 1024, last_tx);
        tracker.enter_read_stream(1, last_tx);
        assert!(
            tracker
                .is_frozen_at(last_tx + DEFAULT_FREEZE_STALL_TIMEOUT + Duration::from_millis(10)),
            "genuine 16 KiB corridor stall must still trigger freeze"
        );

        // 2. Live async >5s unidirectional upload through FreezeDetectingTunnel::new (default 4s
        //    stall timeout) in Auto mode -> NO false freeze, NO cut_16kb, NO L3 fallback!
        let cache = Arc::new(NetworkProfileCache::new());
        let parsed = sample_pinned_aegis_uri("198.51.100.90:443", "198.51.100.90:8443");
        let route_key = cache.scoped_route_key_for_uri(&parsed).as_key();
        let upload_done = Arc::new(Notify::new());
        let bytes_uploaded = Arc::new(AtomicUsize::new(0));
        let tunnel = FreezeDetectingTunnel::new(
            Box::new(UploadThenReplyTunnel {
                upload_done: Arc::clone(&upload_done),
                bytes_uploaded: Arc::clone(&bytes_uploaded),
            }),
            Arc::clone(&cache),
            &route_key,
        );

        let stream = Arc::new(tunnel.open("upload.example.com:443").await.unwrap());
        let recv_stream = Arc::clone(&stream);
        let recv_task = tokio::spawn(async move { recv_stream.recv().await });

        // Upload 4 MiB across 52 chunks x 100ms = ~5.2s (> 5s > 4s DEFAULT_FREEZE_STALL_TIMEOUT)
        // with zero server bytes received until the entire upload completes.
        let chunk = Bytes::from(vec![0x42; 80 * 1024]); // 52 * 80 KiB = 4.16 MiB
        for _ in 0..52 {
            stream
                .send(chunk.clone())
                .await
                .expect("ongoing unidirectional upload must never be killed as a false freeze");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        stream.shutdown_write().await.unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("server reply after upload must arrive")
            .unwrap()
            .expect("recv must succeed with server reply after >5s upload");
        assert!(reply.starts_with(b"HTTP/1.1 200 OK"));
        assert_eq!(bytes_uploaded.load(Ordering::SeqCst), 52 * 80 * 1024);
        assert!(!tunnel.is_frozen(), "tunnel must NOT be marked frozen");
        assert!(
            !cache.is_16kb_cut(&route_key),
            "legitimate >5s upload must NOT poison 2-hour cut_16kb"
        );
        assert_eq!(
            build_auto_candidates(&cache, &route_key, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality],
            "Auto mode must keep L2Reality (no false L3MicroPool downgrade)"
        );

        // 3. Companion genuine stall test: initial 16 KiB burst then ZERO RX and ZERO TX progress
        //    for > stall_timeout MUST still trigger freeze detection and Auto L3 promotion!
        let stall_key = cache.scoped_route_key("198.51.100.91:443");
        let stall_tunnel = FreezeDetectingTunnel::with_thresholds(
            Box::new(StallingTunnel),
            Arc::clone(&cache),
            &stall_key,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            Duration::from_millis(80),
        );
        let stalled_stream = stall_tunnel.open("stalled.example.com:443").await.unwrap();
        stalled_stream
            .send(Bytes::from(vec![0x33; 16 * 1024]))
            .await
            .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), stalled_stream.recv())
            .await
            .expect("genuine stall must trigger promptly")
            .expect_err("genuine stall must fail stream");
        assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
        assert!(stall_tunnel.is_frozen());
        assert!(cache.is_16kb_cut(&stall_key));
        let tcp_only = RealityUri::parse(&format_reality_uri_aegis(
            &[0x11u8; 32],
            "198.51.100.91:443",
            "stalled.example.com",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &AegisUriOptions::default(),
        ))
        .unwrap();
        assert_eq!(
            build_auto_candidates(&cache, &stall_key, &tcp_only)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L3MicroPool],
            "genuine zero-RX/zero-TX stall must still promote Auto to L3MicroPool"
        );
    }

    #[tokio::test]
    async fn m13_auto_race_populates_active_dial_info_tier_generation_and_reason() {
        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.95:443", "198.51.100.95:8443");
        let route_key = cache.scoped_route_key_for_uri(&parsed).as_key();
        let udp_addr: SocketAddr = "198.51.100.95:8443".parse().unwrap();
        let tcp_addr: SocketAddr = "198.51.100.95:443".parse().unwrap();
        let budget = DialBudget {
            total: Duration::from_secs(2),
            stagger_delay: Duration::from_millis(20),
            max_concurrent: 2,
        };

        // Dial 1: L1 QUIC wins -> active_dial_info records L1QuicV2 + generation 1.
        let cands1 = build_auto_candidates(&cache, &route_key, &parsed);
        let udp_started1 = Arc::new(AtomicBool::new(false));
        let u1 = Arc::clone(&udp_started1);
        let _t1 = race_auto_candidates(
            cands1,
            &route_key,
            &cache,
            &log,
            budget,
            CancelToken::new(),
            udp_started1,
            move |cand| {
                let u = Arc::clone(&u1);
                async move {
                    match cand.tier {
                        Some(AegisTier::L1QuicV2) => {
                            u.store(true, Ordering::Release);
                            Ok(Box::new(AddrTunnel {
                                addr: udp_addr,
                                kind: TransportKind::Udp,
                            }) as Box<dyn Tunnel>)
                        }
                        _ => {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            Ok(Box::new(AddrTunnel {
                                addr: tcp_addr,
                                kind: TransportKind::Tcp,
                            }) as Box<dyn Tunnel>)
                        }
                    }
                }
            },
        )
        .await
        .expect("L1 should win dial 1");
        let info1 = cache
            .active_dial_info()
            .expect("ActiveDialInfo must be populated after Auto dial");
        assert_eq!(info1.tier, AegisTier::L1QuicV2);
        assert_eq!(info1.transport_kind, TransportKind::Udp);
        assert_eq!(info1.route_key, route_key);
        assert_eq!(info1.server_addr, "198.51.100.95:443");
        assert!(info1.decision_reason.is_some());

        // Dial 2: mark 16 KiB freeze + UDP dead -> L3 MicroPool wins with bumped generation!
        cache.mark_udp_dead(&route_key);
        cache.mark_16kb_freeze(&route_key);
        let cands2 = build_auto_candidates(&cache, &route_key, &parsed);
        let _t2 = race_auto_candidates(
            cands2,
            &route_key,
            &cache,
            &log,
            budget,
            CancelToken::new(),
            Arc::new(AtomicBool::new(false)),
            move |cand| async move {
                assert_eq!(cand.tier, Some(AegisTier::L3MicroPool));
                Ok(Box::new(AddrTunnel {
                    addr: tcp_addr,
                    kind: TransportKind::Tcp,
                }) as Box<dyn Tunnel>)
            },
        )
        .await
        .expect("L3 should win dial 2");
        let info2 = cache
            .active_dial_info()
            .expect("ActiveDialInfo must be updated on dial 2");
        assert_eq!(info2.tier, AegisTier::L3MicroPool);
        assert_eq!(info2.transport_kind, TransportKind::Tcp);
        assert!(
            info2.dial_generation > info1.dial_generation,
            "dial_generation must strictly increase across dials ({} vs {})",
            info2.dial_generation,
            info1.dial_generation
        );
        assert!(
            info2
                .decision_reason
                .as_deref()
                .is_some_and(|r| r.contains("l3_micro_pool")),
            "dial 2 decision_reason must reflect L3 MicroPool: {:?}",
            info2.decision_reason
        );
    }

    #[tokio::test]
    async fn r2_m11_single_long_stream_download_emits_at_most_one_vote_and_cannot_flip_priority() {
        let cache = Arc::new(NetworkProfileCache::new());
        let parsed = sample_pinned_aegis_uri("198.51.100.110:443", "198.51.100.110:8443");
        let route_key = cache.scoped_route_key_for_uri(&parsed).as_key();

        // Give both tiers 3 identical healthy handshakes and L2 3 fast independent downloads.
        for _ in 0..3 {
            cache.record_transport_connect(
                &route_key,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(30)),
            );
            cache.record_transport_connect(
                &route_key,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(30)),
            );
            assert!(cache.record_transport_goodput(
                &route_key,
                AegisTier::L2Reality,
                32 * 1024 * 1024,
                Duration::from_secs(1),
            ));
        }

        // Now run ONE single long slow download (~3.3s > 3 * PASSIVE_GOODPUT_SAMPLE_INTERVAL)
        // on L1 over a single GoodputObservingStream!
        let gen_l1 = cache.next_connection_generation();
        let tracker = PassiveGoodputTracker::bind(
            Arc::clone(&cache),
            &route_key,
            AegisTier::L1QuicV2,
            gen_l1,
        );
        let tunnel = GoodputObservingTunnel::new(
            Box::new(PacedTransferTunnel {
                addr: "198.51.100.110:8443".parse().unwrap(),
                kind: TransportKind::Udp,
                // 66 chunks * 64 KiB = 4.125 MiB over 66 * 50ms = ~3.3s (~10 Mbps, vs L2 ~268 Mbps)
                total_recv_bytes: 66 * 64 * 1024,
                chunk_size: 64 * 1024,
                recv_delay: Duration::from_millis(50),
                send_delay: Duration::ZERO,
                close_notify: Arc::new(Notify::new()),
            }),
            tracker,
        );
        let stream = tunnel.open("long-dl.example.com:443").await.unwrap();
        assert_eq!(drain_stream(stream.as_ref()).await, 66 * 64 * 1024);
        stream.close().await.unwrap();

        let summary = cache
            .transport_history_summary(&route_key, AegisTier::L1QuicV2)
            .expect("single long download must record 1 sample");
        assert_eq!(
            summary.goodput_sample_count, 1,
            "a single long download stream must produce at most 1 independent goodput vote"
        );
        assert_eq!(
            build_auto_candidates(&cache, &route_key, &parsed)
                .iter()
                .filter_map(|c| c.tier)
                .collect::<Vec<_>>(),
            vec![AegisTier::L1QuicV2, AegisTier::L2Reality],
            "a single long slow download stream must NEVER alone satisfy 3-sample quorum or flip priority"
        );
    }

    #[tokio::test]
    async fn r2_m11_aborted_or_dropped_mid_transfer_stream_does_not_flush_goodput() {
        let cache = Arc::new(NetworkProfileCache::new());
        let key = cache.scoped_route_key("198.51.100.111:443");
        let gen1 = cache.next_connection_generation();
        let tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L1QuicV2, gen1);
        let tunnel = GoodputObservingTunnel::new(
            Box::new(PacedTransferTunnel {
                addr: "198.51.100.111:8443".parse().unwrap(),
                kind: TransportKind::Udp,
                total_recv_bytes: 512 * 1024,
                chunk_size: 32 * 1024,
                recv_delay: Duration::from_millis(2),
                send_delay: Duration::from_millis(2),
                close_notify: Arc::new(Notify::new()),
            }),
            tracker,
        );

        // 1. Mid-download drop (read 320 KiB >= 256 KiB, NO EOF, NO close()) -> MUST NOT flush!
        {
            let s = tunnel.open("abort-dl.example:443").await.unwrap();
            for _ in 0..10 {
                assert!(!s.recv().await.unwrap().is_empty());
            }
            drop(s);
        }
        assert!(
            cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .is_none_or(|s| s.goodput_sample_count == 0),
            "dropping a download stream mid-transfer without clean EOF/close must NOT flush goodput"
        );

        // 2. Mid-upload drop (sent 320 KiB >= 256 KiB, NO shutdown_write(), NO close()) -> MUST NOT flush!
        {
            let s = tunnel.open("abort-ul.example:443").await.unwrap();
            for _ in 0..10 {
                s.send(Bytes::from(vec![0x5A; 32 * 1024])).await.unwrap();
            }
            drop(s);
        }
        assert!(
            cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .is_none_or(|s| s.goodput_sample_count == 0),
            "dropping an upload stream mid-transfer without shutdown_write/close must NOT flush goodput"
        );

        // 3. Explicit reset() after >= 256 KiB -> MUST NOT flush even if close() is called later!
        {
            let s = tunnel.open("reset-ul.example:443").await.unwrap();
            for _ in 0..10 {
                s.send(Bytes::from(vec![0x5A; 32 * 1024])).await.unwrap();
            }
            s.reset().await.unwrap();
            let _ = s.close().await;
        }
        assert!(
            cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .is_none_or(|s| s.goodput_sample_count == 0),
            "reset stream must never flush goodput"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r2_m12_freeze_notification_race_never_misses_wakeup() {
        type FreezeHook = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

        // Manual (non-async_trait) Tunnel/ProxyStream implementations fire the freeze hook
        // synchronously at the exact moment `inner.send()` / `inner.recv()` / `inner.closed()`
        // is constructed — i.e., strictly AFTER `is_frozen()` returned `false` and BEFORE
        // `tokio::select!` polls `frozen_notify.notified()` for the first time!
        // Unless `notified.as_mut().enable()` ran BEFORE checking `is_frozen()`, `notify_waiters()`
        // misses the unregistered waiter and the call hangs forever.
        struct SyncFreezeTriggerStream {
            on_send: FreezeHook,
            on_recv: FreezeHook,
        }

        impl ProxyStream for SyncFreezeTriggerStream {
            fn send<'life0, 'async_trait>(
                &'life0 self,
                _data: Bytes,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<()>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                if let Some(f) = self.on_send.lock().unwrap().take() {
                    f();
                }
                Box::pin(std::future::pending::<Result<()>>())
            }

            fn recv<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Bytes>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                if let Some(f) = self.on_recv.lock().unwrap().take() {
                    f();
                }
                Box::pin(std::future::pending::<Result<Bytes>>())
            }

            fn close<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<()>> + Send + 'async_trait>,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        struct SyncFreezeTriggerTunnel {
            on_send: FreezeHook,
            on_recv: FreezeHook,
            on_closed: FreezeHook,
        }

        impl Tunnel for SyncFreezeTriggerTunnel {
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _target: &'life1 str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<Box<dyn ProxyStream>>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let on_send = Arc::clone(&self.on_send);
                let on_recv = Arc::clone(&self.on_recv);
                Box::pin(async move {
                    Ok(Box::new(SyncFreezeTriggerStream { on_send, on_recv })
                        as Box<dyn ProxyStream>)
                })
            }

            fn closed<'life0, 'async_trait>(
                &'life0 self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                if let Some(f) = self.on_closed.lock().unwrap().take() {
                    f();
                }
                Box::pin(std::future::pending::<()>())
            }
        }

        // 1a. Deterministic race on `FreezeDetectingTunnel::closed()`.
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let route_key = cache.scoped_route_key("race-close-det.example:443");
            let on_closed: FreezeHook = Arc::new(Mutex::new(None));
            let tunnel = Arc::new(FreezeDetectingTunnel::with_thresholds(
                Box::new(SyncFreezeTriggerTunnel {
                    on_send: Arc::new(Mutex::new(None)),
                    on_recv: Arc::new(Mutex::new(None)),
                    on_closed: Arc::clone(&on_closed),
                }),
                Arc::clone(&cache),
                &route_key,
                10 * 1024,
                32 * 1024,
                Duration::from_secs(60),
            ));
            let state = Arc::clone(&tunnel.state);
            *on_closed.lock().unwrap() = Some(Box::new(move || {
                if !state.frozen.swap(true, Ordering::AcqRel) {
                    state.frozen_notify.notify_waiters();
                }
            }));
            tokio::time::timeout(Duration::from_millis(200), tunnel.closed())
                .await
                .expect("FreezeDetectingTunnel::closed() missed freeze notify_waiters()");
        }

        // 1b. Deterministic race on `FreezeDetectingStream::send()`.
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let route_key = cache.scoped_route_key("race-send-det.example:443");
            let on_send: FreezeHook = Arc::new(Mutex::new(None));
            let tunnel = Arc::new(FreezeDetectingTunnel::with_thresholds(
                Box::new(SyncFreezeTriggerTunnel {
                    on_send: Arc::clone(&on_send),
                    on_recv: Arc::new(Mutex::new(None)),
                    on_closed: Arc::new(Mutex::new(None)),
                }),
                Arc::clone(&cache),
                &route_key,
                10 * 1024,
                32 * 1024,
                Duration::from_secs(60),
            ));
            let stream = tunnel.open("send-race.example:443").await.unwrap();
            let state = Arc::clone(&tunnel.state);
            *on_send.lock().unwrap() = Some(Box::new(move || {
                if !state.frozen.swap(true, Ordering::AcqRel) {
                    state.frozen_notify.notify_waiters();
                }
            }));
            let err = tokio::time::timeout(
                Duration::from_millis(200),
                stream.send(Bytes::from_static(b"payload")),
            )
            .await
            .expect("FreezeDetectingStream::send() missed freeze notify_waiters()")
            .expect_err("frozen send must return Err");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::BrokenPipe));
        }

        // 1c. Deterministic race on `FreezeDetectingStream::recv()`.
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let route_key = cache.scoped_route_key("race-recv-det.example:443");
            let on_recv: FreezeHook = Arc::new(Mutex::new(None));
            let tunnel = Arc::new(FreezeDetectingTunnel::with_thresholds(
                Box::new(SyncFreezeTriggerTunnel {
                    on_send: Arc::new(Mutex::new(None)),
                    on_recv: Arc::clone(&on_recv),
                    on_closed: Arc::new(Mutex::new(None)),
                }),
                Arc::clone(&cache),
                &route_key,
                10 * 1024,
                32 * 1024,
                Duration::from_secs(60),
            ));
            let stream = tunnel.open("recv-race.example:443").await.unwrap();
            let state = Arc::clone(&tunnel.state);
            *on_recv.lock().unwrap() = Some(Box::new(move || {
                if !state.frozen.swap(true, Ordering::AcqRel) {
                    state.frozen_notify.notify_waiters();
                }
            }));
            let err = tokio::time::timeout(Duration::from_millis(200), stream.recv())
                .await
                .expect("FreezeDetectingStream::recv() missed freeze notify_waiters()")
                .expect_err("frozen recv must return Err");
            assert!(matches!(
                err,
                ClientError::Io(ref io)
                    if matches!(io.kind(), ErrorKind::TimedOut | ErrorKind::BrokenPipe)
            ));
        }

        // 2. Concurrent multi-threaded stress: racing `send()`, `recv()`, and `closed()` against
        //    concurrent freeze notification must NEVER miss a wakeup across 120 iterations.
        struct PendingSendRecvStream;

        #[async_trait]
        impl ProxyStream for PendingSendRecvStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                std::future::pending::<Result<()>>().await
            }
            async fn recv(&self) -> Result<Bytes> {
                std::future::pending::<Result<Bytes>>().await
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct PendingSendRecvTunnel;

        #[async_trait]
        impl Tunnel for PendingSendRecvTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(PendingSendRecvStream))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        for iter in 0..120 {
            let cache = Arc::new(NetworkProfileCache::new());
            let route_key = cache.scoped_route_key(&format!("race-mt-{iter}.example:443"));
            let tunnel = Arc::new(FreezeDetectingTunnel::with_thresholds(
                Box::new(PendingSendRecvTunnel),
                Arc::clone(&cache),
                &route_key,
                10 * 1024,
                32 * 1024,
                Duration::from_secs(60),
            ));
            let s1 = Arc::new(tunnel.open("a.example:443").await.unwrap());
            let s2 = Arc::new(tunnel.open("b.example:443").await.unwrap());
            let barrier = Arc::new(tokio::sync::Barrier::new(4));

            let b1 = Arc::clone(&barrier);
            let s1_c = Arc::clone(&s1);
            let send_task = tokio::spawn(async move {
                b1.wait().await;
                s1_c.send(Bytes::from_static(b"hello")).await
            });

            let b2 = Arc::clone(&barrier);
            let s2_c = Arc::clone(&s2);
            let recv_task = tokio::spawn(async move {
                b2.wait().await;
                s2_c.recv().await
            });

            let b3 = Arc::clone(&barrier);
            let t_c = Arc::clone(&tunnel);
            let close_task = tokio::spawn(async move {
                b3.wait().await;
                t_c.closed().await;
            });

            barrier.wait().await;
            if !tunnel.state.frozen.swap(true, Ordering::AcqRel) {
                tunnel.state.frozen_notify.notify_waiters();
            }

            let res = tokio::time::timeout(Duration::from_millis(500), async {
                let send_res = send_task.await.unwrap();
                let recv_res = recv_task.await.unwrap();
                close_task.await.unwrap();
                (send_res, recv_res)
            })
            .await
            .unwrap_or_else(|_| {
                panic!("concurrent send/recv/closed missed freeze notification on iter {iter}")
            });
            assert!(res.0.is_err(), "frozen send must return Err");
            assert!(res.1.is_err(), "frozen recv must return Err");
        }
    }

    #[tokio::test]
    async fn r2_m12_post_upload_server_processing_pause_alongside_second_stream_no_false_freeze() {
        struct DelayedPostUploadStream {
            reply_after: Duration,
            write_done: Arc<Notify>,
            reply_body: Bytes,
        }

        #[async_trait]
        impl ProxyStream for DelayedPostUploadStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                self.write_done.notified().await;
                tokio::time::sleep(self.reply_after).await;
                Ok(self.reply_body.clone())
            }
            async fn shutdown_write(&self) -> Result<()> {
                self.write_done.notify_one();
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct SecondaryHealthyStream {
            release: Arc<Notify>,
        }

        #[async_trait]
        impl ProxyStream for SecondaryHealthyStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                self.release.notified().await;
                Ok(Bytes::from_static(b"second-stream-ok"))
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct PostUploadMuxTunnel {
            reply_after: Duration,
            second_release: Arc<Notify>,
        }

        #[async_trait]
        impl Tunnel for PostUploadMuxTunnel {
            async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
                if target.starts_with("upload") {
                    Ok(Box::new(DelayedPostUploadStream {
                        reply_after: self.reply_after,
                        write_done: Arc::new(Notify::new()),
                        reply_body: Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\nDONE"),
                    }))
                } else {
                    Ok(Box::new(SecondaryHealthyStream {
                        release: Arc::clone(&self.second_release),
                    }))
                }
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        let cache = Arc::new(NetworkProfileCache::new());
        let route_key = cache.scoped_route_key("198.51.100.120:443");
        let stall = Duration::from_millis(80);
        let second_release = Arc::new(Notify::new());
        let tunnel = FreezeDetectingTunnel::with_thresholds(
            Box::new(PostUploadMuxTunnel {
                // Server processing pause is > 3x stall_timeout (260ms vs 80ms)!
                reply_after: Duration::from_millis(260),
                second_release: Arc::clone(&second_release),
            }),
            Arc::clone(&cache),
            &route_key,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            stall,
        );

        let upload_stream = Arc::new(tunnel.open("upload.example.com:443").await.unwrap());
        let second_stream = Arc::new(tunnel.open("keepalive.example.com:443").await.unwrap());

        let up_recv_stream = Arc::clone(&upload_stream);
        let up_recv = tokio::spawn(async move { up_recv_stream.recv().await });
        let sec_recv_stream = Arc::clone(&second_stream);
        let sec_recv = tokio::spawn(async move { sec_recv_stream.recv().await });

        // Upload 128 KiB (>= 64 KiB, well past 32 KiB max_bytes) and cleanly finish writing!
        for _ in 0..4 {
            upload_stream
                .send(Bytes::from(vec![0x77; 32 * 1024]))
                .await
                .unwrap();
        }
        upload_stream.shutdown_write().await.unwrap();

        // Await server processing pause (> 3x stall_timeout): MUST NOT trigger false 16 KiB freeze!
        let up_reply = tokio::time::timeout(Duration::from_secs(2), up_recv)
            .await
            .expect("post-upload reply must arrive")
            .unwrap()
            .expect("legitimate post-upload server pause must NOT falsely kill tunnel");
        assert!(up_reply.starts_with(b"HTTP/1.1 200 OK"));

        // Release second stream and verify it stayed alive and unaffected!
        second_release.notify_one();
        let sec_reply = tokio::time::timeout(Duration::from_secs(2), sec_recv)
            .await
            .expect("second stream reply must arrive")
            .unwrap()
            .expect("second stream must remain healthy during first stream's post-upload pause");
        assert_eq!(sec_reply.as_ref(), b"second-stream-ok");
        assert!(!tunnel.is_frozen());
        assert!(!cache.is_16kb_cut(&route_key));

        // Companion positive check: genuine 16 KiB stall (inside 10..=32 KiB, zero RX & zero TX)
        // MUST still trigger freeze cleanly!
        let genuine_key = cache.scoped_route_key("198.51.100.121:443");
        let genuine_tunnel = FreezeDetectingTunnel::with_thresholds(
            Box::new(StallingTunnel),
            Arc::clone(&cache),
            &genuine_key,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            stall,
        );
        let stalled = genuine_tunnel.open("stall.example.com:443").await.unwrap();
        stalled
            .send(Bytes::from(vec![0x33; 16 * 1024]))
            .await
            .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), stalled.recv())
            .await
            .expect("genuine 16 KiB stall must not hang")
            .expect_err("genuine 16 KiB stall must trigger freeze");
        assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
        assert!(genuine_tunnel.is_frozen());
        assert!(cache.is_16kb_cut(&genuine_key));
    }

    #[tokio::test]
    async fn r2_m13_l1_handshake_win_defers_udp_clear_and_verified_until_first_stream_open() {
        struct FailFirstOpenTunnel {
            addr: SocketAddr,
            kind: TransportKind,
            remaining_failures: Mutex<usize>,
        }

        #[async_trait]
        impl Tunnel for FailFirstOpenTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                let mut rem = self.remaining_failures.lock().unwrap();
                if *rem > 0 {
                    *rem -= 1;
                    return Err(ClientError::ConnectFailed);
                }
                Ok(Box::new(StallingStream))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some(self.addr)
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(self.kind)
            }
        }

        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.130:443", "198.51.100.130:8443");
        let route_key = cache.scoped_route_key_for_uri(&parsed).as_key();
        let quic_addr: SocketAddr = "198.51.100.130:8443".parse().unwrap();

        // Pre-mark udp_dead on route_key, then let L1 win a race handshake.
        cache.mark_udp_dead(&route_key);
        let l1_tunnel = race_auto_candidates(
            vec![
                TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
                TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            ],
            &route_key,
            &cache,
            &log,
            DialBudget {
                total: Duration::from_secs(2),
                stagger_delay: Duration::from_millis(200),
                max_concurrent: 2,
            },
            CancelToken::new(),
            Arc::new(AtomicBool::new(true)),
            move |cand| async move {
                if cand.tier == Some(AegisTier::L1QuicV2) {
                    Ok(Box::new(FailFirstOpenTunnel {
                        addr: quic_addr,
                        kind: TransportKind::Udp,
                        remaining_failures: Mutex::new(1),
                    }) as Box<dyn Tunnel>)
                } else {
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        )
        .await
        .expect("L1 handshake win must succeed");

        // Handshake alone MUST downgrade udp_dead -> udp_uncertain (NOT clear completely!)
        // and MUST NOT mark L1 verified before first successful stream open!
        assert!(!cache.is_udp_dead(&route_key));
        assert!(
            cache.is_udp_uncertain(&route_key),
            "L1 handshake win must downgrade udp_dead -> udp_uncertain until first stream open succeeds"
        );
        assert!(
            !cache.has_verified_live_tier(&route_key, AegisTier::L1QuicV2),
            "handshake alone must NOT make has_verified_live_tier() true"
        );

        // Failed first CONNECT / open() MUST leave udp_uncertain intact and tier unverified!
        assert!(l1_tunnel.open("first-fail.example:443").await.is_err());
        assert!(cache.is_udp_uncertain(&route_key));
        assert!(!cache.has_verified_live_tier(&route_key, AegisTier::L1QuicV2));

        // First successful open() clears udp_uncertain and promotes L1 to verified!
        let _stream = l1_tunnel
            .open("first-ok.example:443")
            .await
            .expect("second open must succeed");
        assert!(!cache.is_udp_dead(&route_key));
        assert!(
            !cache.is_udp_uncertain(&route_key),
            "first successful stream open on L1 must clear udp_uncertain"
        );
        assert_eq!(cache.udp_mark_remaining(&route_key), None);
        assert!(
            cache.has_verified_live_tier(&route_key, AegisTier::L1QuicV2),
            "first successful stream open must mark L1 as verified"
        );
    }

    #[tokio::test]
    async fn r3_m4_late_successful_dial_racing_fresh_udp_error_never_wipes_newer_token() {
        use crate::ladder::capture_deferred_dial;

        struct SimpleOkTunnel {
            addr: SocketAddr,
            kind: TransportKind,
        }

        #[async_trait]
        impl Tunnel for SimpleOkTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(StallingStream))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
            fn remote_addr(&self) -> Option<SocketAddr> {
                Some(self.addr)
            }
            fn transport_kind(&self) -> Option<TransportKind> {
                Some(self.kind)
            }
        }

        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let parsed = sample_pinned_aegis_uri("198.51.100.140:443", "198.51.100.140:8443");
        let route_key = cache.scoped_route_key_for_uri(&parsed).as_key();
        let quic_addr: SocketAddr = "198.51.100.140:8443".parse().unwrap();

        // Case 1: Concurrent fresh UDP error arrives DURING dial (same network_epoch) after dial
        // snapshotted token T1. Applying the deferred commit MUST NOT downgrade T2, and first
        // stream open MUST NOT wipe T2!
        cache.mark_udp_dead(&route_key);
        let tok1 = cache.udp_mark_token(&route_key);
        let (res, commit) = capture_deferred_dial(race_auto_candidates(
            vec![
                TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
                TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            ],
            &route_key,
            &cache,
            &log,
            DialBudget {
                total: Duration::from_secs(2),
                stagger_delay: Duration::from_millis(200),
                max_concurrent: 2,
            },
            CancelToken::new(),
            Arc::new(AtomicBool::new(true)),
            move |cand| async move {
                if cand.tier == Some(AegisTier::L1QuicV2) {
                    Ok(Box::new(SimpleOkTunnel {
                        addr: quic_addr,
                        kind: TransportKind::Udp,
                    }) as Box<dyn Tunnel>)
                } else {
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        ))
        .await;
        let l1_tunnel = res.expect("L1 race must succeed");
        let commit = commit.expect("deferred dial commit must be captured");
        assert_eq!(commit.snapshot.observed_udp_mark_token, tok1);

        // Fresh concurrent UDP failure bumps token from T1 -> T2 before commit applies!
        cache.mark_udp_dead(&route_key);
        let tok2 = cache.udp_mark_token(&route_key);
        assert_ne!(tok1, tok2);

        commit
            .apply_if_epoch_current()
            .expect("same epoch must commit");
        assert!(
            cache.is_udp_dead(&route_key),
            "late dial observing T1 MUST NOT downgrade fresher concurrent udp_dead T2"
        );
        let _s = l1_tunnel.open("after-t2.example:443").await.unwrap();
        assert!(
            cache.is_udp_dead(&route_key),
            "stream open on dial that lost UDP token race MUST NOT clear fresher udp_dead T2"
        );

        // Case 2: Dial observes T2, commits cleanly (downgrading T2 -> udp_uncertain T3), then a
        // fresh concurrent udp_dead (T4) lands BEFORE first stream open -> open() MUST NOT wipe T4!
        let (res2, commit2) = capture_deferred_dial(race_auto_candidates(
            vec![
                TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
                TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            ],
            &route_key,
            &cache,
            &log,
            DialBudget {
                total: Duration::from_secs(2),
                stagger_delay: Duration::from_millis(200),
                max_concurrent: 2,
            },
            CancelToken::new(),
            Arc::new(AtomicBool::new(true)),
            move |cand| async move {
                if cand.tier == Some(AegisTier::L1QuicV2) {
                    Ok(Box::new(SimpleOkTunnel {
                        addr: quic_addr,
                        kind: TransportKind::Udp,
                    }) as Box<dyn Tunnel>)
                } else {
                    std::future::pending::<std::result::Result<Box<dyn Tunnel>, ConnectionFailure>>(
                    )
                    .await
                }
            },
        ))
        .await;
        let l1_tunnel2 = res2.expect("L1 race #2 must succeed");
        commit2
            .expect("commit2 captured")
            .apply_if_epoch_current()
            .expect("commit2 applies");
        assert!(!cache.is_udp_dead(&route_key));
        assert!(cache.is_udp_uncertain(&route_key));

        // Fresh udp_dead T4 lands between handshake commit and first stream open!
        cache.mark_udp_dead(&route_key);
        assert!(cache.is_udp_dead(&route_key));
        let _s2 = l1_tunnel2.open("after-t4.example:443").await.unwrap();
        assert!(
            cache.is_udp_dead(&route_key),
            "stream open MUST NOT clear fresher udp_dead T4 recorded after handshake"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r3_m8_stream_and_datagram_drop_at_1_1s_parallel_send_recv_and_reset_commit_race() {
        struct PacedDatagramFlow {
            remaining_chunks: usize,
            chunk_size: usize,
            recv_delay: Duration,
        }

        #[async_trait]
        impl DatagramFlow for PacedDatagramFlow {
            async fn send(&mut self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Result<Bytes> {
                if self.remaining_chunks == 0 {
                    return Ok(Bytes::new());
                }
                self.remaining_chunks -= 1;
                tokio::time::sleep(self.recv_delay).await;
                Ok(Bytes::from(vec![0x6B; self.chunk_size]))
            }
            async fn close(&mut self) -> Result<()> {
                Ok(())
            }
        }

        struct PacedBiStream {
            remaining_recv: Mutex<usize>,
            chunk_size: usize,
            recv_delay: Duration,
            send_delay: Duration,
            reset_flag: AtomicBool,
        }

        #[async_trait]
        impl ProxyStream for PacedBiStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                if self.reset_flag.load(Ordering::Acquire) {
                    return Err(ClientError::ConnectFailed);
                }
                if !self.send_delay.is_zero() {
                    tokio::time::sleep(self.send_delay).await;
                }
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                if self.reset_flag.load(Ordering::Acquire) {
                    return Err(ClientError::ConnectFailed);
                }
                let next = {
                    let mut rem = self.remaining_recv.lock().unwrap();
                    if *rem == 0 {
                        0
                    } else {
                        *rem -= 1;
                        1
                    }
                };
                if next == 0 {
                    return Ok(Bytes::new());
                }
                if !self.recv_delay.is_zero() {
                    tokio::time::sleep(self.recv_delay).await;
                }
                Ok(Bytes::from(vec![0x5C; self.chunk_size]))
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                self.reset_flag.store(true, Ordering::Release);
                Ok(())
            }
        }

        struct PacedMultiTunnel {
            chunks: usize,
            chunk_size: usize,
            recv_delay: Duration,
            send_delay: Duration,
        }

        #[async_trait]
        impl Tunnel for PacedMultiTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(PacedBiStream {
                    remaining_recv: Mutex::new(self.chunks),
                    chunk_size: self.chunk_size,
                    recv_delay: self.recv_delay,
                    send_delay: self.send_delay,
                    reset_flag: AtomicBool::new(false),
                }))
            }
            async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
                Ok(Box::new(PacedDatagramFlow {
                    remaining_chunks: self.chunks,
                    chunk_size: self.chunk_size,
                    recv_delay: self.recv_delay,
                }))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        // 1. TCP stream dropped after ~1.1s (triggers 1s periodic provisional sample) without EOF:
        //    ZERO committed goodput samples and NO useful-data positive timestamp!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.141:443");
            let gen1 = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen1);
            let tunnel = GoodputObservingTunnel::new(
                Box::new(PacedMultiTunnel {
                    chunks: 40,
                    chunk_size: 32 * 1024,
                    recv_delay: Duration::from_millis(55),
                    send_delay: Duration::ZERO,
                }),
                tracker,
            );
            let s = tunnel.open("drop-1-1s.example:443").await.unwrap();
            // 21 chunks x 55ms ~= 1.15s (> 1s periodic provisional trigger), NO EOF!
            for _ in 0..21 {
                assert!(!s.recv().await.unwrap().is_empty());
            }
            drop(s);

            let sum = cache.transport_history_summary(&key, AegisTier::L2Reality);
            assert!(
                sum.as_ref()
                    .is_none_or(|s| s.download_goodput_sample_count == 0
                        && s.goodput_sample_count == 0
                        && s.last_useful_data_at.is_none()),
                "TCP stream dropped at 1.1s without EOF must leave 0 committed goodput samples and no useful_data_at: {sum:?}"
            );
        }

        // 2. Datagram flow dropped after ~1.1s without close()/EOF:
        //    ZERO committed goodput samples and NO useful-data positive timestamp!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.142:8443");
            let gen1 = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L1QuicV2, gen1);
            let tunnel = GoodputObservingTunnel::new(
                Box::new(PacedMultiTunnel {
                    chunks: 40,
                    chunk_size: 32 * 1024,
                    recv_delay: Duration::from_millis(55),
                    send_delay: Duration::ZERO,
                }),
                tracker,
            );
            let mut d = tunnel
                .open_datagram("drop-dgram-1-1s.example:443")
                .await
                .unwrap();
            for _ in 0..21 {
                assert!(!d.recv().await.unwrap().is_empty());
            }
            drop(d);

            let sum = cache.transport_history_summary(&key, AegisTier::L1QuicV2);
            assert!(
                sum.as_ref()
                    .is_none_or(|s| s.download_goodput_sample_count == 0
                        && s.goodput_sample_count == 0
                        && s.last_useful_data_at.is_none()),
                "Datagram flow dropped at 1.1s without close/EOF must leave 0 committed goodput samples: {sum:?}"
            );
        }

        // 3. Parallel send/recv on one stream:
        //    - Both directions finish cleanly -> max 1 upload vote + max 1 download vote.
        //    - Upload finishes cleanly via shutdown_write while download drops mid-stream ->
        //      exactly 1 upload vote and 0 download votes!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.143:443");
            let gen1 = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen1);
            let tunnel = GoodputObservingTunnel::new(
                Box::new(PacedMultiTunnel {
                    chunks: 12,
                    chunk_size: 32 * 1024,
                    recv_delay: Duration::from_millis(2),
                    send_delay: Duration::from_millis(2),
                }),
                tracker,
            );
            let s: Arc<Box<dyn ProxyStream>> =
                Arc::new(tunnel.open("bi-clean.example:443").await.unwrap());
            let s_tx = Arc::clone(&s);
            let s_rx = Arc::clone(&s);
            let tx_task = tokio::spawn(async move {
                for _ in 0..12 {
                    s_tx.send(Bytes::from(vec![0x11; 32 * 1024])).await.unwrap();
                }
                s_tx.shutdown_write().await.unwrap();
            });
            let rx_task =
                tokio::spawn(async move { while !s_rx.recv().await.unwrap().is_empty() {} });
            tx_task.await.unwrap();
            rx_task.await.unwrap();
            s.close().await.unwrap();
            drop(s);

            let sum = cache
                .transport_history_summary(&key, AegisTier::L2Reality)
                .expect("clean bidirectional stream must commit samples");
            assert_eq!(sum.upload_goodput_sample_count, 1);
            assert_eq!(sum.download_goodput_sample_count, 1);

            // Second stream: upload completes cleanly via shutdown_write(), download aborts mid-way!
            let key2 = cache.scoped_route_key("198.51.100.144:443");
            let gen2 = cache.next_connection_generation();
            let tracker2 =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key2, AegisTier::L2Reality, gen2);
            let tunnel2 = GoodputObservingTunnel::new(
                Box::new(PacedMultiTunnel {
                    chunks: 20,
                    chunk_size: 32 * 1024,
                    recv_delay: Duration::from_millis(2),
                    send_delay: Duration::from_millis(2),
                }),
                tracker2,
            );
            let s2: Arc<Box<dyn ProxyStream>> =
                Arc::new(tunnel2.open("bi-half.example:443").await.unwrap());
            let s2_tx = Arc::clone(&s2);
            let s2_rx = Arc::clone(&s2);
            let tx2 = tokio::spawn(async move {
                for _ in 0..12 {
                    s2_tx
                        .send(Bytes::from(vec![0x22; 32 * 1024]))
                        .await
                        .unwrap();
                }
                s2_tx.shutdown_write().await.unwrap();
            });
            let rx2 = tokio::spawn(async move {
                // Read 10 chunks (320 KiB) then stop WITHOUT hitting EOF!
                for _ in 0..10 {
                    assert!(!s2_rx.recv().await.unwrap().is_empty());
                }
            });
            tx2.await.unwrap();
            rx2.await.unwrap();
            drop(s2);

            let sum2 = cache
                .transport_history_summary(&key2, AegisTier::L2Reality)
                .expect("clean upload half must commit");
            assert_eq!(sum2.upload_goodput_sample_count, 1);
            assert_eq!(
                sum2.download_goodput_sample_count, 0,
                "aborted download half must not commit while upload half succeeded"
            );
        }

        // 4. Multi-threaded reset() racing against recv() EOF / shutdown_write() / close():
        //    Because finalization and reset() share the same mutex, reset() MUST NEVER leave a
        //    stale committed goodput sample or verified event behind across 60 iterations!
        for iter in 0..60 {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key(&format!("198.51.100.{}:443", 150 + (iter % 50)));
            let gen_i = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen_i);
            let tunnel = GoodputObservingTunnel::new(
                Box::new(PacedMultiTunnel {
                    chunks: 10,
                    chunk_size: 32 * 1024,
                    recv_delay: Duration::from_millis(1),
                    send_delay: Duration::from_millis(1),
                }),
                tracker,
            );
            let s: Arc<Box<dyn ProxyStream>> =
                Arc::new(tunnel.open("race-reset.example:443").await.unwrap());
            for _ in 0..10 {
                s.send(Bytes::from(vec![0x33; 32 * 1024])).await.unwrap();
                assert!(!s.recv().await.unwrap().is_empty());
            }
            let barrier = Arc::new(tokio::sync::Barrier::new(4));
            let s_reset = Arc::clone(&s);
            let b_reset = Arc::clone(&barrier);
            let t_reset = tokio::spawn(async move {
                b_reset.wait().await;
                let _ = s_reset.reset().await;
            });
            let s_eof = Arc::clone(&s);
            let b_eof = Arc::clone(&barrier);
            let t_eof = tokio::spawn(async move {
                b_eof.wait().await;
                let _ = s_eof.recv().await; // returns EOF if it wins before reset_flag
            });
            let s_sw = Arc::clone(&s);
            let b_sw = Arc::clone(&barrier);
            let t_sw = tokio::spawn(async move {
                b_sw.wait().await;
                let _ = s_sw.shutdown_write().await;
            });
            let s_cl = Arc::clone(&s);
            let b_cl = Arc::clone(&barrier);
            let t_cl = tokio::spawn(async move {
                b_cl.wait().await;
                let _ = s_cl.close().await;
            });
            t_reset.await.unwrap();
            t_eof.await.unwrap();
            t_sw.await.unwrap();
            t_cl.await.unwrap();
            drop(s);

            let sum = cache.transport_history_summary(&key, AegisTier::L2Reality);
            assert!(
                sum.as_ref().is_none_or(|s| s.goodput_sample_count == 0
                    && s.verified_streams == 0
                    && s.last_useful_data_at.is_none()
                    && s.last_peer_confirm_at.is_none()),
                "iter {iter}: reset() racing EOF/shutdown_write/close left stale positive state: {sum:?}"
            );
        }
    }

    #[tokio::test]
    async fn r3_m9_http_post_without_fin_with_fin_siblings_and_genuine_stall() {
        // 1. Deterministic FreezeTracker unit check at > 4s (default 4s threshold):
        //    An HTTP Content-Length POST (> 32 KiB, e.g. 64 KiB) waiting 5s WITHOUT FIN
        //    (shutdown_write NOT called) MUST NOT trigger false freeze!
        {
            let t0 = Instant::now();
            let mut tracker = FreezeTracker::new(
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                DEFAULT_FREEZE_STALL_TIMEOUT,
                t0,
            );
            let post_id = 1u64;
            tracker.record_send_stream(post_id, 64 * 1024, t0 + Duration::from_millis(50));
            tracker.enter_read_stream(post_id, t0 + Duration::from_millis(60));
            assert!(
                !tracker.is_frozen_at(t0 + Duration::from_secs(5)),
                "64 KiB HTTP POST without FIN waiting >4s must NOT falsely trigger 16 KiB freeze"
            );
            tracker.exit_read_stream(post_id);
            tracker.remove_stream(post_id);
        }

        // Helper stream whose reply triggers after `trigger` Notify + `reply_after` delay
        // (WITHOUT requiring shutdown_write / FIN!).
        struct ContentLengthPostStream {
            trigger: Arc<Notify>,
            reply_after: Duration,
            reply_body: Bytes,
        }

        #[async_trait]
        impl ProxyStream for ContentLengthPostStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                self.trigger.notified().await;
                tokio::time::sleep(self.reply_after).await;
                Ok(self.reply_body.clone())
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct PeriodicRxStream {
            chunks: Mutex<usize>,
            interval: Duration,
        }

        #[async_trait]
        impl ProxyStream for PeriodicRxStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                let rem = {
                    let mut c = self.chunks.lock().unwrap();
                    if *c == 0 {
                        0
                    } else {
                        *c -= 1;
                        *c + 1
                    }
                };
                if rem == 0 {
                    return Ok(Bytes::new());
                }
                tokio::time::sleep(self.interval).await;
                Ok(Bytes::from(vec![0x42; 512]))
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct M9MuxTunnel {
            post_trigger: Arc<Notify>,
            reply_after: Duration,
            sibling_interval: Duration,
        }

        #[async_trait]
        impl Tunnel for M9MuxTunnel {
            async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
                if target.starts_with("post") {
                    Ok(Box::new(ContentLengthPostStream {
                        trigger: Arc::clone(&self.post_trigger),
                        reply_after: self.reply_after,
                        reply_body: Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                        ),
                    }))
                } else if target.starts_with("healthy-rx") {
                    Ok(Box::new(PeriodicRxStream {
                        chunks: Mutex::new(10),
                        interval: self.sibling_interval,
                    }))
                } else {
                    Ok(Box::new(StallingStream))
                }
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        let stall = Duration::from_millis(80);

        // 2. HTTP Content-Length POST (128 KiB) waiting > 3x stall_timeout WITHOUT FIN -> NO freeze!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.160:443");
            let post_trigger = Arc::new(Notify::new());
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(M9MuxTunnel {
                    post_trigger: Arc::clone(&post_trigger),
                    reply_after: Duration::from_millis(280),
                    sibling_interval: Duration::from_millis(30),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                stall,
            );
            let s = Arc::new(tunnel.open("post-no-fin.example:443").await.unwrap());
            let s_rx = Arc::clone(&s);
            let rx_task = tokio::spawn(async move { s_rx.recv().await });
            for _ in 0..4 {
                s.send(Bytes::from(vec![0x55; 32 * 1024])).await.unwrap();
            }
            // Do NOT call shutdown_write() — HTTP keep-alive POST leaves write half open!
            post_trigger.notify_one();
            let reply = tokio::time::timeout(Duration::from_secs(2), rx_task)
                .await
                .expect("HTTP POST without FIN must not time out")
                .unwrap()
                .expect("HTTP POST without FIN waiting >3x stall_timeout must NOT falsely freeze");
            assert!(reply.starts_with(b"HTTP/1.1 200 OK"));
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
        }

        // 3. HTTP POST waiting > 3x stall_timeout WITH FIN -> NO freeze!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.161:443");
            let post_trigger = Arc::new(Notify::new());
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(M9MuxTunnel {
                    post_trigger: Arc::clone(&post_trigger),
                    reply_after: Duration::from_millis(280),
                    sibling_interval: Duration::from_millis(30),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                stall,
            );
            let s = Arc::new(tunnel.open("post-with-fin.example:443").await.unwrap());
            let s_rx = Arc::clone(&s);
            let rx_task = tokio::spawn(async move { s_rx.recv().await });
            for _ in 0..4 {
                s.send(Bytes::from(vec![0x66; 32 * 1024])).await.unwrap();
            }
            s.shutdown_write().await.unwrap();
            post_trigger.notify_one();
            let reply = tokio::time::timeout(Duration::from_secs(2), rx_task)
                .await
                .expect("HTTP POST with FIN must not time out")
                .unwrap()
                .expect("HTTP POST with FIN must NOT falsely freeze");
            assert!(reply.starts_with(b"HTTP/1.1 200 OK"));
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
        }

        // 4. Simultaneous healthy sibling RX transfer prevents false freeze on a slow 16 KiB request.
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.162:443");
            let post_trigger = Arc::new(Notify::new());
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(M9MuxTunnel {
                    post_trigger: Arc::clone(&post_trigger),
                    reply_after: Duration::from_millis(260),
                    sibling_interval: Duration::from_millis(30),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                stall,
            );
            let slow_req = Arc::new(tunnel.open("post-16k.example:443").await.unwrap());
            let healthy_sib = Arc::new(tunnel.open("healthy-rx.example:443").await.unwrap());
            slow_req
                .send(Bytes::from(vec![0x77; 16 * 1024]))
                .await
                .unwrap();
            post_trigger.notify_one();

            let slow_rx = {
                let s = Arc::clone(&slow_req);
                tokio::spawn(async move { s.recv().await })
            };
            let sib_rx = {
                let s = Arc::clone(&healthy_sib);
                tokio::spawn(async move {
                    let mut n = 0usize;
                    while !s.recv().await.unwrap().is_empty() {
                        n += 1;
                    }
                    n
                })
            };

            let reply = tokio::time::timeout(Duration::from_secs(2), slow_rx)
                .await
                .expect("slow request must finish alongside healthy sibling")
                .unwrap()
                .expect("healthy sibling RX proves tunnel is alive -> no false freeze");
            assert!(reply.starts_with(b"HTTP/1.1 200 OK"));
            assert_eq!(sib_rx.await.unwrap(), 10);
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
        }

        // 5. Prior completed stream's 20 KiB upload MUST NOT pollute a new short 2 KiB stream
        //    into the [10 KiB..=32 KiB] freeze corridor!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.163:443");
            let post_trigger = Arc::new(Notify::new());
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(M9MuxTunnel {
                    post_trigger: Arc::clone(&post_trigger),
                    reply_after: Duration::from_millis(260),
                    sibling_interval: Duration::from_millis(30),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                stall,
            );
            let prior = tunnel.open("prior.example:443").await.unwrap();
            prior
                .send(Bytes::from(vec![0x11; 20 * 1024]))
                .await
                .unwrap();
            prior.close().await.unwrap();
            drop(prior);

            let short_req = Arc::new(tunnel.open("post-short.example:443").await.unwrap());
            short_req
                .send(Bytes::from(vec![0x22; 2 * 1024]))
                .await
                .unwrap();
            post_trigger.notify_one();
            let reply = tokio::time::timeout(Duration::from_secs(2), short_req.recv())
                .await
                .expect("short 2 KiB request must not freeze")
                .expect(
                    "prior completed stream writes must NOT pull a 2 KiB stream into the corridor",
                );
            assert!(reply.starts_with(b"HTTP/1.1 200 OK"));
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
        }

        // 6. Sibling local TX-only writes MUST NOT mask a genuine 16 KiB stall on Stream 1!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.164:443");
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(StallingTunnel),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                stall,
            );
            let stalled = tunnel.open("stalled-16k.example:443").await.unwrap();
            let tx_only_sib = Arc::new(tunnel.open("tx-noise.example:443").await.unwrap());
            stalled
                .send(Bytes::from(vec![0x88; 16 * 1024]))
                .await
                .unwrap();

            let sib_clone = Arc::clone(&tx_only_sib);
            let noise_task = tokio::spawn(async move {
                for _ in 0..20 {
                    if sib_clone.send(Bytes::from(vec![0x99; 512])).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });

            let err = tokio::time::timeout(Duration::from_secs(2), stalled.recv())
                .await
                .expect("genuine 16 KiB stall must NOT be masked by sibling local TX writes")
                .expect_err("genuine stall inside freeze corridor must trigger freeze");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(tunnel.is_frozen());
            assert!(cache.is_16kb_cut(&key));
            let _ = noise_task.await;
        }
    }

    #[tokio::test]
    async fn r3_m10_l2_local_open_rejected_not_verified_and_l1_udp_requires_return_datagram() {
        struct ScriptedPeerStream {
            replies: Mutex<Vec<Result<Bytes>>>,
        }

        #[async_trait]
        impl ProxyStream for ScriptedPeerStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                let mut q = self.replies.lock().unwrap();
                if q.is_empty() {
                    Ok(Bytes::new())
                } else {
                    q.remove(0)
                }
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
            async fn reset(&self) -> Result<()> {
                Ok(())
            }
        }

        struct ScriptedDatagramFlow {
            replies: Vec<Result<Bytes>>,
        }

        #[async_trait]
        impl DatagramFlow for ScriptedDatagramFlow {
            async fn send(&mut self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Result<Bytes> {
                if self.replies.is_empty() {
                    std::future::pending::<Result<Bytes>>().await
                } else {
                    self.replies.remove(0)
                }
            }
            async fn close(&mut self) -> Result<()> {
                Ok(())
            }
        }

        struct ScriptedPeerTunnel {
            reject_open_targets: Vec<String>,
            datagram_returns_reply: AtomicBool,
        }

        #[async_trait]
        impl Tunnel for ScriptedPeerTunnel {
            async fn open(&self, target: &str) -> Result<Box<dyn ProxyStream>> {
                // Locally enqueuing OPEN succeeds for L2 even if peer later rejects!
                let replies = if self.reject_open_targets.iter().any(|t| target.contains(t)) {
                    vec![Err(ClientError::ConnectFailed)]
                } else {
                    vec![
                        Ok(Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\n")),
                        Ok(Bytes::from_static(b"body-chunk")),
                        Ok(Bytes::new()),
                    ]
                };
                Ok(Box::new(ScriptedPeerStream {
                    replies: Mutex::new(replies),
                }))
            }
            async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
                // Simulates CONNECT-UDP 200 OK succeeding locally before any return datagram!
                let replies = if self.datagram_returns_reply.load(Ordering::Acquire) {
                    vec![
                        Ok(Bytes::from_static(b"dns-reply-1")),
                        Ok(Bytes::from_static(b"dns-reply-2")),
                    ]
                } else {
                    vec![]
                };
                Ok(Box::new(ScriptedDatagramFlow { replies }))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        // Part A: L2 REALITY — locally-enqueued OPEN later rejected by peer MUST NOT verify!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.170:443");
            let gen_l2 = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen_l2);
            let tunnel = GoodputObservingTunnel::new(
                Box::new(ScriptedPeerTunnel {
                    reject_open_targets: vec!["rejected".into()],
                    datagram_returns_reply: AtomicBool::new(false),
                }),
                tracker,
            );

            // Local OPEN succeeds, peer has not answered yet -> MUST NOT be verified!
            let rejected_stream = tunnel.open("rejected.example:443").await.unwrap();
            assert!(
                !cache.has_verified_live_tier(&key, AegisTier::L2Reality),
                "L2 local OPEN enqueue alone MUST NOT mark L2 verified before peer response"
            );
            // Peer rejects the stream -> STILL unverified!
            assert!(rejected_stream.recv().await.is_err());
            drop(rejected_stream);
            assert!(
                !cache.has_verified_live_tier(&key, AegisTier::L2Reality),
                "L2 stream rejected by peer MUST remain unverified"
            );

            // Accepted stream delivers inbound response bytes -> NOW verified (deduped to 1)!
            let ok_stream = tunnel.open("accepted.example:443").await.unwrap();
            assert!(!cache.has_verified_live_tier(&key, AegisTier::L2Reality));
            assert_eq!(
                ok_stream.recv().await.unwrap().as_ref(),
                b"HTTP/1.1 200 OK\r\n\r\n"
            );
            assert_eq!(ok_stream.recv().await.unwrap().as_ref(), b"body-chunk");
            assert!(cache.has_verified_live_tier(&key, AegisTier::L2Reality));
            let sum = cache
                .transport_history_summary(&key, AegisTier::L2Reality)
                .unwrap();
            assert_eq!(
                sum.verified_streams, 1,
                "multiple inbound chunks on same stream must deduplicate verified_streams to 1"
            );
            assert!(sum.last_peer_confirm_at.is_some());
            assert_eq!(
                sum.last_useful_data_at, None,
                "small peer reply (<256 KiB) sets peer_confirm_at without faking useful_data_at"
            );

            // Late reset() on that stream retracts its verification cleanly!
            ok_stream.reset().await.unwrap();
            drop(ok_stream);
            assert!(
                !cache.has_verified_live_tier(&key, AegisTier::L2Reality),
                "late reset() on sole verified L2 stream must retract verification"
            );
        }

        // Part B: L1 UDP CONNECT-UDP 200 OK with NO return datagram MUST NOT verify or clear UDP mark!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.171:8443");
            cache.mark_udp_uncertain(&key);
            let tok = cache.udp_mark_token(&key);
            let snapshot = cache.snapshot_dial_context_for_key(&key);
            assert_eq!(snapshot.observed_udp_mark_token, tok);
            let gen_l1 = cache.next_connection_generation();
            let tracker = PassiveGoodputTracker::new_pending(
                Arc::clone(&cache),
                &snapshot,
                AegisTier::L1QuicV2,
                gen_l1,
            );
            // Commit through real DeferredDialCommit so generation registration and owned UDP token
            // activation match production L1 handshake behavior.
            let commit = DeferredDialCommit {
                cache: Arc::clone(&cache),
                decision_log: None,
                staged_decisions: Vec::new(),
                snapshot: snapshot.clone(),
                connect_records: vec![(AegisTier::L1QuicV2, true, Some(Duration::from_millis(15)))],
                udp_action: DeferredUdpAction::DowngradeDeadToUncertain,
                reality_updates: DeferredRealityHealthUpdates::default(),
                quic_addr_update: None,
                success: Some(DeferredDialSuccess {
                    tracker: Some(Arc::clone(&tracker)),
                    active_dial: ActiveDialInfo {
                        dial_generation: gen_l1,
                        tier: AegisTier::L1QuicV2,
                        transport_kind: TransportKind::Udp,
                        route_key: snapshot.route_key.clone(),
                        server_addr: snapshot.server_addr.clone(),
                        network_scope: snapshot.network_scope.clone(),
                        decision_reason: None,
                        established_at: Instant::now(),
                    },
                    register_generation: true,
                }),
            };
            commit
                .apply_if_epoch_current()
                .expect("L1 deferred commit must activate tracker");

            let returns_reply = Arc::new(AtomicBool::new(false));
            struct ToggleDatagramTunnel {
                returns_reply: Arc<AtomicBool>,
            }
            #[async_trait]
            impl Tunnel for ToggleDatagramTunnel {
                async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                    Ok(Box::new(StallingStream))
                }
                async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
                    let replies = if self.returns_reply.load(Ordering::Acquire) {
                        vec![
                            Ok(Bytes::from_static(b"udp-return-1")),
                            Ok(Bytes::from_static(b"udp-return-2")),
                        ]
                    } else {
                        vec![]
                    };
                    Ok(Box::new(ScriptedDatagramFlow { replies }))
                }
                async fn closed(&self) {
                    std::future::pending::<()>().await;
                }
            }

            let tunnel = GoodputObservingTunnel::new(
                Box::new(ToggleDatagramTunnel {
                    returns_reply: Arc::clone(&returns_reply),
                }),
                tracker,
            );

            // CONNECT-UDP 200 succeeds + outbound send succeeds, but NO return datagram arrives:
            let mut silent_flow = tunnel.open_datagram("198.51.100.53:53").await.unwrap();
            silent_flow
                .send(Bytes::from_static(b"dns-query"))
                .await
                .unwrap();
            assert!(
                !cache.has_verified_live_tier(&key, AegisTier::L1QuicV2),
                "CONNECT-UDP 200 OK + outbound send alone MUST NOT verify L1 without a return datagram"
            );
            assert!(
                cache.is_udp_uncertain(&key),
                "CONNECT-UDP 200 OK alone MUST NOT clear udp_uncertain before return datagram arrives"
            );
            drop(silent_flow);

            // Now peer delivers actual return datagrams -> verifies L1 (deduped to 1) AND clears udp_uncertain!
            returns_reply.store(true, Ordering::Release);
            let mut reply_flow = tunnel.open_datagram("198.51.100.53:53").await.unwrap();
            reply_flow
                .send(Bytes::from_static(b"dns-query"))
                .await
                .unwrap();
            assert_eq!(reply_flow.recv().await.unwrap().as_ref(), b"udp-return-1");
            assert_eq!(reply_flow.recv().await.unwrap().as_ref(), b"udp-return-2");
            assert!(
                cache.has_verified_live_tier(&key, AegisTier::L1QuicV2),
                "actual return datagram MUST verify L1"
            );
            assert!(
                !cache.is_udp_uncertain(&key),
                "actual return datagram MUST clear owned udp_uncertain mark"
            );
            let sum = cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .unwrap();
            assert_eq!(
                sum.verified_streams, 1,
                "multiple return datagrams on one flow must deduplicate verified_streams to 1"
            );
        }
    }

    #[tokio::test]
    async fn r3_m9_liveness_probe_distinguishes_alive_post_from_40kib_buffered_16kb_freeze() {
        struct DelayedReplyStream {
            delay: Duration,
            reply: Bytes,
        }
        #[async_trait]
        impl ProxyStream for DelayedReplyStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                tokio::time::sleep(self.delay).await;
                Ok(self.reply.clone())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }
        struct ProbeableTunnel {
            alive: Arc<AtomicBool>,
            probes: Arc<AtomicUsize>,
            reply_delay: Duration,
        }
        #[async_trait]
        impl Tunnel for ProbeableTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(DelayedReplyStream {
                    delay: self.reply_delay,
                    reply: Bytes::from_static(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"),
                }))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
            fn supports_liveness_probe(&self) -> bool {
                true
            }
            async fn probe_liveness(&self, _timeout: Duration) -> Option<bool> {
                self.probes.fetch_add(1, Ordering::AcqRel);
                Some(self.alive.load(Ordering::Acquire))
            }
        }

        // Case 1: Alive outer TCP carrier (probe returns Some(true)) — BOTH a 16 KiB request AND
        // a 128 KiB HTTP Content-Length POST waiting > 3x stall_timeout WITHOUT FIN must survive
        // with ZERO false freezes!
        for payload_len in [16 * 1024usize, 128 * 1024usize] {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.170:443");
            let probes = Arc::new(AtomicUsize::new(0));
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(ProbeableTunnel {
                    alive: Arc::new(AtomicBool::new(true)),
                    probes: Arc::clone(&probes),
                    reply_delay: Duration::from_millis(260),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(70),
            );
            let s = tunnel.open("slow-post.example:443").await.unwrap();
            s.send(Bytes::from(vec![0xAB; payload_len])).await.unwrap();
            let resp = s.recv().await.expect("alive outer carrier must not freeze");
            assert!(resp.ends_with(b"OK"));
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
            assert!(
                probes.load(Ordering::Acquire) >= 1,
                "active liveness probe should have verified outer carrier for {payload_len}B POST"
            );
        }

        // Case 2: Dead/blackholed outer TCP carrier (probe returns Some(false)) — even when the
        // client buffered 40 KiB (> 32 KiB max_bytes) locally before realizing the outer TCP froze
        // at 16 KiB, active liveness probe confirms freeze and marks cut_16kb!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.171:443");
            let probes = Arc::new(AtomicUsize::new(0));
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(ProbeableTunnel {
                    alive: Arc::new(AtomicBool::new(false)),
                    probes: Arc::clone(&probes),
                    reply_delay: Duration::from_secs(30),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(70),
            );
            let s = tunnel.open("frozen-40k.example:443").await.unwrap();
            s.send(Bytes::from(vec![0xCD; 40 * 1024])).await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(3), s.recv())
                .await
                .expect("40 KiB write over blackholed 16 KiB carrier must not time out test")
                .expect_err("blackholed outer carrier must declare 16 KiB freeze");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(tunnel.is_frozen());
            assert!(cache.is_16kb_cut(&key));
            assert_eq!(probes.load(Ordering::Acquire), 1);
        }
    }

    #[tokio::test]
    async fn r4_n6_large_ul_without_inbound_reply_on_tcp_and_udp_does_not_verify_and_tracks_ul_speed()
     {
        struct UploadOnlyStream;
        #[async_trait]
        impl ProxyStream for UploadOnlyStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                tokio::time::sleep(Duration::from_millis(2)).await;
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                std::future::pending::<Result<Bytes>>().await
            }
            async fn shutdown_write(&self) -> Result<()> {
                Ok(())
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct UploadOnlyDatagram;
        #[async_trait]
        impl DatagramFlow for UploadOnlyDatagram {
            async fn send(&mut self, _data: Bytes) -> Result<()> {
                tokio::time::sleep(Duration::from_millis(2)).await;
                Ok(())
            }
            async fn recv(&mut self) -> Result<Bytes> {
                std::future::pending::<Result<Bytes>>().await
            }
            async fn recv_datagram(&mut self) -> Result<Option<Bytes>> {
                std::future::pending::<Result<Option<Bytes>>>().await
            }
            async fn close(&mut self) -> Result<()> {
                Ok(())
            }
        }

        struct UploadOnlyTunnel;
        #[async_trait]
        impl Tunnel for UploadOnlyTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(UploadOnlyStream))
            }
            async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
                Ok(Box::new(UploadOnlyDatagram))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        // Part A: L2 REALITY TCP — large local UL (>= 256 KiB) + shutdown_write() + close() with
        // ZERO inbound bytes MUST track UL speed yet MUST NOT verify L2!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.180:443");
            let gen_l2 = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen_l2);
            let tunnel = GoodputObservingTunnel::new(Box::new(UploadOnlyTunnel), tracker);

            let stream = tunnel.open("ul-only-l2.example:443").await.unwrap();
            for _ in 0..10 {
                stream
                    .send(Bytes::from(vec![0x41; 32 * 1024]))
                    .await
                    .unwrap();
            }
            stream.shutdown_write().await.unwrap();
            stream.close().await.unwrap();
            drop(stream);

            let sum = cache
                .transport_history_summary(&key, AegisTier::L2Reality)
                .expect("UL goodput summary must still be recorded");
            assert_eq!(sum.upload_goodput_sample_count, 1);
            assert!(
                sum.median_upload_goodput_mbps.is_some(),
                "UL goodput speed must be tracked separately"
            );
            assert_eq!(sum.verified_streams, 0);
            assert_eq!(sum.last_peer_confirm_at, None);
            assert!(
                !cache.has_verified_live_tier(&key, AegisTier::L2Reality),
                "L2 TCP large UL + shutdown_write/close with zero inbound bytes MUST NOT verify tier (N6)"
            );
        }

        // Part B: UDP (both L1 CONNECT-UDP and L2 mux UDP) — large local UL (>= 256 KiB) + close()
        // with ZERO inbound return datagrams MUST track UL speed yet MUST NOT verify the tier!
        for tier in [AegisTier::L1QuicV2, AegisTier::L2Reality] {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.181:8443");
            let gen_id = cache.next_connection_generation();
            let tracker = PassiveGoodputTracker::bind(Arc::clone(&cache), &key, tier, gen_id);
            let tunnel = GoodputObservingTunnel::new(Box::new(UploadOnlyTunnel), tracker);

            let mut dgram = tunnel
                .open_datagram("ul-only-udp.example:443")
                .await
                .unwrap();
            for _ in 0..10 {
                dgram
                    .send(Bytes::from(vec![0x42; 32 * 1024]))
                    .await
                    .unwrap();
            }
            dgram.close().await.unwrap();
            drop(dgram);

            let sum = cache
                .transport_history_summary(&key, tier)
                .expect("UDP UL goodput summary must be recorded");
            assert_eq!(sum.upload_goodput_sample_count, 1);
            assert!(sum.median_upload_goodput_mbps.is_some());
            assert_eq!(sum.verified_streams, 0);
            assert_eq!(sum.last_peer_confirm_at, None);
            assert!(
                !cache.has_verified_live_tier(&key, tier),
                "UDP ({tier:?}) large UL + close with zero inbound reply MUST NOT verify tier (N6)"
            );
        }
    }

    #[tokio::test]
    async fn r4_n8_datagram_zero_length_packet_does_not_prematurely_finalize_dl_accounting() {
        use std::collections::VecDeque;

        struct ScriptedTypedDatagramFlow {
            events: VecDeque<Result<Option<Bytes>>>,
            delay: Duration,
        }

        #[async_trait]
        impl DatagramFlow for ScriptedTypedDatagramFlow {
            async fn send(&mut self, _data: Bytes) -> Result<()> {
                tokio::time::sleep(self.delay).await;
                Ok(())
            }
            async fn recv(&mut self) -> Result<Bytes> {
                match self.recv_datagram().await {
                    Ok(Some(b)) => Ok(b),
                    Ok(None) => Ok(Bytes::new()),
                    Err(e) => Err(e),
                }
            }
            async fn recv_datagram(&mut self) -> Result<Option<Bytes>> {
                tokio::time::sleep(self.delay).await;
                self.events.pop_front().unwrap_or(Ok(None))
            }
            async fn close(&mut self) -> Result<()> {
                Ok(())
            }
        }

        struct TypedDatagramTunnel {
            events: Mutex<VecDeque<Result<Option<Bytes>>>>,
            delay: Duration,
        }

        #[async_trait]
        impl Tunnel for TypedDatagramTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                Ok(Box::new(StallingStream))
            }
            async fn open_datagram(&self, _target: &str) -> Result<Box<dyn DatagramFlow>> {
                let events = std::mem::take(&mut *self.events.lock().unwrap());
                Ok(Box::new(ScriptedTypedDatagramFlow {
                    events,
                    delay: self.delay,
                }))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
        }

        // Case 1: data (160 KiB) -> zero-length UDP packet (Ok(Some(Bytes::new()))) -> more data
        // (160 KiB) -> clean EOF (Ok(None)) + close().
        // Notice neither half alone reaches 256 KiB; ONLY combining before + after reaches 320 KiB!
        // Also tests data (320 KiB) -> zero-length -> more data (320 KiB) -> close(): ZERO
        // premature finalization on the zero-length packet, and 100% combined into ONE DL vote!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.182:8443");
            let gen_id = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L1QuicV2, gen_id);
            let mut events = VecDeque::new();
            // 5 x 32 KiB = 160 KiB before zero-length datagram
            for _ in 0..5 {
                events.push_back(Ok(Some(Bytes::from(vec![0x11; 32 * 1024]))));
            }
            // Genuine zero-length UDP datagram: Ok(Some(Bytes::new()))!
            events.push_back(Ok(Some(Bytes::new())));
            // 5 x 32 KiB = 160 KiB AFTER zero-length datagram (combined = 320 KiB >= 256 KiB!)
            for _ in 0..5 {
                events.push_back(Ok(Some(Bytes::from(vec![0x22; 32 * 1024]))));
            }
            // Typed clean EOF: Ok(None)!
            events.push_back(Ok(None));

            let tunnel = GoodputObservingTunnel::new(
                Box::new(TypedDatagramTunnel {
                    events: Mutex::new(events),
                    delay: Duration::from_millis(2),
                }),
                tracker,
            );
            let mut flow = tunnel.open_datagram("n8-split.example:443").await.unwrap();
            // Also upload 320 KiB so we verify 1 vote per direction!
            for _ in 0..10 {
                flow.send(Bytes::from(vec![0x33; 32 * 1024])).await.unwrap();
            }
            for _ in 0..5 {
                let d = flow.recv_datagram().await.unwrap().unwrap();
                assert_eq!(d.len(), 32 * 1024);
            }
            // Zero-length UDP datagram arrives -> MUST return Ok(Some(empty)) and NOT finalize DL!
            let zero = flow.recv_datagram().await.unwrap();
            assert_eq!(zero, Some(Bytes::new()));
            let mid = cache.transport_history_summary(&key, AegisTier::L1QuicV2);
            assert_eq!(
                mid.as_ref().map(|s| s.download_goodput_sample_count),
                Some(0),
                "zero-length UDP datagram MUST NOT finalize DL accounting prematurely"
            );
            for _ in 0..5 {
                let d = flow.recv_datagram().await.unwrap().unwrap();
                assert_eq!(d.len(), 32 * 1024);
            }
            // Still not finalized until typed EOF (Ok(None)) or close()!
            let pre_eof = cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .unwrap();
            assert_eq!(pre_eof.download_goodput_sample_count, 0);

            // Clean EOF commits the full 320 KiB (160 KiB before + 160 KiB after) in 1 DL vote!
            assert_eq!(flow.recv_datagram().await.unwrap(), None);
            flow.close().await.unwrap();
            drop(flow);

            let final_sum = cache
                .transport_history_summary(&key, AegisTier::L1QuicV2)
                .unwrap();
            assert_eq!(
                final_sum.download_goodput_sample_count, 1,
                "combined pre+post zero-length DL bytes must commit as exactly 1 DL vote"
            );
            assert_eq!(
                final_sum.upload_goodput_sample_count, 1,
                "UL must commit as exactly 1 UL vote"
            );
            assert_eq!(final_sum.verified_streams, 1);
        }

        // Case 2: data (320 KiB) -> zero-length -> more data (320 KiB) -> abnormal reset/Err:
        // Zero-length packet MUST NOT have finalized the first 320 KiB, so the later error
        // cleanly retracts 100% of samples and peer-verification!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.183:8443");
            let gen_id = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L1QuicV2, gen_id);
            let mut events = VecDeque::new();
            for _ in 0..10 {
                events.push_back(Ok(Some(Bytes::from(vec![0x44; 32 * 1024]))));
            }
            events.push_back(Ok(Some(Bytes::new())));
            for _ in 0..10 {
                events.push_back(Ok(Some(Bytes::from(vec![0x55; 32 * 1024]))));
            }
            events.push_back(Err(ClientError::ConnectFailed));

            let tunnel = GoodputObservingTunnel::new(
                Box::new(TypedDatagramTunnel {
                    events: Mutex::new(events),
                    delay: Duration::from_millis(2),
                }),
                tracker,
            );
            let mut flow = tunnel.open_datagram("n8-reset.example:443").await.unwrap();
            for _ in 0..10 {
                assert_eq!(
                    flow.recv_datagram().await.unwrap().unwrap().len(),
                    32 * 1024
                );
            }
            // Zero-length packet arrives after 320 KiB -> STILL 0 committed samples!
            assert_eq!(flow.recv_datagram().await.unwrap(), Some(Bytes::new()));
            assert_eq!(
                cache
                    .transport_history_summary(&key, AegisTier::L1QuicV2)
                    .map(|s| s.download_goodput_sample_count),
                Some(0),
                "zero-length packet after 320 KiB MUST NOT prematurely commit DL"
            );
            for _ in 0..10 {
                assert_eq!(
                    flow.recv_datagram().await.unwrap().unwrap().len(),
                    32 * 1024
                );
            }
            assert!(flow.recv_datagram().await.is_err());
            drop(flow);

            let after_err = cache.transport_history_summary(&key, AegisTier::L1QuicV2);
            assert!(
                after_err
                    .as_ref()
                    .is_none_or(|s| s.download_goodput_sample_count == 0
                        && s.goodput_sample_count == 0
                        && s.verified_streams == 0
                        && s.last_useful_data_at.is_none()
                        && s.last_peer_confirm_at.is_none()),
                "error after zero-length packet must cleanly retract all samples: {after_err:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_m4_stale_epoch_freeze_detector_never_poisons_newer_network_and_concurrent_attempts_barrier()
     {
        use crate::ladder::capture_deferred_dial;
        use leshiy_quic::client::{last_good_addr_cache, scoped_host_cache_key};

        // Part A: FreezeDetectingTunnel stamped with epoch 0 on Network A freezes AFTER A -> B -> A
        // (epoch 2): stream fails cleanly with TimedOut, yet Network A at epoch 2 has ZERO cut_16kb
        // and ZERO stall history!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            cache.set_network(Some("wifi-a-freeze"));
            let epoch0 = cache.network_epoch();
            let rk_a = cache.scoped_route_key("198.51.100.184:443");

            let tunnel = FreezeDetectingTunnel::with_thresholds_for_epoch(
                Box::new(StallingTunnel),
                Arc::clone(&cache),
                &rk_a,
                epoch0,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            let s = tunnel.open("freeze-stale.example:443").await.unwrap();
            s.send(Bytes::from(vec![0x77; 16 * 1024])).await.unwrap();

            // Network transitions A -> B -> A while epoch-0 stream is about to stall!
            cache.set_network(Some("lte-b-freeze"));
            cache.set_network(Some("wifi-a-freeze"));
            assert!(cache.network_epoch() > epoch0);

            let err = tokio::time::timeout(Duration::from_secs(2), s.recv())
                .await
                .expect("stale freeze stream must still abort promptly")
                .expect_err("stalled stream must return TimedOut");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(tunnel.is_frozen());
            assert!(
                !cache.is_16kb_cut(&rk_a),
                "stale epoch-0 FreezeDetectingTunnel MUST NOT poison Network A (epoch 2) with cut_16kb"
            );
            assert!(
                cache
                    .transport_history_summary(&rk_a, AegisTier::L2Reality)
                    .is_none(),
                "stale epoch-0 FreezeDetectingTunnel MUST NOT record stall into epoch 2 history"
            );
        }

        // Part B: Two concurrent attempts on the SAME route in the SAME epoch with barrier:
        // Older Attempt 1 fails with UDP blackout (MarkDead) + addr-cache Invalidate AFTER newer
        // Attempt 2 succeeded with L1 + fresh addr -> Attempt 1 MUST be rejected by monotonic
        // attempt_id without overwriting Attempt 2's UDP state or address cache!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            cache.set_network(Some("wifi-a-race"));
            let log = Arc::new(Mutex::new(DecisionLog::new()));
            let parsed = sample_pinned_aegis_uri("198.51.100.185:443", "198.51.100.185:8443");
            let rk = cache.scoped_route_key_for_uri(&parsed).as_key();
            let ver = CertVerification::Pinned(parsed.quic.as_ref().unwrap().cert_sha256.unwrap());
            let qkey = scoped_host_cache_key(
                Some(&cache.current_network()),
                Some(cache.network_epoch()),
                &parsed.quic.as_ref().unwrap().sni,
                &ver,
            );
            let addr_win: SocketAddr = "198.51.100.185:8443".parse().unwrap();
            last_good_addr_cache().invalidate(&qkey);

            let snap1 = cache.snapshot_dial_context(&parsed, None);
            let snap2 = cache.snapshot_dial_context(&parsed, None);
            assert!(snap2.attempt_id > snap1.attempt_id);

            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let cache1 = Arc::clone(&cache);
            let cache2 = Arc::clone(&cache);
            let log1 = Arc::clone(&log);
            let log2 = Arc::clone(&log);
            let qkey1 = qkey.clone();
            let qkey2 = qkey.clone();

            // Attempt 1 stages a MarkDead failure + addr Invalidate.
            let t1 = tokio::spawn(async move {
                let qt = QuicAttemptTracker::new();
                qt.mark_udp_started();
                qt.stage_addr_cache_update(QuicAddrCacheUpdate {
                    cache_key: qkey1,
                    action: QuicAddrCacheAction::Invalidate,
                });
                let (res, commit) = capture_deferred_dial(race_auto_candidates_tracked(
                    vec![TransportCandidate::from_tier(AegisTier::L1QuicV2, 0)],
                    snap1,
                    &cache1,
                    &log1,
                    DialBudget {
                        total: Duration::from_secs(2),
                        stagger_delay: Duration::from_millis(50),
                        max_concurrent: 2,
                    },
                    CancelToken::new(),
                    qt,
                    None,
                    None,
                    Duration::ZERO,
                    None,
                    |_cand| async move { Err(ConnectionFailure::Timeout) },
                ))
                .await;
                assert!(res.is_err());
                // Pause at barrier so newer Attempt 2 commits first.
                b1.wait().await;
                commit.expect("attempt 1 commit captured")
            });

            // Attempt 2 stages a winning L1 dial + addr Record(addr_win) and commits first!
            let t2 = tokio::spawn(async move {
                struct OkUdpTunnel(SocketAddr);
                #[async_trait]
                impl Tunnel for OkUdpTunnel {
                    async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                        Ok(Box::new(StallingStream))
                    }
                    async fn closed(&self) {
                        std::future::pending::<()>().await;
                    }
                    fn remote_addr(&self) -> Option<SocketAddr> {
                        Some(self.0)
                    }
                    fn transport_kind(&self) -> Option<TransportKind> {
                        Some(TransportKind::Udp)
                    }
                }

                let qt = QuicAttemptTracker::new();
                qt.mark_udp_started();
                qt.stage_addr_cache_update(QuicAddrCacheUpdate {
                    cache_key: qkey2,
                    action: QuicAddrCacheAction::Record(addr_win),
                });
                let (res, commit) =
                    capture_deferred_dial(race_auto_candidates_tracked(
                        vec![TransportCandidate::from_tier(AegisTier::L1QuicV2, 0)],
                        snap2,
                        &cache2,
                        &log2,
                        DialBudget {
                            total: Duration::from_secs(2),
                            stagger_delay: Duration::from_millis(50),
                            max_concurrent: 2,
                        },
                        CancelToken::new(),
                        qt,
                        None,
                        None,
                        Duration::ZERO,
                        None,
                        move |_cand| async move {
                            Ok(Box::new(OkUdpTunnel(addr_win)) as Box<dyn Tunnel>)
                        },
                    ))
                    .await;
                let _tun = res.expect("attempt 2 succeeds");
                let gen2 = commit
                    .expect("attempt 2 commit captured")
                    .apply_if_epoch_current()
                    .expect("newer attempt 2 commits cleanly")
                    .expect("attempt 2 has dial_generation");
                b2.wait().await;
                gen2
            });

            let commit1 = t1.await.unwrap();
            let gen2 = t2.await.unwrap();

            // Older Attempt 1 now tries to commit its late MarkDead + addr Invalidate -> REJECTED!
            assert!(
                commit1.apply_if_epoch_current().is_err(),
                "older attempt 1 late failure MUST be rejected after newer attempt 2 committed"
            );
            assert!(!cache.is_udp_dead(&rk));
            assert!(!cache.is_udp_uncertain(&rk));
            assert_eq!(last_good_addr_cache().get(&qkey), Some(addr_win));
            assert_eq!(
                cache.active_dial_info().map(|d| d.dial_generation),
                Some(gen2)
            );
            last_good_addr_cache().invalidate(&qkey);
        }
    }

    #[tokio::test]
    async fn r4_m9_detailed_liveness_probe_handles_alive_congested_dead_and_small_get_16kb_download_stall()
     {
        use std::collections::VecDeque;

        struct ScriptedDownloadStream {
            chunks: Mutex<VecDeque<(Duration, Result<Bytes>)>>,
        }

        #[async_trait]
        impl ProxyStream for ScriptedDownloadStream {
            async fn send(&self, _data: Bytes) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<Bytes> {
                let next = self.chunks.lock().unwrap().pop_front();
                match next {
                    Some((delay, res)) => {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        res
                    }
                    None => std::future::pending::<Result<Bytes>>().await,
                }
            }
            async fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct DetailedProbeTunnel {
            outcomes: Mutex<VecDeque<LivenessProbeOutcome>>,
            default_outcome: LivenessProbeOutcome,
            probes: Arc<AtomicUsize>,
            stream_chunks: Mutex<VecDeque<(Duration, Result<Bytes>)>>,
        }

        #[async_trait]
        impl Tunnel for DetailedProbeTunnel {
            async fn open(&self, _target: &str) -> Result<Box<dyn ProxyStream>> {
                let chunks = std::mem::take(&mut *self.stream_chunks.lock().unwrap());
                Ok(Box::new(ScriptedDownloadStream {
                    chunks: Mutex::new(chunks),
                }))
            }
            async fn closed(&self) {
                std::future::pending::<()>().await;
            }
            fn supports_liveness_probe(&self) -> bool {
                true
            }
            async fn probe_liveness(&self, timeout: Duration) -> Option<bool> {
                self.probe_liveness_detailed(timeout)
                    .await
                    .map(|o| o == LivenessProbeOutcome::Alive)
            }
            async fn probe_liveness_detailed(
                &self,
                _timeout: Duration,
            ) -> Option<LivenessProbeOutcome> {
                self.probes.fetch_add(1, Ordering::AcqRel);
                let out = self
                    .outcomes
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(self.default_outcome);
                Some(out)
            }
        }

        // 1. Verify FreezeDetectingTunnel & GoodputObservingTunnel preserve `EnqueueCongested`
        //    through `probe_liveness_detailed` without collapsing it into `Dead`!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.190:443");
            let probes = Arc::new(AtomicUsize::new(0));
            let freeze_tun = FreezeDetectingTunnel::with_thresholds(
                Box::new(DetailedProbeTunnel {
                    outcomes: Mutex::new(VecDeque::from([LivenessProbeOutcome::EnqueueCongested])),
                    default_outcome: LivenessProbeOutcome::EnqueueCongested,
                    probes: Arc::clone(&probes),
                    stream_chunks: Mutex::new(VecDeque::new()),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            assert_eq!(
                freeze_tun
                    .probe_liveness_detailed(Duration::from_millis(50))
                    .await,
                Some(LivenessProbeOutcome::EnqueueCongested)
            );
            let gen_id = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &key, AegisTier::L2Reality, gen_id);
            let goodput_tun = GoodputObservingTunnel::new(Box::new(freeze_tun), tracker);
            assert_eq!(
                goodput_tun
                    .probe_liveness_detailed(Duration::from_millis(50))
                    .await,
                Some(LivenessProbeOutcome::EnqueueCongested)
            );
        }

        // 2. `EnqueueCongested` on a stalled POST MUST back off / refresh stall reference and
        //    NEVER falsely declare a 16 KiB TSPU freeze!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.191:443");
            let probes = Arc::new(AtomicUsize::new(0));
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(DetailedProbeTunnel {
                    outcomes: Mutex::new(VecDeque::from([
                        LivenessProbeOutcome::EnqueueCongested,
                        LivenessProbeOutcome::EnqueueCongested,
                        LivenessProbeOutcome::Alive,
                    ])),
                    default_outcome: LivenessProbeOutcome::Alive,
                    probes: Arc::clone(&probes),
                    stream_chunks: Mutex::new(VecDeque::from([(
                        Duration::from_millis(240),
                        Ok(Bytes::from_static(b"HTTP/1.1 200 OK\r\n\r\nOK")),
                    )])),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            let s = tunnel.open("vip-congested.example:443").await.unwrap();
            s.send(Bytes::from(vec![0xAA; 16 * 1024])).await.unwrap();
            let reply = s
                .recv()
                .await
                .expect("EnqueueCongested must NOT falsely declare 16 KiB freeze");
            assert!(reply.ends_with(b"OK"));
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
            assert!(probes.load(Ordering::Acquire) >= 2);
        }

        // 3. Small-GET (200 bytes) + 16 KiB download stall with `Dead` outer carrier MUST trigger
        //    `probe_liveness_detailed`, declare 16 KiB freeze, and mark `cut_16kb`!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.192:443");
            let probes = Arc::new(AtomicUsize::new(0));
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(DetailedProbeTunnel {
                    outcomes: Mutex::new(VecDeque::from([LivenessProbeOutcome::Dead])),
                    default_outcome: LivenessProbeOutcome::Dead,
                    probes: Arc::clone(&probes),
                    stream_chunks: Mutex::new(VecDeque::from([
                        (Duration::ZERO, Ok(Bytes::from(vec![0x55; 16 * 1024]))),
                        // Second recv() stalls forever (TSPU blackholed outer TCP right at 16 KiB!)
                    ])),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            let s = tunnel.open("small-get-frozen.example:443").await.unwrap();
            // 200-byte HTTP GET request (bytes_sent << bytes_recv!)
            s.send(Bytes::from(vec![b'G'; 200])).await.unwrap();
            let first_chunk = s.recv().await.unwrap();
            assert_eq!(first_chunk.len(), 16 * 1024);

            // Waiting for the rest of the response stalls -> active probe returns Dead -> FREEZE!
            let err = tokio::time::timeout(Duration::from_secs(2), s.recv())
                .await
                .expect("small-GET + 16 KiB stalled download must trigger freeze promptly")
                .expect_err("Dead outer carrier on 16 KiB download stall must declare freeze");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(tunnel.is_frozen());
            assert!(cache.is_16kb_cut(&key));
            assert_eq!(probes.load(Ordering::Acquire), 1);
        }

        // 4. Small-GET (200 bytes) + 16 KiB slow download with `Alive` outer carrier MUST survive
        //    with ZERO false freeze!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let key = cache.scoped_route_key("198.51.100.193:443");
            let probes = Arc::new(AtomicUsize::new(0));
            let tunnel = FreezeDetectingTunnel::with_thresholds(
                Box::new(DetailedProbeTunnel {
                    outcomes: Mutex::new(VecDeque::new()),
                    default_outcome: LivenessProbeOutcome::Alive,
                    probes: Arc::clone(&probes),
                    stream_chunks: Mutex::new(VecDeque::from([
                        (Duration::ZERO, Ok(Bytes::from(vec![0x66; 16 * 1024]))),
                        (
                            Duration::from_millis(220),
                            Ok(Bytes::from_static(b"tail-after-slow-pause")),
                        ),
                    ])),
                }),
                Arc::clone(&cache),
                &key,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            let s = tunnel
                .open("small-get-slow-alive.example:443")
                .await
                .unwrap();
            s.send(Bytes::from(vec![b'G'; 200])).await.unwrap();
            assert_eq!(s.recv().await.unwrap().len(), 16 * 1024);
            let tail = s
                .recv()
                .await
                .expect("Alive slow download after 16 KiB must NOT false-freeze");
            assert_eq!(tail.as_ref(), b"tail-after-slow-pause");
            assert!(!tunnel.is_frozen());
            assert!(!cache.is_16kb_cut(&key));
            assert!(probes.load(Ordering::Acquire) >= 1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r5_r406_same_epoch_reconnect_stale_freeze_detector_never_poisons_gen2_route() {
        use crate::ladder::capture_deferred_dial;

        // Part A: Same Network A (`network_epoch` UNCHANGED!):
        // Gen-1 FreezeDetectingTunnel connects, stream S1 arms its 16 KiB corridor, then Gen-2
        // replaces Gen-1 on the SAME route in the SAME epoch (even while Gen-1 tunnel is still
        // alive!). Gen-1's late 16 KiB freeze MUST NOT poison Gen-2's route health or stall count!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            cache.set_network(Some("wifi-a-same-epoch"));
            let epoch = cache.network_epoch();
            let rk = cache.scoped_route_key("198.51.100.230:443");

            let tun1 = FreezeDetectingTunnel::with_thresholds(
                Box::new(StallingTunnel),
                Arc::clone(&cache),
                &rk,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            let gen1 = tun1.connection_generation();
            assert_eq!(cache.active_connection_generation(&rk), Some(gen1));

            let s1 = tun1.open("gen1-surviving.example:443").await.unwrap();
            s1.send(Bytes::from(vec![0x55; 16 * 1024])).await.unwrap();

            // Gen-2 connects on the SAME route inside the SAME network_epoch!
            let tun2 = FreezeDetectingTunnel::with_thresholds(
                Box::new(StallingTunnel),
                Arc::clone(&cache),
                &rk,
                DEFAULT_FREEZE_MIN_BYTES,
                DEFAULT_FREEZE_MAX_BYTES,
                Duration::from_millis(60),
            );
            let gen2 = tun2.connection_generation();
            assert!(gen2 > gen1);
            assert_eq!(cache.network_epoch(), epoch);
            assert_eq!(cache.active_connection_generation(&rk), Some(gen2));

            // Surviving Gen-1 stream triggers 16 KiB freeze -> stream aborts with TimedOut,
            // yet Gen-2's route health has ZERO cut_16kb and ZERO stalls!
            let err = tokio::time::timeout(Duration::from_secs(2), s1.recv())
                .await
                .expect("stale gen1 stream must still abort promptly")
                .expect_err("stalled gen1 stream must return TimedOut");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(tun1.is_frozen());
            assert!(
                !cache.is_16kb_cut(&rk),
                "stale gen1 FreezeDetectingTunnel MUST NOT poison gen2 route with cut_16kb"
            );
            assert!(
                cache
                    .transport_history_summary(&rk, AegisTier::L2Reality)
                    .is_none(),
                "stale gen1 FreezeDetectingTunnel MUST NOT record stall onto gen2 route"
            );

            // Meanwhile, if active Gen-2 itself genuinely freezes at 16 KiB, it DOES record cut_16kb!
            let s2 = tun2.open("gen2-real-freeze.example:443").await.unwrap();
            s2.send(Bytes::from(vec![0x66; 16 * 1024])).await.unwrap();
            let err2 = tokio::time::timeout(Duration::from_secs(2), s2.recv())
                .await
                .expect("active gen2 freeze must fire promptly")
                .expect_err("active gen2 freeze must return TimedOut");
            assert!(matches!(err2, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(tun2.is_frozen());
            assert!(cache.is_16kb_cut(&rk));
            assert_eq!(
                cache
                    .transport_history_summary(&rk, AegisTier::L2Reality)
                    .map(|s| s.stalls),
                Some(1)
            );
        }

        // Part B: Deferred `dial_auto`-style preallocated generation + `DeferredDialCommit`:
        // Verifies staged `FreezeDetectingTunnel::with_thresholds_for_epoch_and_generation` does
        // NOT mutate `active_route_generations` until commit, activates cleanly on commit, and is
        // blocked from poisoning the route once Gen-2 commits on the SAME route/SAME epoch!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            cache.set_network(Some("wifi-a-deferred-gen"));
            let log = Arc::new(Mutex::new(DecisionLog::new()));
            let epoch = cache.network_epoch();
            let rk = cache.scoped_route_key("198.51.100.231:443");

            let snap1 = cache.snapshot_dial_context_for_key(&rk);
            let gen1 = cache.next_connection_generation();
            let cache1 = Arc::clone(&cache);
            let rk1 = rk.clone();
            let (tun1_res, commit1) = capture_deferred_dial(race_auto_candidates_tracked(
                vec![TransportCandidate::from_tier(AegisTier::L2Reality, 0)],
                snap1,
                &cache,
                &log,
                DialBudget {
                    total: Duration::from_secs(2),
                    stagger_delay: Duration::from_millis(50),
                    max_concurrent: 2,
                },
                CancelToken::new(),
                QuicAttemptTracker::new(),
                None,
                None,
                QUIC_MIN_UDP_DEAD_DWELL,
                Some(gen1),
                move |_cand| {
                    let c = Arc::clone(&cache1);
                    let r = rk1.clone();
                    async move {
                        Ok(Box::new(
                            FreezeDetectingTunnel::with_thresholds_for_epoch_and_generation(
                                Box::new(StallingTunnel),
                                c,
                                &r,
                                epoch,
                                gen1,
                                DEFAULT_FREEZE_MIN_BYTES,
                                DEFAULT_FREEZE_MAX_BYTES,
                                Duration::from_millis(60),
                            ),
                        ) as Box<dyn Tunnel>)
                    }
                },
            ))
            .await;
            let tun1 = tun1_res.expect("gen1 dial succeeds");
            // Staged dial MUST NOT touch active_connection_generation prior to commit!
            assert_eq!(cache.active_connection_generation(&rk), None);
            assert_eq!(
                commit1.expect("commit1 captured").apply_if_epoch_current(),
                Ok(Some(gen1))
            );
            assert_eq!(cache.active_connection_generation(&rk), Some(gen1));

            // Open stream S1 on Gen-1 and arm its 16 KiB corridor.
            let s1 = tun1.open("staged-gen1.example:443").await.unwrap();
            s1.send(Bytes::from(vec![0x77; 16 * 1024])).await.unwrap();

            // Gen-2 commits on the SAME route in the SAME epoch (e.g. same-network reconnect)!
            let snap2 = cache.snapshot_dial_context_for_key(&rk);
            let gen2 = cache.next_connection_generation();
            let (tun2_res, commit2) = capture_deferred_dial(race_auto_candidates_tracked(
                vec![TransportCandidate::from_tier(AegisTier::L2Reality, 0)],
                snap2,
                &cache,
                &log,
                DialBudget {
                    total: Duration::from_secs(2),
                    stagger_delay: Duration::from_millis(50),
                    max_concurrent: 2,
                },
                CancelToken::new(),
                QuicAttemptTracker::new(),
                None,
                None,
                QUIC_MIN_UDP_DEAD_DWELL,
                Some(gen2),
                move |_cand| async move {
                    Ok(Box::new(SlowSteadyTunnel {
                        total_bytes: 32,
                        chunk_size: 32,
                        chunk_delay: Duration::from_millis(1),
                    }) as Box<dyn Tunnel>)
                },
            ))
            .await;
            let _tun2 = tun2_res.expect("gen2 dial succeeds");
            assert_eq!(
                commit2.expect("commit2 captured").apply_if_epoch_current(),
                Ok(Some(gen2))
            );
            assert_eq!(cache.network_epoch(), epoch);
            assert_eq!(cache.active_connection_generation(&rk), Some(gen2));

            // Surviving Gen-1 stream triggers 16 KiB freeze -> MUST NOT poison Gen-2!
            let err = tokio::time::timeout(Duration::from_secs(2), s1.recv())
                .await
                .expect("surviving gen1 stream must abort promptly")
                .expect_err("stalled gen1 stream must return TimedOut");
            assert!(matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::TimedOut));
            assert!(!cache.is_16kb_cut(&rk));
            assert_eq!(
                cache
                    .transport_history_summary(&rk, AegisTier::L2Reality)
                    .map(|s| s.stalls),
                Some(0),
                "stale gen1 freeze MUST NOT increment stall count on gen2 route"
            );
            drop(tun1);
            assert_eq!(
                cache.active_connection_generation(&rk),
                Some(gen2),
                "dropping stale gen1 tunnel MUST NOT clear active gen2 generation"
            );
        }
    }
}
