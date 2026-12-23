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
    DEFAULT_FREEZE_STALL_TIMEOUT, DirectionalGoodputWindow, FreezeCooldownGuard, HandshakePacer,
    NetworkProfileCache, PassiveGoodputTracker, RouteKey, SilentFreezeDetector, TransferDirection,
    UDP_UNCERTAIN_TTL,
};
use crate::settings::TransportPref;
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::{Transport, Tunnel};
use async_trait::async_trait;
use bytes::Bytes;
use leshiy_quic::QuicError;
use leshiy_quic::client::connect_quic_multi;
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

#[derive(Default)]
struct StreamFreezeInfo {
    bytes_sent: u64,
    bytes_recv: u64,
    sent_since_last_recv: u64,
    write_finished: bool,
    pending_reads: usize,
    read_wait_started_at: Option<Instant>,
}

struct FreezeTracker {
    detector: SilentFreezeDetector,
    bytes_sent: u64,
    bytes_recv: u64,
    sent_since_last_recv: u64,
    closed_non_post_upload_sent: u64,
    streams: HashMap<u64, StreamFreezeInfo>,
    last_progress: Instant,
}

impl FreezeTracker {
    fn new(min_bytes: u64, max_bytes: u64, stall_timeout: Duration, now: Instant) -> Self {
        let mut detector =
            SilentFreezeDetector::with_thresholds_at(min_bytes, max_bytes, stall_timeout, now);
        detector.mark_handshake_complete(now);
        Self {
            detector,
            bytes_sent: 0,
            bytes_recv: 0,
            sent_since_last_recv: 0,
            closed_non_post_upload_sent: 0,
            streams: HashMap::new(),
            last_progress: now,
        }
    }

    fn is_post_upload_pause(&self, s: &StreamFreezeInfo) -> bool {
        // Distinguish a legitimate completed large upload (`bytes_sent > max_bytes` with clean
        // write finish via `shutdown_write()`) awaiting server processing from the TSPU 16 KiB
        // initial-flow silent freeze corridor.
        s.write_finished && s.bytes_sent > self.detector.max_bytes
    }

    fn record_send_stream(&mut self, stream_id: u64, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        self.bytes_sent = self.bytes_sent.saturating_add(bytes);
        self.sent_since_last_recv = self.sent_since_last_recv.saturating_add(bytes);
        let entry = self.streams.entry(stream_id).or_default();
        entry.bytes_sent = entry.bytes_sent.saturating_add(bytes);
        entry.sent_since_last_recv = entry.sent_since_last_recv.saturating_add(bytes);

        // Keep `SilentFreezeDetector` within the freeze corridor until verified server replies
        // (`bytes_recv`) actually cross `max_bytes`, so local kernel TCP send-buffer queuing
        // cannot mask a genuine 16 KiB TSPU stall — while still advancing `last_progress` on
        // confirmed ongoing TX writes so legitimate long unidirectional uploads (e.g. 4–8 MiB
        // POST bodies before server reply) never trigger a false freeze (M12).
        if self.bytes_recv <= self.detector.max_bytes {
            let room = self
                .detector
                .max_bytes
                .saturating_sub(self.detector.bytes_moved());
            let feed = bytes.min(room);
            if feed > 0 {
                self.detector.record_bytes(feed, now);
            } else {
                self.detector.touch_progress(now);
            }
        } else {
            self.detector.record_bytes(bytes, now);
        }

        self.last_progress = now;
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
        self.sent_since_last_recv = self.sent_since_last_recv.saturating_sub(bytes);
        let entry = self.streams.entry(stream_id).or_default();
        entry.bytes_recv = entry.bytes_recv.saturating_add(bytes);
        entry.sent_since_last_recv = entry.sent_since_last_recv.saturating_sub(bytes);
        self.detector.record_bytes(bytes, now);
        self.last_progress = now;
    }

    fn record_write_finished_stream(&mut self, stream_id: u64, now: Instant) {
        let entry = self.streams.entry(stream_id).or_default();
        entry.write_finished = true;
        self.detector.touch_progress(now);
        if now > self.last_progress {
            self.last_progress = now;
        }
    }

    fn enter_read_stream(&mut self, stream_id: u64, now: Instant) {
        let entry = self.streams.entry(stream_id).or_default();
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
        if let Some(removed) = self.streams.remove(&stream_id)
            && !self.is_post_upload_pause(&removed)
        {
            self.closed_non_post_upload_sent = self
                .closed_non_post_upload_sent
                .saturating_add(removed.bytes_sent);
        }
    }

    /// Returns `true` only when real outbound data (`>= min_bytes`) has been written on
    /// non-post-upload streams with unanswered bytes still expected and at least one waiting
    /// stream read while verified inbound traffic has not escaped the `max_bytes` 16 KiB freeze
    /// corridor.
    ///
    /// Guarantees zero false triggers on:
    /// - Idle SSH / WebSocket connections with 0 or `< min_bytes` sent;
    /// - Connections where the server already replied to everything sent;
    /// - Connections with no active stalled reader;
    /// - Connections that already received `> max_bytes` (past the TSPU 16 KiB corridor);
    /// - Legitimate post-upload server processing pauses (`bytes_sent > max_bytes` after clean
    ///   `shutdown_write()`), even when another idle/healthy stream is open on the same tunnel.
    fn is_corridor_armed(&self) -> bool {
        if self.bytes_recv > self.detector.max_bytes {
            return false;
        }
        let mut non_post_upload_sent = self.closed_non_post_upload_sent;
        let mut has_waiting_unanswered_stream = false;
        for s in self.streams.values() {
            if self.is_post_upload_pause(s) {
                continue;
            }
            non_post_upload_sent = non_post_upload_sent.saturating_add(s.bytes_sent);
            let unanswered = s.sent_since_last_recv > 0 || s.bytes_sent > s.bytes_recv;
            if s.pending_reads > 0 && s.bytes_sent > 0 && unanswered {
                has_waiting_unanswered_stream = true;
            }
        }
        has_waiting_unanswered_stream && non_post_upload_sent >= self.detector.min_bytes
    }

    fn stall_reference(&self) -> Instant {
        let mut earliest_armed_wait: Option<Instant> = None;
        for s in self.streams.values() {
            if self.is_post_upload_pause(s) {
                continue;
            }
            let unanswered = s.sent_since_last_recv > 0 || s.bytes_sent > s.bytes_recv;
            if s.pending_reads > 0
                && s.bytes_sent > 0
                && unanswered
                && let Some(started) = s.read_wait_started_at
            {
                earliest_armed_wait = Some(match earliest_armed_wait {
                    Some(prev) => prev.min(started),
                    None => started,
                });
            }
        }
        match earliest_armed_wait {
            Some(started) => self.last_progress.max(started),
            None => self.last_progress,
        }
    }

    fn is_frozen_at(&self, now: Instant) -> bool {
        if !self.is_corridor_armed() {
            return false;
        }
        let reference = self.stall_reference();
        if now.saturating_duration_since(reference) <= self.detector.stall_timeout {
            return false;
        }
        if self.detector.is_16kb_frozen(now) {
            return true;
        }
        // Handle large buffered writes (e.g. 40 KiB queued locally without write finish) where
        // verified replies stalled inside [0..=max_bytes].
        self.detector.handshake_completed()
            && self.bytes_sent >= self.detector.min_bytes
            && self.bytes_recv <= self.detector.max_bytes
    }

    fn next_check_delay(&self, now: Instant) -> Option<Duration> {
        if !self.is_corridor_armed() {
            return None;
        }
        let deadline =
            self.stall_reference() + self.detector.stall_timeout + Duration::from_millis(1);
        Some(deadline.saturating_duration_since(now))
    }
}

struct FreezeState {
    cache: Arc<NetworkProfileCache>,
    route_key: String,
    frozen: AtomicBool,
    frozen_notify: Notify,
    activity_notify: Notify,
    next_stream_id: AtomicU64,
    tracker: Mutex<FreezeTracker>,
}

impl FreezeState {
    fn new(
        cache: Arc<NetworkProfileCache>,
        route_key: String,
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
    ) -> Self {
        Self {
            cache,
            route_key,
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
        let transition = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed();
            tracker.record_send_stream(stream_id, bytes, Instant::now());
            was_armed != tracker.is_corridor_armed()
        };
        if transition {
            self.activity_notify.notify_waiters();
        }
    }

    fn record_recv(&self, stream_id: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let disarmed = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed();
            tracker.record_recv_stream(stream_id, bytes, Instant::now());
            was_armed && !tracker.is_corridor_armed()
        };
        if disarmed {
            self.activity_notify.notify_waiters();
        }
    }

    fn record_write_finished(&self, stream_id: u64) {
        let transition = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed();
            tracker.record_write_finished_stream(stream_id, Instant::now());
            was_armed != tracker.is_corridor_armed()
        };
        if transition {
            self.activity_notify.notify_waiters();
        }
    }

    fn remove_stream(&self, stream_id: u64) {
        let transition = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            let was_armed = tracker.is_corridor_armed();
            tracker.remove_stream(stream_id);
            was_armed != tracker.is_corridor_armed()
        };
        if transition {
            self.activity_notify.notify_waiters();
        }
    }

    fn next_check_delay(&self) -> Option<Duration> {
        let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.next_check_delay(Instant::now())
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
            if tracker.is_frozen_at(Instant::now()) {
                !self.frozen.swap(true, Ordering::AcqRel)
            } else {
                false
            }
        };
        if newly_frozen {
            tracing::warn!(
                route = %self.route_key,
                "organic 16 KiB silent TCP freeze detected; caching cut_16kb for L3 MicroPool promotion"
            );
            self.cache.mark_16kb_freeze(&self.route_key);
            self.cache
                .record_transport_stall(&self.route_key, AegisTier::L2Reality);
            self.frozen_notify.notify_waiters();
            return true;
        }
        self.is_frozen()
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

            if self.state.check_and_mark_frozen() {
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
                        () = tokio::time::sleep(wait_dur) => {
                            if self.state.check_and_mark_frozen() {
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
    inner: Box<dyn Tunnel>,
    state: Arc<FreezeState>,
}

impl FreezeDetectingTunnel {
    /// Wrap `inner` with AEGIS default 16 KiB freeze thresholds (`10 KiB..=32 KiB`, `4s` stall).
    pub fn new(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
    ) -> Self {
        Self::with_thresholds(
            inner,
            cache,
            route_key,
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            DEFAULT_FREEZE_STALL_TIMEOUT,
        )
    }

    /// Wrap `inner` with explicit byte corridor and stall timeout thresholds.
    pub fn with_thresholds(
        inner: Box<dyn Tunnel>,
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
    ) -> Self {
        Self {
            inner,
            state: Arc::new(FreezeState::new(
                cache,
                route_key.into(),
                min_bytes,
                max_bytes,
                stall_timeout,
            )),
        }
    }

    /// Returns `true` once an organic 16 KiB silent freeze has been detected on this tunnel.
    pub fn is_frozen(&self) -> bool {
        self.state.is_frozen()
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
}

// ============================================================================
// Passive Goodput Observation Wrapper (P1.3 / M11)
// ============================================================================

struct GoodputObservingStream {
    inner: Box<dyn ProxyStream>,
    tracker: Arc<PassiveGoodputTracker>,
    stream_obs_id: u64,
    download: Mutex<DirectionalGoodputWindow>,
    upload: Mutex<DirectionalGoodputWindow>,
    errored_or_reset: AtomicBool,
    download_completed: AtomicBool,
    upload_completed: AtomicBool,
}

impl GoodputObservingStream {
    fn new(inner: Box<dyn ProxyStream>, tracker: Arc<PassiveGoodputTracker>) -> Self {
        let stream_obs_id = tracker.next_stream_obs_id();
        Self {
            inner,
            tracker,
            stream_obs_id,
            download: Mutex::new(DirectionalGoodputWindow::new(TransferDirection::Download)),
            upload: Mutex::new(DirectionalGoodputWindow::new(TransferDirection::Upload)),
            errored_or_reset: AtomicBool::new(false),
            download_completed: AtomicBool::new(false),
            upload_completed: AtomicBool::new(false),
        }
    }

    fn discard_all(&self) {
        self.errored_or_reset.store(true, Ordering::Release);
        self.download
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset();
        self.upload
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset();
        self.tracker.discard_stream_sample(self.stream_obs_id);
    }

    fn record_io(
        &self,
        direction: TransferDirection,
        bytes: u64,
        op_start: Instant,
        op_end: Instant,
    ) {
        if self.errored_or_reset.load(Ordering::Acquire) || !self.tracker.is_valid() {
            self.discard_all();
            return;
        }
        let sample = match direction {
            TransferDirection::Download => self
                .download
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_io(bytes, op_start, op_end),
            TransferDirection::Upload => self
                .upload
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_io(bytes, op_start, op_end),
        };
        if let Some((sample_bytes, sample_dur)) = sample
            && !self.tracker.commit_stream_sample(
                direction,
                self.stream_obs_id,
                sample_bytes,
                sample_dur,
                op_end,
            )
        {
            self.discard_all();
        }
    }

    fn flush_direction(&self, direction: TransferDirection) {
        if self.errored_or_reset.load(Ordering::Acquire) || !self.tracker.is_valid() {
            self.discard_all();
            return;
        }
        let sample = match direction {
            TransferDirection::Download => self
                .download
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .finish(),
            TransferDirection::Upload => self
                .upload
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .finish(),
        };
        if let Some((sample_bytes, sample_dur)) = sample {
            let _ = self.tracker.commit_stream_sample(
                direction,
                self.stream_obs_id,
                sample_bytes,
                sample_dur,
                Instant::now(),
            );
        }
    }
}

impl Drop for GoodputObservingStream {
    fn drop(&mut self) {
        if self.errored_or_reset.load(Ordering::Acquire) || !self.tracker.is_valid() {
            self.discard_all();
            return;
        }
        // Only flush directions that reached clean completion (`close()`, `shutdown_write()`, or
        // clean EOF). Dropping a stream mid-flight without clean completion is an abort/cancel and
        // MUST NOT flush an incomplete sample into transport history.
        if self.upload_completed.load(Ordering::Acquire) {
            self.flush_direction(TransferDirection::Upload);
        } else {
            self.upload
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset();
        }
        if self.download_completed.load(Ordering::Acquire) {
            self.flush_direction(TransferDirection::Download);
        } else {
            self.download
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset();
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
                self.download_completed.store(true, Ordering::Release);
                self.flush_direction(TransferDirection::Download);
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
            self.upload_completed.store(true, Ordering::Release);
            self.flush_direction(TransferDirection::Upload);
        } else {
            self.discard_all();
        }
        res
    }

    async fn close(&self) -> Result<()> {
        let res = self.inner.close().await;
        if res.is_ok() {
            self.upload_completed.store(true, Ordering::Release);
            self.download_completed.store(true, Ordering::Release);
            self.flush_direction(TransferDirection::Upload);
            self.flush_direction(TransferDirection::Download);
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
}

impl GoodputObservingDatagram {
    fn new(inner: Box<dyn DatagramFlow>, tracker: Arc<PassiveGoodputTracker>) -> Self {
        let stream_obs_id = tracker.next_stream_obs_id();
        Self {
            inner,
            tracker,
            stream_obs_id,
            download: DirectionalGoodputWindow::new(TransferDirection::Download),
            upload: DirectionalGoodputWindow::new(TransferDirection::Upload),
            errored_or_reset: false,
            download_completed: false,
            upload_completed: false,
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
            if let Some((b, d)) = self.upload.finish() {
                let _ = self.tracker.commit_stream_sample(
                    TransferDirection::Upload,
                    self.stream_obs_id,
                    b,
                    d,
                    now,
                );
            }
        } else {
            self.upload.reset();
        }
        if self.download_completed {
            if let Some((b, d)) = self.download.finish() {
                let _ = self.tracker.commit_stream_sample(
                    TransferDirection::Download,
                    self.stream_obs_id,
                    b,
                    d,
                    now,
                );
            }
        } else {
            self.download.reset();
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
                        && !self.tracker.commit_stream_sample(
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

    async fn recv(&mut self) -> Result<Bytes> {
        let op_start = Instant::now();
        let res = self.inner.recv().await;
        match &res {
            Ok(chunk) if chunk.is_empty() => {
                self.download_completed = true;
                if !self.errored_or_reset && self.tracker.is_valid() {
                    if let Some((b, d)) = self.download.finish() {
                        let _ = self.tracker.commit_stream_sample(
                            TransferDirection::Download,
                            self.stream_obs_id,
                            b,
                            d,
                            Instant::now(),
                        );
                    }
                } else {
                    self.discard_all();
                }
            }
            Ok(chunk) => {
                if self.errored_or_reset || !self.tracker.is_valid() {
                    self.discard_all();
                } else {
                    let op_end = Instant::now();
                    if let Some((b, d)) =
                        self.download
                            .record_io(chunk.len() as u64, op_start, op_end)
                        && !self.tracker.commit_stream_sample(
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
            }
            Err(_) => self.discard_all(),
        }
        res
    }

    async fn close(&mut self) -> Result<()> {
        let res = self.inner.close().await;
        if res.is_ok() {
            self.upload_completed = true;
            self.download_completed = true;
            self.flush_completed();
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
pub(crate) struct GoodputObservingTunnel {
    inner: Box<dyn Tunnel>,
    tracker: Arc<PassiveGoodputTracker>,
    stream_verified: AtomicBool,
}

impl GoodputObservingTunnel {
    pub(crate) fn new(inner: Box<dyn Tunnel>, tracker: Arc<PassiveGoodputTracker>) -> Self {
        Self {
            inner,
            tracker,
            stream_verified: AtomicBool::new(false),
        }
    }

    fn mark_verified_stream_once(&self) {
        if !self.stream_verified.swap(true, Ordering::AcqRel) {
            let _ = self.tracker.record_verified_stream(Instant::now());
        }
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
        self.mark_verified_stream_once();
        Ok(Box::new(GoodputObservingStream::new(
            stream,
            Arc::clone(&self.tracker),
        )))
    }

    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let flow = self.inner.open_datagram(target).await?;
        self.mark_verified_stream_once();
        Ok(Box::new(GoodputObservingDatagram::new(
            flow,
            Arc::clone(&self.tracker),
        )))
    }

    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        let flow = self.inner.open_icmp(target).await?;
        self.mark_verified_stream_once();
        Ok(Box::new(GoodputObservingDatagram::new(
            flow,
            Arc::clone(&self.tracker),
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
        let route_key = self.route_key_for_uri(&parsed).as_key();

        match pref {
            TransportPref::Auto => {
                dial_auto(
                    parsed,
                    route_key,
                    cache,
                    pacer,
                    decision_log,
                    budget,
                    cancel,
                )
                .await
            }
            TransportPref::Quic => {
                let res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(ConnectionFailure::UserCancelled),
                    res = dial_quic_classified(&parsed, QUIC_EXPLICIT_TIMEOUT) => res,
                };
                if let Ok(ref tunnel) = res {
                    record_manual_active_dial(
                        &cache,
                        &route_key,
                        &parsed.server_addr,
                        AegisTier::L1QuicV2,
                        tunnel.transport_kind().unwrap_or(TransportKind::Udp),
                    );
                }
                res
            }
            TransportPref::Tcp => {
                let res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(ConnectionFailure::UserCancelled),
                    res = dial_reality_direct_classified(&parsed, &route_key, &cache, &pacer) => res,
                };
                if let Ok(ref tunnel) = res {
                    record_manual_active_dial(
                        &cache,
                        &route_key,
                        &parsed.server_addr,
                        AegisTier::L2Reality,
                        tunnel.transport_kind().unwrap_or(TransportKind::Tcp),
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
                    record_manual_active_dial(
                        &cache,
                        &route_key,
                        &parsed.server_addr,
                        AegisTier::L3MicroPool,
                        tunnel.transport_kind().unwrap_or(TransportKind::Tcp),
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
                    record_manual_active_dial(
                        &cache,
                        &route_key,
                        &parsed.server_addr,
                        AegisTier::L4DnsEmergency,
                        tunnel.transport_kind().unwrap_or(TransportKind::Udp),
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
    cache: &Arc<NetworkProfileCache>,
    pacer: &HandshakePacer,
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
            return Ok(Box::new(FreezeDetectingTunnel::new(
                Box::new(tunnel),
                Arc::clone(cache),
                route_key,
            )));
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
        cache.advance_sni(route_key);
        cache
            .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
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
                cache.mark_sni_rst(route_key);
                return Ok(Box::new(FreezeDetectingTunnel::new(
                    Box::new(tunnel),
                    Arc::clone(cache),
                    route_key,
                )));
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
                if fell_back_classic {
                    cache.mark_pq_dropped(route_key);
                }
                if escalated_desync {
                    cache.mark_sni_rst(route_key);
                }
                return Ok(Box::new(FreezeDetectingTunnel::new(
                    Box::new(tunnel),
                    Arc::clone(cache),
                    route_key,
                )));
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
    tracker: Option<QuicAttemptTracker>,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let Some(q) = parsed.quic.as_ref() else {
        return Err(ConnectionFailure::InvalidConfiguration);
    };
    let sni = q.sni.clone();
    let short_id = parsed.client.short_id;
    let conn = dial_quic_with_hooks(
        q,
        parsed.quic_hop_range,
        parsed.client.server_public,
        QUIC_DNS_RESOLVE_TIMEOUT,
        udp_timeout,
        tracker.as_ref(),
        |addr| async move { resolve_server_addrs(&addr).await },
        move |addrs, verification| async move {
            connect_quic_multi(&addrs, &sni, short_id, verification)
                .await
                .map_err(|e| classify_quic_error(&e))
        },
    )
    .await?;
    Ok(Box::new(QuicTunnel { conn }))
}

async fn dial_quic_classified(
    parsed: &RealityUri,
    timeout: Duration,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    dial_quic_classified_tracked(parsed, timeout, None).await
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

/// Record the UDP health mark for a race-budget `TimedOut` L1 QUIC attempt:
/// - If UDP never started (e.g. still resolving DNS when race budget expired): leave UDP cache
///   unchanged.
/// - If UDP dwelled for `< min_udp_dead_dwell`: mark short 45s `udp_uncertain` instead of 10m
///   `udp_dead` so a short race budget cannot poison QUIC for 10 minutes.
/// - Otherwise (`dwell >= min_udp_dead_dwell`): mark confirmed 10m `udp_dead`.
fn extract_server_addr_from_route_key(route_key: &str) -> String {
    let without_net = route_key
        .split_once("::")
        .map_or(route_key, |(_, rest)| rest);
    without_net
        .split_once("|q=")
        .map_or(without_net, |(tcp, _)| tcp)
        .to_string()
}

fn record_manual_active_dial(
    cache: &NetworkProfileCache,
    route_key: &str,
    server_addr: &str,
    tier: AegisTier,
    transport_kind: TransportKind,
) {
    let dial_generation = cache.next_connection_generation();
    cache.set_active_dial(ActiveDialInfo {
        dial_generation,
        tier,
        transport_kind,
        route_key: route_key.to_string(),
        server_addr: server_addr.to_string(),
        network_scope: cache.current_network(),
        decision_reason: Some(format!(
            "Ручной выбор транспорта: {}",
            tier.short_tier_str()
        )),
        established_at: Instant::now(),
    });
}

fn handle_l1_budget_timeout(
    route_key: &str,
    cache: &NetworkProfileCache,
    decision_log: &Arc<Mutex<DecisionLog>>,
    udp_started: bool,
    udp_dwell: Option<Duration>,
    min_udp_dead_dwell: Duration,
    winner_name: Option<&str>,
) -> String {
    if !udp_started {
        tracing::debug!(
            route = route_key,
            "overall race budget expired before L1 QUIC started UDP (e.g. DNS); leaving UDP cache unchanged"
        );
        let summary =
            "Бюджет подключения истёк до отправки UDP-пакетов L1 QUICv2; кэш UDP не изменён"
                .to_string();
        push_decision(
            decision_log,
            "udp_failure_non_blackhole",
            summary.clone(),
            Some(AegisTier::L1QuicV2.as_str().to_string()),
            None,
        );
        return summary;
    }

    let dwell = udp_dwell.unwrap_or(Duration::ZERO);
    if dwell < min_udp_dead_dwell {
        tracing::debug!(
            route = route_key,
            dwell_ms = dwell.as_millis(),
            min_dead_dwell_ms = min_udp_dead_dwell.as_millis(),
            "overall race budget expired before L1 QUIC reached full UDP dwell; marking udp_uncertain instead of udp_dead"
        );
        cache.mark_udp_uncertain(route_key);
        let summary = format!(
            "Бюджет подключения истёк до полного таймаута L1 QUICv2 ({} мс); UDP помечен неопределённым на {} с",
            dwell.as_millis(),
            UDP_UNCERTAIN_TTL.as_secs()
        );
        push_decision(
            decision_log,
            "udp_marked_uncertain",
            summary.clone(),
            winner_name
                .map(ToOwned::to_owned)
                .or_else(|| Some(AegisTier::L1QuicV2.as_str().to_string())),
            winner_name.map(|_| AegisTier::L1QuicV2.as_str().to_string()),
        );
        return summary;
    }

    tracing::debug!(
        route = route_key,
        dwell_ms = dwell.as_millis(),
        ?winner_name,
        "L1 QUICv2 timed out after sufficient UDP dwell; caching udp_dead for 10m"
    );
    cache.mark_udp_dead(route_key);
    let summary = match winner_name {
        Some(w) => format!(
            "L1 QUICv2 не ответил по UDP к дедлайну (выбран {w}); UDP помечен недоступным на 10 мин"
        ),
        None => {
            "L1 QUICv2 не ответил по UDP к дедлайну; UDP помечен недоступным на 10 мин".to_string()
        }
    };
    push_decision(
        decision_log,
        "udp_marked_dead",
        summary.clone(),
        winner_name
            .map(ToOwned::to_owned)
            .or_else(|| Some(AegisTier::L1QuicV2.as_str().to_string())),
        winner_name.map(|_| AegisTier::L1QuicV2.as_str().to_string()),
    );
    summary
}

/// Core staggered transport racing driver invoked by [`dial_auto`].
///
/// Runs [`ConnectionManager::race_transports`] with `budget` (default: 8s total, 600ms stagger,
/// 2 max concurrent), records human-readable [`DecisionEvent`]s into `decision_log`, updates
/// per-`(network, server, transport)` passive connect history, and distinguishes:
/// - `L1QuicV2` winner -> clears any UDP mark (`clear_udp_marks`).
/// - `L1QuicV2` [`CandidateStatus::CancelledByWinner`] -> marks only short 45s `udp_uncertain`
///   (if UDP packets started) and NEVER 10-minute `udp_dead`.
/// - `L1QuicV2` [`CandidateStatus::TimedOut`] -> marks `udp_uncertain` when race budget expired
///   before QUIC had sufficient UDP dwell (`< min_udp_dead_dwell`), leaves cache unchanged if UDP
///   never started (e.g. still resolving DNS), and marks 10-minute `udp_dead` only after full dwell.
/// - `L1QuicV2` [`CandidateStatus::ExplicitError`] with `failure.should_mark_udp_dead()` and
///   confirmed UDP start -> marks 10-minute `udp_dead`.
#[allow(clippy::too_many_arguments)]
async fn race_auto_candidates_tracked<F, Fut>(
    candidates: Vec<TransportCandidate>,
    route_key: &str,
    cache: &Arc<NetworkProfileCache>,
    decision_log: &Arc<Mutex<DecisionLog>>,
    budget: DialBudget,
    cancel: CancelToken,
    quic_tracker: QuicAttemptTracker,
    legacy_udp_started: Option<Arc<AtomicBool>>,
    min_udp_dead_dwell: Duration,
    dial_tier: F,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure>
where
    F: Fn(TransportCandidate) -> Fut,
    Fut: Future<Output = std::result::Result<Box<dyn Tunnel>, ConnectionFailure>> + Send + 'static,
{
    let had_quic = candidates
        .iter()
        .any(|c| c.tier == Some(AegisTier::L1QuicV2));
    let manager = ConnectionManager::with_decision_log(budget, Arc::clone(decision_log));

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
            if let Some(tier) = winner_tier {
                cache.record_transport_connect(route_key, tier, true, winner_elapsed);
            }
            for attempt in &outcome.attempts {
                if let CandidateStatus::ExplicitError(failure) = attempt.status
                    && failure.penalizes_endpoint()
                    && let Some(tier) = tier_from_name(&attempt.candidate_name)
                {
                    cache.record_transport_connect(route_key, tier, false, None);
                }
            }

            let mut dial_decision_reason: Option<String> = None;

            if winner_tier == Some(AegisTier::L1QuicV2) {
                // Defer full UDP mark clearing until the first user stream/datagram open succeeds
                // on `GoodputObservingTunnel` (downgrading `udp_dead` -> `udp_uncertain` on
                // handshake win so a handshake whose first `CONNECT` fails cannot falsely claim
                // UDP is verified/healthy).
                cache.downgrade_udp_dead_to_uncertain(route_key);
            } else if had_quic {
                let l1_attempt = outcome.attempt_of(AegisTier::L1QuicV2.as_str());
                let (udp_started, udp_dwell) =
                    resolve_udp_state(l1_attempt.and_then(|a| a.dwell_elapsed));
                match l1_attempt.map(|a| a.status) {
                    Some(CandidateStatus::CancelledByWinner) => {
                        // Losing a staggered race to a faster fallback is NOT confirmed UDP
                        // blackout: record a short 45s uncertainty mark and keep L1 eligible.
                        if udp_started {
                            tracing::debug!(
                                route = route_key,
                                winner = %outcome.winner_name,
                                elapsed_ms = outcome.elapsed.as_millis(),
                                "L1 QUICv2 cancelled by faster fallback winner; caching udp_uncertain for {}s",
                                UDP_UNCERTAIN_TTL.as_secs()
                            );
                            cache.mark_udp_uncertain(route_key);
                            let summary = format!(
                                "L1 QUICv2 отменён после победы {} ({} мс); UDP помечен неопределённым на {} с",
                                outcome.winner_name,
                                outcome.elapsed.as_millis(),
                                UDP_UNCERTAIN_TTL.as_secs()
                            );
                            push_decision(
                                decision_log,
                                "udp_marked_uncertain",
                                summary.clone(),
                                Some(outcome.winner_name.clone()),
                                Some(AegisTier::L1QuicV2.as_str().to_string()),
                            );
                            dial_decision_reason = Some(summary);
                        }
                    }
                    Some(CandidateStatus::TimedOut) => {
                        let summary = handle_l1_budget_timeout(
                            route_key,
                            cache,
                            decision_log,
                            udp_started,
                            udp_dwell,
                            min_udp_dead_dwell,
                            Some(&outcome.winner_name),
                        );
                        dial_decision_reason = Some(summary);
                    }
                    Some(CandidateStatus::ExplicitError(failure)) => {
                        if failure.should_mark_udp_dead() && udp_started {
                            tracing::debug!(
                                route = route_key,
                                ?failure,
                                winner = %outcome.winner_name,
                                "L1 QUICv2 failed with confirmed UDP blackout signature; caching udp_dead for 10m"
                            );
                            cache.mark_udp_dead(route_key);
                            let summary = format!(
                                "L1 QUICv2 не отвечает по UDP ({}); UDP помечен недоступным на 10 мин",
                                failure.as_str()
                            );
                            push_decision(
                                decision_log,
                                "udp_marked_dead",
                                summary.clone(),
                                Some(outcome.winner_name.clone()),
                                Some(AegisTier::L1QuicV2.as_str().to_string()),
                            );
                            dial_decision_reason = Some(summary);
                        } else {
                            tracing::debug!(
                                route = route_key,
                                ?failure,
                                udp_started,
                                "L1 QUICv2 failed without confirmed UDP blackout; leaving UDP cache unchanged"
                            );
                            let summary = format!(
                                "Сбой L1 QUICv2 ({}); кэш UDP не изменён",
                                failure.as_str()
                            );
                            push_decision(
                                decision_log,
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
            let wrapped = if let Some(tier) = winner_tier {
                let conn_gen = cache.next_connection_generation();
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
                let tracker =
                    PassiveGoodputTracker::bind(Arc::clone(cache), route_key, tier, conn_gen);
                cache.set_active_dial(ActiveDialInfo {
                    dial_generation: conn_gen,
                    tier,
                    transport_kind,
                    route_key: tracker.binding().route_key.clone(),
                    server_addr: extract_server_addr_from_route_key(route_key),
                    network_scope: tracker.binding().network_scope.clone(),
                    decision_reason: Some(reason),
                    established_at: Instant::now(),
                });
                Box::new(GoodputObservingTunnel::new(outcome.value, tracker)) as Box<dyn Tunnel>
            } else {
                outcome.value
            };
            Ok(wrapped)
        }
        Err(race_err) => {
            // Only mark udp_dead on an all-failed race if L1 hit a confirmed UDP blackout
            // (after sufficient UDP dwell or explicit UDP blackout error) AND no candidate
            // observed a local offline or DNS outage.
            let local_outage = race_err.attempts.iter().any(|a| {
                matches!(
                    a.status,
                    CandidateStatus::ExplicitError(
                        ConnectionFailure::NetworkUnavailable
                            | ConnectionFailure::DnsResolutionFailed
                    )
                )
            });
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
                        cache.record_transport_connect(route_key, tier, false, None);
                    }
                }
                if had_quic {
                    let l1_attempt = race_err.attempt_of(AegisTier::L1QuicV2.as_str());
                    let (udp_started, udp_dwell) =
                        resolve_udp_state(l1_attempt.and_then(|a| a.dwell_elapsed));
                    match l1_attempt.map(|a| a.status) {
                        Some(CandidateStatus::TimedOut) => {
                            let _ = handle_l1_budget_timeout(
                                route_key,
                                cache,
                                decision_log,
                                udp_started,
                                udp_dwell,
                                min_udp_dead_dwell,
                                None,
                            );
                        }
                        Some(CandidateStatus::ExplicitError(failure)) => {
                            if failure.should_mark_udp_dead() && udp_started {
                                cache.mark_udp_dead(route_key);
                                push_decision(
                                    decision_log,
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
                                    decision_log,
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
            Err(race_err.primary_failure)
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn race_auto_candidates<F, Fut>(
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
    race_auto_candidates_tracked(
        candidates,
        route_key,
        cache,
        decision_log,
        budget,
        cancel,
        QuicAttemptTracker::new(),
        Some(quic_udp_started),
        QUIC_MIN_UDP_DEAD_DWELL,
        dial_tier,
    )
    .await
}

async fn dial_auto(
    parsed: RealityUri,
    route_key: String,
    cache: Arc<NetworkProfileCache>,
    pacer: Arc<HandshakePacer>,
    decision_log: Arc<Mutex<DecisionLog>>,
    budget: DialBudget,
    cancel: CancelToken,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let candidates = build_auto_candidates(&cache, &route_key, &parsed);
    let parsed = Arc::new(parsed);
    let route_key_arc = Arc::new(route_key);
    let quic_tracker = QuicAttemptTracker::new();

    let cache_for_dial = Arc::clone(&cache);
    let pacer_for_dial = Arc::clone(&pacer);
    let route_for_dial = Arc::clone(&route_key_arc);
    let parsed_for_dial = Arc::clone(&parsed);
    let quic_tracker_for_dial = quic_tracker.clone();

    race_auto_candidates_tracked(
        candidates,
        &route_key_arc,
        &cache,
        &decision_log,
        budget,
        cancel,
        quic_tracker,
        None,
        QUIC_MIN_UDP_DEAD_DWELL,
        move |cand| {
            let parsed = Arc::clone(&parsed_for_dial);
            let route_key = Arc::clone(&route_for_dial);
            let cache = Arc::clone(&cache_for_dial);
            let pacer = Arc::clone(&pacer_for_dial);
            let quic_t = quic_tracker_for_dial.clone();

            async move {
                match cand.tier {
                    Some(AegisTier::L1QuicV2) => {
                        dial_quic_classified_tracked(&parsed, QUIC_AUTO_TIMEOUT, Some(quic_t)).await
                    }
                    Some(AegisTier::L2Reality) => {
                        dial_reality_adaptive_classified(&parsed, &route_key, &cache, &pacer).await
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
            &route_key,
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
            Duration::from_millis(80),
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
            &route_key,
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
            Duration::from_millis(80),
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
        // Genuine stall AFTER upload stops (zero TX and zero RX for > 4s, still 0 bytes recv):
        let last_tx = t0 + Duration::from_millis(127 * 50);
        assert!(
            tracker
                .is_frozen_at(last_tx + DEFAULT_FREEZE_STALL_TIMEOUT + Duration::from_millis(10)),
            "genuine stall with zero TX and zero RX after burst must still trigger freeze"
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
}
