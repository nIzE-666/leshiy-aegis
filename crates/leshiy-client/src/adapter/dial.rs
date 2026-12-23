//! `RealTransport`: dials a `leshiy://` URI to a live tunnel using the 4-tier
//! Leshiy-AEGIS adaptive fallback ladder (`L1 QUICv2 -> L2 REALITY -> L3 MicroPool -> L4 DNS`),
//! per-network isolated route health cache ([`NetworkProfileCache`]), anti-burst ClientHello
//! rate limiter ([`HandshakePacer`]), typed [`ConnectionFailure`] classification, and organic
//! 16 KiB silent-freeze detection ([`FreezeDetectingTunnel`]).

use crate::adapter::dns::DnsTunnel;
use crate::adapter::quic::QuicTunnel;
use crate::adapter::reality::RealityTunnel;
use crate::error::{ClientError, Result};
use crate::failure::{ConnectionFailure, classify_error, classify_message};
use crate::health::NetworkFingerprint;
use crate::ladder::{
    AegisTier, DEFAULT_FREEZE_MAX_BYTES, DEFAULT_FREEZE_MIN_BYTES, DEFAULT_FREEZE_STALL_TIMEOUT,
    FreezeCooldownGuard, HandshakePacer, NetworkProfileCache, SilentFreezeDetector,
};
use crate::settings::TransportPref;
use crate::stream::{DatagramFlow, ProxyStream};
use crate::transport::{Transport, Tunnel};
use async_trait::async_trait;
use bytes::Bytes;
use leshiy_quic::QuicError;
use leshiy_quic::client::{QuicConn, connect_quic_multi};
use leshiy_quic::endpoint::CertVerification;
use leshiy_quic::hopping::{PortHopConfig, PortHopper};
use leshiy_reality::client::{ClientDialOptions, connect_reality_with_options};
use leshiy_reality::config::{QuicEndpoint, RealityUri};
use leshiy_reality::error::RealityError;
use leshiy_reality::micro_pool::{MicroPoolConfig, connect_reality_micro_pool};
use leshiy_tls::desync::DesyncMode;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

const QUIC_AUTO_TIMEOUT: Duration = Duration::from_secs(3);
const QUIC_EXPLICIT_TIMEOUT: Duration = Duration::from_secs(5);
const REALITY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_HOP_INTERVAL_SECS: u64 = 60;
const QUIC_HOP_CANDIDATES_PER_ADDR: usize = 3;

static DEFAULT_PROFILE_CACHE: OnceLock<Arc<NetworkProfileCache>> = OnceLock::new();
static DEFAULT_HANDSHAKE_PACER: OnceLock<Arc<HandshakePacer>> = OnceLock::new();

fn default_profile_cache() -> Arc<NetworkProfileCache> {
    Arc::clone(DEFAULT_PROFILE_CACHE.get_or_init(|| Arc::new(NetworkProfileCache::new())))
}

fn default_handshake_pacer() -> Arc<HandshakePacer> {
    Arc::clone(DEFAULT_HANDSHAKE_PACER.get_or_init(|| Arc::new(HandshakePacer::new())))
}

// ============================================================================
// Organic 16 KiB Silent-Freeze Detection Wrapper (Stage 5.2)
// ============================================================================

struct FreezeTracker {
    detector: SilentFreezeDetector,
    bytes_sent: u64,
    bytes_recv: u64,
    sent_since_last_recv: u64,
    pending_reads: usize,
    last_progress: Instant,
    read_wait_started_at: Option<Instant>,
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
            pending_reads: 0,
            last_progress: now,
            read_wait_started_at: None,
        }
    }

    fn record_send(&mut self, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        let was_below_floor = self.bytes_sent < self.detector.min_bytes;
        self.bytes_sent = self.bytes_sent.saturating_add(bytes);
        self.sent_since_last_recv = self.sent_since_last_recv.saturating_add(bytes);

        // Keep `SilentFreezeDetector` within the freeze corridor until verified server replies
        // (`bytes_recv`) actually cross `max_bytes`, so local kernel TCP send-buffer queuing
        // cannot mask a genuine 16 KiB TSPU stall.
        if self.bytes_recv <= self.detector.max_bytes {
            let room = self
                .detector
                .max_bytes
                .saturating_sub(self.detector.bytes_moved());
            let feed = bytes.min(room);
            if feed > 0 {
                self.detector.record_bytes(feed, now);
            }
        } else {
            self.detector.record_bytes(bytes, now);
        }

        if was_below_floor || self.pending_reads == 0 {
            self.last_progress = now;
        }
    }

    fn record_recv(&mut self, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        self.bytes_recv = self.bytes_recv.saturating_add(bytes);
        self.sent_since_last_recv = self.sent_since_last_recv.saturating_sub(bytes);
        self.detector.record_bytes(bytes, now);
        self.last_progress = now;
    }

    fn enter_read(&mut self, now: Instant) {
        if self.pending_reads == 0 {
            self.read_wait_started_at = Some(now);
        }
        self.pending_reads = self.pending_reads.saturating_add(1);
    }

    fn exit_read(&mut self) {
        self.pending_reads = self.pending_reads.saturating_sub(1);
        if self.pending_reads == 0 {
            self.read_wait_started_at = None;
        }
    }

    /// Returns `true` only when real outbound data (`>= min_bytes`) has been written with
    /// unanswered bytes still expected and at least one active stream read is waiting while
    /// verified inbound traffic has not escaped the `max_bytes` 16 KiB freeze corridor.
    ///
    /// Guarantees zero false triggers on:
    /// - Idle SSH / WebSocket connections with 0 or `< min_bytes` sent;
    /// - Connections where the server already replied to everything sent;
    /// - Connections with no active stalled reader;
    /// - Connections that already received `> max_bytes` (past the TSPU 16 KiB corridor).
    fn is_corridor_armed(&self) -> bool {
        if self.pending_reads == 0 {
            return false;
        }
        if self.bytes_sent < self.detector.min_bytes {
            return false;
        }
        if self.bytes_recv > self.detector.max_bytes {
            return false;
        }
        self.sent_since_last_recv > 0 || self.bytes_sent > self.bytes_recv
    }

    fn stall_reference(&self) -> Instant {
        match self.read_wait_started_at {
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
        // Handle large buffered writes (e.g. 64 KiB queued locally) where verified replies
        // stalled inside [0..=max_bytes].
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
            tracker: Mutex::new(FreezeTracker::new(
                min_bytes,
                max_bytes,
                stall_timeout,
                Instant::now(),
            )),
        }
    }

    fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    fn record_send(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let armed_now = {
            let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.record_send(bytes, Instant::now());
            tracker.is_corridor_armed()
        };
        if armed_now {
            self.activity_notify.notify_waiters();
        }
    }

    fn record_recv(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.record_recv(bytes, Instant::now());
    }

    fn next_check_delay(&self) -> Option<Duration> {
        let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.next_check_delay(Instant::now())
    }

    fn check_and_trigger_freeze(&self) -> bool {
        if self.is_frozen() {
            return true;
        }
        let triggered = {
            let tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.is_frozen_at(Instant::now())
        };
        if triggered && !self.frozen.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                route = %self.route_key,
                "organic 16 KiB silent TCP freeze detected; caching cut_16kb for L3 MicroPool promotion"
            );
            self.cache.mark_16kb_freeze(&self.route_key);
            self.frozen_notify.notify_waiters();
        }
        triggered || self.is_frozen()
    }
}

struct PendingReadGuard<'a> {
    state: &'a FreezeState,
}

impl<'a> PendingReadGuard<'a> {
    fn enter(state: &'a FreezeState) -> Self {
        {
            let mut tracker = state.tracker.lock().unwrap_or_else(|e| e.into_inner());
            tracker.enter_read(Instant::now());
        }
        Self { state }
    }
}

impl Drop for PendingReadGuard<'_> {
    fn drop(&mut self) {
        let mut tracker = self.state.tracker.lock().unwrap_or_else(|e| e.into_inner());
        tracker.exit_read();
    }
}

struct FreezeDetectingStream {
    inner: Box<dyn ProxyStream>,
    state: Arc<FreezeState>,
}

#[async_trait]
impl ProxyStream for FreezeDetectingStream {
    async fn send(&self, data: Bytes) -> Result<()> {
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        let len = data.len() as u64;
        let res = self.inner.send(data).await;
        if res.is_ok() {
            self.state.record_send(len);
        }
        res
    }

    async fn recv(&self) -> Result<Bytes> {
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }

        let _guard = PendingReadGuard::enter(&self.state);
        let inner_recv = self.inner.recv();
        tokio::pin!(inner_recv);

        loop {
            if self.state.check_and_trigger_freeze() {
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
                        () = self.state.frozen_notify.notified() => {
                            return Err(ClientError::Io(std::io::Error::new(
                                ErrorKind::TimedOut,
                                "16 KiB silent TCP freeze detected",
                            )));
                        }
                        res = &mut inner_recv => {
                            if let Ok(ref chunk) = res && !chunk.is_empty() {
                                self.state.record_recv(chunk.len() as u64);
                            }
                            return res;
                        }
                        () = self.state.activity_notify.notified() => {
                            continue;
                        }
                    }
                }
                Some(wait_dur) => {
                    tokio::select! {
                        biased;
                        () = self.state.frozen_notify.notified() => {
                            return Err(ClientError::Io(std::io::Error::new(
                                ErrorKind::TimedOut,
                                "16 KiB silent TCP freeze detected",
                            )));
                        }
                        res = &mut inner_recv => {
                            if let Ok(ref chunk) = res && !chunk.is_empty() {
                                self.state.record_recv(chunk.len() as u64);
                            }
                            return res;
                        }
                        () = tokio::time::sleep(wait_dur) => {
                            if self.state.check_and_trigger_freeze() {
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

    async fn close(&self) -> Result<()> {
        self.inner.close().await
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
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        let inner = self.inner.open(target).await?;
        Ok(Box::new(FreezeDetectingStream {
            inner,
            state: Arc::clone(&self.state),
        }))
    }

    async fn open_datagram(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        self.inner.open_datagram(target).await
    }

    async fn open_icmp(&self, target: &str) -> Result<Box<dyn DatagramFlow>> {
        if self.state.is_frozen() {
            return Err(ClientError::Io(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "tunnel frozen at 16 KiB",
            )));
        }
        self.inner.open_icmp(target).await
    }

    async fn closed(&self) {
        if self.state.is_frozen() {
            return;
        }
        let notified = self.state.frozen_notify.notified();
        tokio::pin!(notified);
        if self.state.is_frozen() {
            return;
        }
        tokio::select! {
            () = self.inner.closed() => {}
            () = &mut notified => {}
        }
    }

    fn rtt_micros(&self) -> Option<u64> {
        self.inner.rtt_micros()
    }
}

// ============================================================================
// Production RealTransport
// ============================================================================

/// The production transport: dials real QUICv2 / REALITY / Micro-Pool / DNS connections
/// using the 4-tier AEGIS adaptive ladder, per-network [`NetworkProfileCache`], and
/// [`HandshakePacer`].
///
/// Optionally carries injected `cache`, `pacer`, and `network_id` via [`Self::with_cache`] /
/// [`Self::with_network`]; when omitted (e.g. [`RealTransport::default()`] or the
/// [`RealTransport`] value constant), uses the shared process-wide cache and pacer so adaptive
/// state persists across reconnects while staying isolated per network scope.
#[derive(Debug, Default, Clone)]
pub struct RealTransport {
    cache: Option<Arc<NetworkProfileCache>>,
    pacer: Option<Arc<HandshakePacer>>,
    network_id: Option<String>,
}

/// Value-namespace constant preserving 100% source compatibility with existing callers
/// written against the original unit struct (`RealTransport.dial(...)`,
/// `spawn_supervisor(RealTransport, ...)`, `ReconnectingTunnel::spawn(RealTransport, ...)`).
#[allow(non_upper_case_globals)]
pub const RealTransport: RealTransport = RealTransport {
    cache: None,
    pacer: None,
    network_id: None,
};

impl RealTransport {
    /// Construct a [`RealTransport`] backed by explicit [`NetworkProfileCache`] and
    /// [`HandshakePacer`] instances (recommended for multi-network setups and tests).
    pub fn with_cache(cache: Arc<NetworkProfileCache>, pacer: Arc<HandshakePacer>) -> Self {
        Self {
            cache: Some(cache),
            pacer: Some(pacer),
            network_id: None,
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

    /// Return the active [`NetworkProfileCache`] (injected or process-wide default).
    pub fn cache(&self) -> Arc<NetworkProfileCache> {
        self.cache.clone().unwrap_or_else(default_profile_cache)
    }

    /// Return the active [`HandshakePacer`] (injected or process-wide default).
    pub fn pacer(&self) -> Arc<HandshakePacer> {
        self.pacer.clone().unwrap_or_else(default_handshake_pacer)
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
}

#[async_trait]
impl Transport for RealTransport {
    async fn dial(&self, uri: &str, pref: TransportPref) -> Result<Box<dyn Tunnel>> {
        let parsed = RealityUri::parse(uri).map_err(|_| ClientError::ConnectFailed)?;
        let cache = self.cache();
        let pacer = self.pacer();
        let net_id = self
            .network_id
            .clone()
            .unwrap_or_else(|| cache.current_network());
        let route_key = NetworkProfileCache::route_key(Some(&net_id), &parsed.server_addr);

        match pref {
            TransportPref::Quic => dial_quic(&parsed, QUIC_EXPLICIT_TIMEOUT).await,
            TransportPref::Tcp => dial_reality_direct(&parsed, &route_key, &cache, &pacer).await,
            TransportPref::MicroPool => dial_micro_pool(&parsed, &route_key, &cache, &pacer).await,
            TransportPref::Dns => dial_dns(&parsed).await,
            TransportPref::Auto => dial_auto(&parsed, &route_key, &cache, &pacer).await,
        }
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
        _ => RealityDialFailure::Other,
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

async fn dial_reality_once(
    parsed: &RealityUri,
    route_key: &str,
    sni: &str,
    opts: ClientDialOptions,
    pacer: &HandshakePacer,
) -> std::result::Result<RealityTunnel, RealityDialFailure> {
    let _permit = pacer.acquire(route_key).await;
    let mut cfg = parsed.client.clone();
    cfg.sni = sni.to_string();
    match tokio::time::timeout(
        REALITY_CONNECT_TIMEOUT,
        connect_reality_with_options(&parsed.server_addr, cfg, opts),
    )
    .await
    {
        Ok(Ok(conn)) => Ok(RealityTunnel { conn }),
        Ok(Err(err)) => Err(classify_reality_error(&err)),
        Err(_) => Err(RealityDialFailure::Timeout),
    }
}

async fn dial_reality_direct(
    parsed: &RealityUri,
    route_key: &str,
    cache: &NetworkProfileCache,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let sni = cache.select_sni(route_key, &parsed.sni_pool, &parsed.client.sni);
    let tunnel = dial_reality_once(parsed, route_key, sni, opts, pacer)
        .await
        .map_err(|_| ClientError::ConnectFailed)?;
    Ok(Box::new(tunnel))
}

async fn dial_reality_adaptive(
    parsed: &RealityUri,
    route_key: &str,
    cache: &Arc<NetworkProfileCache>,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let guard = FreezeCooldownGuard::new(Arc::clone(cache), route_key);
    let initial_opts = ClientDialOptions {
        profile: cache.effective_profile(route_key, parsed),
        desync: cache.effective_desync(route_key, parsed),
        aegis_mux: true,
    };
    let initial_sni = cache
        .select_sni(route_key, &parsed.sni_pool, &parsed.client.sni)
        .to_string();

    let first_err =
        match dial_reality_once(parsed, route_key, &initial_sni, initial_opts.clone(), pacer).await
        {
            Ok(tunnel) => return Ok(Box::new(tunnel)),
            Err(e) => e,
        };

    // Fast fail on closed port so Auto escalates straight to the next tier.
    if first_err == RealityDialFailure::ConnectionRefused {
        return Err(ClientError::ConnectFailed);
    }

    let has_alt_sni = parsed.sni_pool.len() > 1;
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
        if let Ok(tunnel) =
            dial_reality_once(parsed, route_key, &next_sni, desync_opts, pacer).await
        {
            cache.mark_sni_rst(route_key);
            return Ok(Box::new(tunnel));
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

    if meaningful_change
        && let Ok(tunnel) =
            dial_reality_once(parsed, route_key, &next_sni, fallback_opts, pacer).await
    {
        if fell_back_classic {
            cache.mark_pq_dropped(route_key);
        }
        if escalated_desync {
            cache.mark_sni_rst(route_key);
        }
        return Ok(Box::new(tunnel));
    }

    Err(ClientError::ConnectFailed)
}

async fn dial_micro_pool(
    parsed: &RealityUri,
    route_key: &str,
    cache: &NetworkProfileCache,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let _permit = pacer.acquire(route_key).await;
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

    let conn = tokio::time::timeout(
        REALITY_CONNECT_TIMEOUT,
        connect_reality_micro_pool(&parsed.server_addr, cfg, opts, pool),
    )
    .await
    .map_err(|_| ClientError::ConnectFailed)?
    .map_err(|_| ClientError::ConnectFailed)?;
    Ok(Box::new(RealityTunnel { conn }))
}

async fn dial_dns(parsed: &RealityUri) -> Result<Box<dyn Tunnel>> {
    let dns = parsed.dns.as_ref().ok_or(ClientError::ConnectFailed)?;
    let tunnel = tokio::time::timeout(
        DNS_CONNECT_TIMEOUT,
        DnsTunnel::connect_with_fallback(dns, Some(&parsed.server_addr)),
    )
    .await
    .map_err(|_| ClientError::ConnectFailed)??;
    Ok(Box::new(tunnel))
}

async fn dial_quic_classified(
    parsed: &RealityUri,
    timeout: Duration,
) -> std::result::Result<Box<dyn Tunnel>, ConnectionFailure> {
    let Some(q) = parsed.quic.as_ref() else {
        return Err(ConnectionFailure::InvalidConfiguration);
    };
    let conn = tokio::time::timeout(
        timeout,
        connect_quic_classified(
            q,
            parsed.client.short_id,
            parsed.quic_hop_range,
            parsed.client.server_public,
        ),
    )
    .await
    .map_err(|_| ConnectionFailure::Timeout)??;
    Ok(Box::new(QuicTunnel { conn }))
}

async fn dial_quic(parsed: &RealityUri, timeout: Duration) -> Result<Box<dyn Tunnel>> {
    dial_quic_classified(parsed, timeout)
        .await
        .map_err(|_| ClientError::ConnectFailed)
}

async fn dial_auto(
    parsed: &RealityUri,
    route_key: &str,
    cache: &Arc<NetworkProfileCache>,
    pacer: &HandshakePacer,
) -> Result<Box<dyn Tunnel>> {
    let plan = cache.recommended_plan(route_key, parsed);
    for tier in plan {
        match tier {
            AegisTier::L1QuicV2 => match dial_quic_classified(parsed, QUIC_AUTO_TIMEOUT).await {
                Ok(tunnel) => return Ok(tunnel),
                Err(failure) => {
                    if failure.should_mark_udp_dead() {
                        tracing::debug!(
                            route = route_key,
                            ?failure,
                            "L1 QUICv2 failed with UDP blackout signature; caching udp_dead for 10m and escalating"
                        );
                        cache.mark_udp_dead(route_key);
                    } else {
                        tracing::debug!(
                            route = route_key,
                            ?failure,
                            "L1 QUICv2 failed without UDP blackout signature; not marking udp_dead"
                        );
                    }
                    if matches!(
                        failure,
                        ConnectionFailure::AuthenticationFailed
                            | ConnectionFailure::CertificateMismatch
                    ) {
                        return Err(ClientError::ConnectFailed);
                    }
                }
            },
            AegisTier::L2Reality => {
                if let Ok(tunnel) = dial_reality_adaptive(parsed, route_key, cache, pacer).await {
                    // Stage 5.2: wrap TCP REALITY tunnel in FreezeDetectingTunnel so genuine
                    // ~16 KiB silent freezes are detected organically during real traffic and
                    // immediately promote reconnects straight to L3 Micro-Session Pool.
                    return Ok(Box::new(FreezeDetectingTunnel::new(
                        tunnel,
                        Arc::clone(cache),
                        route_key,
                    )));
                }
            }
            AegisTier::L3MicroPool => {
                if let Ok(tunnel) = dial_micro_pool(parsed, route_key, cache, pacer).await {
                    return Ok(tunnel);
                }
            }
            AegisTier::L4DnsEmergency => {
                if let Ok(tunnel) = dial_dns(parsed).await {
                    return Ok(tunnel);
                }
            }
        }
    }
    Err(ClientError::ConnectFailed)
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

async fn connect_quic_classified(
    q: &QuicEndpoint,
    short_id: [u8; 8],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
) -> std::result::Result<QuicConn, ConnectionFailure> {
    // M2: never silently fall back to public-CA validation. The QUIC transport's
    // only strong server binding is the cert pin (qcert=); without it, anyone who
    // can present a publicly-trusted cert for the SNI could terminate the tunnel.
    // Refuse the unpinned QUIC path so dial() falls back to the pinned REALITY
    // transport instead of downgrading.
    let Some(pin) = q.cert_sha256 else {
        return Err(ConnectionFailure::InvalidConfiguration);
    };
    let verification = CertVerification::Pinned(pin);
    let base_addrs: Vec<SocketAddr> = tokio::net::lookup_host(&q.addr)
        .await
        .map_err(|io| classify_error(&io))?
        .collect();
    if base_addrs.is_empty() {
        return Err(ConnectionFailure::DnsResolutionFailed);
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let addrs = build_quic_candidate_addrs(&base_addrs, hop_range, server_public, now_secs);
    connect_quic_multi(&addrs, &q.sni, short_id, verification)
        .await
        .map_err(|e| classify_quic_error(&e))
}

#[cfg(test)]
async fn connect_quic_from(
    q: &QuicEndpoint,
    short_id: [u8; 8],
    hop_range: Option<(u16, u16)>,
    server_public: [u8; 32],
) -> Result<QuicConn> {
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
}
