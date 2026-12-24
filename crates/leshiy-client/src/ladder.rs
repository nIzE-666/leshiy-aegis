//! Leshiy-AEGIS 4-tier adaptive fallback ladder, per-network route health cache,
//! 16 KiB silent-freeze detector, and anti-burst / anti-flap dial guards.
//!
//! ## Escalation tiers ([`AegisTier`])
//! 1. [`AegisTier::L1QuicV2`] — RFC 9369 QUICv2 (with optional deterministic port hopping).
//! 2. [`AegisTier::L2Reality`] — REALITY TLS 1.3 with coherent browser fingerprints,
//!    PQ -> Classic fallback (never "Frankenstein"), and rootless DPI desync.
//! 3. [`AegisTier::L3MicroPool`] — `<14 KiB` REALITY Micro-Session Pool over Session
//!    Continuity defeating TSPU's 16 KiB mid-stream TCP freeze.
//! 4. [`AegisTier::L4DnsEmergency`] — Multipath UDP/53 + RFC 7766 TCP/53 emergency tunnel.

use crate::health::{DecisionEvent, DecisionLog, NetworkFingerprint, TransportKind};
use leshiy_quic::client::QuicAddrCacheUpdate;
use leshiy_reality::config::RealityUri;
use leshiy_tls::desync::DesyncMode;
use leshiy_tls::fingerprint::Profile;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Initial anonymized network scope prefix used before an explicit OS network fingerprint is set.
pub const DEFAULT_NETWORK_SCOPE: &str = "net-0";

/// TTL for remembering that UDP/QUIC is blackholed on a route (10 minutes).
pub const UDP_DEAD_TTL: Duration = Duration::from_secs(10 * 60);
/// Short TTL for remembering that UDP/QUIC lost a staggered race (cancelled by a faster fallback
/// winner) without confirmed UDP blackout (45 seconds). Unlike [`UDP_DEAD_TTL`], this mark does
/// NOT remove [`AegisTier::L1QuicV2`] from subsequent plans.
pub const UDP_UNCERTAIN_TTL: Duration = Duration::from_secs(45);
/// TTL for remembering that long TCP flows freeze near 16 KiB on a route (2 hours).
pub const CUT_16KB_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// TTL for remembering that 2-segment post-quantum ClientHellos are dropped (2 hours).
pub const PQ_DROPPED_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// TTL for remembering that plaintext SNI triggers DPI TCP RST (2 hours).
pub const SNI_RST_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// TTL for TSPU's 120-second behavioral freeze window (**Anti-Flap Shield**).
/// While active, TLS fingerprint switching is prohibited to avoid a 600-second penalty.
pub const FREEZE_COOLDOWN_TTL: Duration = Duration::from_secs(120);

/// Minimum payload volume (256 KiB) required before a passive transfer window counts as a
/// goodput observation, ensuring idle or small interactive streams never count as slow.
pub const MIN_PASSIVE_GOODPUT_BYTES: u64 = 256 * 1024;
/// Minimum total observations required per transport before passive history can re-rank `Auto` tiers.
pub const TRANSPORT_HISTORY_MIN_OBS: u32 = 3;
/// Minimum independent qualified goodput observations (`>= 256 KiB` each) required on both
/// incumbent and challenger before passive goodput can override base transport priority.
pub const TRANSPORT_HISTORY_MIN_GOODPUT_OBS: usize = 3;
/// Expiry window for per-`(network, server, transport)` passive transport history (2 hours).
pub const TRANSPORT_HISTORY_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// Maximum number of recent passive goodput samples retained per `(route, tier)` entry.
pub const TRANSPORT_HISTORY_MAX_SAMPLES: usize = 16;
/// Maximum number of timestamped connect/stall events retained per `(route, tier)` entry.
pub const TRANSPORT_HISTORY_MAX_EVENTS: usize = 64;
/// Minimum relative score advantage (20%) required by hysteresis before promoting a non-default
/// tier ahead of the incumbent tier in `Auto` ranking.
pub const TRANSPORT_HISTORY_HYSTERESIS_RATIO: f64 = 0.20;
/// Maximum number of `(route_key, tier)` passive history entries retained in memory.
pub const MAX_TRANSPORT_HISTORY_ENTRIES: usize = 256;
/// Maximum number of per-route [`RouteHealth`] entries retained in memory across roaming networks.
pub const MAX_ROUTE_HEALTH_ENTRIES: usize = 256;
/// High safety cap on per-route monotonic `attempt_id` watermarks retained within a single
/// `network_epoch`. Route-health LRU eviction (`MAX_ROUTE_HEALTH_ENTRIES = 256`) never touches
/// this map; if pathological flooding ever exceeds this ceiling within a single epoch, the
/// evicted watermark raises `evicted_floor` so no evicted older `attempt_id` can ever pass (R4-06).
pub const MAX_COMMITTED_ATTEMPT_WATERMARKS: usize = 8192;
/// Maximum idle gap between consecutive chunks before an incomplete passive goodput window is
/// closed/discarded so idle periods never depress measured throughput.
pub const PASSIVE_GOODPUT_IDLE_GAP: Duration = Duration::from_secs(2);
/// Maximum wall-clock span of a single passive goodput accumulation window before an incomplete
/// (`< 256 KiB`) trickle is discarded as interactive/idle traffic.
pub const PASSIVE_GOODPUT_MAX_WINDOW: Duration = Duration::from_secs(10);
/// Minimum active interval before a long-running stream emits an intermediate periodic goodput
/// sample (preventing a single burst from manufacturing multiple correlated samples).
pub const PASSIVE_GOODPUT_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum first-chunk wait duration on a download stream that is still counted as active transfer
/// rather than server think-time (TTFB).
pub const PASSIVE_GOODPUT_FIRST_RECV_ACTIVE_MAX: Duration = Duration::from_millis(100);

/// Default maximum simultaneous TLS dial attempts per server (anti-burst guard).
pub const DEFAULT_MAX_CONCURRENT_DIALS: usize = 2;
/// Default minimum spacing between TLS ClientHello starts to a server (anti-"Siberian" freeze).
pub const DEFAULT_MIN_HELLO_SPACING: Duration = Duration::from_millis(450);

/// Default lower byte threshold of the TSPU 16 KiB silent-freeze corridor (10 KiB).
pub const DEFAULT_FREEZE_MIN_BYTES: u64 = 10 * 1024;
/// Default upper byte threshold of the TSPU 16 KiB silent-freeze corridor (32 KiB).
pub const DEFAULT_FREEZE_MAX_BYTES: u64 = 32 * 1024;
/// Default silence timeout inside the 16 KiB corridor before declaring a freeze (4 seconds).
pub const DEFAULT_FREEZE_STALL_TIMEOUT: Duration = Duration::from_secs(4);

/// Transport tier in the Leshiy-AEGIS 4-tier adaptive fallback ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum AegisTier {
    /// Tier 1: RFC 9369 QUICv2 (UDP, optional deterministic port hopping).
    L1QuicV2,
    /// Tier 2: REALITY TLS 1.3 (TCP, browser fingerprint + optional rootless desync).
    L2Reality,
    /// Tier 3: `<14 KiB` REALITY Micro-Session Pool over Session Continuity.
    L3MicroPool,
    /// Tier 4: Emergency Multipath UDP/53 + RFC 7766 TCP/53 DNS tunnel.
    L4DnsEmergency,
}

impl AegisTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1QuicV2 => "l1_quic_v2",
            Self::L2Reality => "l2_reality",
            Self::L3MicroPool => "l3_micro_pool",
            Self::L4DnsEmergency => "l4_dns_emergency",
        }
    }

    /// Canonical compact wire identifier for telemetry (`"quic"`, `"reality"`, `"micropool"`, `"dns"`).
    pub const fn short_tier_str(self) -> &'static str {
        match self {
            Self::L1QuicV2 => "quic",
            Self::L2Reality => "reality",
            Self::L3MicroPool => "micropool",
            Self::L4DnsEmergency => "dns",
        }
    }
}

impl fmt::Display for AegisTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cached per-route DPI/middlebox health state with independent TTLs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteHealth {
    /// Until this instant, UDP/QUIC is confirmed blocked -> skip L1 without a 3s timeout.
    pub udp_dead_until: Option<Instant>,
    /// Until this instant, UDP/QUIC lost a staggered race without confirmed blackout -> keep L1
    /// eligible on subsequent connections while exposing telemetry to the user.
    pub udp_uncertain_until: Option<Instant>,
    /// Until this instant, TCP connections freeze around 16 KiB -> jump directly to L3.
    pub cut_16kb_until: Option<Instant>,
    /// Until this instant, PQ multi-segment ClientHellos are dropped -> use coherent classic profile.
    pub pq_dropped_until: Option<Instant>,
    /// Until this instant, SNI inspection injects RST -> enable `DesyncMode::Combined`.
    pub sni_rst_until: Option<Instant>,
    /// Until this instant, a 120s TSPU behavioral freeze cooldown is active (Anti-Flap Shield).
    pub freeze_cooldown_until: Option<Instant>,
    /// Rotating index into `RealityUri::sni_pool`.
    pub sni_cursor: usize,
    /// TLS profile locked while `freeze_cooldown_until` is active.
    pub locked_profile: Option<String>,
}

impl RouteHealth {
    pub fn is_udp_dead(&self, now: Instant) -> bool {
        self.udp_dead_until.is_some_and(|until| now < until)
    }

    pub fn is_udp_uncertain(&self, now: Instant) -> bool {
        self.udp_uncertain_until.is_some_and(|until| now < until)
    }

    /// Return the active UDP mark (`"dead"` takes precedence over `"uncertain"`) and its
    /// remaining TTL, or `None` if neither mark is currently active.
    pub fn udp_mark(&self, now: Instant) -> Option<(&'static str, Duration)> {
        if let Some(until) = self.udp_dead_until
            && now < until
        {
            return Some(("dead", until.saturating_duration_since(now)));
        }
        if let Some(until) = self.udp_uncertain_until
            && now < until
        {
            return Some(("uncertain", until.saturating_duration_since(now)));
        }
        None
    }

    pub fn is_16kb_cut(&self, now: Instant) -> bool {
        self.cut_16kb_until.is_some_and(|until| now < until)
    }

    pub fn is_pq_dropped(&self, now: Instant) -> bool {
        self.pq_dropped_until.is_some_and(|until| now < until)
    }

    pub fn is_sni_rst(&self, now: Instant) -> bool {
        self.sni_rst_until.is_some_and(|until| now < until)
    }

    pub fn is_freeze_cooldown(&self, now: Instant) -> bool {
        self.freeze_cooldown_until.is_some_and(|until| now < until)
    }

    pub fn has_any_active_mark(&self, now: Instant) -> bool {
        self.is_udp_dead(now)
            || self.is_udp_uncertain(now)
            || self.is_16kb_cut(now)
            || self.is_pq_dropped(now)
            || self.is_sni_rst(now)
            || self.is_freeze_cooldown(now)
    }
}

/// Maximum number of in-flight provisional goodput entries retained per `(route, tier)`.
const MAX_PROVISIONAL_GOODPUT_SAMPLES: usize = 128;

#[derive(Clone, Debug)]
struct RouteHealthRecord {
    health: RouteHealth,
    udp_mark_token: u64,
    last_touched: Instant,
}

impl RouteHealthRecord {
    fn new(now: Instant) -> Self {
        Self {
            health: RouteHealth::default(),
            udp_mark_token: 0,
            last_touched: now,
        }
    }
}

/// Non-evictable per-epoch monotonic `attempt_id` watermark table stored separately from the
/// bounded 256-entry [`RouteHealthRecord`] LRU so route-health eviction or per-route
/// `clear_network` can never allow an older in-flight dial attempt to overwrite a newer committed
/// dial (R4-06 / M4).
#[derive(Clone, Debug, Default)]
struct CommittedAttemptWatermarks {
    epoch: u64,
    by_route: HashMap<String, u64>,
    evicted_floor: u64,
}

impl CommittedAttemptWatermarks {
    fn reset_for_epoch(&mut self, new_epoch: u64) {
        if self.epoch != new_epoch {
            self.epoch = new_epoch;
            self.by_route.clear();
            self.evicted_floor = 0;
        }
    }

    fn is_stale(&mut self, epoch: u64, resolved_route: &str, attempt_id: u64) -> bool {
        if epoch < self.epoch {
            return true;
        }
        if epoch > self.epoch {
            self.reset_for_epoch(epoch);
        }
        let route_watermark = self.by_route.get(resolved_route).copied().unwrap_or(0);
        attempt_id <= route_watermark.max(self.evicted_floor)
    }

    fn record(&mut self, epoch: u64, resolved_route: String, attempt_id: u64) {
        if epoch < self.epoch {
            return;
        }
        if epoch > self.epoch {
            self.reset_for_epoch(epoch);
        }
        if let Some(existing) = self.by_route.get_mut(&resolved_route) {
            if attempt_id > *existing {
                *existing = attempt_id;
            }
            return;
        }
        if self.by_route.len() >= MAX_COMMITTED_ATTEMPT_WATERMARKS
            && let Some((oldest_key, oldest_id)) = self
                .by_route
                .iter()
                .min_by_key(|(_, id)| **id)
                .map(|(k, id)| (k.clone(), *id))
        {
            self.by_route.remove(&oldest_key);
            self.evicted_floor = self.evicted_floor.max(oldest_id);
        }
        self.by_route.insert(resolved_route, attempt_id);
    }
}

/// Typed, secret-free route identity scoping cached impairments and passive history by
/// `(network_scope, server_addr, quic_addr, quic_hop_range)`.
///
/// Including the QUIC endpoint ensures UDP/QUIC marks or history for one QUIC endpoint never
/// contaminate a different QUIC endpoint that shares the same REALITY TCP fallback address.
/// Never contains public keys, short IDs, certificate pins, or DNS PSKs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RouteKey {
    pub network_scope: String,
    pub server_addr: String,
    pub quic_addr: Option<String>,
    pub quic_hop_range: Option<(u16, u16)>,
}

impl RouteKey {
    /// Construct a typed secret-free [`RouteKey`].
    pub fn new(
        network_scope: impl Into<String>,
        server_addr: impl Into<String>,
        quic_addr: Option<String>,
        quic_hop_range: Option<(u16, u16)>,
    ) -> Self {
        let scope = network_scope.into().trim().to_string();
        let network_scope = if scope.is_empty() {
            DEFAULT_NETWORK_SCOPE.to_string()
        } else {
            scope
        };
        let quic_addr = quic_addr
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let quic_hop_range = quic_addr.as_ref().and(quic_hop_range);
        Self {
            network_scope,
            server_addr: server_addr.into().trim().to_string(),
            quic_addr,
            quic_hop_range,
        }
    }

    /// Derive a typed, secret-free [`RouteKey`] from a parsed [`RealityUri`] and network scope.
    pub fn from_uri(network_scope: impl Into<String>, uri: &RealityUri) -> Self {
        let quic_addr = uri
            .quic
            .as_ref()
            .map(|q| q.addr.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::new(
            network_scope,
            uri.server_addr.clone(),
            quic_addr,
            uri.quic_hop_range,
        )
    }

    /// Canonical string representation used as map key inside [`NetworkProfileCache`].
    pub fn as_key(&self) -> String {
        match (&self.quic_addr, self.quic_hop_range) {
            (Some(q), Some((lo, hi))) => {
                format!(
                    "{}::{}|q={q}|qh={lo}-{hi}",
                    self.network_scope, self.server_addr
                )
            }
            (Some(q), None) => format!("{}::{}|q={q}", self.network_scope, self.server_addr),
            (None, _) => format!("{}::{}", self.network_scope, self.server_addr),
        }
    }
}

impl fmt::Display for RouteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_key())
    }
}

/// Direction of a passively observed transfer sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferDirection {
    Download,
    Upload,
}

/// Fixed identity binding a passive goodput sampler to one live connection generation on one
/// `(network_scope, route_key, tier)`. Any reconnect or network change invalidates this binding
/// so in-progress samples are discarded instead of polluting another route or network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoodputBinding {
    pub network_scope: String,
    pub network_epoch: u64,
    pub route_key: String,
    pub tier: AegisTier,
    pub connection_generation: u64,
}

/// Passive per-direction monotonic transfer window for a single stream or datagram flow.
///
/// Tracks confirmed transferred bytes over active monotonic intervals while ignoring idle gaps,
/// server think-time (TTFB), and tiny/interactive transfers below [`MIN_PASSIVE_GOODPUT_BYTES`].
#[derive(Clone, Debug)]
pub struct DirectionalGoodputWindow {
    direction: TransferDirection,
    window_start: Option<Instant>,
    last_activity: Option<Instant>,
    bytes: u64,
    active_elapsed: Duration,
}

impl DirectionalGoodputWindow {
    pub fn new(direction: TransferDirection) -> Self {
        Self {
            direction,
            window_start: None,
            last_activity: None,
            bytes: 0,
            active_elapsed: Duration::ZERO,
        }
    }

    /// Discard any in-progress accumulation without emitting a sample.
    pub fn reset(&mut self) {
        self.window_start = None;
        self.last_activity = None;
        self.bytes = 0;
        self.active_elapsed = Duration::ZERO;
    }

    fn take_qualified_if_ready(&mut self) -> Option<(u64, Duration)> {
        let ready = self.bytes >= MIN_PASSIVE_GOODPUT_BYTES && !self.active_elapsed.is_zero();
        let sample = ready.then_some((self.bytes, self.active_elapsed));
        self.reset();
        sample
    }

    /// Record a confirmed I/O operation spanning `[op_start, op_end]` that moved `bytes` payload
    /// bytes. Returns a qualified `(bytes, active_duration)` sample whenever a completed burst or
    /// sustained periodic interval crosses [`MIN_PASSIVE_GOODPUT_BYTES`].
    pub fn record_io(
        &mut self,
        bytes: u64,
        op_start: Instant,
        op_end: Instant,
    ) -> Option<(u64, Duration)> {
        if bytes == 0 {
            return None;
        }
        let op_end = op_end.max(op_start);
        let op_dur = op_end.saturating_duration_since(op_start);
        let mut emitted = None;

        // If an existing window was interrupted by an app idle gap between calls, long peer
        // silence inside an already-blocked download `recv()`, or exceeded the max trickle window,
        // flush it if it already reached >= 256 KiB; otherwise discard it as idle/interactive.
        if let (Some(win_start), Some(last_act)) = (self.window_start, self.last_activity) {
            let app_idle_gap = op_start.saturating_duration_since(last_act);
            let window_age = op_end.saturating_duration_since(win_start);
            let peer_silence = self.direction == TransferDirection::Download
                && op_dur > PASSIVE_GOODPUT_IDLE_GAP
                && bytes < MIN_PASSIVE_GOODPUT_BYTES;
            if app_idle_gap > PASSIVE_GOODPUT_IDLE_GAP
                || peer_silence
                || (window_age > PASSIVE_GOODPUT_MAX_WINDOW
                    && self.bytes < MIN_PASSIVE_GOODPUT_BYTES)
            {
                emitted = self.take_qualified_if_ready();
            }
        }

        if self.window_start.is_none() {
            match self.direction {
                TransferDirection::Upload => {
                    // Uploads have no server think-time before send() completes: count full active
                    // write duration directly.
                    self.window_start = Some(op_start);
                    self.last_activity = Some(op_end);
                    self.bytes = bytes;
                    self.active_elapsed = op_dur;
                }
                TransferDirection::Download => {
                    if bytes >= MIN_PASSIVE_GOODPUT_BYTES && op_dur <= PASSIVE_GOODPUT_MAX_WINDOW {
                        // Single large read carrying >= 256 KiB within the active window bound.
                        self.window_start = Some(op_start);
                        self.last_activity = Some(op_end);
                        self.bytes = bytes;
                        self.active_elapsed = op_dur;
                    } else if op_dur <= PASSIVE_GOODPUT_FIRST_RECV_ACTIVE_MAX {
                        // Prompt first chunk (no significant idle/TTFB wait): count from op_start.
                        self.window_start = Some(op_start);
                        self.last_activity = Some(op_end);
                        self.bytes = bytes;
                        self.active_elapsed = op_dur;
                    } else {
                        // First chunk waited >100ms (may include idle read or server TTFB): anchor
                        // active streaming timing from chunk 1 arrival without counting think-time.
                        self.window_start = Some(op_end);
                        self.last_activity = Some(op_end);
                        self.bytes = 0;
                        self.active_elapsed = Duration::ZERO;
                    }
                }
            }
        } else if self.last_activity.is_some() {
            // Only count the active I/O duration `op_dur` of this call rather than `op_end - last_act`
            // so application idle time between consecutive I/O calls never contaminates measured
            // transport throughput while genuine in-call peer/network wait (`<= IDLE_GAP`) does.
            if self.bytes == 0 {
                self.window_start = Some(op_start);
            }
            self.bytes = self.bytes.saturating_add(bytes);
            self.active_elapsed = self.active_elapsed.saturating_add(op_dur);
            self.last_activity = Some(op_end);
        }

        // For long-running continuous transfers, emit independent periodic samples once both
        // >= 256 KiB and >= PASSIVE_GOODPUT_SAMPLE_INTERVAL (1s) have elapsed.
        if emitted.is_none()
            && self.bytes >= MIN_PASSIVE_GOODPUT_BYTES
            && self.active_elapsed >= PASSIVE_GOODPUT_SAMPLE_INTERVAL
        {
            emitted = self.take_qualified_if_ready();
        }

        emitted
    }

    /// Finalize the window on clean stream EOF / half-close / graceful drop, returning a sample
    /// only if `>= 256 KiB` were transferred over a non-zero monotonic active interval.
    pub fn finish(&mut self) -> Option<(u64, Duration)> {
        self.take_qualified_if_ready()
    }
}

/// Thread-safe tunnel-scoped passive goodput recorder bound to one live connection generation.
#[derive(Debug)]
pub struct PassiveGoodputTracker {
    cache: Arc<NetworkProfileCache>,
    binding: GoodputBinding,
    activated: AtomicBool,
    invalidated: AtomicBool,
    /// Exact UDP mark token owned by this connection generation (if any), ensuring first
    /// verified stream/datagram only clears the exact mark observed/downgraded by this dial and
    /// never wipes a fresher concurrent UDP failure.
    expected_udp_mark_token: Mutex<Option<u64>>,
}

impl PassiveGoodputTracker {
    /// Bind a new passive goodput tracker to `(route_key, tier, connection_generation)` under the
    /// cache's current network scope and epoch, superseding any prior connection generation on
    /// `route_key`.
    pub fn bind(
        cache: Arc<NetworkProfileCache>,
        route_key: impl Into<String>,
        tier: AegisTier,
        connection_generation: u64,
    ) -> Arc<Self> {
        let resolved_route = cache.resolve_key(&route_key.into());
        let (network_scope, network_epoch) = cache.current_network_state();
        let observed_udp_token = cache.udp_mark_token(&resolved_route);
        cache.register_active_connection_generation(
            &resolved_route,
            connection_generation,
            network_epoch,
        );
        Arc::new(Self {
            cache,
            binding: GoodputBinding {
                network_scope,
                network_epoch,
                route_key: resolved_route,
                tier,
                connection_generation,
            },
            activated: AtomicBool::new(true),
            invalidated: AtomicBool::new(false),
            expected_udp_mark_token: Mutex::new(Some(observed_udp_token)),
        })
    }

    /// Construct a deferred (unactivated) tracker bound to the exact `(network_scope,
    /// network_epoch, route_key)` snapshotted at dial start without mutating cache state yet.
    /// Activated atomically only when the corresponding [`DeferredDialCommit`] is committed inside
    /// `publish_guard`.
    pub fn new_pending(
        cache: Arc<NetworkProfileCache>,
        snapshot: &DialSnapshot,
        tier: AegisTier,
        connection_generation: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            cache,
            binding: GoodputBinding {
                network_scope: snapshot.network_scope.clone(),
                network_epoch: snapshot.network_epoch,
                route_key: snapshot.route_key.clone(),
                tier,
                connection_generation,
            },
            activated: AtomicBool::new(false),
            invalidated: AtomicBool::new(false),
            expected_udp_mark_token: Mutex::new(None),
        })
    }

    fn activate(&self, expected_udp_mark_token: Option<u64>) {
        *self
            .expected_udp_mark_token
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = expected_udp_mark_token;
        self.activated.store(true, Ordering::Release);
    }

    pub fn binding(&self) -> &GoodputBinding {
        &self.binding
    }

    /// Mark this tracker invalid (e.g. tunnel dropped or closed) so all in-progress stream samples
    /// are discarded rather than committed.
    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Release);
    }

    /// Returns `true` iff this connection generation is activated and still live on the exact
    /// network scope and epoch it was bound to.
    pub fn is_valid(&self) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        self.cache.is_goodput_binding_valid(&self.binding)
    }

    /// Allocate a fresh monotonic stream/transfer observation ID for deduplicating periodic
    /// emissions from a single stream into at most one vote per `(stream_obs_id, direction)`.
    pub fn next_stream_obs_id(&self) -> u64 {
        self.cache.next_stream_observation_id()
    }

    /// Commit a qualified passive goodput sample if and only if the binding is still valid.
    pub fn commit_sample(
        &self,
        direction: TransferDirection,
        bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        self.cache
            .record_transport_goodput_bound(&self.binding, direction, bytes, duration, now)
    }

    /// Commit or update a per-stream qualified passive goodput sample in place so one long stream
    /// contributes at most one independent vote per direction.
    pub fn commit_stream_sample(
        &self,
        direction: TransferDirection,
        stream_obs_id: u64,
        bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        self.cache.record_transport_goodput_bound_stream(
            &self.binding,
            direction,
            Some(stream_obs_id),
            bytes,
            duration,
            now,
        )
    }

    /// Record a tentative/provisional in-flight periodic goodput chunk for `(stream_obs_id,
    /// direction)` WITHOUT promoting it into ranking samples or positive timestamps until the
    /// direction reaches clean completion via [`Self::finalize_stream_sample`].
    pub fn record_provisional_stream_sample(
        &self,
        direction: TransferDirection,
        stream_obs_id: u64,
        bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        self.cache.record_provisional_goodput_bound_stream(
            &self.binding,
            direction,
            stream_obs_id,
            bytes,
            duration,
            now,
        )
    }

    /// Promote any provisional in-flight goodput accumulated for `(stream_obs_id, direction)`
    /// combined with an optional final tail window into at most ONE committed ranking vote on
    /// clean direction completion (EOF / `shutdown_write` / `close`).
    pub fn finalize_stream_sample(
        &self,
        direction: TransferDirection,
        stream_obs_id: u64,
        tail: Option<(u64, Duration)>,
        now: Instant,
    ) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        self.cache
            .finalize_stream_goodput_bound(&self.binding, direction, stream_obs_id, tail, now)
    }

    /// Retract any provisional or committed goodput sample (and any goodput-dependent positive
    /// event/timestamp attributed solely to `stream_obs_id`) for an incomplete direction dropped
    /// abnormally without clean EOF / write-finish.
    pub fn discard_stream_direction(&self, stream_obs_id: u64, direction: TransferDirection) {
        self.cache
            .discard_stream_direction_bound(&self.binding, stream_obs_id, direction);
    }

    /// Remove any provisional or committed sample AND any dependent positive/verified event
    /// attributed to `stream_obs_id` when that stream errors or resets.
    pub fn discard_stream_sample(&self, stream_obs_id: u64) {
        self.cache
            .discard_stream_goodput_bound(&self.binding, stream_obs_id);
    }

    /// Record a peer-confirmed verified stream/datagram exchange on this live tunnel connection,
    /// deduplicated per unique `stream_obs_id`, promoting the tier to verified live status and
    /// (for L1 QUICv2) clearing ONLY the exact UDP mark token observed/owned by this connection.
    pub fn record_verified_stream_for_id(&self, stream_obs_id: u64, now: Instant) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        let expected_token = *self
            .expected_udp_mark_token
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.cache.record_transport_verified_stream_bound_for_id(
            &self.binding,
            Some(stream_obs_id),
            expected_token,
            now,
        )
    }

    /// Record the first verified stream/datagram open on this live tunnel connection, promoting
    /// the tier to verified live status and (for L1 QUICv2) clearing deferred UDP marks.
    pub fn record_verified_stream(&self, now: Instant) -> bool {
        if !self.activated.load(Ordering::Acquire) || self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        let expected_token = *self
            .expected_udp_mark_token
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.cache.record_transport_verified_stream_bound_for_id(
            &self.binding,
            None,
            expected_token,
            now,
        )
    }
}

/// A single passively observed goodput sample for one independent transfer/stream and direction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GoodputSample {
    pub timestamp: Instant,
    pub mbps: f64,
    pub stream_obs_id: Option<u64>,
    pub bytes: u64,
    pub duration: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamAttributedTimestamp {
    stream_obs_id: Option<u64>,
    timestamp: Instant,
}

/// Bounded per-`(network, server, transport)` passive observation record stored inside
/// [`NetworkProfileCache`].
#[derive(Clone, Debug)]
pub struct TransportHistoryEntry {
    pub connect_successes: u32,
    pub connect_failures: u32,
    pub stalls: u32,
    pub connect_rtt_ewma_ms: Option<f64>,
    pub download_goodput_samples: VecDeque<GoodputSample>,
    pub upload_goodput_samples: VecDeque<GoodputSample>,
    pub last_updated: Instant,
    pub last_positive_at: Option<Instant>,
    pub last_dial_at: Option<Instant>,
    pub last_peer_confirm_at: Option<Instant>,
    pub last_useful_data_at: Option<Instant>,
    provisional_goodput_samples: HashMap<(u64, TransferDirection), GoodputSample>,
    connect_success_events: VecDeque<Instant>,
    connect_failure_events: VecDeque<Instant>,
    stall_events: VecDeque<Instant>,
    verified_stream_events: VecDeque<StreamAttributedTimestamp>,
    useful_data_events: VecDeque<StreamAttributedTimestamp>,
    connect_rtt_updated_at: Option<Instant>,
}

#[derive(Clone, Debug)]
struct DetailedTransportSummary {
    summary: TransportHistorySummary,
    score_without_goodput: f64,
    score_with_download: Option<f64>,
    score_with_upload: Option<f64>,
    score_with_both: Option<f64>,
}

impl TransportHistoryEntry {
    fn new(now: Instant) -> Self {
        Self {
            connect_successes: 0,
            connect_failures: 0,
            stalls: 0,
            connect_rtt_ewma_ms: None,
            download_goodput_samples: VecDeque::with_capacity(TRANSPORT_HISTORY_MAX_SAMPLES),
            upload_goodput_samples: VecDeque::with_capacity(TRANSPORT_HISTORY_MAX_SAMPLES),
            last_updated: now,
            last_positive_at: None,
            last_dial_at: None,
            last_peer_confirm_at: None,
            last_useful_data_at: None,
            provisional_goodput_samples: HashMap::new(),
            connect_success_events: VecDeque::with_capacity(8),
            connect_failure_events: VecDeque::with_capacity(8),
            stall_events: VecDeque::with_capacity(4),
            verified_stream_events: VecDeque::with_capacity(8),
            useful_data_events: VecDeque::with_capacity(8),
            connect_rtt_updated_at: None,
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_updated) >= TRANSPORT_HISTORY_TTL
    }

    fn prune_ts_queue(q: &mut VecDeque<Instant>, now: Instant) {
        while let Some(&ts) = q.front() {
            if now.saturating_duration_since(ts) >= TRANSPORT_HISTORY_TTL {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    fn prune_attributed_queue(q: &mut VecDeque<StreamAttributedTimestamp>, now: Instant) {
        q.retain(|ev| now.saturating_duration_since(ev.timestamp) < TRANSPORT_HISTORY_TTL);
    }

    fn push_ts_bounded(q: &mut VecDeque<Instant>, ts: Instant) {
        while q.len() >= TRANSPORT_HISTORY_MAX_EVENTS {
            q.pop_front();
        }
        q.push_back(ts);
    }

    fn upsert_attributed_ts(
        q: &mut VecDeque<StreamAttributedTimestamp>,
        stream_obs_id: Option<u64>,
        ts: Instant,
    ) {
        if let Some(id) = stream_obs_id
            && let Some(pos) = q.iter().position(|ev| ev.stream_obs_id == Some(id))
        {
            q.remove(pos);
        }
        while q.len() >= TRANSPORT_HISTORY_MAX_EVENTS {
            q.pop_front();
        }
        q.push_back(StreamAttributedTimestamp {
            stream_obs_id,
            timestamp: ts,
        });
    }

    fn recompute_timestamps(&mut self) {
        self.last_dial_at = self.connect_success_events.iter().copied().max();
        self.last_peer_confirm_at = self
            .verified_stream_events
            .iter()
            .map(|ev| ev.timestamp)
            .max();
        self.last_useful_data_at = self.useful_data_events.iter().map(|ev| ev.timestamp).max();
        self.last_positive_at = match (self.last_peer_confirm_at, self.last_useful_data_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }

    fn upsert_provisional_sample(
        &mut self,
        stream_obs_id: u64,
        direction: TransferDirection,
        transferred_bytes: u64,
        duration: Duration,
        mbps: f64,
        now: Instant,
    ) {
        let key = (stream_obs_id, direction);
        if let Some(existing) = self.provisional_goodput_samples.get_mut(&key) {
            existing.bytes = existing.bytes.saturating_add(transferred_bytes);
            existing.duration = existing.duration.saturating_add(duration);
            if !existing.duration.is_zero() {
                let combined_mbps =
                    (existing.bytes as f64) * 8.0 / existing.duration.as_secs_f64() / 1_000_000.0;
                if combined_mbps.is_finite() && combined_mbps > 0.0 {
                    existing.mbps = combined_mbps;
                }
            }
            existing.timestamp = now;
            return;
        }
        if self.provisional_goodput_samples.len() >= MAX_PROVISIONAL_GOODPUT_SAMPLES {
            self.provisional_goodput_samples
                .retain(|_, s| now.saturating_duration_since(s.timestamp) < TRANSPORT_HISTORY_TTL);
            while self.provisional_goodput_samples.len() >= MAX_PROVISIONAL_GOODPUT_SAMPLES {
                let Some(oldest) = self
                    .provisional_goodput_samples
                    .iter()
                    .min_by_key(|(_, s)| s.timestamp)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                self.provisional_goodput_samples.remove(&oldest);
            }
        }
        self.provisional_goodput_samples.insert(
            key,
            GoodputSample {
                timestamp: now,
                mbps,
                stream_obs_id: Some(stream_obs_id),
                bytes: transferred_bytes,
                duration,
            },
        );
    }

    fn upsert_directional_sample(
        samples: &mut VecDeque<GoodputSample>,
        stream_obs_id: Option<u64>,
        transferred_bytes: u64,
        duration: Duration,
        mbps: f64,
        now: Instant,
    ) {
        if let Some(id) = stream_obs_id
            && let Some(pos) = samples.iter().position(|s| s.stream_obs_id == Some(id))
            && let Some(mut existing) = samples.remove(pos)
        {
            existing.bytes = existing.bytes.saturating_add(transferred_bytes);
            existing.duration = existing.duration.saturating_add(duration);
            if !existing.duration.is_zero() {
                let combined_mbps =
                    (existing.bytes as f64) * 8.0 / existing.duration.as_secs_f64() / 1_000_000.0;
                if combined_mbps.is_finite() && combined_mbps > 0.0 {
                    existing.mbps = combined_mbps;
                }
            }
            existing.timestamp = now;
            samples.push_back(existing);
            return;
        }
        while samples.len() >= TRANSPORT_HISTORY_MAX_SAMPLES {
            samples.pop_front();
        }
        samples.push_back(GoodputSample {
            timestamp: now,
            mbps,
            stream_obs_id,
            bytes: transferred_bytes,
            duration,
        });
    }

    fn remove_stream_direction_samples(
        &mut self,
        stream_obs_id: u64,
        direction: TransferDirection,
    ) {
        self.provisional_goodput_samples
            .remove(&(stream_obs_id, direction));
        match direction {
            TransferDirection::Download => {
                self.download_goodput_samples
                    .retain(|s| s.stream_obs_id != Some(stream_obs_id));
            }
            TransferDirection::Upload => {
                self.upload_goodput_samples
                    .retain(|s| s.stream_obs_id != Some(stream_obs_id));
            }
        }
        let still_has_committed = self
            .download_goodput_samples
            .iter()
            .any(|s| s.stream_obs_id == Some(stream_obs_id))
            || self
                .upload_goodput_samples
                .iter()
                .any(|s| s.stream_obs_id == Some(stream_obs_id));
        if !still_has_committed {
            self.useful_data_events
                .retain(|ev| ev.stream_obs_id != Some(stream_obs_id));
        }
        self.recompute_timestamps();
    }

    fn remove_stream_samples(&mut self, stream_obs_id: u64) {
        self.provisional_goodput_samples
            .remove(&(stream_obs_id, TransferDirection::Download));
        self.provisional_goodput_samples
            .remove(&(stream_obs_id, TransferDirection::Upload));
        self.download_goodput_samples
            .retain(|s| s.stream_obs_id != Some(stream_obs_id));
        self.upload_goodput_samples
            .retain(|s| s.stream_obs_id != Some(stream_obs_id));
        self.useful_data_events
            .retain(|ev| ev.stream_obs_id != Some(stream_obs_id));
        self.verified_stream_events
            .retain(|ev| ev.stream_obs_id != Some(stream_obs_id));
        self.recompute_timestamps();
    }

    fn prune_samples(&mut self, now: Instant) {
        self.download_goodput_samples
            .retain(|s| now.saturating_duration_since(s.timestamp) < TRANSPORT_HISTORY_TTL);
        self.upload_goodput_samples
            .retain(|s| now.saturating_duration_since(s.timestamp) < TRANSPORT_HISTORY_TTL);
        self.provisional_goodput_samples
            .retain(|_, s| now.saturating_duration_since(s.timestamp) < TRANSPORT_HISTORY_TTL);
        Self::prune_ts_queue(&mut self.connect_success_events, now);
        Self::prune_ts_queue(&mut self.connect_failure_events, now);
        Self::prune_ts_queue(&mut self.stall_events, now);
        Self::prune_attributed_queue(&mut self.verified_stream_events, now);
        Self::prune_attributed_queue(&mut self.useful_data_events, now);
        if self
            .connect_rtt_updated_at
            .is_some_and(|ts| now.saturating_duration_since(ts) >= TRANSPORT_HISTORY_TTL)
        {
            self.connect_rtt_ewma_ms = None;
            self.connect_rtt_updated_at = None;
        }
        self.connect_successes = self.connect_success_events.len() as u32;
        self.connect_failures = self.connect_failure_events.len() as u32;
        self.stalls = self.stall_events.len() as u32;
        self.recompute_timestamps();
    }

    fn active_event_count(q: &VecDeque<Instant>, now: Instant) -> u32 {
        q.iter()
            .filter(|&&ts| now.saturating_duration_since(ts) < TRANSPORT_HISTORY_TTL)
            .count() as u32
    }

    fn active_attributed_count(q: &VecDeque<StreamAttributedTimestamp>, now: Instant) -> u32 {
        q.iter()
            .filter(|ev| now.saturating_duration_since(ev.timestamp) < TRANSPORT_HISTORY_TTL)
            .count() as u32
    }

    fn latest_active_ts(q: &VecDeque<Instant>, now: Instant) -> Option<Instant> {
        q.iter()
            .copied()
            .filter(|&ts| now.saturating_duration_since(ts) < TRANSPORT_HISTORY_TTL)
            .max()
    }

    fn latest_active_attributed_ts(
        q: &VecDeque<StreamAttributedTimestamp>,
        now: Instant,
    ) -> Option<Instant> {
        q.iter()
            .map(|ev| ev.timestamp)
            .filter(|&ts| now.saturating_duration_since(ts) < TRANSPORT_HISTORY_TTL)
            .max()
    }

    fn active_directional_samples(samples: &VecDeque<GoodputSample>, now: Instant) -> Vec<f64> {
        samples
            .iter()
            .filter(|s| now.saturating_duration_since(s.timestamp) < TRANSPORT_HISTORY_TTL)
            .map(|s| s.mbps)
            .collect()
    }

    fn median_of(values: &mut [f64]) -> Option<f64> {
        if values.is_empty() {
            return None;
        }
        values.sort_by(f64::total_cmp);
        let mid = values.len() / 2;
        if values.len() % 2 == 1 {
            Some(values[mid])
        } else {
            Some((values[mid - 1] + values[mid]) / 2.0)
        }
    }

    fn goodput_points(mbps: f64) -> f64 {
        40.0 * (mbps / (mbps + 15.0))
    }

    fn summarize_detailed(
        &self,
        tier: AegisTier,
        now: Instant,
    ) -> Option<DetailedTransportSummary> {
        if self.is_expired(now) {
            return None;
        }
        let active_successes = Self::active_event_count(&self.connect_success_events, now);
        let active_failures = Self::active_event_count(&self.connect_failure_events, now);
        let active_stalls = Self::active_event_count(&self.stall_events, now);
        let active_verified_streams =
            Self::active_attributed_count(&self.verified_stream_events, now);
        let active_useful_data_events =
            Self::active_attributed_count(&self.useful_data_events, now);
        let last_dial_at = Self::latest_active_ts(&self.connect_success_events, now);
        let last_peer_confirm_at =
            Self::latest_active_attributed_ts(&self.verified_stream_events, now);
        let last_useful_data_at = Self::latest_active_attributed_ts(&self.useful_data_events, now);
        let active_rtt = self
            .connect_rtt_updated_at
            .filter(|&ts| now.saturating_duration_since(ts) < TRANSPORT_HISTORY_TTL)
            .and(self.connect_rtt_ewma_ms);

        let mut active_dl = Self::active_directional_samples(&self.download_goodput_samples, now);
        let mut active_ul = Self::active_directional_samples(&self.upload_goodput_samples, now);
        let download_goodput_sample_count = active_dl.len();
        let upload_goodput_sample_count = active_ul.len();
        let goodput_sample_count =
            download_goodput_sample_count.saturating_add(upload_goodput_sample_count);

        let median_download_goodput_mbps = Self::median_of(&mut active_dl);
        let median_upload_goodput_mbps = Self::median_of(&mut active_ul);
        let median_goodput_mbps =
            if download_goodput_sample_count >= TRANSPORT_HISTORY_MIN_GOODPUT_OBS {
                median_download_goodput_mbps
            } else if upload_goodput_sample_count >= TRANSPORT_HISTORY_MIN_GOODPUT_OBS {
                median_upload_goodput_mbps
            } else {
                median_download_goodput_mbps.or(median_upload_goodput_mbps)
            };

        let observations = active_successes
            .saturating_add(active_failures)
            .saturating_add(active_stalls)
            .saturating_add(goodput_sample_count as u32);
        if observations == 0 && active_verified_streams == 0 && active_useful_data_events == 0 {
            return None;
        }

        let connect_total = active_successes.saturating_add(active_failures);
        let connect_pts = if connect_total > 0 {
            35.0 * (f64::from(active_successes) / f64::from(connect_total))
        } else {
            35.0
        };

        let stability_denom = active_successes
            .saturating_add(goodput_sample_count as u32)
            .saturating_add(active_stalls)
            .max(1);
        let stall_ratio = (f64::from(active_stalls) / f64::from(stability_denom)).min(1.0);
        let stability_pts = 25.0 * (1.0 - stall_ratio) * 0.7_f64.powi(active_stalls.min(6) as i32);

        // RTT contributes at most 10 pts (healthy non-goodput range [60..70], max ratio 1.167 < 1.20),
        // guaranteeing handshake RTT alone can NEVER flip base transport priority without either
        // reliability/stall degradation or >= TRANSPORT_HISTORY_MIN_GOODPUT_OBS independent
        // same-direction goodput samples.
        let rtt_pts = if let Some(rtt_ms) = active_rtt {
            10.0 * (100.0 / (100.0 + rtt_ms.max(0.0)))
        } else {
            5.0
        };
        let score_without_goodput = (connect_pts + stability_pts + rtt_pts).clamp(0.0, 100.0);

        let dl_pts = (download_goodput_sample_count >= TRANSPORT_HISTORY_MIN_GOODPUT_OBS)
            .then_some(median_download_goodput_mbps)
            .flatten()
            .map(Self::goodput_points);
        let ul_pts = (upload_goodput_sample_count >= TRANSPORT_HISTORY_MIN_GOODPUT_OBS)
            .then_some(median_upload_goodput_mbps)
            .flatten()
            .map(Self::goodput_points);

        let score_with_download =
            dl_pts.map(|pts| (connect_pts + stability_pts + pts).clamp(0.0, 100.0));
        let score_with_upload =
            ul_pts.map(|pts| (connect_pts + stability_pts + pts).clamp(0.0, 100.0));
        let score_with_both = match (dl_pts, ul_pts) {
            (Some(d), Some(u)) => {
                Some((connect_pts + stability_pts + 0.5 * (d + u)).clamp(0.0, 100.0))
            }
            _ => None,
        };

        let score = score_with_both
            .or(score_with_download)
            .or(score_with_upload)
            .unwrap_or(score_without_goodput);
        let summary = TransportHistorySummary {
            tier,
            observations,
            connect_successes: active_successes,
            connect_failures: active_failures,
            stalls: active_stalls,
            verified_streams: active_verified_streams,
            connect_rtt_ewma_ms: active_rtt,
            median_goodput_mbps,
            goodput_sample_count,
            median_download_goodput_mbps,
            download_goodput_sample_count,
            median_upload_goodput_mbps,
            upload_goodput_sample_count,
            last_dial_at,
            last_peer_confirm_at,
            last_useful_data_at,
            score,
        };
        Some(DetailedTransportSummary {
            summary,
            score_without_goodput,
            score_with_download,
            score_with_upload,
            score_with_both,
        })
    }

    fn summarize(&self, tier: AegisTier, now: Instant) -> Option<TransportHistorySummary> {
        self.summarize_detailed(tier, now).map(|d| d.summary)
    }
}

/// Read-only snapshot summary of passive observations for one `(network, server, transport)` key.
#[derive(Clone, Debug, PartialEq)]
pub struct TransportHistorySummary {
    pub tier: AegisTier,
    pub observations: u32,
    pub connect_successes: u32,
    pub connect_failures: u32,
    pub stalls: u32,
    pub verified_streams: u32,
    pub connect_rtt_ewma_ms: Option<f64>,
    pub median_goodput_mbps: Option<f64>,
    pub goodput_sample_count: usize,
    pub median_download_goodput_mbps: Option<f64>,
    pub download_goodput_sample_count: usize,
    pub median_upload_goodput_mbps: Option<f64>,
    pub upload_goodput_sample_count: usize,
    pub last_dial_at: Option<Instant>,
    pub last_peer_confirm_at: Option<Instant>,
    pub last_useful_data_at: Option<Instant>,
    pub score: f64,
}

fn beats_with_hysteresis(challenger_score: f64, incumbent_score: f64) -> bool {
    let threshold = (incumbent_score * (1.0 + TRANSPORT_HISTORY_HYSTERESIS_RATIO)).max(10.0);
    challenger_score >= threshold
}

/// Thread-safe cache of per-network / per-server DPI observations (`RouteHealth`) and bounded
/// passive transport history, keyed by `"{network_sig}::{server_addr}"`.
///
/// Bare `server_addr` keys are automatically scoped under the active network identifier
/// (`DEFAULT_NETWORK_SCOPE` initially, or the fingerprint/generation set via
/// [`Self::set_network`], [`Self::set_network_fingerprint`], or [`Self::on_network_changed`])
/// so mobile and Wi-Fi observations never contaminate each other.
/// Snapshot of the most recently established dial on a [`NetworkProfileCache`].
///
/// Carries the exact active [`AegisTier`] (`L1QuicV2`, `L2Reality`, `L3MicroPool`,
/// `L4DnsEmergency`), monotonic `dial_generation`, secret-free route key / server address,
/// active network scope, and the decision reason emitted specifically for this dial generation
/// so telemetry never displays stale explanations from previous connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDialInfo {
    pub dial_generation: u64,
    pub tier: AegisTier,
    pub transport_kind: TransportKind,
    pub route_key: String,
    pub server_addr: String,
    pub network_scope: String,
    pub decision_reason: Option<String>,
    pub established_at: Instant,
}

/// Immutable context snapshotted atomically at the start of a dial attempt so all resulting
/// cache/history/UDP-mark/generation side effects can be deferred and committed atomically only
/// if the snapshotted `network_epoch` (and observed UDP mark token) are still current.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialSnapshot {
    pub network_scope: String,
    pub network_epoch: u64,
    pub route_key: String,
    pub server_addr: String,
    pub attempt_id: u64,
    pub observed_udp_mark_token: u64,
}

/// Deferred UDP route-health transition produced by an Auto race dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredUdpAction {
    None,
    /// L1 handshake succeeded: downgrade `udp_dead` -> `udp_uncertain` ONLY if the route's
    /// current UDP mark token still equals `snapshot.observed_udp_mark_token`.
    DowngradeDeadToUncertain,
    /// L1 lost race or short-dwell budget expired: mark 45s `udp_uncertain`.
    MarkUncertain,
    /// L1 confirmed UDP blackout after sufficient dwell or blackout error: mark 10m `udp_dead`.
    MarkDead,
}

/// Deferred REALITY TLS/DPI health observations collected during an adaptive L2 dial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeferredRealityHealthUpdates {
    pub advance_sni: bool,
    pub mark_sni_rst: bool,
    pub mark_pq_dropped: bool,
}

/// Deferred live-tunnel binding state applied atomically upon dial publication.
#[derive(Clone, Debug)]
pub struct DeferredDialSuccess {
    pub tracker: Option<Arc<PassiveGoodputTracker>>,
    pub active_dial: ActiveDialInfo,
    pub register_generation: bool,
}

/// Self-contained bundle of ALL side effects produced by a single dial attempt (connect history,
/// token-guarded UDP mark transitions, REALITY health marks, active route generation binding,
/// `ActiveDialInfo`, and staged `DecisionLog` events).
///
/// Deferred inside [`capture_deferred_dial`] so [`crate::ReconnectingTunnel`] (and `runner.rs`)
/// can commit them atomically under `publish_guard` iff `network_epoch` has not changed, or
/// discard them completely without mutating any shared state if stale.
pub struct DeferredDialCommit {
    pub cache: Arc<NetworkProfileCache>,
    pub decision_log: Option<Arc<Mutex<DecisionLog>>>,
    pub staged_decisions: Vec<DecisionEvent>,
    pub snapshot: DialSnapshot,
    pub connect_records: Vec<(AegisTier, bool, Option<Duration>)>,
    pub udp_action: DeferredUdpAction,
    pub reality_updates: DeferredRealityHealthUpdates,
    pub quic_addr_update: Option<QuicAddrCacheUpdate>,
    pub success: Option<DeferredDialSuccess>,
}

/// Error returned by [`DeferredDialCommit::apply_if_epoch_current`] when either the cache's
/// `network_epoch` advanced OR a newer `attempt_id` already committed on the same route within
/// the same epoch before this staged dial result could be committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaleDialEpoch;

impl fmt::Display for StaleDialEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dial result discarded because network_epoch or committed attempt_id advanced")
    }
}

impl std::error::Error for StaleDialEpoch {}

impl DeferredDialCommit {
    /// Atomically validate `snapshot.network_epoch` and commit all staged side effects under
    /// `NetworkProfileCache`'s strict lock hierarchy.
    ///
    /// Returns:
    /// - `Ok(Some(dial_generation))` when a successful dial committed;
    /// - `Ok(None)` when a failed dial's side effects committed on the current epoch;
    /// - `Err(StaleDialEpoch)` when `network_epoch` had already advanced (ZERO side effects
    ///   applied and any pending goodput tracker invalidated).
    pub fn apply_if_epoch_current(self) -> std::result::Result<Option<u64>, StaleDialEpoch> {
        let cache = Arc::clone(&self.cache);
        cache.apply_deferred_dial_commit(self)
    }

    /// Discard all staged side effects without mutating any cache or log state and invalidate any
    /// pending [`PassiveGoodputTracker`].
    pub fn discard(self) {
        if let Some(success) = self.success
            && let Some(tracker) = success.tracker
        {
            tracker.invalidate();
        }
    }
}

tokio::task_local! {
    static DEFERRED_DIAL_SLOT: Arc<Mutex<Option<DeferredDialCommit>>>;
}

/// Execute `fut` inside a task-local deferred-dial capture scope so any [`RealTransport`] dial
/// inside `fut` stages its [`DeferredDialCommit`] instead of mutating [`NetworkProfileCache`] /
/// [`DecisionLog`] eagerly before the caller's `publish_guard` verifies `network_epoch`.
pub async fn capture_deferred_dial<F, R>(fut: F) -> (R, Option<DeferredDialCommit>)
where
    F: Future<Output = R>,
{
    let slot: Arc<Mutex<Option<DeferredDialCommit>>> = Arc::new(Mutex::new(None));
    let res = DEFERRED_DIAL_SLOT.scope(Arc::clone(&slot), fut).await;
    let commit = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    (res, commit)
}

/// Stage `commit` into the enclosing [`capture_deferred_dial`] scope when present, or apply it
/// immediately (for standalone callers dialing outside `ReconnectingTunnel`), still enforcing
/// atomic `network_epoch` and UDP-token validation.
pub fn stage_or_commit_deferred_dial(
    commit: DeferredDialCommit,
) -> std::result::Result<Option<u64>, StaleDialEpoch> {
    let mut commit_opt = Some(commit);
    let captured = DEFERRED_DIAL_SLOT.try_with(|slot| {
        if let Some(c) = commit_opt.take() {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = guard.replace(c) {
                prev.discard();
            }
        }
    });
    if captured.is_ok() {
        return Ok(None);
    }
    match commit_opt {
        Some(c) => c.apply_if_epoch_current(),
        None => Ok(None),
    }
}

#[derive(Clone, Debug)]
struct StoredActiveDial {
    info: ActiveDialInfo,
    network_epoch: u64,
}

#[derive(Clone, Debug)]
pub struct NetworkProfileCache {
    entries: Arc<Mutex<HashMap<String, RouteHealthRecord>>>,
    transport_history: Arc<Mutex<HashMap<(String, AegisTier), TransportHistoryEntry>>>,
    active_network: Arc<Mutex<String>>,
    generation: Arc<AtomicU64>,
    network_epoch: Arc<AtomicU64>,
    connection_generation: Arc<AtomicU64>,
    stream_observation_id: Arc<AtomicU64>,
    udp_mark_seq: Arc<AtomicU64>,
    dial_attempt_id: Arc<AtomicU64>,
    committed_attempt_watermarks: Arc<Mutex<CommittedAttemptWatermarks>>,
    active_route_generations: Arc<Mutex<HashMap<String, (u64, u64)>>>,
    active_dial: Arc<Mutex<Option<StoredActiveDial>>>,
}

impl Default for NetworkProfileCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkProfileCache {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            transport_history: Arc::new(Mutex::new(HashMap::new())),
            active_network: Arc::new(Mutex::new(DEFAULT_NETWORK_SCOPE.to_string())),
            generation: Arc::new(AtomicU64::new(0)),
            network_epoch: Arc::new(AtomicU64::new(0)),
            connection_generation: Arc::new(AtomicU64::new(0)),
            stream_observation_id: Arc::new(AtomicU64::new(0)),
            udp_mark_seq: Arc::new(AtomicU64::new(0)),
            dial_attempt_id: Arc::new(AtomicU64::new(0)),
            committed_attempt_watermarks: Arc::new(Mutex::new(
                CommittedAttemptWatermarks::default(),
            )),
            active_route_generations: Arc::new(Mutex::new(HashMap::new())),
            active_dial: Arc::new(Mutex::new(None)),
        }
    }

    /// Record the latest established dial snapshot (exact tier, generation, route, and reason)
    /// stamped with the cache's current `network_epoch`.
    pub fn set_active_dial(&self, info: ActiveDialInfo) {
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let epoch = self.network_epoch.load(Ordering::Acquire);
        *self.active_dial.lock().unwrap_or_else(|e| e.into_inner()) = Some(StoredActiveDial {
            info,
            network_epoch: epoch,
        });
    }

    /// Return the latest established dial snapshot, if any and still belonging to the current
    /// `network_epoch` (preventing `A -> B -> A` re-appearance of stale epoch-0 dial metadata).
    pub fn active_dial_info(&self) -> Option<ActiveDialInfo> {
        let current_epoch = self.network_epoch.load(Ordering::Acquire);
        self.active_dial
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|stored| stored.network_epoch == current_epoch)
            .map(|stored| stored.info.clone())
    }

    /// Clear the active dial snapshot (e.g. on disconnect).
    pub fn clear_active_dial(&self) {
        *self.active_dial.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Return the current monotonic network scope change epoch (incremented on every scope switch
    /// or explicit [`Self::bump_network_epoch`]).
    pub fn network_epoch(&self) -> u64 {
        self.network_epoch.load(Ordering::Acquire)
    }

    /// Unconditionally advance the monotonic `network_epoch` under the `transport_history` lock
    /// (e.g., on same-fingerprint OS network flap / DHCP renewal) so in-flight dials and stale
    /// `ActiveDialInfo` snapshots are invalidated cleanly.
    pub fn bump_network_epoch(&self) -> u64 {
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _active = self
            .active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_epoch = self.network_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.committed_attempt_watermarks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset_for_epoch(next_epoch);
        next_epoch
    }

    /// Atomically snapshot `(active_network_scope, network_epoch)`.
    pub fn current_network_state(&self) -> (String, u64) {
        let active = self
            .active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let epoch = self.network_epoch.load(Ordering::Acquire);
        (active.clone(), epoch)
    }

    /// Allocate the next monotonic connection/dial generation identifier (`>= 1`).
    pub fn next_connection_generation(&self) -> u64 {
        self.connection_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Allocate the next monotonic stream/transfer observation identifier (`>= 1`).
    pub fn next_stream_observation_id(&self) -> u64 {
        self.stream_observation_id.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Allocate the next monotonic dial attempt identifier (`>= 1`).
    pub fn next_dial_attempt_id(&self) -> u64 {
        self.dial_attempt_id.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn next_udp_mark_token(&self) -> u64 {
        self.udp_mark_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn udp_mark_token_locked(map: &HashMap<String, RouteHealthRecord>, resolved: &str) -> u64 {
        if let Some(rec) = map.get(resolved) {
            return rec.udp_mark_token;
        }
        if resolved.contains("|q=") {
            return 0;
        }
        let prefix = format!("{resolved}|q=");
        map.iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, r)| r.udp_mark_token)
            .max()
            .unwrap_or(0)
    }

    /// Return the current monotonic UDP mark token for `key` (`0` if no UDP mark was recorded).
    pub fn udp_mark_token(&self, key: &str) -> u64 {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::udp_mark_token_locked(&map, &resolved)
    }

    /// Atomically snapshot `(network_scope, network_epoch, route_key, server_addr, attempt_id,
    /// observed_udp_mark_token)` at dial start under the cache's strict lock hierarchy.
    pub fn snapshot_dial_context(
        &self,
        uri: &RealityUri,
        explicit_network: Option<&str>,
    ) -> DialSnapshot {
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let (active_scope, network_epoch) = self.current_network_state();
        let network_scope = explicit_network
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(active_scope);
        let route_key = RouteKey::from_uri(&network_scope, uri).as_key();
        let observed_udp_mark_token = Self::udp_mark_token_locked(&entries, &route_key);
        let attempt_id = self.next_dial_attempt_id();
        DialSnapshot {
            network_scope,
            network_epoch,
            route_key,
            server_addr: uri.server_addr.clone(),
            attempt_id,
            observed_udp_mark_token,
        }
    }

    /// Atomically snapshot dial context for a caller-provided route key string (used by test
    /// harnesses and direct race callers that do not pass a full [`RealityUri`]).
    pub fn snapshot_dial_context_for_key(&self, route_key: &str) -> DialSnapshot {
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let (active_scope, network_epoch) = self.current_network_state();
        let (network_scope, resolved) = if let Some((scope, _)) = route_key.split_once("::") {
            (scope.to_string(), route_key.to_string())
        } else {
            (
                active_scope.clone(),
                Self::route_key(Some(&active_scope), route_key),
            )
        };
        let without_net = resolved
            .split_once("::")
            .map_or(resolved.as_str(), |(_, rest)| rest);
        let server_addr = without_net
            .split_once("|q=")
            .map_or(without_net, |(tcp, _)| tcp)
            .to_string();
        let observed_udp_mark_token = Self::udp_mark_token_locked(&entries, &resolved);
        let attempt_id = self.next_dial_attempt_id();
        DialSnapshot {
            network_scope,
            network_epoch,
            route_key: resolved,
            server_addr,
            attempt_id,
            observed_udp_mark_token,
        }
    }

    fn insert_active_route_generation_locked(
        map: &mut HashMap<String, (u64, u64)>,
        resolved_route: &str,
        gen_id: u64,
        epoch: u64,
    ) {
        if map.len() >= MAX_ROUTE_HEALTH_ENTRIES && !map.contains_key(resolved_route) {
            map.retain(|_, &mut (_, e)| e == epoch);
            if map.len() >= MAX_ROUTE_HEALTH_ENTRIES
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (g, _))| *g)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(resolved_route.to_string(), (gen_id, epoch));
    }

    fn register_active_connection_generation(&self, resolved_route: &str, gen_id: u64, epoch: u64) {
        // Follow strict lock order: transport_history -> entries -> active_network ->
        // committed_attempt_watermarks -> active_route_generations -> active_dial.
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut map = self
            .active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::insert_active_route_generation_locked(&mut map, resolved_route, gen_id, epoch);
    }

    /// Atomically register `gen_id` as the active connection generation for `route_key` iff
    /// `expected_network_epoch` is still current and no higher generation is already active on
    /// `route_key` within that epoch (R4-06 / M4).
    pub fn register_active_connection_generation_if_epoch(
        &self,
        route_key: &str,
        gen_id: u64,
        expected_network_epoch: u64,
    ) -> bool {
        // Strict lock order: transport_history -> active_network -> active_route_generations.
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let active = self
            .active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.network_epoch.load(Ordering::Acquire) != expected_network_epoch {
            return false;
        }
        let resolved = if route_key.contains("::") {
            route_key.to_string()
        } else {
            Self::route_key(Some(&active), route_key)
        };
        let mut gens = self
            .active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&(existing_gen, existing_epoch)) = gens.get(&resolved)
            && existing_epoch == expected_network_epoch
            && existing_gen > gen_id
        {
            return false;
        }
        Self::insert_active_route_generation_locked(
            &mut gens,
            &resolved,
            gen_id,
            expected_network_epoch,
        );
        true
    }

    /// Clear the active connection generation entry for `route_key` iff it still matches
    /// `(expected_generation, expected_network_epoch)`, never disturbing a newer generation.
    pub fn invalidate_active_connection_generation_for_route(
        &self,
        route_key: &str,
        expected_generation: u64,
        expected_network_epoch: u64,
    ) {
        // Strict lock order: transport_history -> active_network -> active_route_generations.
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let resolved = if route_key.contains("::") {
            route_key.to_string()
        } else {
            let active = self
                .active_network
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Self::route_key(Some(&active), route_key)
        };
        let mut gens = self
            .active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if gens.get(&resolved).copied() == Some((expected_generation, expected_network_epoch)) {
            gens.remove(&resolved);
        }
    }

    /// Remove any active route generation entry bound to `gen_id` (e.g. when `ReconnectingTunnel`
    /// retires a disconnected tunnel or `EngineRunner::stop()` tears down the active session).
    pub fn invalidate_active_connection_generation_id(&self, gen_id: u64) {
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut gens = self
            .active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        gens.retain(|_, &mut (g, _)| g != gen_id);
    }

    /// Return the currently registered active connection generation for `route_key` on the
    /// current `network_epoch`, if any.
    pub fn active_connection_generation(&self, route_key: &str) -> Option<u64> {
        let resolved = self.resolve_key(route_key);
        let current_epoch = self.network_epoch.load(Ordering::Acquire);
        self.active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&resolved)
            .copied()
            .filter(|&(_, epoch)| epoch == current_epoch)
            .map(|(gen_id, _)| gen_id)
    }

    fn is_goodput_binding_valid_locked(&self, binding: &GoodputBinding) -> bool {
        let (scope, epoch) = self.current_network_state();
        if epoch != binding.network_epoch {
            return false;
        }
        // If route_key is scoped to the active network, ensure scope matches too.
        if binding.route_key.starts_with(&format!("{scope}::")) && scope != binding.network_scope {
            return false;
        }
        self.active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&binding.route_key)
            .copied()
            == Some((binding.connection_generation, binding.network_epoch))
    }

    fn is_goodput_binding_valid(&self, binding: &GoodputBinding) -> bool {
        self.is_goodput_binding_valid_locked(binding)
    }

    fn evict_route_health_if_needed(map: &mut HashMap<String, RouteHealthRecord>, now: Instant) {
        if map.len() < MAX_ROUTE_HEALTH_ENTRIES {
            return;
        }
        map.retain(|_, rec| rec.health.has_any_active_mark(now));
        while map.len() >= MAX_ROUTE_HEALTH_ENTRIES {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, rec)| rec.last_touched)
                .map(|(k, _)| k.clone());
            let Some(k) = oldest_key else {
                break;
            };
            map.remove(&k);
        }
    }

    fn touch_route_health_record_mut(
        map: &mut HashMap<String, RouteHealthRecord>,
        resolved: String,
        now: Instant,
    ) -> &mut RouteHealthRecord {
        if !map.contains_key(&resolved) {
            Self::evict_route_health_if_needed(map, now);
        }
        let rec = map
            .entry(resolved)
            .or_insert_with(|| RouteHealthRecord::new(now));
        rec.last_touched = now;
        rec
    }

    fn touch_route_health_mut(
        map: &mut HashMap<String, RouteHealthRecord>,
        resolved: String,
        now: Instant,
    ) -> &mut RouteHealth {
        &mut Self::touch_route_health_record_mut(map, resolved, now).health
    }

    /// Build a canonical cache key from an optional network signature (e.g. anonymized
    /// [`NetworkFingerprint`] hash) and `server_addr`.
    pub fn route_key(network_sig: Option<&str>, server_addr: &str) -> String {
        match network_sig.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sig) => format!("{sig}::{server_addr}"),
            None => server_addr.to_string(),
        }
    }

    /// Return the current active network scope identifier (default `"net-0"`).
    pub fn current_network(&self) -> String {
        self.active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Build a network-scoped route key for `server_addr` under the cache's current network.
    pub fn scoped_route_key(&self, server_addr: &str) -> String {
        let net = self.current_network();
        Self::route_key(Some(&net), server_addr)
    }

    /// Build a typed, secret-free [`RouteKey`] (including QUIC endpoint when configured) for `uri`.
    pub fn route_key_for_uri(&self, network_sig: Option<&str>, uri: &RealityUri) -> RouteKey {
        let scope = match network_sig.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sig) => sig.to_string(),
            None => self.current_network(),
        };
        RouteKey::from_uri(scope, uri)
    }

    /// Build a typed, secret-free [`RouteKey`] for `uri` under the cache's active network scope.
    pub fn scoped_route_key_for_uri(&self, uri: &RealityUri) -> RouteKey {
        self.route_key_for_uri(None, uri)
    }

    /// Derive the QUIC-qualified key string for `(key, uri)` when `key` does not already encode a
    /// QUIC endpoint and `uri` has a QUIC endpoint configured.
    fn resolve_uri_key(&self, key: &str, uri: &RealityUri) -> (String, String) {
        let bare = self.resolve_key(key);
        if bare.contains("|q=") {
            return (bare.clone(), bare);
        }
        let Some(ref q) = uri.quic else {
            return (bare.clone(), bare);
        };
        let q_addr = q.addr.trim();
        if q_addr.is_empty() {
            return (bare.clone(), bare);
        }
        let qualified = match uri.quic_hop_range {
            Some((lo, hi)) => format!("{bare}|q={q_addr}|qh={lo}-{hi}"),
            None => format!("{bare}|q={q_addr}"),
        };
        (qualified, bare)
    }

    /// Look up route health for `resolved`. When `resolved` is QUIC-qualified (`|q=`), performs a
    /// strict exact lookup so distinct QUIC endpoints sharing a TCP host never bleed into each
    /// other. When a legacy caller passes a bare TCP key without `|q=`, falls back to matching
    /// QUIC-scoped entries under the same network & TCP host prefix if exact lookup does not match.
    fn match_health_predicate(
        map: &HashMap<String, RouteHealthRecord>,
        resolved: &str,
        pred: impl Fn(&RouteHealth) -> bool,
    ) -> bool {
        if let Some(rec) = map.get(resolved)
            && pred(&rec.health)
        {
            return true;
        }
        if resolved.contains("|q=") {
            return false;
        }
        let prefix = format!("{resolved}|q=");
        map.iter()
            .any(|(k, rec)| k.starts_with(&prefix) && pred(&rec.health))
    }

    /// Switch the active network scope to `network_sig` (or allocate a fresh isolated
    /// generation `"net-<N>"` if `None`/empty). Returns the new active scope identifier.
    pub fn set_network(&self, network_sig: Option<&str>) -> String {
        let next = match network_sig.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sig) => sig.to_string(),
            None => {
                let epoch = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
                format!("net-{epoch}")
            }
        };
        // Follow strict lock order: transport_history -> active_network so network epoch transitions
        // are strictly serialized with `record_transport_goodput_with_epoch`.
        let _hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut active = self
            .active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *active != next {
            *active = next.clone();
            let next_epoch = self.network_epoch.fetch_add(1, Ordering::AcqRel) + 1;
            self.committed_attempt_watermarks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset_for_epoch(next_epoch);
        }
        next
    }

    /// Switch the active network scope to an anonymized [`NetworkFingerprint`].
    pub fn set_network_fingerprint(&self, fp: &NetworkFingerprint) -> String {
        self.set_network(Some(fp.as_str()))
    }

    /// Notify the cache that the OS network changed (e.g. Wi-Fi <-> cellular handoff).
    ///
    /// Switches to `new_network_sig` when known, or advances to a fresh isolated scope
    /// generation when `None`, ensuring prior-network impairments never leak into the new
    /// network.
    pub fn on_network_changed(&self, new_network_sig: Option<&str>) -> String {
        self.set_network(new_network_sig)
    }

    /// Resolve a caller-supplied key: explicit `"{net}::{server}"` keys are kept verbatim,
    /// while bare `server_addr` keys are scoped under the active network so two networks
    /// never collide.
    fn resolve_key(&self, key: &str) -> String {
        if key.contains("::") {
            key.to_string()
        } else {
            let net = self.current_network();
            Self::route_key(Some(&net), key)
        }
    }

    /// Record that UDP/QUIC is confirmed dead on `key` (TTL: 10 minutes).
    pub fn mark_udp_dead(&self, key: &str) {
        self.mark_udp_dead_at(key, Instant::now());
    }

    pub fn mark_udp_dead_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let rec = Self::touch_route_health_record_mut(&mut map, resolved, now);
        rec.health.udp_dead_until = Some(now + UDP_DEAD_TTL);
        rec.health.udp_uncertain_until = None;
        rec.udp_mark_token = self.next_udp_mark_token();
    }

    /// Record that UDP/QUIC lost a staggered race (cancelled by a faster fallback winner)
    /// without confirmed UDP blackout (TTL: 45 seconds). Does NOT disable L1 QUIC on the next
    /// connection attempt.
    pub fn mark_udp_uncertain(&self, key: &str) {
        self.mark_udp_uncertain_at(key, Instant::now());
    }

    pub fn mark_udp_uncertain_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let rec = Self::touch_route_health_record_mut(&mut map, resolved, now);
        rec.health.udp_uncertain_until = Some(now + UDP_UNCERTAIN_TTL);
        rec.udp_mark_token = self.next_udp_mark_token();
    }

    fn downgrade_udp_dead_if_token_locked(
        &self,
        map: &mut HashMap<String, RouteHealthRecord>,
        resolved: &str,
        observed_token: u64,
        now: Instant,
    ) -> Option<u64> {
        let current_token = Self::udp_mark_token_locked(map, resolved);
        if current_token != observed_token {
            // A fresher UDP failure/mark was recorded concurrently after this dial started:
            // never downgrade or clear it!
            return None;
        }
        let mut new_token: Option<u64> = None;
        let mut downgrade_rec = |rec: &mut RouteHealthRecord| {
            if rec.udp_mark_token == observed_token && rec.health.is_udp_dead(now) {
                rec.health.udp_dead_until = None;
                rec.health.udp_uncertain_until = Some(now + UDP_UNCERTAIN_TTL);
                let tok = *new_token.get_or_insert_with(|| self.next_udp_mark_token());
                rec.udp_mark_token = tok;
                rec.last_touched = now;
            }
        };
        if let Some(rec) = map.get_mut(resolved) {
            downgrade_rec(rec);
        }
        if !resolved.contains("|q=") {
            let prefix = format!("{resolved}|q=");
            for (k, rec) in map.iter_mut() {
                if k.starts_with(&prefix) {
                    downgrade_rec(rec);
                }
            }
        }
        Some(new_token.unwrap_or(observed_token))
    }

    fn clear_udp_marks_if_token_locked(
        &self,
        map: &mut HashMap<String, RouteHealthRecord>,
        resolved: &str,
        expected_token: u64,
    ) -> bool {
        let mut cleared = false;
        let mut next_tok: Option<u64> = None;
        let mut clear_rec = |rec: &mut RouteHealthRecord| {
            if rec.udp_mark_token == expected_token
                && (rec.health.udp_dead_until.is_some() || rec.health.udp_uncertain_until.is_some())
            {
                rec.health.udp_dead_until = None;
                rec.health.udp_uncertain_until = None;
                let tok = *next_tok.get_or_insert_with(|| self.next_udp_mark_token());
                rec.udp_mark_token = tok;
                cleared = true;
            }
        };
        if let Some(rec) = map.get_mut(resolved) {
            clear_rec(rec);
        }
        if !resolved.contains("|q=") {
            let prefix = format!("{resolved}|q=");
            for (k, rec) in map.iter_mut() {
                if k.starts_with(&prefix) {
                    clear_rec(rec);
                }
            }
        }
        cleared
    }

    /// Downgrade any active `udp_dead` mark on `key` to short `udp_uncertain` ONLY if the
    /// current UDP mark token still matches `observed_token`. Returns the resulting owned token
    /// on match, or `None` if a fresher UDP mark was recorded concurrently.
    pub fn downgrade_udp_dead_to_uncertain_if_token_at(
        &self,
        key: &str,
        observed_token: u64,
        now: Instant,
    ) -> Option<u64> {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        self.downgrade_udp_dead_if_token_locked(&mut map, &resolved, observed_token, now)
    }

    /// Clear `udp_dead` / `udp_uncertain` marks for `key` ONLY if the current UDP mark token
    /// still matches `expected_token`, never wiping a fresher concurrent UDP failure.
    pub fn clear_udp_marks_if_token(&self, key: &str, expected_token: u64) -> bool {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        self.clear_udp_marks_if_token_locked(&mut map, &resolved, expected_token)
    }

    /// Downgrade any active `udp_dead` mark on `key` to short `udp_uncertain` (preserving an
    /// existing `udp_uncertain` mark untouched, and leaving a clean route untouched). Used on L1
    /// handshake win so full clearing is deferred until the first user stream/datagram succeeds.
    pub fn downgrade_udp_dead_to_uncertain(&self, key: &str) {
        self.downgrade_udp_dead_to_uncertain_at(key, Instant::now());
    }

    pub fn downgrade_udp_dead_to_uncertain_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut new_tok: Option<u64> = None;
        let mut downgrade_rec = |rec: &mut RouteHealthRecord| {
            if rec.health.is_udp_dead(now) {
                rec.health.udp_dead_until = None;
                rec.health.udp_uncertain_until = Some(now + UDP_UNCERTAIN_TTL);
                let tok = *new_tok.get_or_insert_with(|| self.next_udp_mark_token());
                rec.udp_mark_token = tok;
                rec.last_touched = now;
            }
        };
        if let Some(rec) = map.get_mut(&resolved) {
            downgrade_rec(rec);
        }
        if !resolved.contains("|q=") {
            let prefix = format!("{resolved}|q=");
            for (k, rec) in map.iter_mut() {
                if k.starts_with(&prefix) {
                    downgrade_rec(rec);
                }
            }
        }
    }

    /// Clear both `udp_dead` and `udp_uncertain` marks for `key` (e.g. after L1 QUICv2 succeeds
    /// on its first verified user stream/datagram).
    pub fn clear_udp_marks(&self, key: &str) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut new_tok: Option<u64> = None;
        let mut clear_rec = |rec: &mut RouteHealthRecord| {
            if rec.health.udp_dead_until.is_some() || rec.health.udp_uncertain_until.is_some() {
                rec.health.udp_dead_until = None;
                rec.health.udp_uncertain_until = None;
                let tok = *new_tok.get_or_insert_with(|| self.next_udp_mark_token());
                rec.udp_mark_token = tok;
            }
        };
        if let Some(rec) = map.get_mut(&resolved) {
            clear_rec(rec);
        }
        if !resolved.contains("|q=") {
            let prefix = format!("{resolved}|q=");
            for (k, rec) in map.iter_mut() {
                if k.starts_with(&prefix) {
                    clear_rec(rec);
                }
            }
        }
    }

    /// Return the currently active UDP mark (`"dead"` or `"uncertain"`) and remaining TTL for `key`.
    pub fn udp_mark_remaining(&self, key: &str) -> Option<(&'static str, Duration)> {
        self.udp_mark_remaining_at(key, Instant::now())
    }

    pub fn udp_mark_remaining_at(
        &self,
        key: &str,
        now: Instant,
    ) -> Option<(&'static str, Duration)> {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mark) = map.get(&resolved).and_then(|r| r.health.udp_mark(now)) {
            return Some(mark);
        }
        if resolved.contains("|q=") {
            return None;
        }
        let prefix = format!("{resolved}|q=");
        let mut best_uncertain: Option<Duration> = None;
        let mut best_dead: Option<Duration> = None;
        for (k, rec) in map.iter() {
            if !k.starts_with(&prefix) {
                continue;
            }
            match rec.health.udp_mark(now) {
                Some(("dead", rem)) => {
                    best_dead = Some(best_dead.map_or(rem, |prev| prev.max(rem)));
                }
                Some(("uncertain", rem)) => {
                    best_uncertain = Some(best_uncertain.map_or(rem, |prev| prev.max(rem)));
                }
                _ => {}
            }
        }
        if let Some(rem) = best_dead {
            Some(("dead", rem))
        } else {
            best_uncertain.map(|rem| ("uncertain", rem))
        }
    }

    /// Record that long TCP connections freeze near 16 KiB on `key` (TTL: 2 hours).
    pub fn mark_16kb_freeze(&self, key: &str) {
        self.mark_16kb_freeze_at(key, Instant::now());
    }

    pub fn mark_16kb_freeze_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::touch_route_health_mut(&mut map, resolved, now).cut_16kb_until =
            Some(now + CUT_16KB_TTL);
    }

    /// Record that multi-segment post-quantum ClientHellos are dropped on `key` (TTL: 2 hours).
    pub fn mark_pq_dropped(&self, key: &str) {
        self.mark_pq_dropped_at(key, Instant::now());
    }

    pub fn mark_pq_dropped_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::touch_route_health_mut(&mut map, resolved, now).pq_dropped_until =
            Some(now + PQ_DROPPED_TTL);
    }

    /// Record that SNI inspection injected a TCP RST on `key` (TTL: 2 hours).
    pub fn mark_sni_rst(&self, key: &str) {
        self.mark_sni_rst_at(key, Instant::now());
    }

    pub fn mark_sni_rst_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::touch_route_health_mut(&mut map, resolved, now).sni_rst_until =
            Some(now + SNI_RST_TTL);
    }

    /// Record a TSPU behavioral freeze on `key`, activating the 120-second **Anti-Flap Shield**.
    pub fn mark_behavioral_freeze(&self, key: &str) {
        self.mark_behavioral_freeze_at(key, Instant::now());
    }

    pub fn mark_behavioral_freeze_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::touch_route_health_mut(&mut map, resolved, now).freeze_cooldown_until =
            Some(now + FREEZE_COOLDOWN_TTL);
    }

    /// Lock a TLS profile name on `key` so [`Self::effective_profile`] preserves it while
    /// the 120-second behavioral freeze cooldown is active.
    pub fn lock_profile(&self, key: &str, profile_name: &str) {
        let resolved = self.resolve_key(key);
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::touch_route_health_mut(&mut map, resolved, now).locked_profile =
            Some(profile_name.to_string());
    }

    /// Returns `true` while the 120-second behavioral freeze cooldown is active on `key`.
    /// Callers MUST NOT mutate/flip TLS fingerprints when this returns `true` to avoid
    /// triggering TSPU's 600-second escalation penalty.
    pub fn should_preserve_fingerprint(&self, key: &str) -> bool {
        self.should_preserve_fingerprint_at(key, Instant::now())
    }

    pub fn should_preserve_fingerprint_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::match_health_predicate(&map, &resolved, |h| h.is_freeze_cooldown(now))
    }

    pub fn is_udp_dead(&self, key: &str) -> bool {
        self.is_udp_dead_at(key, Instant::now())
    }

    pub fn is_udp_dead_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::match_health_predicate(&map, &resolved, |h| h.is_udp_dead(now))
    }

    pub fn is_udp_uncertain(&self, key: &str) -> bool {
        self.is_udp_uncertain_at(key, Instant::now())
    }

    pub fn is_udp_uncertain_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::match_health_predicate(&map, &resolved, |h| h.is_udp_uncertain(now))
    }

    pub fn is_16kb_cut(&self, key: &str) -> bool {
        self.is_16kb_cut_at(key, Instant::now())
    }

    pub fn is_16kb_cut_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::match_health_predicate(&map, &resolved, |h| h.is_16kb_cut(now))
    }

    pub fn is_pq_dropped(&self, key: &str) -> bool {
        self.is_pq_dropped_at(key, Instant::now())
    }

    pub fn is_pq_dropped_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::match_health_predicate(&map, &resolved, |h| h.is_pq_dropped(now))
    }

    pub fn is_sni_rst(&self, key: &str) -> bool {
        self.is_sni_rst_at(key, Instant::now())
    }

    pub fn is_sni_rst_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Self::match_health_predicate(&map, &resolved, |h| h.is_sni_rst(now))
    }

    /// Clear cached health state and passive transport history for a specific route key or for
    /// all routes belonging to a network signature prefix (`"{network_sig}::..."`). Passing `""`
    /// clears the entire cache and advances the active network scope generation.
    pub fn clear_network(&self, key_or_network_sig: &str) {
        if key_or_network_sig.is_empty() {
            self.clear_all();
            let _ = self.on_network_changed(None);
            return;
        }
        let scoped = self.resolve_key(key_or_network_sig);
        let prefix = format!("{key_or_network_sig}::");
        let quic_prefix = format!("{scoped}|q=");
        let matches = |k: &str| {
            k == key_or_network_sig
                || k == scoped
                || k.starts_with(&prefix)
                || k.starts_with(&quic_prefix)
        };
        {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|k, _| !matches(k));
        }
        {
            let mut hist = self
                .transport_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            hist.retain(|(k, _), _| !matches(k));
        }
        {
            let mut gens = self
                .active_route_generations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            gens.retain(|k, _| !matches(k));
        }
        {
            let mut active = self.active_dial.lock().unwrap_or_else(|e| e.into_inner());
            if active
                .as_ref()
                .is_some_and(|stored| matches(&stored.info.route_key))
            {
                *active = None;
            }
        }
    }

    /// Clear every entry from the cache (e.g. on OS network interface change) and advance
    /// `network_epoch` atomically under the strict lock hierarchy so in-flight dials started
    /// before `clear_all()` can never commit stale health or bypass monotonic `attempt_id`
    /// ordering (R4-06 / M4).
    pub fn clear_all(&self) {
        // Strict lock order: transport_history -> entries -> active_network ->
        // committed_attempt_watermarks -> active_route_generations -> active_dial.
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let _active_net = self
            .active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let next_epoch = self.network_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let mut watermarks = self
            .committed_attempt_watermarks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut gens = self
            .active_route_generations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut active_dial = self.active_dial.lock().unwrap_or_else(|e| e.into_inner());

        hist.clear();
        entries.clear();
        watermarks.reset_for_epoch(next_epoch);
        gens.clear();
        *active_dial = None;
    }

    fn evict_history_if_needed(
        hist: &mut HashMap<(String, AegisTier), TransportHistoryEntry>,
        now: Instant,
    ) {
        if hist.len() < MAX_TRANSPORT_HISTORY_ENTRIES {
            return;
        }
        hist.retain(|_, v| !v.is_expired(now));
        while hist.len() >= MAX_TRANSPORT_HISTORY_ENTRIES {
            let oldest_key = hist
                .iter()
                .min_by_key(|(_, v)| v.last_updated)
                .map(|(k, _)| k.clone());
            let Some(k) = oldest_key else {
                break;
            };
            hist.remove(&k);
        }
    }

    /// Record a passive transport connect attempt outcome for `(route_key, tier)`.
    pub fn record_transport_connect(
        &self,
        route_key: &str,
        tier: AegisTier,
        succeeded: bool,
        handshake_elapsed: Option<Duration>,
    ) {
        self.record_transport_connect_at(
            route_key,
            tier,
            succeeded,
            handshake_elapsed,
            Instant::now(),
        );
    }

    fn record_connect_locked(
        hist: &mut HashMap<(String, AegisTier), TransportHistoryEntry>,
        resolved: String,
        tier: AegisTier,
        succeeded: bool,
        handshake_elapsed: Option<Duration>,
        now: Instant,
    ) {
        let key = (resolved, tier);
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        entry.last_updated = now;
        if succeeded {
            TransportHistoryEntry::push_ts_bounded(&mut entry.connect_success_events, now);
            entry.connect_successes = entry.connect_success_events.len() as u32;
            if let Some(elapsed) = handshake_elapsed {
                let ms = elapsed.as_secs_f64() * 1000.0;
                if ms.is_finite() && ms >= 0.0 {
                    entry.connect_rtt_ewma_ms = Some(match entry.connect_rtt_ewma_ms {
                        Some(prev) => 0.35 * ms + 0.65 * prev,
                        None => ms,
                    });
                    entry.connect_rtt_updated_at = Some(now);
                }
            }
        } else {
            TransportHistoryEntry::push_ts_bounded(&mut entry.connect_failure_events, now);
            entry.connect_failures = entry.connect_failure_events.len() as u32;
        }
        entry.recompute_timestamps();
    }

    fn apply_deferred_dial_commit(
        &self,
        commit: DeferredDialCommit,
    ) -> std::result::Result<Option<u64>, StaleDialEpoch> {
        let now = Instant::now();
        let committed_gen = {
            // Strict lock order: transport_history -> entries -> active_network ->
            // active_route_generations -> active_dial.
            let mut hist = self
                .transport_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if self.network_epoch.load(Ordering::Acquire) != commit.snapshot.network_epoch {
                if let Some(success) = commit.success
                    && let Some(tracker) = success.tracker
                {
                    tracker.invalidate();
                }
                return Err(StaleDialEpoch);
            }

            let resolved = commit.snapshot.route_key.clone();
            // M4 / R4-06: Enforce monotonic `attempt_id` within the same `network_epoch` via the
            // dedicated non-evictable `committed_attempt_watermarks` table so neither 256-entry
            // route-health eviction nor per-route `clear_network` can let an older late-failing
            // dial overwrite a newer committed dial's UDP/health state or QUIC address cache.
            {
                let mut watermarks = self
                    .committed_attempt_watermarks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if watermarks.is_stale(
                    commit.snapshot.network_epoch,
                    &resolved,
                    commit.snapshot.attempt_id,
                ) {
                    if let Some(success) = commit.success
                        && let Some(tracker) = success.tracker
                    {
                        tracker.invalidate();
                    }
                    return Err(StaleDialEpoch);
                }
                watermarks.record(
                    commit.snapshot.network_epoch,
                    resolved.clone(),
                    commit.snapshot.attempt_id,
                );
            }

            for (tier, succeeded, elapsed) in commit.connect_records {
                Self::record_connect_locked(
                    &mut hist,
                    resolved.clone(),
                    tier,
                    succeeded,
                    elapsed,
                    now,
                );
            }

            if commit.reality_updates.advance_sni
                || commit.reality_updates.mark_sni_rst
                || commit.reality_updates.mark_pq_dropped
            {
                let health = Self::touch_route_health_mut(&mut entries, resolved.clone(), now);
                if commit.reality_updates.advance_sni {
                    health.sni_cursor = health.sni_cursor.wrapping_add(1);
                }
                if commit.reality_updates.mark_sni_rst {
                    health.sni_rst_until = Some(now + SNI_RST_TTL);
                }
                if commit.reality_updates.mark_pq_dropped {
                    health.pq_dropped_until = Some(now + PQ_DROPPED_TTL);
                }
            }

            let resulting_udp_token = match commit.udp_action {
                DeferredUdpAction::None => None,
                DeferredUdpAction::DowngradeDeadToUncertain => self
                    .downgrade_udp_dead_if_token_locked(
                        &mut entries,
                        &resolved,
                        commit.snapshot.observed_udp_mark_token,
                        now,
                    ),
                DeferredUdpAction::MarkUncertain => {
                    let rec =
                        Self::touch_route_health_record_mut(&mut entries, resolved.clone(), now);
                    rec.health.udp_uncertain_until = Some(now + UDP_UNCERTAIN_TTL);
                    rec.udp_mark_token = self.next_udp_mark_token();
                    None
                }
                DeferredUdpAction::MarkDead => {
                    let rec =
                        Self::touch_route_health_record_mut(&mut entries, resolved.clone(), now);
                    rec.health.udp_dead_until = Some(now + UDP_DEAD_TTL);
                    rec.health.udp_uncertain_until = None;
                    rec.udp_mark_token = self.next_udp_mark_token();
                    None
                }
            };

            // Apply deferred QUIC Happy Eyeballs address-cache update ONLY now that both
            // `network_epoch` and monotonic `attempt_id` have been verified atomically.
            if let Some(addr_update) = commit.quic_addr_update {
                addr_update.apply();
            }

            if let Some(success) = commit.success {
                let dial_gen = success.active_dial.dial_generation;
                if success.register_generation {
                    let mut gens = self
                        .active_route_generations
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    Self::insert_active_route_generation_locked(
                        &mut gens,
                        &resolved,
                        dial_gen,
                        commit.snapshot.network_epoch,
                    );
                }
                if let Some(tracker) = success.tracker {
                    tracker.activate(resulting_udp_token);
                }
                *self.active_dial.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(StoredActiveDial {
                        info: success.active_dial,
                        network_epoch: commit.snapshot.network_epoch,
                    });
                Some(dial_gen)
            } else {
                None
            }
        };

        if let Some(log) = commit.decision_log
            && !commit.staged_decisions.is_empty()
        {
            let mut guard = log.lock().unwrap_or_else(|e| e.into_inner());
            for ev in commit.staged_decisions {
                guard.push(ev);
            }
        }
        Ok(committed_gen)
    }

    pub fn record_transport_connect_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        succeeded: bool,
        handshake_elapsed: Option<Duration>,
        now: Instant,
    ) {
        let resolved = self.resolve_key(route_key);
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::record_connect_locked(&mut hist, resolved, tier, succeeded, handshake_elapsed, now);
    }

    /// Record a passive stream/tunnel stall observation for `(route_key, tier)`.
    pub fn record_transport_stall(&self, route_key: &str, tier: AegisTier) {
        self.record_transport_stall_at(route_key, tier, Instant::now());
    }

    /// Atomically verify `expected_network_epoch` under `transport_history -> entries` before
    /// recording both a 16 KiB silent TCP freeze (`cut_16kb`) and a transport stall observation
    /// for `(route_key, tier)`.
    ///
    /// Returns `true` if `expected_network_epoch` matched and the marks were applied, or `false`
    /// with ZERO cache mutations if `network_epoch` has already advanced (M4).
    pub fn record_16kb_freeze_and_stall_if_epoch(
        &self,
        route_key: &str,
        tier: AegisTier,
        expected_network_epoch: u64,
    ) -> bool {
        self.record_16kb_freeze_and_stall_if_epoch_at(
            route_key,
            tier,
            expected_network_epoch,
            Instant::now(),
        )
    }

    pub fn record_16kb_freeze_and_stall_if_epoch_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        expected_network_epoch: u64,
        now: Instant,
    ) -> bool {
        // Strict lock order: transport_history -> entries -> active_network.
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if self.network_epoch.load(Ordering::Acquire) != expected_network_epoch {
            return false;
        }
        let resolved = if route_key.contains("::") {
            route_key.to_string()
        } else {
            let active = self
                .active_network
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Self::route_key(Some(&active), route_key)
        };
        Self::touch_route_health_mut(&mut entries, resolved.clone(), now).cut_16kb_until =
            Some(now + CUT_16KB_TTL);
        let key = (resolved, tier);
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(&mut hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        TransportHistoryEntry::push_ts_bounded(&mut entry.stall_events, now);
        entry.stalls = entry.stall_events.len() as u32;
        entry.last_updated = now;
        true
    }

    /// Atomically verify BOTH `expected_network_epoch` AND `expected_generation` against
    /// `active_route_generations` under `transport_history -> entries -> active_network ->
    /// active_route_generations` before recording a 16 KiB silent TCP freeze (`cut_16kb`) and
    /// transport stall observation (R4-06 / M4).
    ///
    /// Returns `true` iff both `network_epoch` and the route's currently active connection
    /// generation match; returns `false` with ZERO cache mutations when either the network epoch
    /// advanced OR a newer tunnel generation replaced this route inside the SAME network epoch.
    pub fn record_16kb_freeze_and_stall_if_epoch_and_generation(
        &self,
        route_key: &str,
        tier: AegisTier,
        expected_network_epoch: u64,
        expected_generation: u64,
    ) -> bool {
        self.record_16kb_freeze_and_stall_if_epoch_and_generation_at(
            route_key,
            tier,
            expected_network_epoch,
            expected_generation,
            Instant::now(),
        )
    }

    pub fn record_16kb_freeze_and_stall_if_epoch_and_generation_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        expected_network_epoch: u64,
        expected_generation: u64,
        now: Instant,
    ) -> bool {
        // Strict lock order: transport_history -> entries -> active_network ->
        // active_route_generations.
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if self.network_epoch.load(Ordering::Acquire) != expected_network_epoch {
            return false;
        }
        let resolved = if route_key.contains("::") {
            route_key.to_string()
        } else {
            let active = self
                .active_network
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Self::route_key(Some(&active), route_key)
        };
        {
            let gens = self
                .active_route_generations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if gens.get(&resolved).copied() != Some((expected_generation, expected_network_epoch)) {
                return false;
            }
        }
        Self::touch_route_health_mut(&mut entries, resolved.clone(), now).cut_16kb_until =
            Some(now + CUT_16KB_TTL);
        let key = (resolved, tier);
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(&mut hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        TransportHistoryEntry::push_ts_bounded(&mut entry.stall_events, now);
        entry.stalls = entry.stall_events.len() as u32;
        entry.last_updated = now;
        true
    }

    pub fn record_transport_stall_at(&self, route_key: &str, tier: AegisTier, now: Instant) {
        let resolved = self.resolve_key(route_key);
        let key = (resolved, tier);
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(&mut hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        TransportHistoryEntry::push_ts_bounded(&mut entry.stall_events, now);
        entry.stalls = entry.stall_events.len() as u32;
        entry.last_updated = now;
    }

    fn insert_goodput_locked(
        hist: &mut HashMap<(String, AegisTier), TransportHistoryEntry>,
        resolved: String,
        tier: AegisTier,
        direction: TransferDirection,
        sample: GoodputSample,
    ) {
        let now = sample.timestamp;
        let key = (resolved, tier);
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        let bucket = match direction {
            TransferDirection::Download => &mut entry.download_goodput_samples,
            TransferDirection::Upload => &mut entry.upload_goodput_samples,
        };
        TransportHistoryEntry::upsert_directional_sample(
            bucket,
            sample.stream_obs_id,
            sample.bytes,
            sample.duration,
            sample.mbps,
            now,
        );
        TransportHistoryEntry::upsert_attributed_ts(
            &mut entry.useful_data_events,
            sample.stream_obs_id,
            now,
        );
        entry.recompute_timestamps();
        entry.last_updated = now;
    }

    /// Record a verified stream/datagram open on `(route_key, tier)` proving the tier carried a
    /// real peer-confirmed user `CONNECT` / datagram exchange beyond the initial handshake.
    pub fn record_transport_verified_stream(&self, route_key: &str, tier: AegisTier) {
        self.record_transport_verified_stream_at(route_key, tier, Instant::now());
    }

    pub fn record_transport_verified_stream_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) {
        self.record_transport_verified_stream_for_id_at(route_key, tier, None, now);
    }

    /// Record a peer-confirmed verified stream/datagram event deduplicated by optional
    /// `stream_obs_id`.
    pub fn record_transport_verified_stream_for_id_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        stream_obs_id: Option<u64>,
        now: Instant,
    ) {
        let resolved = self.resolve_key(route_key);
        let key = (resolved, tier);
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(&mut hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        TransportHistoryEntry::upsert_attributed_ts(
            &mut entry.verified_stream_events,
            stream_obs_id,
            now,
        );
        entry.recompute_timestamps();
        entry.last_updated = now;
    }

    /// Record a verified stream/datagram exchange strictly bound to a live [`GoodputBinding`],
    /// validating epoch/scope/generation AND clearing ONLY the exact observed UDP mark token for
    /// `L1QuicV2` atomically inside `transport_history -> entries`.
    pub fn record_transport_verified_stream_bound_for_id(
        &self,
        binding: &GoodputBinding,
        stream_obs_id: Option<u64>,
        expected_udp_mark_token: Option<u64>,
        now: Instant,
    ) -> bool {
        // Strict lock order: transport_history -> entries -> active_network ->
        // active_route_generations.
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_goodput_binding_valid_locked(binding) {
            return false;
        }
        let key = (binding.route_key.clone(), binding.tier);
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(&mut hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        TransportHistoryEntry::upsert_attributed_ts(
            &mut entry.verified_stream_events,
            stream_obs_id,
            now,
        );
        entry.recompute_timestamps();
        entry.last_updated = now;

        if binding.tier == AegisTier::L1QuicV2
            && let Some(expected_tok) = expected_udp_mark_token
        {
            self.clear_udp_marks_if_token_locked(&mut entries, &binding.route_key, expected_tok);
        }
        true
    }

    /// Record a verified stream/datagram open strictly bound to a live [`GoodputBinding`],
    /// validating epoch/scope/generation atomically inside `transport_history` and clearing
    /// deferred UDP marks once `L1QuicV2` carries its first verified stream.
    pub fn record_transport_verified_stream_bound(
        &self,
        binding: &GoodputBinding,
        now: Instant,
    ) -> bool {
        let current_tok = self.udp_mark_token(&binding.route_key);
        self.record_transport_verified_stream_bound_for_id(binding, None, Some(current_tok), now)
    }

    /// Record a tentative/provisional in-flight goodput chunk for `(stream_obs_id, direction)`
    /// strictly bound to `binding`. Provisional samples NEVER participate in `rank_auto_tiers` or
    /// `verified_stream_events` / `last_positive_at` until cleanly finalized via
    /// [`Self::finalize_stream_goodput_bound`].
    pub fn record_provisional_goodput_bound_stream(
        &self,
        binding: &GoodputBinding,
        direction: TransferDirection,
        stream_obs_id: u64,
        transferred_bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        let Some(mbps) = Self::compute_qualified_goodput_mbps(transferred_bytes, duration) else {
            return false;
        };
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.is_goodput_binding_valid_locked(binding) {
            return false;
        }
        let key = (binding.route_key.clone(), binding.tier);
        if !hist.contains_key(&key) {
            Self::evict_history_if_needed(&mut hist, now);
        }
        let entry = hist
            .entry(key)
            .or_insert_with(|| TransportHistoryEntry::new(now));
        if entry.is_expired(now) {
            *entry = TransportHistoryEntry::new(now);
        }
        entry.prune_samples(now);
        entry.upsert_provisional_sample(
            stream_obs_id,
            direction,
            transferred_bytes,
            duration,
            mbps,
            now,
        );
        true
    }

    /// Finalize `(stream_obs_id, direction)` on clean stream completion (EOF / `shutdown_write` /
    /// `close`): merges any provisional in-flight chunks with `tail` and commits AT MOST ONE
    /// ranking vote into `download_goodput_samples` / `upload_goodput_samples` + `useful_data_events`.
    pub fn finalize_stream_goodput_bound(
        &self,
        binding: &GoodputBinding,
        direction: TransferDirection,
        stream_obs_id: u64,
        tail: Option<(u64, Duration)>,
        now: Instant,
    ) -> bool {
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.is_goodput_binding_valid_locked(binding) {
            if let Some(entry) = hist.get_mut(&(binding.route_key.clone(), binding.tier)) {
                entry
                    .provisional_goodput_samples
                    .remove(&(stream_obs_id, direction));
            }
            return false;
        }
        let key = (binding.route_key.clone(), binding.tier);
        let provisional = hist.get_mut(&key).and_then(|e| {
            e.provisional_goodput_samples
                .remove(&(stream_obs_id, direction))
        });

        let (total_bytes, total_dur) = match (provisional, tail) {
            (Some(p), Some((tb, td))) => {
                (p.bytes.saturating_add(tb), p.duration.saturating_add(td))
            }
            (Some(p), None) => (p.bytes, p.duration),
            (None, Some((tb, td))) => (tb, td),
            (None, None) => return false,
        };
        let Some(mbps) = Self::compute_qualified_goodput_mbps(total_bytes, total_dur) else {
            return false;
        };
        Self::insert_goodput_locked(
            &mut hist,
            binding.route_key.clone(),
            binding.tier,
            direction,
            GoodputSample {
                timestamp: now,
                mbps,
                stream_obs_id: Some(stream_obs_id),
                bytes: total_bytes,
                duration: total_dur,
            },
        );
        true
    }

    /// Remove provisional/uncommitted samples (and any committed sample/useful-data event if no
    /// other direction remains) for one direction of `stream_obs_id` on abnormal drop.
    pub fn discard_stream_direction_bound(
        &self,
        binding: &GoodputBinding,
        stream_obs_id: u64,
        direction: TransferDirection,
    ) {
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = hist.get_mut(&(binding.route_key.clone(), binding.tier)) {
            entry.remove_stream_direction_samples(stream_obs_id, direction);
        }
    }

    fn compute_qualified_goodput_mbps(transferred_bytes: u64, duration: Duration) -> Option<f64> {
        if transferred_bytes < MIN_PASSIVE_GOODPUT_BYTES || duration.is_zero() {
            return None;
        }
        let mbps = (transferred_bytes as f64) * 8.0 / duration.as_secs_f64() / 1_000_000.0;
        (mbps.is_finite() && mbps > 0.0).then_some(mbps)
    }

    /// Record a directional passive goodput sample while verifying `expected_network_epoch`
    /// atomically INSIDE the `transport_history` lock, preventing stale-epoch samples from
    /// sneaking in between validation and insertion.
    #[allow(clippy::too_many_arguments)]
    pub fn record_transport_goodput_with_epoch(
        &self,
        route_key: &str,
        tier: AegisTier,
        direction: TransferDirection,
        expected_network_epoch: u64,
        stream_obs_id: Option<u64>,
        transferred_bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        let Some(mbps) = Self::compute_qualified_goodput_mbps(transferred_bytes, duration) else {
            return false;
        };
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (active_scope, current_epoch) = self.current_network_state();
        if current_epoch != expected_network_epoch {
            return false;
        }
        let resolved = if route_key.contains("::") {
            route_key.to_string()
        } else {
            Self::route_key(Some(&active_scope), route_key)
        };
        Self::insert_goodput_locked(
            &mut hist,
            resolved,
            tier,
            direction,
            GoodputSample {
                timestamp: now,
                mbps,
                stream_obs_id,
                bytes: transferred_bytes,
                duration,
            },
        );
        true
    }

    /// Record a passive goodput sample strictly bound to a live [`GoodputBinding`] and optional
    /// `stream_obs_id`, verifying network epoch, scope, and connection generation atomically
    /// INSIDE the `transport_history` lock.
    pub fn record_transport_goodput_bound_stream(
        &self,
        binding: &GoodputBinding,
        direction: TransferDirection,
        stream_obs_id: Option<u64>,
        transferred_bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        let Some(mbps) = Self::compute_qualified_goodput_mbps(transferred_bytes, duration) else {
            return false;
        };
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.is_goodput_binding_valid_locked(binding) {
            return false;
        }
        Self::insert_goodput_locked(
            &mut hist,
            binding.route_key.clone(),
            binding.tier,
            direction,
            GoodputSample {
                timestamp: now,
                mbps,
                stream_obs_id,
                bytes: transferred_bytes,
                duration,
            },
        );
        true
    }

    /// Remove any intermediate sample recorded for `stream_obs_id` under `binding` when that
    /// stream encounters an error or reset before clean completion.
    pub fn discard_stream_goodput_bound(&self, binding: &GoodputBinding, stream_obs_id: u64) {
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = hist.get_mut(&(binding.route_key.clone(), binding.tier)) {
            entry.remove_stream_samples(stream_obs_id);
        }
    }

    /// Record a passive goodput sample strictly bound to a live [`GoodputBinding`], rejecting
    /// stale/roamed samples atomically inside the `transport_history` lock if the network epoch,
    /// network scope, or connection generation changed.
    pub fn record_transport_goodput_bound(
        &self,
        binding: &GoodputBinding,
        direction: TransferDirection,
        transferred_bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        self.record_transport_goodput_bound_stream(
            binding,
            direction,
            None,
            transferred_bytes,
            duration,
            now,
        )
    }

    /// Record a directional passive goodput observation for `(route_key, tier, direction)`.
    ///
    /// Samples carrying fewer than [`MIN_PASSIVE_GOODPUT_BYTES`] (256 KiB) or zero duration are
    /// ignored completely so idle or interactive applications never count as slow.
    #[allow(clippy::too_many_arguments)]
    pub fn record_transport_goodput_directional_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        direction: TransferDirection,
        stream_obs_id: Option<u64>,
        transferred_bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        let Some(mbps) = Self::compute_qualified_goodput_mbps(transferred_bytes, duration) else {
            return false;
        };
        let resolved = self.resolve_key(route_key);
        let mut hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::insert_goodput_locked(
            &mut hist,
            resolved,
            tier,
            direction,
            GoodputSample {
                timestamp: now,
                mbps,
                stream_obs_id,
                bytes: transferred_bytes,
                duration,
            },
        );
        true
    }

    /// Record a passive download goodput observation for `(route_key, tier)`.
    ///
    /// Samples carrying fewer than [`MIN_PASSIVE_GOODPUT_BYTES`] (256 KiB) or zero duration are
    /// ignored completely so idle or interactive applications never count as slow.
    pub fn record_transport_goodput(
        &self,
        route_key: &str,
        tier: AegisTier,
        transferred_bytes: u64,
        duration: Duration,
    ) -> bool {
        self.record_transport_goodput_at(
            route_key,
            tier,
            transferred_bytes,
            duration,
            Instant::now(),
        )
    }

    pub fn record_transport_goodput_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        transferred_bytes: u64,
        duration: Duration,
        now: Instant,
    ) -> bool {
        self.record_transport_goodput_directional_at(
            route_key,
            tier,
            TransferDirection::Download,
            None,
            transferred_bytes,
            duration,
            now,
        )
    }

    /// Snapshot passive transport history summary for `(route_key, tier)` if active and non-expired.
    pub fn transport_history_summary(
        &self,
        route_key: &str,
        tier: AegisTier,
    ) -> Option<TransportHistorySummary> {
        self.transport_history_summary_at(route_key, tier, Instant::now())
    }

    pub fn transport_history_summary_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) -> Option<TransportHistorySummary> {
        let resolved = self.resolve_key(route_key);
        let hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        hist.get(&(resolved, tier))
            .and_then(|entry| entry.summarize(tier, now))
    }

    /// Return elapsed age since the most recent positive passive observation (verified stream open
    /// or qualified goodput sample) for `(route_key, tier)`, or `None` if absent or expired.
    /// Failure/stall updates never reset this positive sample age.
    pub fn transport_history_age(&self, route_key: &str, tier: AegisTier) -> Option<Duration> {
        self.transport_history_age_at(route_key, tier, Instant::now())
    }

    /// Return elapsed age since the most recent successful dial (handshake) for `(route_key, tier)`.
    pub fn transport_dial_age_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) -> Option<Duration> {
        let sum = self.transport_history_summary_at(route_key, tier, now)?;
        let ts = sum.last_dial_at?;
        let age = now.saturating_duration_since(ts);
        (age < TRANSPORT_HISTORY_TTL).then_some(age)
    }

    /// Return elapsed age since the most recent peer-confirmed stream/datagram event for
    /// `(route_key, tier)`.
    pub fn transport_peer_confirm_age_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) -> Option<Duration> {
        let sum = self.transport_history_summary_at(route_key, tier, now)?;
        let ts = sum.last_peer_confirm_at?;
        let age = now.saturating_duration_since(ts);
        (age < TRANSPORT_HISTORY_TTL).then_some(age)
    }

    /// Return elapsed age since the most recent committed useful-data goodput observation for
    /// `(route_key, tier)`.
    pub fn transport_useful_data_age_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) -> Option<Duration> {
        let sum = self.transport_history_summary_at(route_key, tier, now)?;
        let ts = sum.last_useful_data_at?;
        let age = now.saturating_duration_since(ts);
        (age < TRANSPORT_HISTORY_TTL).then_some(age)
    }

    pub fn transport_history_age_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) -> Option<Duration> {
        let resolved = self.resolve_key(route_key);
        let hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = hist.get(&(resolved, tier))?;
        let positive_at = match (
            TransportHistoryEntry::latest_active_attributed_ts(&entry.verified_stream_events, now),
            TransportHistoryEntry::latest_active_attributed_ts(&entry.useful_data_events, now),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }?;
        let age = now.saturating_duration_since(positive_at);
        (age < TRANSPORT_HISTORY_TTL).then_some(age)
    }

    /// Returns `true` iff `tier` has at least one recent peer-confirmed stream/datagram exchange
    /// within [`TRANSPORT_HISTORY_TTL`] on `route_key` in the current network scope.
    ///
    /// Neither handshake alone nor local-only upload completion (`shutdown_write()` / `close()`
    /// without inbound peer bytes) verifies the tier — upload goodput speed is tracked separately
    /// without granting backup `"verified"` status (M10 / N6).
    pub fn has_verified_live_tier(&self, route_key: &str, tier: AegisTier) -> bool {
        self.has_verified_live_tier_at(route_key, tier, Instant::now())
    }

    pub fn has_verified_live_tier_at(
        &self,
        route_key: &str,
        tier: AegisTier,
        now: Instant,
    ) -> bool {
        self.transport_history_summary_at(route_key, tier, now)
            .is_some_and(|s| s.verified_streams > 0 && s.last_peer_confirm_at.is_some())
    }

    /// Rank `base_tiers` for the next `Auto` connection using bounded per-`(network, server, tier)`
    /// passive transport history with minimum-observation gating ([`TRANSPORT_HISTORY_MIN_OBS`])
    /// and hysteresis ([`TRANSPORT_HISTORY_HYSTERESIS_RATIO`] >= 20% score advantage).
    ///
    /// Guarantees:
    /// - Never drops any tier present in `base_tiers` (in particular, never removes `L1QuicV2`
    ///   unless `base_tiers` already excluded it for confirmed `udp_dead`).
    /// - Never runs active probes or interrupts live connections.
    /// - Keeps emergency `L4DnsEmergency` behind non-emergency data tiers.
    pub fn rank_auto_tiers(&self, route_key: &str, base_tiers: &[AegisTier]) -> Vec<AegisTier> {
        self.rank_auto_tiers_at(route_key, base_tiers, Instant::now())
    }

    pub fn rank_auto_tiers_at(
        &self,
        route_key: &str,
        base_tiers: &[AegisTier],
        now: Instant,
    ) -> Vec<AegisTier> {
        if base_tiers.len() <= 1 {
            return base_tiers.to_vec();
        }

        let resolved = self.resolve_key(route_key);
        let hist = self
            .transport_history
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let mut primary: Vec<AegisTier> = Vec::with_capacity(base_tiers.len());
        let mut emergency: Vec<AegisTier> = Vec::new();
        for &tier in base_tiers {
            if tier == AegisTier::L4DnsEmergency {
                emergency.push(tier);
            } else {
                primary.push(tier);
            }
        }

        if primary.len() > 1 {
            let incumbent = primary[0];
            let incumbent_detail = hist
                .get(&(resolved.clone(), incumbent))
                .and_then(|e| e.summarize_detailed(incumbent, now));

            if let Some(inc) = incumbent_detail
                && inc.summary.observations >= TRANSPORT_HISTORY_MIN_OBS
            {
                let mut best_challenger: Option<(usize, f64)> = None;
                for (idx, &tier) in primary.iter().enumerate().skip(1) {
                    let Some(cand) = hist
                        .get(&(resolved.clone(), tier))
                        .and_then(|e| e.summarize_detailed(tier, now))
                    else {
                        continue;
                    };
                    if cand.summary.observations < TRANSPORT_HISTORY_MIN_OBS {
                        continue;
                    }
                    // Compare apples-to-apples by matching direction: passive goodput only
                    // overrides base priority once BOTH incumbent and challenger have
                    // >= TRANSPORT_HISTORY_MIN_GOODPUT_OBS independent stream samples in the
                    // SAME direction (Download vs Download, Upload vs Upload, or both).
                    let (cand_score, inc_score) = match (
                        cand.score_with_both,
                        inc.score_with_both,
                        cand.score_with_download,
                        inc.score_with_download,
                        cand.score_with_upload,
                        inc.score_with_upload,
                    ) {
                        (Some(c), Some(i), _, _, _, _) => (c, i),
                        (_, _, Some(c), Some(i), _, _) => (c, i),
                        (_, _, _, _, Some(c), Some(i)) => (c, i),
                        _ => (cand.score_without_goodput, inc.score_without_goodput),
                    };
                    if beats_with_hysteresis(cand_score, inc_score)
                        && best_challenger.is_none_or(|(_, best_score)| cand_score > best_score)
                    {
                        best_challenger = Some((idx, cand_score));
                    }
                }
                if let Some((winner_idx, _)) = best_challenger {
                    let promoted = primary.remove(winner_idx);
                    primary.insert(0, promoted);
                }
            }
        }

        primary.extend(emergency);
        primary
    }

    /// Snapshot the current [`RouteHealth`] for `key`, if present.
    pub fn snapshot(&self, key: &str) -> Option<RouteHealth> {
        let resolved = self.resolve_key(key);
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&resolved)
            .map(|r| r.health.clone())
    }

    /// Return the currently selected SNI for `key` from `sni_pool` (or `fallback` if empty).
    pub fn select_sni<'a>(&self, key: &str, sni_pool: &'a [String], fallback: &'a str) -> &'a str {
        self.select_sni_with_offset(key, sni_pool, fallback, 0)
    }

    /// Read-only SNI selection at `cursor + offset` without mutating the cached `sni_cursor`
    /// (allowing retry attempts to defer cursor advancement until dial commit).
    pub fn select_sni_with_offset<'a>(
        &self,
        key: &str,
        sni_pool: &'a [String],
        fallback: &'a str,
        offset: usize,
    ) -> &'a str {
        if sni_pool.is_empty() {
            return fallback;
        }
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let cursor = map.get(&resolved).map_or(0, |r| r.health.sni_cursor);
        sni_pool[cursor.wrapping_add(offset) % sni_pool.len()].as_str()
    }

    /// Advance the rotating SNI cursor for `key` and return the new index.
    pub fn advance_sni(&self, key: &str) -> usize {
        let resolved = self.resolve_key(key);
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = Self::touch_route_health_mut(&mut map, resolved, now);
        entry.sni_cursor = entry.sni_cursor.wrapping_add(1);
        entry.sni_cursor
    }

    /// Resolve the effective coherent TLS [`Profile`] for `key` and `uri`, obeying:
    /// - 120s Anti-Flap Shield (`should_preserve_fingerprint`) — locks the profile unchanged;
    /// - `pq_dropped_until` — switches coherently to `base.non_pq_fallback()` (no Frankenstein).
    pub fn effective_profile(&self, key: &str, uri: &RealityUri) -> Profile {
        self.effective_profile_at(key, uri, Instant::now())
    }

    pub fn effective_profile_at(&self, key: &str, uri: &RealityUri, now: Instant) -> Profile {
        let base = uri
            .fingerprint
            .as_deref()
            .and_then(Profile::by_name)
            .unwrap_or_else(Profile::yandex);

        let (qualified, bare) = self.resolve_uri_key(key, uri);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = map.get(&qualified).or_else(|| map.get(&bare)) else {
            return base;
        };
        let health = &rec.health;

        if health.is_freeze_cooldown(now) {
            if let Some(locked) = health.locked_profile.as_deref().and_then(Profile::by_name) {
                return locked;
            }
            return base;
        }

        if health.is_pq_dropped(now) {
            return base.non_pq_fallback();
        }

        base
    }

    /// Resolve the effective rootless [`DesyncMode`] for `key` and `uri`, escalating to
    /// [`DesyncMode::Combined`] whenever `sni_rst_until` is active.
    pub fn effective_desync(&self, key: &str, uri: &RealityUri) -> DesyncMode {
        self.effective_desync_at(key, uri, Instant::now())
    }

    pub fn effective_desync_at(&self, key: &str, uri: &RealityUri, now: Instant) -> DesyncMode {
        let base = uri
            .desync
            .as_deref()
            .and_then(|s| s.parse::<DesyncMode>().ok())
            .unwrap_or(DesyncMode::Off);

        let (qualified, bare) = self.resolve_uri_key(key, uri);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(&qualified)
            .or_else(|| map.get(&bare))
            .is_some_and(|r| r.health.is_sni_rst(now))
        {
            return DesyncMode::Combined;
        }
        base
    }

    /// Compute the ordered escalation ladder for `key` and `uri` based on currently active
    /// cached network impairments:
    /// - Skips [`AegisTier::L1QuicV2`] ONLY when UDP is confirmed dead (`udp_dead`) or the URI
    ///   has no pinned QUIC endpoint (`udp_uncertain` keeps `L1QuicV2` eligible!).
    /// - Jumps straight to [`AegisTier::L3MicroPool`] (skipping [`AegisTier::L2Reality`]) when a
    ///   16 KiB TCP freeze is cached.
    /// - Appends [`AegisTier::L4DnsEmergency`] whenever `uri.dns` is configured.
    pub fn recommended_plan(&self, key: &str, uri: &RealityUri) -> Vec<AegisTier> {
        self.recommended_plan_at(key, uri, Instant::now())
    }

    pub fn recommended_plan_at(&self, key: &str, uri: &RealityUri, now: Instant) -> Vec<AegisTier> {
        let (qualified, bare) = self.resolve_uri_key(key, uri);
        let health = {
            let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&qualified)
                .or_else(|| map.get(&bare))
                .map(|r| r.health.clone())
                .unwrap_or_default()
        };

        let has_pinned_quic = uri.quic.as_ref().is_some_and(|q| q.cert_sha256.is_some());
        let udp_dead = health.is_udp_dead(now);
        let cut_16kb = health.is_16kb_cut(now);

        let mut plan = Vec::with_capacity(4);
        if has_pinned_quic && !udp_dead {
            plan.push(AegisTier::L1QuicV2);
        }
        if cut_16kb {
            plan.push(AegisTier::L3MicroPool);
        } else {
            plan.push(AegisTier::L2Reality);
            plan.push(AegisTier::L3MicroPool);
        }
        if uri.dns.is_some() {
            plan.push(AegisTier::L4DnsEmergency);
        }
        plan
    }
}

/// Anti-Flap Shield helper guarding TLS fingerprint transitions during a 120-second
/// TSPU behavioral freeze cooldown.
#[derive(Clone, Debug)]
pub struct FreezeCooldownGuard {
    cache: Arc<NetworkProfileCache>,
    key: String,
}

impl FreezeCooldownGuard {
    pub fn new(cache: Arc<NetworkProfileCache>, key: impl Into<String>) -> Self {
        Self {
            cache,
            key: key.into(),
        }
    }

    /// Returns `true` if a 120s freeze cooldown is currently active and TLS fingerprint
    /// changes must be suppressed.
    pub fn should_preserve_fingerprint(&self) -> bool {
        self.cache.should_preserve_fingerprint(&self.key)
    }

    /// Returns `true` when switching TLS fingerprint (e.g. PQ -> Classic) is safe.
    pub fn allow_fingerprint_change(&self) -> bool {
        !self.should_preserve_fingerprint()
    }

    /// Choose the next profile to try: keeps `current` untouched if the 120s cooldown is
    /// active, otherwise transitions to `candidate`.
    pub fn choose_retry_profile(&self, current: &Profile, candidate: Profile) -> Profile {
        if self.should_preserve_fingerprint() {
            current.clone()
        } else {
            candidate
        }
    }

    /// Activate the 120s freeze cooldown and lock `active_profile` on this route.
    pub fn record_freeze(&self, active_profile: &Profile) {
        self.cache.lock_profile(&self.key, active_profile.name);
        self.cache.mark_behavioral_freeze(&self.key);
    }
}

struct ServerPaceState {
    semaphore: Arc<Semaphore>,
    last_start: tokio::sync::Mutex<Option<tokio::time::Instant>>,
}

impl fmt::Debug for ServerPaceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerPaceState")
            .field("available_permits", &self.semaphore.available_permits())
            .finish()
    }
}

/// Permit held for the duration of a single paced TLS dial attempt.
#[derive(Debug)]
pub struct HandshakePermit {
    _permit: OwnedSemaphorePermit,
}

/// Per-server ClientHello rate & concurrency limiter protecting against burst-triggered
/// DPI behavioral freezes (`>3` ClientHellos within `400ms`, the "Siberian" freeze).
///
/// Enforces at most `max_concurrent` (default `2`) simultaneous dials per server via a
/// [`Semaphore`] and at least `min_spacing` (default `450ms`) between consecutive
/// ClientHello launches.
#[derive(Clone, Debug)]
pub struct HandshakePacer {
    max_concurrent: usize,
    min_spacing: Duration,
    servers: Arc<Mutex<HashMap<String, Arc<ServerPaceState>>>>,
}

impl Default for HandshakePacer {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakePacer {
    /// Create a pacer with AEGIS defaults (`max_concurrent = 2`, `min_spacing = 450ms`).
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_CONCURRENT_DIALS, DEFAULT_MIN_HELLO_SPACING)
    }

    /// Create a pacer with explicit concurrency and minimum inter-ClientHello spacing.
    pub fn with_limits(max_concurrent: usize, min_spacing: Duration) -> Self {
        Self {
            max_concurrent: max_concurrent.max(1),
            min_spacing,
            servers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    pub fn min_spacing(&self) -> Duration {
        self.min_spacing
    }

    /// Acquire a per-server concurrency permit and wait until at least `min_spacing` has
    /// elapsed since the previous ClientHello start to `server_key`.
    pub async fn acquire(&self, server_key: &str) -> HandshakePermit {
        let state = {
            let mut map = self.servers.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(map.entry(server_key.to_string()).or_insert_with(|| {
                Arc::new(ServerPaceState {
                    semaphore: Arc::new(Semaphore::new(self.max_concurrent)),
                    last_start: tokio::sync::Mutex::new(None),
                })
            }))
        };

        let permit = Arc::clone(&state.semaphore)
            .acquire_owned()
            .await
            .expect("pacer semaphore is never closed");

        {
            let mut last = state.last_start.lock().await;
            let now = tokio::time::Instant::now();
            if let Some(prev) = *last {
                let target = prev + self.min_spacing;
                if now < target {
                    tokio::time::sleep_until(target).await;
                }
            }
            *last = Some(tokio::time::Instant::now());
        }

        HandshakePermit { _permit: permit }
    }
}

/// Fast detector for TSPU's ~16 KiB mid-stream TCP silent freeze.
///
/// Tracks transferred bytes and timestamp of last forward progress: once the TLS handshake
/// has completed, if cumulative `bytes_moved` lies within `[min_bytes, max_bytes]`
/// (default `10 KiB..=32 KiB`) and silence exceeds `stall_timeout` (default `4s`),
/// [`Self::is_16kb_frozen`] returns `true` so the route can immediately be marked
/// `CUT_16KB` without waiting for a 45-second keepalive idle timeout.
#[derive(Clone, Debug)]
pub struct SilentFreezeDetector {
    pub min_bytes: u64,
    pub max_bytes: u64,
    pub stall_timeout: Duration,
    handshake_completed: bool,
    bytes_moved: u64,
    last_progress: Instant,
}

impl Default for SilentFreezeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SilentFreezeDetector {
    /// Create a detector with AEGIS defaults (`10 KiB..=32 KiB`, `4s` stall timeout).
    pub fn new() -> Self {
        Self::new_at(Instant::now())
    }

    pub fn new_at(now: Instant) -> Self {
        Self::with_thresholds_at(
            DEFAULT_FREEZE_MIN_BYTES,
            DEFAULT_FREEZE_MAX_BYTES,
            DEFAULT_FREEZE_STALL_TIMEOUT,
            now,
        )
    }

    pub fn with_thresholds(min_bytes: u64, max_bytes: u64, stall_timeout: Duration) -> Self {
        Self::with_thresholds_at(min_bytes, max_bytes, stall_timeout, Instant::now())
    }

    pub fn with_thresholds_at(
        min_bytes: u64,
        max_bytes: u64,
        stall_timeout: Duration,
        now: Instant,
    ) -> Self {
        let (lo, hi) = if min_bytes <= max_bytes {
            (min_bytes, max_bytes)
        } else {
            (max_bytes, min_bytes)
        };
        Self {
            min_bytes: lo,
            max_bytes: hi,
            stall_timeout,
            handshake_completed: false,
            bytes_moved: 0,
            last_progress: now,
        }
    }

    /// Signal that the TLS/mux handshake succeeded and data transfer has begun.
    pub fn mark_handshake_complete(&mut self, now: Instant) {
        self.handshake_completed = true;
        self.last_progress = now;
    }

    /// Record `bytes` moved across the tunnel in either direction at `now`.
    pub fn record_bytes(&mut self, bytes: u64, now: Instant) {
        if bytes > 0 {
            self.bytes_moved = self.bytes_moved.saturating_add(bytes);
            self.last_progress = now;
        }
    }

    /// Refresh the last-progress timestamp without advancing `bytes_moved` (e.g. during ongoing
    /// unidirectional upload progress while verified inbound bytes have not yet crossed `max_bytes`).
    pub fn touch_progress(&mut self, now: Instant) {
        if now > self.last_progress {
            self.last_progress = now;
        }
    }

    pub fn bytes_moved(&self) -> u64 {
        self.bytes_moved
    }

    pub fn last_progress(&self) -> Instant {
        self.last_progress
    }

    pub fn handshake_completed(&self) -> bool {
        self.handshake_completed
    }

    /// Reset tracking counters for a fresh connection.
    pub fn reset(&mut self, now: Instant) {
        self.handshake_completed = false;
        self.bytes_moved = 0;
        self.last_progress = now;
    }

    /// Returns `true` when the connection matches the TSPU 16 KiB silent-freeze signature:
    /// handshake completed, `bytes_moved` is inside `[min_bytes, max_bytes]`, and
    /// `now - last_progress > stall_timeout`.
    pub fn is_16kb_frozen(&self, now: Instant) -> bool {
        if !self.handshake_completed {
            return false;
        }
        if self.bytes_moved < self.min_bytes || self.bytes_moved > self.max_bytes {
            return false;
        }
        now.saturating_duration_since(self.last_progress) > self.stall_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_reality::config::{
        AegisUriOptions, DnsEndpoint, QuicEndpoint, format_reality_uri, format_reality_uri_aegis,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn full_aegis_uri(fp: Option<&str>, desync: Option<&str>) -> RealityUri {
        let pk = [0x11u8; 32];
        let sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let quic = QuicEndpoint {
            addr: "vps.example.com:8443".into(),
            sni: "a.example.com".into(),
            cert_sha256: Some([0x22u8; 32]),
        };
        let dns = DnsEndpoint {
            domain: "t.example.org".into(),
            resolvers: vec!["1.1.1.1:53".into()],
            psk: [0x33u8; 32],
        };
        let snis = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        let raw = format_reality_uri_aegis(
            &pk,
            "vps.example.com:443",
            "a.example.com",
            &sid,
            &AegisUriOptions {
                quic: Some(&quic),
                sni_pool: &snis,
                fingerprint: fp,
                desync,
                quic_hop_range: Some((20_000, 30_000)),
                dns: Some(&dns),
            },
        );
        RealityUri::parse(&raw).unwrap()
    }

    fn tcp_only_uri() -> RealityUri {
        let raw = format_reality_uri(
            &[0x55u8; 32],
            "vps.example.com:443",
            "www.example.com",
            &[1, 2, 3, 4, 0, 0, 0, 0],
        );
        RealityUri::parse(&raw).unwrap()
    }

    #[test]
    fn recommended_plan_covers_all_four_tiers_and_adapts_to_cache() {
        let cache = NetworkProfileCache::new();
        let uri = full_aegis_uri(Some("firefox_pq"), None);
        let key = NetworkProfileCache::route_key(Some("mts-lte"), &uri.server_addr);
        let t0 = Instant::now();

        // Clean cache => full 4-tier ladder.
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L2Reality,
                AegisTier::L3MicroPool,
                AegisTier::L4DnsEmergency,
            ]
        );

        // Mark UDP dead => skips L1 for 10 min.
        cache.mark_udp_dead_at(&key, t0);
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0 + Duration::from_secs(60)),
            vec![
                AegisTier::L2Reality,
                AegisTier::L3MicroPool,
                AegisTier::L4DnsEmergency,
            ]
        );
        // After 10 min TTL expiry, L1 returns.
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0 + UDP_DEAD_TTL),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L2Reality,
                AegisTier::L3MicroPool,
                AegisTier::L4DnsEmergency,
            ]
        );

        // Mark UDP dead + 16KB freeze => jumps directly to L3MicroPool -> L4DnsEmergency.
        cache.mark_16kb_freeze_at(&key, t0);
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0 + Duration::from_secs(30)),
            vec![AegisTier::L3MicroPool, AegisTier::L4DnsEmergency]
        );
        // After UDP TTL expires (10 min), 16KB freeze is still active (2 h TTL).
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0 + UDP_DEAD_TTL + Duration::from_secs(1)),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L3MicroPool,
                AegisTier::L4DnsEmergency,
            ]
        );
        // After 2h 16KB TTL expires, L2 returns.
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0 + CUT_16KB_TTL),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L2Reality,
                AegisTier::L3MicroPool,
                AegisTier::L4DnsEmergency,
            ]
        );

        // TCP-only URI (no QUIC, no DNS).
        let tcp_uri = tcp_only_uri();
        assert_eq!(
            cache.recommended_plan_at("clean", &tcp_uri, t0),
            vec![AegisTier::L2Reality, AegisTier::L3MicroPool]
        );
    }

    #[test]
    fn pq_drop_and_sni_rst_cache_switches_profile_coherently_and_enables_desync() {
        let cache = NetworkProfileCache::new();
        let ff_uri = full_aegis_uri(Some("firefox_pq"), None);
        let yx_uri = full_aegis_uri(None, None);
        let key = "vps.example.com:443";
        let t0 = Instant::now();

        assert_eq!(
            cache.effective_profile_at(key, &ff_uri, t0).name,
            "firefox_pq"
        );
        assert_eq!(cache.effective_profile_at(key, &yx_uri, t0).name, "yandex");
        assert_eq!(cache.effective_desync_at(key, &ff_uri, t0), DesyncMode::Off);

        // Mark PQ dropped => coherent non_pq_fallback (firefox_classic / chrome_classic).
        cache.mark_pq_dropped_at(key, t0);
        let ff_fb = cache.effective_profile_at(key, &ff_uri, t0 + Duration::from_secs(10));
        assert_eq!(ff_fb.name, "firefox_classic");
        assert!(!ff_fb.supports_mlkem());

        let yx_fb = cache.effective_profile_at(key, &yx_uri, t0 + Duration::from_secs(10));
        assert_eq!(yx_fb.name, "chrome_classic");
        assert!(!yx_fb.supports_mlkem());

        // Mark SNI RST => DesyncMode::Combined for 2 hours.
        cache.mark_sni_rst_at(key, t0);
        assert_eq!(
            cache.effective_desync_at(key, &ff_uri, t0 + Duration::from_secs(60)),
            DesyncMode::Combined
        );
        // Expires after 2 hours.
        assert_eq!(
            cache.effective_desync_at(key, &ff_uri, t0 + SNI_RST_TTL),
            DesyncMode::Off
        );
        assert_eq!(
            cache
                .effective_profile_at(key, &ff_uri, t0 + PQ_DROPPED_TTL)
                .name,
            "firefox_pq"
        );
    }

    #[test]
    fn anti_flap_shield_preserves_fingerprint_for_120s_and_clear_network_resets() {
        let cache = Arc::new(NetworkProfileCache::new());
        let uri = full_aegis_uri(Some("firefox_pq"), None);
        let key = NetworkProfileCache::route_key(Some("wifi-office"), &uri.server_addr);
        let t0 = Instant::now();

        assert!(!cache.should_preserve_fingerprint_at(&key, t0));
        cache.mark_pq_dropped_at(&key, t0);
        cache.lock_profile(&key, "firefox_pq");
        cache.mark_behavioral_freeze_at(&key, t0);

        // Inside 120s freeze cooldown: fingerprint MUST be preserved even though pq_dropped is set.
        assert!(cache.should_preserve_fingerprint_at(&key, t0 + Duration::from_secs(119)));
        assert_eq!(
            cache
                .effective_profile_at(&key, &uri, t0 + Duration::from_secs(60))
                .name,
            "firefox_pq"
        );

        let guard = FreezeCooldownGuard::new(Arc::clone(&cache), &key);
        // Live `Instant::now()` is within milliseconds of `t0`, so cooldown is active.
        assert!(guard.should_preserve_fingerprint());
        assert!(!guard.allow_fingerprint_change());
        let chosen = guard.choose_retry_profile(&Profile::firefox_pq(), Profile::firefox_classic());
        assert_eq!(chosen.name, "firefox_pq");

        // After 120s cooldown expires, fingerprint switch is permitted again.
        assert!(!cache.should_preserve_fingerprint_at(&key, t0 + FREEZE_COOLDOWN_TTL));
        assert_eq!(
            cache
                .effective_profile_at(&key, &uri, t0 + FREEZE_COOLDOWN_TTL)
                .name,
            "firefox_classic"
        );

        // clear_network by network_sig prefix wipes the route.
        cache.clear_network("wifi-office");
        assert!(cache.snapshot(&key).is_none());
    }

    #[tokio::test]
    async fn handshake_pacer_enforces_450ms_spacing_and_max_concurrency() {
        let pacer = Arc::new(HandshakePacer::new());
        assert_eq!(pacer.max_concurrent(), 2);
        assert_eq!(pacer.min_spacing(), Duration::from_millis(450));

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let start_times = Arc::new(Mutex::new(Vec::<tokio::time::Instant>::new()));

        let mut handles = Vec::new();
        for _ in 0..3 {
            let pacer = Arc::clone(&pacer);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let start_times = Arc::clone(&start_times);
            handles.push(tokio::spawn(async move {
                let _permit = pacer.acquire("srv.example:443").await;
                let now = tokio::time::Instant::now();
                start_times.lock().unwrap().push(now);
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(600)).await;
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "max concurrent dials exceeded 2: {}",
            peak.load(Ordering::SeqCst)
        );
        let mut times = start_times.lock().unwrap().clone();
        times.sort();
        assert_eq!(times.len(), 3);
        let gap01 = times[1].saturating_duration_since(times[0]);
        let gap12 = times[2].saturating_duration_since(times[1]);
        assert!(
            gap01 >= Duration::from_millis(430),
            "ClientHello gap 0->1 too short: {gap01:?}"
        );
        assert!(
            gap12 >= Duration::from_millis(430),
            "ClientHello gap 1->2 too short: {gap12:?}"
        );
    }

    #[test]
    fn silent_freeze_detector_triggers_only_in_16kb_corridor_after_stall() {
        let t0 = Instant::now();
        let mut det = SilentFreezeDetector::new_at(t0);
        assert_eq!(det.min_bytes, 10 * 1024);
        assert_eq!(det.max_bytes, 32 * 1024);
        assert_eq!(det.stall_timeout, Duration::from_secs(4));

        // Before handshake completes => never frozen.
        det.record_bytes(16 * 1024, t0);
        assert!(!det.is_16kb_frozen(t0 + Duration::from_secs(10)));

        // Reset, complete handshake, move 8 KiB (below 10 KiB floor) => not 16KB frozen.
        det.reset(t0);
        det.mark_handshake_complete(t0);
        det.record_bytes(8 * 1024, t0 + Duration::from_millis(100));
        assert!(!det.is_16kb_frozen(t0 + Duration::from_secs(10)));

        // Move another 8 KiB => total 16 KiB (inside [10 KiB, 32 KiB]).
        let t1 = t0 + Duration::from_millis(200);
        det.record_bytes(8 * 1024, t1);
        assert_eq!(det.bytes_moved(), 16 * 1024);
        // At exact 4s boundary (not > 4s) => false.
        assert!(!det.is_16kb_frozen(t1 + Duration::from_secs(4)));
        // Past 4s silence => true!
        assert!(det.is_16kb_frozen(t1 + Duration::from_secs(4) + Duration::from_millis(1)));

        // If connection later moves past 32 KiB => no longer a 16 KiB freeze.
        let t2 = t1 + Duration::from_secs(5);
        det.record_bytes(20 * 1024, t2);
        assert_eq!(det.bytes_moved(), 36 * 1024);
        assert!(!det.is_16kb_frozen(t2 + Duration::from_secs(10)));
    }

    #[test]
    fn network_profile_cache_isolates_mobile_and_wifi_and_resets_on_change() {
        use crate::health::{InterfaceType, IpFamily};

        let cache = NetworkProfileCache::new();
        let addr = "203.0.113.10:443";
        let mobile_fp =
            NetworkFingerprint::from_typed(InterfaceType::Cellular, "carrier-gw", IpFamily::Ipv4);
        let wifi_fp =
            NetworkFingerprint::from_typed(InterfaceType::Wifi, "home-gw", IpFamily::DualStack);

        cache.set_network_fingerprint(&mobile_fp);
        cache.mark_udp_dead(addr);
        cache.mark_16kb_freeze(addr);
        assert!(cache.is_udp_dead(addr));
        assert!(cache.is_16kb_cut(addr));

        // Switching to Wi-Fi must NOT inherit mobile's udp_dead or 16 KiB cut!
        cache.set_network_fingerprint(&wifi_fp);
        assert!(!cache.is_udp_dead(addr));
        assert!(!cache.is_16kb_cut(addr));

        // Explicit mobile route_key still remembers mobile impairments.
        let mobile_key = NetworkProfileCache::route_key(Some(mobile_fp.as_str()), addr);
        assert!(cache.is_udp_dead(&mobile_key));
        assert!(cache.is_16kb_cut(&mobile_key));

        // Anonymous network change (`on_network_changed(None)`) isolates from previous scope.
        cache.mark_udp_dead(addr);
        assert!(cache.is_udp_dead(addr));
        let next_scope = cache.on_network_changed(None);
        assert!(next_scope.starts_with("net-"));
        assert!(!cache.is_udp_dead(addr));

        // clear_network("") clears all entries and advances scope.
        cache.mark_sni_rst(addr);
        assert!(cache.is_sni_rst(addr));
        cache.clear_network("");
        assert!(!cache.is_sni_rst(addr));
        assert!(!cache.is_udp_dead(&mobile_key));
    }

    #[test]
    fn udp_uncertain_uses_45s_ttl_keeps_l1_in_plan_and_clears_cleanly() {
        let cache = NetworkProfileCache::new();
        let uri = full_aegis_uri(Some("firefox_pq"), None);
        let key = NetworkProfileCache::route_key(Some("home-eth"), &uri.server_addr);
        let t0 = Instant::now();

        assert_eq!(cache.udp_mark_remaining_at(&key, t0), None);
        cache.mark_udp_uncertain_at(&key, t0);

        assert!(!cache.is_udp_dead_at(&key, t0 + Duration::from_secs(1)));
        assert!(cache.is_udp_uncertain_at(&key, t0 + Duration::from_secs(1)));
        assert_eq!(
            cache.udp_mark_remaining_at(&key, t0 + Duration::from_secs(10)),
            Some(("uncertain", Duration::from_secs(35)))
        );

        // CRITICAL: udp_uncertain MUST NOT drop L1QuicV2 from recommended_plan!
        assert_eq!(
            cache.recommended_plan_at(&key, &uri, t0 + Duration::from_secs(10)),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L2Reality,
                AegisTier::L3MicroPool,
                AegisTier::L4DnsEmergency,
            ]
        );

        // Expires cleanly at 45s.
        assert!(!cache.is_udp_uncertain_at(&key, t0 + UDP_UNCERTAIN_TTL));
        assert_eq!(
            cache.udp_mark_remaining_at(&key, t0 + UDP_UNCERTAIN_TTL),
            None
        );

        // mark_udp_dead supersedes uncertain and reports ("dead", rem).
        cache.mark_udp_uncertain_at(&key, t0);
        cache.mark_udp_dead_at(&key, t0 + Duration::from_secs(5));
        assert!(cache.is_udp_dead_at(&key, t0 + Duration::from_secs(10)));
        assert!(!cache.is_udp_uncertain_at(&key, t0 + Duration::from_secs(10)));
        assert_eq!(
            cache.udp_mark_remaining_at(&key, t0 + Duration::from_secs(10)),
            Some(("dead", UDP_DEAD_TTL - Duration::from_secs(5)))
        );

        // clear_udp_marks wipes both dead and uncertain.
        cache.clear_udp_marks(&key);
        assert!(!cache.is_udp_dead_at(&key, t0 + Duration::from_secs(10)));
        assert!(!cache.is_udp_uncertain_at(&key, t0 + Duration::from_secs(10)));
        assert_eq!(
            cache.udp_mark_remaining_at(&key, t0 + Duration::from_secs(10)),
            None
        );
    }

    #[test]
    fn passive_transport_history_ignores_idle_traffic_enforces_hysteresis_and_isolates_networks() {
        let cache = NetworkProfileCache::new();
        let addr = "203.0.113.55:443";
        let base = [
            AegisTier::L1QuicV2,
            AegisTier::L2Reality,
            AegisTier::L4DnsEmergency,
        ];
        let t0 = Instant::now();

        cache.set_network(Some("net-a"));

        // 1. Small/idle payloads (< 256 KiB) and zero-duration samples MUST be ignored completely!
        assert!(!cache.record_transport_goodput_at(
            addr,
            AegisTier::L1QuicV2,
            MIN_PASSIVE_GOODPUT_BYTES - 1,
            Duration::from_secs(30),
            t0,
        ));
        assert!(!cache.record_transport_goodput_at(
            addr,
            AegisTier::L1QuicV2,
            1024 * 1024,
            Duration::ZERO,
            t0,
        ));
        assert!(
            cache
                .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0)
                .is_none(),
            "idle/small samples must not create history entries"
        );

        // 2. Single observation (< TRANSPORT_HISTORY_MIN_OBS = 3) must NEVER flip tier order.
        assert!(cache.record_transport_goodput_at(
            addr,
            AegisTier::L1QuicV2,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(10), // ~0.2 Mbps
            t0,
        ));
        assert!(cache.record_transport_goodput_at(
            addr,
            AegisTier::L2Reality,
            16 * 1024 * 1024,
            Duration::from_secs(1), // ~134 Mbps
            t0,
        ));
        assert_eq!(cache.rank_auto_tiers_at(addr, &base, t0), base);

        // 3. With >= 3 observations on both, small advantage (< 20% hysteresis) does NOT flip.
        let cache_hyst = NetworkProfileCache::new();
        for i in 0..3u64 {
            let ti = t0 + Duration::from_secs(i);
            cache_hyst.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(50)),
                ti,
            );
            cache_hyst.record_transport_goodput_at(
                addr,
                AegisTier::L1QuicV2,
                5 * 1024 * 1024, // ~42 Mbps
                Duration::from_secs(1),
                ti,
            );
            cache_hyst.record_transport_connect_at(
                addr,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(40)),
                ti,
            );
            cache_hyst.record_transport_goodput_at(
                addr,
                AegisTier::L2Reality,
                7 * 1024 * 1024, // ~59 Mbps -> small score delta (< 20%)
                Duration::from_secs(1),
                ti,
            );
        }
        assert_eq!(
            cache_hyst.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(5)),
            base,
            "score difference below 20% hysteresis must not flip ranking"
        );

        // 4. With >= 3 observations and >= 20% sustained advantage (L1 slow/stalling vs L2 fast/stable),
        //    rank_auto_tiers promotes L2 ahead of L1 while NEVER dropping L1 and keeping L4 last!
        for i in 1..=3u64 {
            let ti = t0 + Duration::from_secs(i);
            cache.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(200)),
                ti,
            );
            cache.record_transport_stall_at(addr, AegisTier::L1QuicV2, ti);
            cache.record_transport_goodput_at(
                addr,
                AegisTier::L1QuicV2,
                512 * 1024, // ~4 Mbps
                Duration::from_secs(1),
                ti,
            );

            cache.record_transport_connect_at(
                addr,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(30)),
                ti,
            );
            cache.record_transport_goodput_at(
                addr,
                AegisTier::L2Reality,
                12 * 1024 * 1024, // ~100 Mbps
                Duration::from_secs(1),
                ti,
            );
        }
        let ranked_a = cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(10));
        assert_eq!(
            ranked_a,
            vec![
                AegisTier::L2Reality,
                AegisTier::L1QuicV2,
                AegisTier::L4DnsEmergency,
            ],
            "proven stable/fast L2 must rank ahead of stalling L1 without dropping L1"
        );

        // 5. Strict network isolation: Network B inherits ZERO history from Network A.
        cache.set_network(Some("net-b"));
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(10)),
            base
        );
        assert!(
            cache
                .transport_history_summary_at(
                    addr,
                    AegisTier::L2Reality,
                    t0 + Duration::from_secs(10)
                )
                .is_none()
        );

        // Returning to Network A preserves Network A's own history until TTL expiry (2h).
        cache.set_network(Some("net-a"));
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(10)),
            vec![
                AegisTier::L2Reality,
                AegisTier::L1QuicV2,
                AegisTier::L4DnsEmergency,
            ]
        );
        assert_eq!(
            cache.rank_auto_tiers_at(
                addr,
                &base,
                t0 + Duration::from_secs(10) + TRANSPORT_HISTORY_TTL
            ),
            base,
            "expired passive history (>2h) must stop affecting ranking"
        );
    }

    #[test]
    fn passive_transport_history_ring_and_map_capacity_stay_bounded() {
        let cache = NetworkProfileCache::new();
        let t0 = Instant::now();
        let addr = "198.51.100.20:443";

        // Goodput sample ring must stay bounded at TRANSPORT_HISTORY_MAX_SAMPLES.
        for i in 0..(TRANSPORT_HISTORY_MAX_SAMPLES * 2) {
            let ti = t0 + Duration::from_secs(i as u64);
            assert!(cache.record_transport_goodput_at(
                addr,
                AegisTier::L1QuicV2,
                1024 * 1024,
                Duration::from_secs(1),
                ti,
            ));
        }
        let summary = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0 + Duration::from_secs(60))
            .unwrap();
        assert_eq!(summary.goodput_sample_count, TRANSPORT_HISTORY_MAX_SAMPLES);

        // Total entries map must stay bounded at MAX_TRANSPORT_HISTORY_ENTRIES.
        for i in 0..(MAX_TRANSPORT_HISTORY_ENTRIES + 40) {
            let ti = t0 + Duration::from_secs(i as u64);
            cache.record_transport_connect_at(
                &format!("net-bound::198.51.100.{}:443", i),
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(20)),
                ti,
            );
        }
        let map_len = cache.transport_history.lock().unwrap().len();
        assert!(
            map_len <= MAX_TRANSPORT_HISTORY_ENTRIES,
            "transport history map exceeded cap: {map_len} > {MAX_TRANSPORT_HISTORY_ENTRIES}"
        );
    }

    #[test]
    fn m11_old_failures_and_stalls_age_out_independently_despite_active_updates() {
        let cache = NetworkProfileCache::new();
        let addr = "198.51.100.77:443";
        let t0 = Instant::now();

        // Record early failures and stalls at t0.
        cache.record_transport_connect_at(addr, AegisTier::L1QuicV2, false, None, t0);
        cache.record_transport_connect_at(addr, AegisTier::L1QuicV2, false, None, t0);
        cache.record_transport_stall_at(addr, AegisTier::L1QuicV2, t0);

        // Keep refreshing `last_updated` with healthy traffic every 30 minutes for 2.5 hours.
        for step in 1..=5u64 {
            let ti = t0 + Duration::from_secs(step * 30 * 60);
            cache.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(25)),
                ti,
            );
            assert!(cache.record_transport_goodput_at(
                addr,
                AegisTier::L1QuicV2,
                4 * 1024 * 1024,
                Duration::from_secs(1),
                ti,
            ));
        }

        // At t0 + 2h30m, entry is still actively updated (not expired), YET the t0 failures
        // and stalls are > TRANSPORT_HISTORY_TTL (2h) old and MUST have aged out!
        let t_check = t0 + Duration::from_secs(5 * 30 * 60);
        let summary = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t_check)
            .expect("actively used entry must still exist");
        assert_eq!(
            summary.connect_failures, 0,
            "old connect failures (>2h) must age out even while last_updated keeps advancing"
        );
        assert_eq!(
            summary.stalls, 0,
            "old stalls (>2h) must age out even while last_updated keeps advancing"
        );
        assert!(
            summary.connect_successes >= 3,
            "recent connect successes within 2h window must remain active"
        );
        assert!(
            summary.goodput_sample_count >= 3,
            "recent goodput samples within 2h window must remain active"
        );
    }

    #[test]
    fn p13_three_handshakes_plus_single_goodput_sample_cannot_flip_priority() {
        let cache = NetworkProfileCache::new();
        let addr = "198.51.100.78:443";
        let base = [AegisTier::L1QuicV2, AegisTier::L2Reality];
        let t0 = Instant::now();

        // Both transports complete 3 healthy handshakes with identical RTT.
        for i in 0..3u64 {
            let ti = t0 + Duration::from_secs(i);
            cache.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(40)),
                ti,
            );
            cache.record_transport_connect_at(
                addr,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(40)),
                ti,
            );
        }

        // Only 1 slow goodput sample on L1 + 1 fast sample on L2:
        // Total observations is 4 (>= 3), BUT qualified goodput count is only 1 (< 3).
        // Must NOT flip base priority!
        assert!(cache.record_transport_goodput_at(
            addr,
            AegisTier::L1QuicV2,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(10), // ~0.2 Mbps
            t0 + Duration::from_secs(10),
        ));
        assert!(cache.record_transport_goodput_at(
            addr,
            AegisTier::L2Reality,
            32 * 1024 * 1024,
            Duration::from_secs(1), // ~268 Mbps
            t0 + Duration::from_secs(10),
        ));
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(11)),
            base,
            "3 handshakes + 1 goodput sample must NEVER flip Auto tier priority"
        );

        // Even if L2 has 3 fast goodput samples while L1 still only has 1 slow sample,
        // L1 has not accumulated multiple independent goodput observations -> must NOT flip!
        for i in 12..14u64 {
            assert!(cache.record_transport_goodput_at(
                addr,
                AegisTier::L2Reality,
                32 * 1024 * 1024,
                Duration::from_secs(1),
                t0 + Duration::from_secs(i),
            ));
        }
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(15)),
            base,
            "incumbent with <3 qualified goodput samples must not be demoted by goodput alone"
        );

        // Once L1 ALSO has >= 3 consistently slow goodput samples (while L2 has >= 3 fast),
        // Auto ranking flips to [L2Reality, L1QuicV2] (never dropping L1).
        for i in 16..18u64 {
            assert!(cache.record_transport_goodput_at(
                addr,
                AegisTier::L1QuicV2,
                MIN_PASSIVE_GOODPUT_BYTES,
                Duration::from_secs(4), // ~0.5 Mbps
                t0 + Duration::from_secs(i),
            ));
        }
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(20)),
            vec![AegisTier::L2Reality, AegisTier::L1QuicV2],
            "sustained >=3 qualified goodput samples on both tiers must flip ranking"
        );
    }

    #[test]
    fn m11_route_health_map_is_capped_across_roaming_networks() {
        let cache = NetworkProfileCache::new();
        let t0 = Instant::now();

        for i in 0..320u64 {
            let ti = t0 + Duration::from_secs(i);
            let key = format!("roam-net-{i}::198.51.100.1:443");
            cache.mark_udp_dead_at(&key, ti);
        }

        let entries_len = cache.entries.lock().unwrap().len();
        assert!(
            entries_len <= 256,
            "RouteHealth map exceeded 256-entry cap: {entries_len} > 256"
        );
    }

    #[test]
    fn p13_directional_goodput_window_ignores_idle_gaps_ttfb_and_trickles() {
        let t0 = Instant::now();

        // 1. Download after 30s idle think-time (TTFB > 100ms): think-time is excluded,
        //    only subsequent streaming interval counts!
        let mut dl = DirectionalGoodputWindow::new(TransferDirection::Download);
        assert!(
            dl.record_io(16 * 1024, t0, t0 + Duration::from_secs(30))
                .is_none()
        );
        for i in 1..=16u64 {
            let start = t0 + Duration::from_secs(30) + Duration::from_millis((i - 1) * 5);
            let end = start + Duration::from_millis(5);
            assert!(dl.record_io(16 * 1024, start, end).is_none());
        }
        let (bytes, dur) = dl.finish().expect("256 KiB burst after TTFB must qualify");
        assert_eq!(bytes, 256 * 1024);
        assert_eq!(
            dur,
            Duration::from_millis(80),
            "30s TTFB idle wait must NOT leak into transfer duration"
        );

        // 2. Idle gap (> 2s) between two 128 KiB bursts discards both (< 256 KiB each).
        let mut dl_gap = DirectionalGoodputWindow::new(TransferDirection::Download);
        assert!(
            dl_gap
                .record_io(128 * 1024, t0, t0 + Duration::from_millis(20))
                .is_none()
        );
        let after_idle = t0 + Duration::from_secs(4);
        assert!(
            dl_gap
                .record_io(
                    128 * 1024,
                    after_idle,
                    after_idle + Duration::from_millis(20)
                )
                .is_none()
        );
        assert!(
            dl_gap.finish().is_none(),
            "two 128 KiB bursts separated by >2s idle must not combine into a fake 256 KiB sample"
        );

        // 3. Slow interactive trickle (10 KiB every 500ms for 15s) never reaches 256 KiB within
        //    PASSIVE_GOODPUT_MAX_WINDOW (10s) and is discarded cleanly.
        let mut ul_trickle = DirectionalGoodputWindow::new(TransferDirection::Upload);
        for i in 0..30u64 {
            let start = t0 + Duration::from_millis(i * 500);
            assert!(
                ul_trickle
                    .record_io(10 * 1024, start, start + Duration::from_millis(5))
                    .is_none()
            );
        }
        assert!(ul_trickle.finish().is_none());

        // 4. Upload counts full write duration from chunk 1 onward (no TTFB exclusion).
        let mut ul = DirectionalGoodputWindow::new(TransferDirection::Upload);
        assert!(
            ul.record_io(128 * 1024, t0, t0 + Duration::from_millis(250))
                .is_none()
        );
        assert!(
            ul.record_io(
                128 * 1024,
                t0 + Duration::from_millis(250),
                t0 + Duration::from_millis(500),
            )
            .is_none()
        );
        let (ul_bytes, ul_dur) = ul.finish().expect("256 KiB upload must qualify");
        assert_eq!(ul_bytes, 256 * 1024);
        assert_eq!(ul_dur, Duration::from_millis(500));
    }

    #[test]
    fn m10_typed_route_key_includes_quic_endpoint_without_secrets_and_isolates_udp_marks() {
        let cache = NetworkProfileCache::new();
        let pk = [0xAAu8; 32];
        let sid = [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
        let q1 = QuicEndpoint {
            addr: "quic-a.example.com:8443".into(),
            sni: "sni.example.com".into(),
            cert_sha256: Some([0x77u8; 32]),
        };
        let q2 = QuicEndpoint {
            addr: "quic-b.example.com:9443".into(),
            sni: "sni.example.com".into(),
            cert_sha256: Some([0x88u8; 32]),
        };
        let raw1 = format_reality_uri_aegis(
            &pk,
            "shared-tcp.example.com:443",
            "sni.example.com",
            &sid,
            &AegisUriOptions {
                quic: Some(&q1),
                quic_hop_range: Some((20_000, 21_000)),
                ..Default::default()
            },
        );
        let raw2 = format_reality_uri_aegis(
            &pk,
            "shared-tcp.example.com:443",
            "sni.example.com",
            &sid,
            &AegisUriOptions {
                quic: Some(&q2),
                ..Default::default()
            },
        );
        let uri1 = RealityUri::parse(&raw1).unwrap();
        let uri2 = RealityUri::parse(&raw2).unwrap();

        let rk1 = cache.scoped_route_key_for_uri(&uri1);
        let rk2 = cache.scoped_route_key_for_uri(&uri2);
        let k1 = rk1.as_key();
        let k2 = rk2.as_key();

        assert_ne!(
            k1, k2,
            "distinct QUIC endpoints must produce distinct route keys"
        );
        assert!(k1.contains("shared-tcp.example.com:443"));
        assert!(k1.contains("quic-a.example.com:8443"));
        assert!(k1.contains("20000-21000"));
        assert!(k2.contains("quic-b.example.com:9443"));
        // Verify ZERO secrets leak into RouteKey!
        for secret_needle in ["deadbeef", "77777777", "88888888", "aaaaaaaa"] {
            assert!(!k1.to_ascii_lowercase().contains(secret_needle));
            assert!(!k2.to_ascii_lowercase().contains(secret_needle));
        }

        // Marking UDP dead on URI 1 MUST NOT poison URI 2 even though they share the same TCP host!
        let t0 = Instant::now();
        cache.mark_udp_dead_at(&k1, t0);
        assert!(cache.is_udp_dead_at(&k1, t0 + Duration::from_secs(1)));
        assert!(!cache.is_udp_dead_at(&k2, t0 + Duration::from_secs(1)));
        assert_eq!(
            cache.recommended_plan_at(&k1, &uri1, t0 + Duration::from_secs(1)),
            vec![AegisTier::L2Reality, AegisTier::L3MicroPool]
        );
        assert_eq!(
            cache.recommended_plan_at(&k2, &uri2, t0 + Duration::from_secs(1)),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L2Reality,
                AegisTier::L3MicroPool
            ],
            "different QUIC endpoint on same TCP host must stay eligible for L1"
        );
        // Even calling recommended_plan with bare TCP addr + uri2 MUST isolate against uri1's mark!
        assert_eq!(
            cache.recommended_plan_at(
                "shared-tcp.example.com:443",
                &uri2,
                t0 + Duration::from_secs(1)
            ),
            vec![
                AegisTier::L1QuicV2,
                AegisTier::L2Reality,
                AegisTier::L3MicroPool
            ]
        );
    }

    #[test]
    fn r2_m11_download_and_upload_cannot_form_mixed_direction_quorum() {
        let cache = Arc::new(NetworkProfileCache::new());
        let addr = "198.51.100.81:443";
        let base = [AegisTier::L1QuicV2, AegisTier::L2Reality];
        let t0 = Instant::now();

        for i in 0..3u64 {
            let ti = t0 + Duration::from_secs(i);
            cache.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(40)),
                ti,
            );
            cache.record_transport_connect_at(
                addr,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(40)),
                ti,
            );
        }

        let gen_l1 = cache.next_connection_generation();
        let l1_tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), addr, AegisTier::L1QuicV2, gen_l1);
        // 2 slow downloads + 1 slow upload on L1 (NOT 3 download samples!).
        assert!(l1_tracker.commit_sample(
            TransferDirection::Download,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(4),
            t0 + Duration::from_secs(10),
        ));
        assert!(l1_tracker.commit_sample(
            TransferDirection::Download,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(4),
            t0 + Duration::from_secs(11),
        ));
        assert!(l1_tracker.commit_sample(
            TransferDirection::Upload,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(4),
            t0 + Duration::from_secs(12),
        ));

        let gen_l2 = cache.next_connection_generation();
        let l2_tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), addr, AegisTier::L2Reality, gen_l2);
        // 3 fast downloads on L2.
        for i in 13..16u64 {
            assert!(l2_tracker.commit_sample(
                TransferDirection::Download,
                32 * 1024 * 1024,
                Duration::from_secs(1),
                t0 + Duration::from_secs(i),
            ));
        }

        // L1 only has 2 DL + 1 UL, so it MUST NOT pretend to have 3 DL samples or flip priority!
        let l1_summary = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0 + Duration::from_secs(20))
            .expect("L1 summary must exist");
        assert_eq!(l1_summary.download_goodput_sample_count, 2);
        assert_eq!(l1_summary.upload_goodput_sample_count, 1);
        assert_eq!(l1_summary.goodput_sample_count, 3);
        assert!(l1_summary.median_download_goodput_mbps.is_some());
        assert!(l1_summary.median_upload_goodput_mbps.is_some());

        let l2_summary = cache
            .transport_history_summary_at(addr, AegisTier::L2Reality, t0 + Duration::from_secs(20))
            .expect("L2 summary must exist");
        assert_eq!(l2_summary.download_goodput_sample_count, 3);
        assert_eq!(l2_summary.upload_goodput_sample_count, 0);
        assert!(l2_summary.median_download_goodput_mbps.is_some());
        assert!(l2_summary.median_upload_goodput_mbps.is_none());

        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(20)),
            base,
            "2 DL + 1 UL on incumbent must NOT satisfy 3-DL quorum to flip Auto priority"
        );

        // Adding a 3rd independent slow download on L1 reaches 3-DL quorum on both -> flips!
        let gen_l1_2 = cache.next_connection_generation();
        let l1_tracker2 =
            PassiveGoodputTracker::bind(Arc::clone(&cache), addr, AegisTier::L1QuicV2, gen_l1_2);
        assert!(l1_tracker2.commit_sample(
            TransferDirection::Download,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(4),
            t0 + Duration::from_secs(21),
        ));
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(22)),
            vec![AegisTier::L2Reality, AegisTier::L1QuicV2],
            "3 independent slow DL vs 3 fast DL must flip Auto priority"
        );
    }

    #[test]
    fn r2_m11_single_5s_10mib_download_is_one_vote_and_atomic_epoch_check_rejects_stale() {
        let cache = NetworkProfileCache::new();
        let addr = "198.51.100.82:443";
        let base = [AegisTier::L1QuicV2, AegisTier::L2Reality];
        let t0 = Instant::now();
        let epoch0 = cache.network_epoch();

        // Give both tiers 3 identical handshakes and L2 3 independent fast DL transfers.
        for i in 0..3u64 {
            let ti = t0 + Duration::from_secs(i);
            cache.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(35)),
                ti,
            );
            cache.record_transport_connect_at(
                addr,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(35)),
                ti,
            );
            assert!(cache.record_transport_goodput_with_epoch(
                addr,
                AegisTier::L2Reality,
                TransferDirection::Download,
                epoch0,
                Some(cache.next_stream_observation_id()),
                32 * 1024 * 1024,
                Duration::from_secs(1),
                ti,
            ));
        }

        // Simulate ONE single long 5s / 10 MiB download on L1 (160 chunks x 64 KiB, ~31.25ms each),
        // emitting periodic 1s samples under a SINGLE stream_obs_id.
        let single_stream_id = cache.next_stream_observation_id();
        let mut win = DirectionalGoodputWindow::new(TransferDirection::Download);
        let mut periodic_emissions = 0usize;
        for chunk_idx in 0..160u64 {
            let op_start = t0 + Duration::from_secs(10) + Duration::from_micros(chunk_idx * 31_250);
            let op_end = op_start + Duration::from_micros(31_250);
            if let Some((b, d)) = win.record_io(64 * 1024, op_start, op_end) {
                periodic_emissions += 1;
                assert!(cache.record_transport_goodput_with_epoch(
                    addr,
                    AegisTier::L1QuicV2,
                    TransferDirection::Download,
                    epoch0,
                    Some(single_stream_id),
                    b,
                    d,
                    op_end,
                ));
            }
        }
        if let Some((b, d)) = win.finish() {
            assert!(cache.record_transport_goodput_with_epoch(
                addr,
                AegisTier::L1QuicV2,
                TransferDirection::Download,
                epoch0,
                Some(single_stream_id),
                b,
                d,
                t0 + Duration::from_secs(15),
            ));
        }
        assert!(
            periodic_emissions >= 4,
            "5s / 10 MiB download should trigger multiple 1s periodic emissions (got {periodic_emissions})"
        );

        let l1_sum = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0 + Duration::from_secs(16))
            .expect("L1 summary must exist");
        assert_eq!(
            l1_sum.download_goodput_sample_count, 1,
            "single 5s / 10 MiB download must collapse all periodic updates into 1 vote"
        );
        assert_eq!(l1_sum.upload_goodput_sample_count, 0);
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(16)),
            base,
            "1 single long slow download must NOT alone flip Auto priority"
        );

        // Atomic epoch check: changing network bumps epoch, rejecting stale-epoch commits.
        let _ = cache.on_network_changed(Some("net-roam-epoch"));
        assert_ne!(cache.network_epoch(), epoch0);
        assert!(
            !cache.record_transport_goodput_with_epoch(
                addr,
                AegisTier::L1QuicV2,
                TransferDirection::Download,
                epoch0,
                Some(cache.next_stream_observation_id()),
                1024 * 1024,
                Duration::from_secs(1),
                t0 + Duration::from_secs(17),
            ),
            "stale network_epoch must be rejected atomically inside transport_history lock"
        );
    }

    #[test]
    fn r2_m13_handshake_alone_not_verified_and_failure_does_not_reset_positive_age() {
        let cache = NetworkProfileCache::new();
        let addr = "198.51.100.83:443";
        let t0 = Instant::now();

        // Handshake alone MUST NOT mark the tier verified!
        cache.record_transport_connect_at(
            addr,
            AegisTier::L2Reality,
            true,
            Some(Duration::from_millis(25)),
            t0,
        );
        assert!(
            !cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t0),
            "handshake success alone without a verified stream/data exchange must NOT mark tier verified"
        );
        assert_eq!(
            cache.transport_history_age_at(addr, AegisTier::L2Reality, t0),
            None,
            "handshake alone without positive stream/goodput observation must not report positive sample age"
        );

        // Upload-only goodput without peer confirmation tracks speed separately without verifying
        // the tier (N6).
        let t_ul = t0 + Duration::from_secs(5);
        assert!(cache.record_transport_goodput_directional_at(
            addr,
            AegisTier::L2Reality,
            TransferDirection::Upload,
            None,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(1),
            t_ul,
        ));
        assert!(
            !cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_ul),
            "upload-only goodput without peer confirmation must NOT verify the tier"
        );

        // Peer-confirmed stream + qualified data exchange promotes tier to verified and sets
        // positive timestamp at t0 + 10s.
        let t_pos = t0 + Duration::from_secs(10);
        cache.record_transport_verified_stream_at(addr, AegisTier::L2Reality, t_pos);
        assert!(cache.record_transport_goodput_at(
            addr,
            AegisTier::L2Reality,
            MIN_PASSIVE_GOODPUT_BYTES,
            Duration::from_secs(1),
            t_pos,
        ));
        assert!(cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_pos));
        assert_eq!(
            cache.transport_history_age_at(addr, AegisTier::L2Reality, t_pos),
            Some(Duration::ZERO)
        );

        // Later failure and stall at t_pos + 60s MUST NOT reset positive history age to 0!
        let t_fail = t_pos + Duration::from_secs(60);
        cache.record_transport_connect_at(addr, AegisTier::L2Reality, false, None, t_fail);
        cache.record_transport_stall_at(addr, AegisTier::L2Reality, t_fail);
        assert_eq!(
            cache.transport_history_age_at(addr, AegisTier::L2Reality, t_fail),
            Some(Duration::from_secs(60)),
            "failure/stall updates must NOT reset positive transport_history_age"
        );
    }

    #[test]
    fn r3_m8_provisional_samples_at_1_1s_and_11s_retract_on_drop_and_distinguish_idle_vs_peer_silence()
     {
        let cache = Arc::new(NetworkProfileCache::new());
        let addr = "198.51.100.84:443";
        let base = [AegisTier::L1QuicV2, AegisTier::L2Reality];
        let t0 = Instant::now();

        // Seed L2 with 3 fast committed downloads so any accidental L1 committed samples would
        // threaten ranking.
        for i in 0..3u64 {
            let ti = t0 + Duration::from_secs(i);
            cache.record_transport_connect_at(
                addr,
                AegisTier::L1QuicV2,
                true,
                Some(Duration::from_millis(30)),
                ti,
            );
            cache.record_transport_connect_at(
                addr,
                AegisTier::L2Reality,
                true,
                Some(Duration::from_millis(30)),
                ti,
            );
            assert!(cache.record_transport_goodput_at(
                addr,
                AegisTier::L2Reality,
                32 * 1024 * 1024,
                Duration::from_secs(1),
                ti,
            ));
        }

        let gen_l1 = cache.next_connection_generation();
        let tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), addr, AegisTier::L1QuicV2, gen_l1);

        // 1. Simulate aborted long stream at 1.1s (triggers periodic 1s provisional emission,
        //    then drops without EOF): MUST NOT affect committed counts, positive timestamps, or ranking!
        let s_1_1 = tracker.next_stream_obs_id();
        let mut win_1_1 = DirectionalGoodputWindow::new(TransferDirection::Download);
        let mut prov_1_1 = 0usize;
        for i in 0..22u64 {
            let start = t0 + Duration::from_secs(10) + Duration::from_millis(i * 50);
            let end = start + Duration::from_millis(50);
            if let Some((b, d)) = win_1_1.record_io(32 * 1024, start, end) {
                prov_1_1 += 1;
                assert!(tracker.record_provisional_stream_sample(
                    TransferDirection::Download,
                    s_1_1,
                    b,
                    d,
                    end,
                ));
            }
        }
        assert!(
            prov_1_1 >= 1,
            "1.1s transfer must produce at least one provisional sample"
        );
        let mid_sum = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0 + Duration::from_secs(12))
            .unwrap();
        assert_eq!(
            mid_sum.download_goodput_sample_count, 0,
            "provisional in-flight samples must NOT appear in committed ranking samples"
        );
        assert_eq!(mid_sum.last_useful_data_at, None);
        assert!(!cache.has_verified_live_tier_at(
            addr,
            AegisTier::L1QuicV2,
            t0 + Duration::from_secs(12)
        ));
        // Retract on abnormal drop:
        tracker.discard_stream_direction(s_1_1, TransferDirection::Download);

        // 2. Simulate aborted long stream at 11s (> PASSIVE_GOODPUT_MAX_WINDOW = 10s, emitting
        //    multiple provisional samples, then dropped abnormally): STILL zero committed samples!
        let s_11 = tracker.next_stream_obs_id();
        let mut win_11 = DirectionalGoodputWindow::new(TransferDirection::Download);
        let mut prov_11 = 0usize;
        for i in 0..220u64 {
            let start = t0 + Duration::from_secs(20) + Duration::from_millis(i * 50);
            let end = start + Duration::from_millis(50);
            if let Some((b, d)) = win_11.record_io(32 * 1024, start, end) {
                prov_11 += 1;
                assert!(tracker.record_provisional_stream_sample(
                    TransferDirection::Download,
                    s_11,
                    b,
                    d,
                    end,
                ));
            }
        }
        assert!(
            prov_11 >= 9,
            "11s stream must produce multiple provisional updates (got {prov_11})"
        );
        tracker.discard_stream_direction(s_11, TransferDirection::Download);

        let after_aborts = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0 + Duration::from_secs(35))
            .unwrap();
        assert_eq!(after_aborts.download_goodput_sample_count, 0);
        assert_eq!(after_aborts.goodput_sample_count, 0);
        assert_eq!(after_aborts.last_useful_data_at, None);
        assert_eq!(
            cache.rank_auto_tiers_at(addr, &base, t0 + Duration::from_secs(35)),
            base
        );

        // 3. Clean 11s completion with multiple provisional updates collapses to MAX 1 committed vote!
        let s_clean = tracker.next_stream_obs_id();
        let mut win_clean = DirectionalGoodputWindow::new(TransferDirection::Download);
        for i in 0..220u64 {
            let start = t0 + Duration::from_secs(40) + Duration::from_millis(i * 50);
            let end = start + Duration::from_millis(50);
            if let Some((b, d)) = win_clean.record_io(32 * 1024, start, end) {
                assert!(tracker.record_provisional_stream_sample(
                    TransferDirection::Download,
                    s_clean,
                    b,
                    d,
                    end,
                ));
            }
        }
        let tail = win_clean.finish();
        assert!(tracker.finalize_stream_sample(
            TransferDirection::Download,
            s_clean,
            tail,
            t0 + Duration::from_secs(52),
        ));
        let clean_sum = cache
            .transport_history_summary_at(addr, AegisTier::L1QuicV2, t0 + Duration::from_secs(53))
            .unwrap();
        assert_eq!(
            clean_sum.download_goodput_sample_count, 1,
            "11s stream finalized cleanly must commit at most 1 vote per direction"
        );
        assert_eq!(
            clean_sum.last_useful_data_at,
            Some(t0 + Duration::from_secs(52))
        );

        // 4. App-idle vs peer-silence distinction in DirectionalGoodputWindow:
        // 4a. App idle 500ms between two fast 20ms 128 KiB reads -> active duration is ONLY 40ms!
        let mut app_idle_win = DirectionalGoodputWindow::new(TransferDirection::Download);
        assert!(
            app_idle_win
                .record_io(128 * 1024, t0, t0 + Duration::from_millis(20))
                .is_none()
        );
        let t_after_app_idle = t0 + Duration::from_millis(520);
        assert!(
            app_idle_win
                .record_io(
                    128 * 1024,
                    t_after_app_idle,
                    t_after_app_idle + Duration::from_millis(20)
                )
                .is_none()
        );
        let (b, d) = app_idle_win
            .finish()
            .expect("256 KiB across two fast reads must qualify");
        assert_eq!(b, 256 * 1024);
        assert_eq!(
            d,
            Duration::from_millis(40),
            "500ms app idle time between recv() calls must NOT inflate active transfer duration"
        );

        // 4b. Peer silence > 2s inside an already-blocked recv() (app_idle_gap = 0, op_dur = 3s)
        //     after a fast 512 KiB burst (100ms) MUST flush prior 512 KiB at true 100ms fast speed!
        let mut peer_silence_win = DirectionalGoodputWindow::new(TransferDirection::Download);
        for i in 0..8u64 {
            let s = t0 + Duration::from_millis(i * 12);
            let e = s + Duration::from_millis(12);
            assert!(peer_silence_win.record_io(64 * 1024, s, e).is_none());
        }
        let silence_start = t0 + Duration::from_millis(96);
        let silence_end = silence_start + Duration::from_secs(3);
        let flushed = peer_silence_win
            .record_io(16 * 1024, silence_start, silence_end)
            .expect("prior >=256 KiB fast burst must flush cleanly when blocked recv hits >2s peer silence");
        assert_eq!(flushed.0, 512 * 1024);
        assert_eq!(
            flushed.1,
            Duration::from_millis(96),
            "3s peer silence inside blocked recv() must NOT contaminate prior fast burst duration"
        );

        // 4c. Genuine slow peer inside blocked recv() (app_idle_gap = 0, op_dur = 500ms <= 2s)
        //     IS counted faithfully in active transfer duration!
        let mut slow_peer_win = DirectionalGoodputWindow::new(TransferDirection::Download);
        // Fast initial anchor chunk (so TTFB check doesn't skip chunk 1).
        assert!(
            slow_peer_win
                .record_io(64 * 1024, t0, t0 + Duration::from_millis(20))
                .is_none()
        );
        let s1 = t0 + Duration::from_millis(20);
        assert!(
            slow_peer_win
                .record_io(128 * 1024, s1, s1 + Duration::from_millis(500))
                .is_none()
        );
        let s2 = s1 + Duration::from_millis(500);
        // Total active duration reaches 1020ms (>= 1s periodic interval) with 320 KiB (>= 256 KiB),
        // emitting the periodic sample with the exact full blocked-recv duration!
        let (sb, sd) = slow_peer_win
            .record_io(128 * 1024, s2, s2 + Duration::from_millis(500))
            .expect("slow peer burst crossing 1s and 256 KiB emits exact active duration");
        assert_eq!(sb, 320 * 1024);
        assert_eq!(
            sd,
            Duration::from_millis(1020),
            "genuine slow peer blocked recv() duration (<=2s) must be preserved accurately"
        );
    }

    #[test]
    fn r3_m10_separate_timestamps_stream_dedup_ttl_expiry_and_late_reset_retraction() {
        let cache = Arc::new(NetworkProfileCache::new());
        let addr = "198.51.100.85:443";
        let t_dial = Instant::now();
        let t_confirm1 = t_dial + Duration::from_secs(5);
        let t_data1 = t_dial + Duration::from_secs(12);
        let t_confirm2 = t_dial + Duration::from_secs(20);
        let t_data2 = t_dial + Duration::from_secs(30);

        // 1. Dial timestamp alone does NOT set peer-confirm or useful-data timestamps.
        cache.record_transport_connect_at(
            addr,
            AegisTier::L2Reality,
            true,
            Some(Duration::from_millis(25)),
            t_dial,
        );
        let s0 = cache
            .transport_history_summary_at(addr, AegisTier::L2Reality, t_dial)
            .unwrap();
        assert_eq!(s0.last_dial_at, Some(t_dial));
        assert_eq!(s0.last_peer_confirm_at, None);
        assert_eq!(s0.last_useful_data_at, None);
        assert_eq!(s0.verified_streams, 0);
        assert!(!cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_dial));
        assert_eq!(
            cache.transport_dial_age_at(addr, AegisTier::L2Reality, t_confirm1),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            cache.transport_peer_confirm_age_at(addr, AegisTier::L2Reality, t_confirm1),
            None
        );
        assert_eq!(
            cache.transport_useful_data_age_at(addr, AegisTier::L2Reality, t_confirm1),
            None
        );

        // 2. Peer-confirm deduplicates per unique stream_obs_id!
        let sid1 = cache.next_stream_observation_id();
        cache.record_transport_verified_stream_for_id_at(
            addr,
            AegisTier::L2Reality,
            Some(sid1),
            t_confirm1,
        );
        cache.record_transport_verified_stream_for_id_at(
            addr,
            AegisTier::L2Reality,
            Some(sid1),
            t_confirm1 + Duration::from_secs(1),
        );
        let s1 = cache
            .transport_history_summary_at(
                addr,
                AegisTier::L2Reality,
                t_confirm1 + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(
            s1.verified_streams, 1,
            "duplicate peer-confirm on same stream_obs_id must deduplicate to 1"
        );
        assert_eq!(s1.last_dial_at, Some(t_dial));
        assert_eq!(
            s1.last_peer_confirm_at,
            Some(t_confirm1 + Duration::from_secs(1))
        );
        assert_eq!(s1.last_useful_data_at, None);

        // 3. Useful-data timestamp is tracked distinctly from dial and peer-confirm.
        let epoch = cache.network_epoch();
        assert!(cache.record_transport_goodput_with_epoch(
            addr,
            AegisTier::L2Reality,
            TransferDirection::Download,
            epoch,
            Some(sid1),
            512 * 1024,
            Duration::from_secs(1),
            t_data1,
        ));
        let sid2 = cache.next_stream_observation_id();
        cache.record_transport_verified_stream_for_id_at(
            addr,
            AegisTier::L2Reality,
            Some(sid2),
            t_confirm2,
        );
        assert!(cache.record_transport_goodput_with_epoch(
            addr,
            AegisTier::L2Reality,
            TransferDirection::Download,
            epoch,
            Some(sid2),
            512 * 1024,
            Duration::from_secs(1),
            t_data2,
        ));
        let s2 = cache
            .transport_history_summary_at(
                addr,
                AegisTier::L2Reality,
                t_data2 + Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(s2.verified_streams, 2);
        assert_eq!(s2.download_goodput_sample_count, 2);
        assert_eq!(s2.last_dial_at, Some(t_dial));
        assert_eq!(s2.last_peer_confirm_at, Some(t_confirm2));
        assert_eq!(s2.last_useful_data_at, Some(t_data2));
        assert_eq!(
            cache.transport_peer_confirm_age_at(
                addr,
                AegisTier::L2Reality,
                t_data2 + Duration::from_secs(5)
            ),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            cache.transport_useful_data_age_at(
                addr,
                AegisTier::L2Reality,
                t_data2 + Duration::from_secs(5)
            ),
            Some(Duration::from_secs(5))
        );

        // 4. Late reset on sid2 retracts ONLY sid2 and rolls timestamps back to sid1!
        let gen_id = cache.next_connection_generation();
        let tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), addr, AegisTier::L2Reality, gen_id);
        tracker.discard_stream_sample(sid2);
        let s_after_r2 = cache
            .transport_history_summary_at(
                addr,
                AegisTier::L2Reality,
                t_data2 + Duration::from_secs(6),
            )
            .unwrap();
        assert_eq!(s_after_r2.verified_streams, 1);
        assert_eq!(s_after_r2.download_goodput_sample_count, 1);
        assert_eq!(
            s_after_r2.last_peer_confirm_at,
            Some(t_confirm1 + Duration::from_secs(1))
        );
        assert_eq!(s_after_r2.last_useful_data_at, Some(t_data1));

        // 5. Positive verification TTL expiry: even if later dial/failure keeps entry alive,
        //    sid1's peer-confirm and useful-data expire cleanly at TRANSPORT_HISTORY_TTL!
        let t_later_fail = t_data1 + TRANSPORT_HISTORY_TTL - Duration::from_secs(60);
        cache.record_transport_connect_at(addr, AegisTier::L2Reality, false, None, t_later_fail);
        let t_expired = t_data1 + TRANSPORT_HISTORY_TTL + Duration::from_secs(1);
        assert!(
            !cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_expired),
            "expired verification must NOT stay verified just because a later dial/failure refreshed last_updated"
        );
        assert_eq!(
            cache.transport_peer_confirm_age_at(addr, AegisTier::L2Reality, t_expired),
            None
        );
        assert_eq!(
            cache.transport_useful_data_age_at(addr, AegisTier::L2Reality, t_expired),
            None
        );
        assert_eq!(
            cache.transport_history_age_at(addr, AegisTier::L2Reality, t_expired),
            None
        );

        // 6. Late reset on sid1 retracts the final verification event immediately.
        let cache2 = Arc::new(NetworkProfileCache::new());
        let g2 = cache2.next_connection_generation();
        let tr2 = PassiveGoodputTracker::bind(Arc::clone(&cache2), addr, AegisTier::L2Reality, g2);
        let solo_id = tr2.next_stream_obs_id();
        assert!(tr2.record_verified_stream_for_id(solo_id, t_dial));
        assert!(cache2.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_dial));
        tr2.discard_stream_sample(solo_id);
        assert!(
            !cache2.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_dial),
            "late reset of sole verified stream must immediately retract verification"
        );
    }

    #[test]
    fn r4_n6_upload_only_goodput_tracked_without_verifying_tier_and_ttl_expiry() {
        let cache = Arc::new(NetworkProfileCache::new());
        let addr = "198.51.100.86:443";
        let t0 = Instant::now();
        let gen_id = cache.next_connection_generation();
        let tracker =
            PassiveGoodputTracker::bind(Arc::clone(&cache), addr, AegisTier::L2Reality, gen_id);
        let sid_ul = tracker.next_stream_obs_id();

        // Large UL (>= 256 KiB) finalized cleanly WITHOUT any inbound peer confirmation:
        assert!(tracker.finalize_stream_sample(
            TransferDirection::Upload,
            sid_ul,
            Some((512 * 1024, Duration::from_millis(200))),
            t0,
        ));
        let sum = cache
            .transport_history_summary_at(addr, AegisTier::L2Reality, t0)
            .expect("upload goodput summary must be recorded");
        assert_eq!(sum.upload_goodput_sample_count, 1);
        assert!(
            sum.median_upload_goodput_mbps.is_some(),
            "UL goodput speed must remain tracked separately"
        );
        assert_eq!(sum.verified_streams, 0);
        assert_eq!(sum.last_peer_confirm_at, None);
        assert!(
            !cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t0),
            "UL-only goodput with zero inbound peer reply MUST NOT verify backup tier (N6)"
        );

        // Once genuine peer confirmation arrives at t_confirm, tier becomes verified.
        let t_confirm = t0 + Duration::from_secs(10);
        let sid_peer = tracker.next_stream_obs_id();
        assert!(tracker.record_verified_stream_for_id(sid_peer, t_confirm));
        assert!(cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_confirm));

        // Even if a fresh UL-only transfer finishes near TTL expiry, peer confirmation expires
        // strictly at `t_confirm + TRANSPORT_HISTORY_TTL`!
        let t_fresh_ul = t_confirm + TRANSPORT_HISTORY_TTL - Duration::from_secs(30);
        let sid_ul2 = tracker.next_stream_obs_id();
        assert!(tracker.finalize_stream_sample(
            TransferDirection::Upload,
            sid_ul2,
            Some((512 * 1024, Duration::from_millis(200))),
            t_fresh_ul,
        ));
        let t_expired = t_confirm + TRANSPORT_HISTORY_TTL + Duration::from_secs(1);
        assert!(
            !cache.has_verified_live_tier_at(addr, AegisTier::L2Reality, t_expired),
            "expired peer confirmation must NOT stay verified via fresh UL-only goodput"
        );
        let sum_expired = cache
            .transport_history_summary_at(addr, AegisTier::L2Reality, t_expired)
            .expect("fresh UL goodput sample still within TTL");
        assert_eq!(sum_expired.upload_goodput_sample_count, 1);
        assert_eq!(sum_expired.verified_streams, 0);
        assert_eq!(sum_expired.last_peer_confirm_at, None);
    }

    #[test]
    fn r4_m4_monotonic_attempt_id_rejects_stale_late_failure_and_blocks_addr_cache_update() {
        use leshiy_quic::client::{
            QuicAddrCacheAction, QuicAddrCacheUpdate, last_good_addr_cache, scoped_host_cache_key,
        };
        use leshiy_quic::endpoint::CertVerification;
        use std::net::SocketAddr;

        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let route_key = cache.scoped_route_key("198.51.100.87:443");
        let ver = CertVerification::Pinned([0x55u8; 32]);
        let quic_key = scoped_host_cache_key(
            Some(&cache.current_network()),
            Some(cache.network_epoch()),
            "attempt-order.example.test",
            &ver,
        );
        let addr_fresh: SocketAddr = "198.51.100.87:8443".parse().unwrap();
        last_good_addr_cache().invalidate(&quic_key);

        // Two concurrent dial attempts on the SAME route in the SAME network_epoch:
        // Attempt 1 starts first (attempt_id = 1), Attempt 2 starts second (attempt_id = 2).
        let snap1 = cache.snapshot_dial_context_for_key(&route_key);
        let snap2 = cache.snapshot_dial_context_for_key(&route_key);
        assert!(snap2.attempt_id > snap1.attempt_id);
        assert_eq!(snap1.network_epoch, snap2.network_epoch);

        // Newer Attempt 2 succeeds and commits FIRST (recording L1 success + fresh addr).
        let gen2 = cache.next_connection_generation();
        let tracker2 = PassiveGoodputTracker::new_pending(
            Arc::clone(&cache),
            &snap2,
            AegisTier::L1QuicV2,
            gen2,
        );
        let commit2 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: Some(Arc::clone(&log)),
            staged_decisions: vec![DecisionEvent {
                timestamp_unix: 1,
                summary: "attempt-2-ok".into(),
                reason_code: "dial_ok".into(),
                server_id: Some("l1_quic_v2".into()),
                previous_server_id: None,
            }],
            snapshot: snap2.clone(),
            connect_records: vec![(AegisTier::L1QuicV2, true, Some(Duration::from_millis(20)))],
            udp_action: DeferredUdpAction::DowngradeDeadToUncertain,
            reality_updates: DeferredRealityHealthUpdates::default(),
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Record(addr_fresh),
            }),
            success: Some(DeferredDialSuccess {
                tracker: Some(Arc::clone(&tracker2)),
                active_dial: ActiveDialInfo {
                    dial_generation: gen2,
                    tier: AegisTier::L1QuicV2,
                    transport_kind: TransportKind::Udp,
                    route_key: snap2.route_key.clone(),
                    server_addr: snap2.server_addr.clone(),
                    network_scope: snap2.network_scope.clone(),
                    decision_reason: Some("attempt-2-ok".into()),
                    established_at: Instant::now(),
                },
                register_generation: true,
            }),
        };
        assert_eq!(commit2.apply_if_epoch_current(), Ok(Some(gen2)));
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));
        assert!(!cache.is_udp_dead(&route_key));
        assert!(!cache.is_udp_uncertain(&route_key));

        // Older Attempt 1 finishes LATE with MarkDead + addr-cache Invalidate -> MUST BE REJECTED!
        let commit1_dead = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: Some(Arc::clone(&log)),
            staged_decisions: vec![DecisionEvent {
                timestamp_unix: 2,
                summary: "stale-attempt-1-dead".into(),
                reason_code: "udp_marked_dead".into(),
                server_id: Some("l1_quic_v2".into()),
                previous_server_id: None,
            }],
            snapshot: snap1.clone(),
            connect_records: vec![(AegisTier::L1QuicV2, false, None)],
            udp_action: DeferredUdpAction::MarkDead,
            reality_updates: DeferredRealityHealthUpdates {
                advance_sni: true,
                mark_sni_rst: true,
                mark_pq_dropped: true,
            },
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Invalidate,
            }),
            success: None,
        };
        assert_eq!(commit1_dead.apply_if_epoch_current(), Err(StaleDialEpoch));

        // Also verify MarkUncertain from older Attempt 1 is rejected!
        let commit1_uncertain = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: Some(Arc::clone(&log)),
            staged_decisions: Vec::new(),
            snapshot: snap1,
            connect_records: Vec::new(),
            udp_action: DeferredUdpAction::MarkUncertain,
            reality_updates: DeferredRealityHealthUpdates::default(),
            quic_addr_update: None,
            success: None,
        };
        assert_eq!(
            commit1_uncertain.apply_if_epoch_current(),
            Err(StaleDialEpoch)
        );

        // Newer Attempt 2's state MUST remain 100% intact!
        assert!(!cache.is_udp_dead(&route_key));
        assert!(!cache.is_udp_uncertain(&route_key));
        assert!(!cache.is_sni_rst(&route_key));
        assert!(!cache.is_pq_dropped(&route_key));
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));
        assert_eq!(
            cache.active_dial_info().map(|d| d.dial_generation),
            Some(gen2)
        );
        let sum = cache
            .transport_history_summary(&route_key, AegisTier::L1QuicV2)
            .unwrap();
        assert_eq!(sum.connect_successes, 1);
        assert_eq!(sum.connect_failures, 0);
        assert_eq!(log.lock().unwrap().entries().len(), 1);
        last_good_addr_cache().invalidate(&quic_key);
    }

    #[test]
    fn r4_m4_epoch_checked_16kb_freeze_and_stall_never_poisons_newer_epoch() {
        let cache = NetworkProfileCache::new();
        cache.set_network(Some("wifi-a"));
        let epoch0 = cache.network_epoch();
        let rk_a = cache.scoped_route_key("198.51.100.88:443");

        // Switch A -> B -> A (epoch advances 0 -> 1 -> 2, returning to the SAME scope string!).
        cache.set_network(Some("lte-b"));
        cache.set_network(Some("wifi-a"));
        let epoch2 = cache.network_epoch();
        assert!(epoch2 > epoch0);

        // Stale epoch-0 freeze/stall callback MUST be rejected with ZERO cache mutations!
        assert!(!cache.record_16kb_freeze_and_stall_if_epoch(&rk_a, AegisTier::L2Reality, epoch0));
        assert!(!cache.is_16kb_cut(&rk_a));
        assert!(
            cache
                .transport_history_summary(&rk_a, AegisTier::L2Reality)
                .is_none()
        );

        // Matching epoch-2 freeze/stall callback succeeds cleanly!
        assert!(cache.record_16kb_freeze_and_stall_if_epoch(&rk_a, AegisTier::L2Reality, epoch2));
        assert!(cache.is_16kb_cut(&rk_a));
        assert_eq!(
            cache
                .transport_history_summary(&rk_a, AegisTier::L2Reality)
                .map(|s| s.stalls),
            Some(1)
        );
    }

    #[test]
    fn r5_r406_forced_256_eviction_preserves_monotonic_attempt_id_and_blocks_stale_commit() {
        use leshiy_quic::client::{
            QuicAddrCacheAction, QuicAddrCacheUpdate, last_good_addr_cache, scoped_host_cache_key,
        };
        use leshiy_quic::endpoint::CertVerification;
        use std::net::SocketAddr;

        let cache = Arc::new(NetworkProfileCache::new());
        let log = Arc::new(Mutex::new(DecisionLog::new()));
        let route_key = cache.scoped_route_key("198.51.100.220:443");
        let ver = CertVerification::Pinned([0x66u8; 32]);
        let quic_key = scoped_host_cache_key(
            Some(&cache.current_network()),
            Some(cache.network_epoch()),
            "eviction-watermark.example.test",
            &ver,
        );
        let addr_fresh: SocketAddr = "198.51.100.220:8443".parse().unwrap();
        last_good_addr_cache().invalidate(&quic_key);

        let snap1 = cache.snapshot_dial_context_for_key(&route_key);
        let snap2 = cache.snapshot_dial_context_for_key(&route_key);
        assert!(snap2.attempt_id > snap1.attempt_id);
        assert_eq!(snap1.network_epoch, snap2.network_epoch);

        // Attempt 2 commits FIRST (recording fresh addr + sni_rst so route_key enters `entries`).
        let gen2 = cache.next_connection_generation();
        let commit2 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: Some(Arc::clone(&log)),
            staged_decisions: vec![DecisionEvent {
                timestamp_unix: 10,
                summary: "attempt-2-ok".into(),
                reason_code: "dial_ok".into(),
                server_id: Some("l1_quic_v2".into()),
                previous_server_id: None,
            }],
            snapshot: snap2.clone(),
            connect_records: vec![(AegisTier::L1QuicV2, true, Some(Duration::from_millis(15)))],
            udp_action: DeferredUdpAction::None,
            reality_updates: DeferredRealityHealthUpdates {
                advance_sni: false,
                mark_sni_rst: true,
                mark_pq_dropped: false,
            },
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Record(addr_fresh),
            }),
            success: Some(DeferredDialSuccess {
                tracker: None,
                active_dial: ActiveDialInfo {
                    dial_generation: gen2,
                    tier: AegisTier::L1QuicV2,
                    transport_kind: TransportKind::Udp,
                    route_key: snap2.route_key.clone(),
                    server_addr: snap2.server_addr.clone(),
                    network_scope: snap2.network_scope.clone(),
                    decision_reason: Some("attempt-2-ok".into()),
                    established_at: Instant::now(),
                },
                register_generation: true,
            }),
        };
        assert_eq!(commit2.apply_if_epoch_current(), Ok(Some(gen2)));
        assert!(
            cache.snapshot(&route_key).is_some(),
            "route_key must initially reside in bounded RouteHealth entries"
        );
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));

        // Force >MAX_ROUTE_HEALTH_ENTRIES (300) dummy routes with newer timestamps to evict
        // `route_key` from the 256-entry RouteHealth map while staying in the SAME network_epoch!
        let t_base = Instant::now() + Duration::from_secs(1);
        for i in 0..300u32 {
            let dummy = cache.scoped_route_key(&format!(
                "198.51.101.{}:{port}",
                i / 250,
                port = 10_000 + i
            ));
            cache.mark_udp_dead_at(&dummy, t_base + Duration::from_millis(u64::from(i) + 1));
        }
        assert!(
            cache.snapshot(&route_key).is_none(),
            "300 newer dummy routes must have evicted route_key from the 256-entry health map"
        );
        assert_eq!(cache.network_epoch(), snap1.network_epoch);

        // Late-failing Attempt 1 MUST STILL be rejected by the non-evictable watermark table and
        // MUST NOT mark route dead or invalidate the QUIC address cache!
        let commit1 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: Some(Arc::clone(&log)),
            staged_decisions: vec![DecisionEvent {
                timestamp_unix: 11,
                summary: "stale-attempt-1-dead".into(),
                reason_code: "udp_marked_dead".into(),
                server_id: Some("l1_quic_v2".into()),
                previous_server_id: None,
            }],
            snapshot: snap1,
            connect_records: vec![(AegisTier::L1QuicV2, false, None)],
            udp_action: DeferredUdpAction::MarkDead,
            reality_updates: DeferredRealityHealthUpdates {
                advance_sni: true,
                mark_sni_rst: false,
                mark_pq_dropped: true,
            },
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Invalidate,
            }),
            success: None,
        };
        assert_eq!(
            commit1.apply_if_epoch_current(),
            Err(StaleDialEpoch),
            "late attempt 1 MUST remain rejected even after 256-entry health eviction"
        );
        assert!(!cache.is_udp_dead(&route_key));
        assert!(!cache.is_pq_dropped(&route_key));
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));
        let sum = cache
            .transport_history_summary(&route_key, AegisTier::L1QuicV2)
            .unwrap();
        assert_eq!(sum.connect_successes, 1);
        assert_eq!(sum.connect_failures, 0);
        assert_eq!(log.lock().unwrap().entries().len(), 1);
        last_good_addr_cache().invalidate(&quic_key);
    }

    #[test]
    fn r5_r406_clear_all_and_clear_network_reject_stale_attempt_id_commit() {
        use leshiy_quic::client::{
            QuicAddrCacheAction, QuicAddrCacheUpdate, last_good_addr_cache, scoped_host_cache_key,
        };
        use leshiy_quic::endpoint::CertVerification;
        use std::net::SocketAddr;

        let cache = Arc::new(NetworkProfileCache::new());
        let route_key = cache.scoped_route_key("198.51.100.221:443");
        let ver = CertVerification::Pinned([0x77u8; 32]);
        let quic_key = scoped_host_cache_key(
            Some(&cache.current_network()),
            Some(cache.network_epoch()),
            "clear-all-watermark.example.test",
            &ver,
        );
        let addr_fresh: SocketAddr = "198.51.100.221:8443".parse().unwrap();
        last_good_addr_cache().invalidate(&quic_key);

        // Part A: `clear_all()` between Attempt 2 commit and late Attempt 1 MUST advance
        // `network_epoch` and reject late Attempt 1 with ZERO mutations!
        let epoch0 = cache.network_epoch();
        let snap1 = cache.snapshot_dial_context_for_key(&route_key);
        let snap2 = cache.snapshot_dial_context_for_key(&route_key);
        assert!(snap2.attempt_id > snap1.attempt_id);

        let commit2 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap2,
            connect_records: vec![(AegisTier::L1QuicV2, true, Some(Duration::from_millis(12)))],
            udp_action: DeferredUdpAction::None,
            reality_updates: DeferredRealityHealthUpdates::default(),
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Record(addr_fresh),
            }),
            success: None,
        };
        assert_eq!(commit2.apply_if_epoch_current(), Ok(None));
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));

        cache.clear_all();
        assert!(
            cache.network_epoch() > epoch0,
            "clear_all() must advance network_epoch so prior in-flight attempts cannot commit"
        );

        let commit1_after_clear_all = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap1,
            connect_records: vec![(AegisTier::L1QuicV2, false, None)],
            udp_action: DeferredUdpAction::MarkDead,
            reality_updates: DeferredRealityHealthUpdates::default(),
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Invalidate,
            }),
            success: None,
        };
        assert_eq!(
            commit1_after_clear_all.apply_if_epoch_current(),
            Err(StaleDialEpoch),
            "late attempt 1 after clear_all() MUST be rejected"
        );
        assert!(!cache.is_udp_dead(&route_key));
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));

        // Part B: Per-route `clear_network(&route_key)` (same epoch!) MUST STILL reject an older
        // Attempt 1 after newer Attempt 2 committed, while allowing a brand-new Attempt 3!
        let snap_b1 = cache.snapshot_dial_context_for_key(&route_key);
        let snap_b2 = cache.snapshot_dial_context_for_key(&route_key);
        let commit_b2 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap_b2,
            connect_records: vec![(AegisTier::L1QuicV2, true, Some(Duration::from_millis(10)))],
            udp_action: DeferredUdpAction::None,
            reality_updates: DeferredRealityHealthUpdates {
                advance_sni: false,
                mark_sni_rst: true,
                mark_pq_dropped: false,
            },
            quic_addr_update: None,
            success: None,
        };
        assert_eq!(commit_b2.apply_if_epoch_current(), Ok(None));

        cache.clear_network(&route_key);
        assert!(cache.snapshot(&route_key).is_none());

        let commit_b1 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap_b1,
            connect_records: vec![(AegisTier::L1QuicV2, false, None)],
            udp_action: DeferredUdpAction::MarkDead,
            reality_updates: DeferredRealityHealthUpdates::default(),
            quic_addr_update: Some(QuicAddrCacheUpdate {
                cache_key: quic_key.clone(),
                action: QuicAddrCacheAction::Invalidate,
            }),
            success: None,
        };
        assert_eq!(
            commit_b1.apply_if_epoch_current(),
            Err(StaleDialEpoch),
            "late attempt after per-route clear_network MUST still be rejected by watermark"
        );
        assert!(!cache.is_udp_dead(&route_key));
        assert_eq!(last_good_addr_cache().get(&quic_key), Some(addr_fresh));

        // Brand-new attempt started AFTER clear_network commits cleanly.
        let snap_b3 = cache.snapshot_dial_context_for_key(&route_key);
        let commit_b3 = DeferredDialCommit {
            cache: Arc::clone(&cache),
            decision_log: None,
            staged_decisions: Vec::new(),
            snapshot: snap_b3,
            connect_records: vec![(AegisTier::L1QuicV2, true, Some(Duration::from_millis(9)))],
            udp_action: DeferredUdpAction::None,
            reality_updates: DeferredRealityHealthUpdates::default(),
            quic_addr_update: None,
            success: None,
        };
        assert_eq!(commit_b3.apply_if_epoch_current(), Ok(None));
        last_good_addr_cache().invalidate(&quic_key);
    }

    #[test]
    fn r5_r406_watermark_ceiling_floor_rejects_evicted_older_attempt_id() {
        let mut wm = CommittedAttemptWatermarks::default();
        // Record target route at attempt_id = 2.
        assert!(!wm.is_stale(0, "net-0::target:443", 2));
        wm.record(0, "net-0::target:443".into(), 2);

        // Flood >MAX_COMMITTED_ATTEMPT_WATERMARKS distinct routes in the same epoch so
        // `net-0::target:443` is evicted from `by_route` and raises `evicted_floor >= 2`.
        for i in 0..(MAX_COMMITTED_ATTEMPT_WATERMARKS + 32) {
            let attempt_id = 3 + i as u64;
            let key = format!("net-0::flood-{i}:443");
            assert!(!wm.is_stale(0, &key, attempt_id));
            wm.record(0, key, attempt_id);
        }
        assert!(wm.by_route.len() <= MAX_COMMITTED_ATTEMPT_WATERMARKS);
        assert!(
            wm.evicted_floor >= 2,
            "evicted_floor must preserve the evicted watermark: {}",
            wm.evicted_floor
        );
        assert!(
            wm.is_stale(0, "net-0::target:443", 1),
            "older attempt_id=1 must STILL be rejected after pathological ceiling eviction"
        );
        assert!(
            !wm.is_stale(
                0,
                "net-0::target:443",
                (MAX_COMMITTED_ATTEMPT_WATERMARKS + 100) as u64
            ),
            "fresh post-flood attempt_id must remain accepted"
        );
    }

    #[test]
    fn r5_r406_same_epoch_16kb_freeze_and_stall_requires_active_generation() {
        let cache = NetworkProfileCache::new();
        cache.set_network(Some("wifi-same-epoch"));
        let epoch = cache.network_epoch();
        let rk = cache.scoped_route_key("198.51.100.222:443");

        let gen1 = cache.next_connection_generation();
        let gen2 = cache.next_connection_generation();

        assert!(cache.register_active_connection_generation_if_epoch(&rk, gen1, epoch));
        assert_eq!(cache.active_connection_generation(&rk), Some(gen1));

        // Gen-2 supersedes Gen-1 on the SAME route inside the SAME network_epoch!
        assert!(cache.register_active_connection_generation_if_epoch(&rk, gen2, epoch));
        assert_eq!(cache.active_connection_generation(&rk), Some(gen2));

        // Attempting to re-register older gen1 in the same epoch must NOT roll back gen2.
        assert!(!cache.register_active_connection_generation_if_epoch(&rk, gen1, epoch));
        assert_eq!(cache.active_connection_generation(&rk), Some(gen2));

        // Invalidating stale gen1 must NOT disturb active gen2.
        cache.invalidate_active_connection_generation_for_route(&rk, gen1, epoch);
        assert_eq!(cache.active_connection_generation(&rk), Some(gen2));

        // Late 16 KiB freeze from gen1 inside the SAME epoch MUST be rejected with ZERO mutation!
        assert!(
            !cache.record_16kb_freeze_and_stall_if_epoch_and_generation(
                &rk,
                AegisTier::L2Reality,
                epoch,
                gen1,
            ),
            "stale gen1 freeze inside the same network_epoch MUST be rejected"
        );
        assert!(!cache.is_16kb_cut(&rk));
        assert!(
            cache
                .transport_history_summary(&rk, AegisTier::L2Reality)
                .is_none()
        );

        // Active gen2 freeze inside the same epoch SUCCEEDS cleanly!
        assert!(cache.record_16kb_freeze_and_stall_if_epoch_and_generation(
            &rk,
            AegisTier::L2Reality,
            epoch,
            gen2,
        ));
        assert!(cache.is_16kb_cut(&rk));
        assert_eq!(
            cache
                .transport_history_summary(&rk, AegisTier::L2Reality)
                .map(|s| s.stalls),
            Some(1)
        );
    }
}
