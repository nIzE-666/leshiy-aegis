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

use crate::health::NetworkFingerprint;
use leshiy_reality::config::RealityUri;
use leshiy_tls::desync::DesyncMode;
use leshiy_tls::fingerprint::Profile;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Initial anonymized network scope prefix used before an explicit OS network fingerprint is set.
pub const DEFAULT_NETWORK_SCOPE: &str = "net-0";

/// TTL for remembering that UDP/QUIC is blackholed on a route (10 minutes).
pub const UDP_DEAD_TTL: Duration = Duration::from_secs(10 * 60);
/// TTL for remembering that long TCP flows freeze near 16 KiB on a route (2 hours).
pub const CUT_16KB_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// TTL for remembering that 2-segment post-quantum ClientHellos are dropped (2 hours).
pub const PQ_DROPPED_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// TTL for remembering that plaintext SNI triggers DPI TCP RST (2 hours).
pub const SNI_RST_TTL: Duration = Duration::from_secs(2 * 60 * 60);
/// TTL for TSPU's 120-second behavioral freeze window (**Anti-Flap Shield**).
/// While active, TLS fingerprint switching is prohibited to avoid a 600-second penalty.
pub const FREEZE_COOLDOWN_TTL: Duration = Duration::from_secs(120);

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
}

impl fmt::Display for AegisTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cached per-route DPI/middlebox health state with independent TTLs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteHealth {
    /// Until this instant, UDP/QUIC is presumed blocked -> skip L1 without a 3s timeout.
    pub udp_dead_until: Option<Instant>,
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
}

/// Thread-safe cache of per-network / per-server DPI observations (`RouteHealth`), keyed
/// by `"{network_sig}::{server_addr}"`.
///
/// Bare `server_addr` keys are automatically scoped under the active network identifier
/// (`DEFAULT_NETWORK_SCOPE` initially, or the fingerprint/generation set via
/// [`Self::set_network`], [`Self::set_network_fingerprint`], or [`Self::on_network_changed`])
/// so mobile and Wi-Fi observations never contaminate each other.
#[derive(Clone, Debug)]
pub struct NetworkProfileCache {
    entries: Arc<Mutex<HashMap<String, RouteHealth>>>,
    active_network: Arc<Mutex<String>>,
    generation: Arc<AtomicU64>,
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
            active_network: Arc::new(Mutex::new(DEFAULT_NETWORK_SCOPE.to_string())),
            generation: Arc::new(AtomicU64::new(0)),
        }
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
        let mut active = self
            .active_network
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active = next.clone();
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

    /// Record that UDP/QUIC is dead on `key` (TTL: 10 minutes).
    pub fn mark_udp_dead(&self, key: &str) {
        self.mark_udp_dead_at(key, Instant::now());
    }

    pub fn mark_udp_dead_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resolved).or_default().udp_dead_until = Some(now + UDP_DEAD_TTL);
    }

    /// Record that long TCP connections freeze near 16 KiB on `key` (TTL: 2 hours).
    pub fn mark_16kb_freeze(&self, key: &str) {
        self.mark_16kb_freeze_at(key, Instant::now());
    }

    pub fn mark_16kb_freeze_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resolved).or_default().cut_16kb_until = Some(now + CUT_16KB_TTL);
    }

    /// Record that multi-segment post-quantum ClientHellos are dropped on `key` (TTL: 2 hours).
    pub fn mark_pq_dropped(&self, key: &str) {
        self.mark_pq_dropped_at(key, Instant::now());
    }

    pub fn mark_pq_dropped_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resolved).or_default().pq_dropped_until = Some(now + PQ_DROPPED_TTL);
    }

    /// Record that SNI inspection injected a TCP RST on `key` (TTL: 2 hours).
    pub fn mark_sni_rst(&self, key: &str) {
        self.mark_sni_rst_at(key, Instant::now());
    }

    pub fn mark_sni_rst_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resolved).or_default().sni_rst_until = Some(now + SNI_RST_TTL);
    }

    /// Record a TSPU behavioral freeze on `key`, activating the 120-second **Anti-Flap Shield**.
    pub fn mark_behavioral_freeze(&self, key: &str) {
        self.mark_behavioral_freeze_at(key, Instant::now());
    }

    pub fn mark_behavioral_freeze_at(&self, key: &str, now: Instant) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resolved).or_default().freeze_cooldown_until = Some(now + FREEZE_COOLDOWN_TTL);
    }

    /// Lock a TLS profile name on `key` so [`Self::effective_profile`] preserves it while
    /// the 120-second behavioral freeze cooldown is active.
    pub fn lock_profile(&self, key: &str, profile_name: &str) {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(resolved).or_default().locked_profile = Some(profile_name.to_string());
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
        map.get(&resolved)
            .is_some_and(|h| h.is_freeze_cooldown(now))
    }

    pub fn is_udp_dead(&self, key: &str) -> bool {
        self.is_udp_dead_at(key, Instant::now())
    }

    pub fn is_udp_dead_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&resolved).is_some_and(|h| h.is_udp_dead(now))
    }

    pub fn is_16kb_cut(&self, key: &str) -> bool {
        self.is_16kb_cut_at(key, Instant::now())
    }

    pub fn is_16kb_cut_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&resolved).is_some_and(|h| h.is_16kb_cut(now))
    }

    pub fn is_pq_dropped(&self, key: &str) -> bool {
        self.is_pq_dropped_at(key, Instant::now())
    }

    pub fn is_pq_dropped_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&resolved).is_some_and(|h| h.is_pq_dropped(now))
    }

    pub fn is_sni_rst(&self, key: &str) -> bool {
        self.is_sni_rst_at(key, Instant::now())
    }

    pub fn is_sni_rst_at(&self, key: &str, now: Instant) -> bool {
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&resolved).is_some_and(|h| h.is_sni_rst(now))
    }

    /// Clear cached health state for a specific route key or for all routes belonging to a
    /// network signature prefix (`"{network_sig}::..."`). Passing `""` clears the entire cache
    /// and advances the active network scope generation.
    pub fn clear_network(&self, key_or_network_sig: &str) {
        if key_or_network_sig.is_empty() {
            self.clear_all();
            let _ = self.on_network_changed(None);
            return;
        }
        let scoped = self.resolve_key(key_or_network_sig);
        let prefix = format!("{key_or_network_sig}::");
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|k, _| k != key_or_network_sig && k != &scoped && !k.starts_with(&prefix));
    }

    /// Clear every entry from the cache (e.g. on OS network interface change).
    pub fn clear_all(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Snapshot the current [`RouteHealth`] for `key`, if present.
    pub fn snapshot(&self, key: &str) -> Option<RouteHealth> {
        let resolved = self.resolve_key(key);
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&resolved)
            .cloned()
    }

    /// Return the currently selected SNI for `key` from `sni_pool` (or `fallback` if empty).
    pub fn select_sni<'a>(&self, key: &str, sni_pool: &'a [String], fallback: &'a str) -> &'a str {
        if sni_pool.is_empty() {
            return fallback;
        }
        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let cursor = map.get(&resolved).map_or(0, |h| h.sni_cursor);
        sni_pool[cursor % sni_pool.len()].as_str()
    }

    /// Advance the rotating SNI cursor for `key` and return the new index.
    pub fn advance_sni(&self, key: &str) -> usize {
        let resolved = self.resolve_key(key);
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(resolved).or_default();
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

        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(health) = map.get(&resolved) else {
            return base;
        };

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

        let resolved = self.resolve_key(key);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&resolved).is_some_and(|h| h.is_sni_rst(now)) {
            return DesyncMode::Combined;
        }
        base
    }

    /// Compute the ordered escalation ladder for `key` and `uri` based on currently active
    /// cached network impairments:
    /// - Skips [`AegisTier::L1QuicV2`] when UDP is marked dead or the URI has no pinned QUIC endpoint.
    /// - Jumps straight to [`AegisTier::L3MicroPool`] (skipping [`AegisTier::L2Reality`]) when a
    ///   16 KiB TCP freeze is cached.
    /// - Appends [`AegisTier::L4DnsEmergency`] whenever `uri.dns` is configured.
    pub fn recommended_plan(&self, key: &str, uri: &RealityUri) -> Vec<AegisTier> {
        self.recommended_plan_at(key, uri, Instant::now())
    }

    pub fn recommended_plan_at(&self, key: &str, uri: &RealityUri, now: Instant) -> Vec<AegisTier> {
        let resolved = self.resolve_key(key);
        let health = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&resolved)
            .cloned()
            .unwrap_or_default();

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
}
