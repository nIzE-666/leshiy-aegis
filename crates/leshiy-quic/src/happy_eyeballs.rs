//! RFC 8305-inspired Happy Eyeballs candidate ordering, bounded last-good-address cache, and
//! staggered concurrent racing for QUIC dialing.
//!
//! Eliminates sequential head-of-line blocking when DNS returns multiple A/AAAA records or when
//! port-hopping expands a target into multiple candidate `SocketAddr`s where a leading address is
//! blackholed.

use crate::QuicError;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// Default maximum number of host entries retained in [`LastGoodAddrCache`].
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 128;

/// Default TTL for entries in [`LastGoodAddrCache`] (10 minutes).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(10 * 60);

/// Default RFC 8305 Connection Attempt Delay between staggered candidate launches (250 ms).
pub const DEFAULT_STAGGER_DELAY: Duration = Duration::from_millis(250);

/// Default cap on simultaneously in-flight candidate dial attempts.
pub const DEFAULT_MAX_CONCURRENT: usize = 2;

/// Default shared overall dial budget across all candidate attempts in a single race.
pub const DEFAULT_TOTAL_BUDGET: Duration = Duration::from_secs(10);

/// Order candidate socket addresses in RFC 8305-inspired fashion:
///
/// 1. If `preferred` (e.g. the last working address from [`LastGoodAddrCache`]) is still present
///    in `addrs`, place it first. Absent/stale `preferred` addresses are never injected.
/// 2. Deduplicate remaining addresses while preserving relative order within each address family.
/// 3. Interleave IPv6 and IPv4 candidates (starting with IPv6 when no `preferred` address was
///    promoted, or alternating away from `preferred`'s address family right after `preferred` so
///    a broken address family immediately falls back to the other family).
pub fn interleave_candidates(
    addrs: Vec<SocketAddr>,
    preferred: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    if addrs.is_empty() {
        return Vec::new();
    }

    let mut seen = HashSet::with_capacity(addrs.len());
    let mut v6 = VecDeque::new();
    let mut v4 = VecDeque::new();
    let mut pref_found = None;

    for addr in addrs {
        if !seen.insert(addr) {
            continue;
        }
        if preferred == Some(addr) {
            pref_found = Some(addr);
            continue;
        }
        if addr.is_ipv6() {
            v6.push_back(addr);
        } else {
            v4.push_back(addr);
        }
    }

    let mut out = Vec::with_capacity(seen.len());
    let mut pick_v6 = true;
    if let Some(pref) = pref_found {
        out.push(pref);
        // Alternate away from the preferred address's family next so if the previously working
        // family is now blackholed (e.g. roaming onto an IPv4-only network), the very next
        // staggered slot tests the alternate family.
        pick_v6 = !pref.is_ipv6();
    }

    while !v6.is_empty() || !v4.is_empty() {
        if pick_v6 {
            if let Some(addr) = v6.pop_front() {
                out.push(addr);
            } else if let Some(addr) = v4.pop_front() {
                out.push(addr);
            }
        } else if let Some(addr) = v4.pop_front() {
            out.push(addr);
        } else if let Some(addr) = v6.pop_front() {
            out.push(addr);
        }
        pick_v6 = !pick_v6;
    }

    out
}

#[derive(Clone, Debug)]
struct CacheEntry {
    addr: SocketAddr,
    recorded_at: Instant,
    last_used_seq: u64,
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<String, CacheEntry>,
    seq: u64,
}

/// Thread-safe, bounded, TTL-expiring cache mapping a host key to its last working [`SocketAddr`].
///
/// Defaults to at most [`DEFAULT_CACHE_MAX_ENTRIES`] (128) entries with a [`DEFAULT_CACHE_TTL`]
/// (10 minute) expiry window. When full, expired entries are purged first and then the
/// least-recently-used entry is evicted.
#[derive(Debug)]
pub struct LastGoodAddrCache {
    max_entries: usize,
    ttl: Duration,
    inner: Mutex<CacheInner>,
}

impl Default for LastGoodAddrCache {
    fn default() -> Self {
        Self::new()
    }
}

impl LastGoodAddrCache {
    /// Create a cache with the default bounds (128 entries, 10-minute TTL).
    pub fn new() -> Self {
        Self::with_capacity_and_ttl(DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_TTL)
    }

    /// Create a cache with custom entry cap and TTL.
    pub fn with_capacity_and_ttl(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries,
            ttl,
            inner: Mutex::new(CacheInner::default()),
        }
    }

    /// Record `addr` as the last known working address for `host_key`.
    pub fn record(&self, host_key: impl AsRef<str>, addr: SocketAddr) {
        self.record_at(host_key.as_ref(), addr, Instant::now());
    }

    /// Return the cached working address for `host_key`, if present and within TTL.
    pub fn get(&self, host_key: impl AsRef<str>) -> Option<SocketAddr> {
        self.get_at(host_key.as_ref(), Instant::now())
    }

    /// Remove any cached address for `host_key`.
    pub fn invalidate(&self, host_key: impl AsRef<str>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.remove(host_key.as_ref());
    }

    /// Remove all entries from the cache.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.clear();
    }

    /// Number of entries currently stored in the cache (including not-yet-purged expired entries).
    pub fn len(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.len()
    }

    /// Whether the cache currently stores zero entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn record_at(&self, host_key: &str, addr: SocketAddr, now: Instant) {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inner = &mut *guard;
        if let Some(entry) = inner.entries.get_mut(host_key) {
            entry.addr = addr;
            entry.recorded_at = now;
            inner.seq = inner.seq.wrapping_add(1);
            entry.last_used_seq = inner.seq;
            return;
        }

        if inner.entries.len() >= self.max_entries {
            // Reclaim expired entries before evicting any live host.
            inner
                .entries
                .retain(|_, entry| now.saturating_duration_since(entry.recorded_at) < self.ttl);
        }
        while inner.entries.len() >= self.max_entries {
            let Some(lru_key) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            inner.entries.remove(&lru_key);
        }

        inner.seq = inner.seq.wrapping_add(1);
        let seq = inner.seq;
        inner.entries.insert(
            host_key.to_owned(),
            CacheEntry {
                addr,
                recorded_at: now,
                last_used_seq: seq,
            },
        );
    }

    fn get_at(&self, host_key: &str, now: Instant) -> Option<SocketAddr> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let expired = inner
            .entries
            .get(host_key)
            .map(|entry| now.saturating_duration_since(entry.recorded_at) >= self.ttl)?;
        if expired {
            inner.entries.remove(host_key);
            return None;
        }
        inner.seq = inner.seq.wrapping_add(1);
        let seq = inner.seq;
        let entry = inner.entries.get_mut(host_key)?;
        entry.last_used_seq = seq;
        Some(entry.addr)
    }
}

/// Error returned by [`race_candidates`] when no candidate succeeds.
#[derive(Debug, PartialEq, Eq)]
pub enum RaceError<E> {
    /// No candidate socket addresses were supplied.
    EmptyCandidates,
    /// The shared `total_budget` elapsed before any candidate connected.
    Timeout {
        budget: Duration,
        attempted: usize,
        last_error: Option<E>,
    },
    /// Every candidate returned an error before `total_budget` elapsed.
    AllFailed { attempted: usize, last_error: E },
    /// Every spawned candidate task panicked or was cancelled without returning an `E`.
    TasksAborted { attempted: usize },
}

impl<E: fmt::Display> fmt::Display for RaceError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCandidates => f.write_str("no candidate addresses to dial"),
            Self::Timeout {
                budget,
                attempted,
                last_error: Some(err),
            } => write!(
                f,
                "dial timed out after {budget:?} ({attempted} candidate(s) attempted; last error: {err})"
            ),
            Self::Timeout {
                budget,
                attempted,
                last_error: None,
            } => write!(
                f,
                "dial timed out after {budget:?} ({attempted} candidate(s) attempted)"
            ),
            Self::AllFailed {
                attempted,
                last_error,
            } => write!(
                f,
                "all {attempted} candidate(s) failed; last error: {last_error}"
            ),
            Self::TasksAborted { attempted } => {
                write!(f, "all {attempted} candidate dial task(s) aborted")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RaceError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AllFailed { last_error, .. } => Some(last_error),
            Self::Timeout {
                last_error: Some(err),
                ..
            } => Some(err),
            _ => None,
        }
    }
}

impl From<RaceError<QuicError>> for QuicError {
    fn from(err: RaceError<QuicError>) -> Self {
        match err {
            RaceError::EmptyCandidates => QuicError::Conn("no address resolved".into()),
            RaceError::AllFailed { last_error, .. } => last_error,
            other => QuicError::Conn(other.to_string()),
        }
    }
}

/// Race a list of candidate [`SocketAddr`]s with bounded concurrency and RFC 8305-style stagger.
///
/// - Starts `candidates[0]` immediately.
/// - If it has not succeeded within `stagger_delay` **or** fails immediately, launches the next
///   candidate while remaining within `total_budget` and `max_concurrent` (clamped to at least 1).
/// - The first candidate that succeeds wins immediately; all remaining in-flight tasks are aborted
///   via [`JoinSet::abort_all`] and drained so losing sockets/futures are dropped cleanly.
/// - Returns `Ok((winning_addr, value))` or the most informative [`RaceError`] when all candidates
///   fail or `total_budget` elapses.
pub async fn race_candidates<T, E, F, Fut>(
    candidates: Vec<SocketAddr>,
    total_budget: Duration,
    stagger_delay: Duration,
    max_concurrent: usize,
    mut dial_fn: F,
) -> std::result::Result<(SocketAddr, T), RaceError<E>>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::result::Result<T, E>> + Send + 'static,
{
    if candidates.is_empty() {
        return Err(RaceError::EmptyCandidates);
    }
    if total_budget.is_zero() {
        return Err(RaceError::Timeout {
            budget: total_budget,
            attempted: 0,
            last_error: None,
        });
    }

    let max_concurrent = max_concurrent.max(1);
    let start = tokio::time::Instant::now();
    // Guard against Duration::MAX overflowing Instant arithmetic.
    let deadline = start
        .checked_add(total_budget)
        .unwrap_or_else(|| start + Duration::from_secs(365 * 86_400));

    let mut join_set: JoinSet<(SocketAddr, std::result::Result<T, E>)> = JoinSet::new();
    let mut next_idx: usize = 0;
    let mut attempted: usize = 0;
    let mut last_error: Option<E> = None;

    let budget_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(budget_sleep);

    let stagger_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(stagger_sleep);
    let mut stagger_active = false;

    // Launch candidate 0 immediately.
    spawn_candidate(
        &candidates,
        &mut next_idx,
        &mut attempted,
        &mut join_set,
        &mut dial_fn,
        start,
        deadline,
        stagger_delay,
        max_concurrent,
        stagger_sleep.as_mut(),
        &mut stagger_active,
    );

    // Invariant: while `next_idx < candidates.len()`, at least one task is in flight in
    // `join_set`, because candidate 0 is launched above and every completed failure immediately
    // spawns the next candidate if one exists and time remains.
    while !join_set.is_empty() {
        tokio::select! {
            biased;

            res = join_set.join_next() => {
                match res {
                    Some(Ok((addr, Ok(conn)))) => {
                        abort_and_drain(&mut join_set).await;
                        return Ok((addr, conn));
                    }
                    Some(Ok((_addr, Err(err)))) => {
                        last_error = Some(err);
                    }
                    Some(Err(_join_err)) => {
                        // Spawned future panicked or was cancelled externally.
                    }
                    None => break,
                }

                // A slot just freed up (`join_set.len() < max_concurrent`). Immediately launch the
                // next queued candidate without waiting for the stagger timer, if budget remains.
                if next_idx < candidates.len() && join_set.len() < max_concurrent {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        abort_and_drain(&mut join_set).await;
                        return Err(RaceError::Timeout {
                            budget: total_budget,
                            attempted,
                            last_error,
                        });
                    }
                    spawn_candidate(
                        &candidates,
                        &mut next_idx,
                        &mut attempted,
                        &mut join_set,
                        &mut dial_fn,
                        now,
                        deadline,
                        stagger_delay,
                        max_concurrent,
                        stagger_sleep.as_mut(),
                        &mut stagger_active,
                    );
                }
            }

            () = &mut budget_sleep => {
                abort_and_drain(&mut join_set).await;
                return Err(RaceError::Timeout {
                    budget: total_budget,
                    attempted,
                    last_error,
                });
            }

            () = &mut stagger_sleep, if stagger_active => {
                stagger_active = false;
                if next_idx < candidates.len() && join_set.len() < max_concurrent {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        abort_and_drain(&mut join_set).await;
                        return Err(RaceError::Timeout {
                            budget: total_budget,
                            attempted,
                            last_error,
                        });
                    }
                    spawn_candidate(
                        &candidates,
                        &mut next_idx,
                        &mut attempted,
                        &mut join_set,
                        &mut dial_fn,
                        now,
                        deadline,
                        stagger_delay,
                        max_concurrent,
                        stagger_sleep.as_mut(),
                        &mut stagger_active,
                    );
                }
            }
        }
    }

    match last_error {
        Some(last_error) => Err(RaceError::AllFailed {
            attempted,
            last_error,
        }),
        None => Err(RaceError::TasksAborted { attempted }),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_candidate<T, E, F, Fut>(
    candidates: &[SocketAddr],
    next_idx: &mut usize,
    attempted: &mut usize,
    join_set: &mut JoinSet<(SocketAddr, std::result::Result<T, E>)>,
    dial_fn: &mut F,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    stagger_delay: Duration,
    max_concurrent: usize,
    stagger_sleep: Pin<&mut tokio::time::Sleep>,
    stagger_active: &mut bool,
) where
    T: Send + 'static,
    E: Send + 'static,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::result::Result<T, E>> + Send + 'static,
{
    let addr = candidates[*next_idx];
    *next_idx += 1;
    *attempted += 1;
    let fut = dial_fn(addr);
    join_set.spawn(async move { (addr, fut.await) });

    if *next_idx < candidates.len() && join_set.len() < max_concurrent {
        if let Some(next_stagger) = now.checked_add(stagger_delay).filter(|&t| t < deadline) {
            stagger_sleep.reset(next_stagger);
            *stagger_active = true;
        } else {
            *stagger_active = false;
        }
    } else {
        *stagger_active = false;
    }
}

async fn abort_and_drain<T: 'static>(join_set: &mut JoinSet<T>) {
    join_set.abort_all();
    while join_set.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("valid socket addr literal")
    }

    struct DropFlag {
        flag: Arc<AtomicBool>,
    }

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.flag.store(true, Ordering::SeqCst);
        }
    }

    struct InFlightGuard {
        in_flight: Arc<AtomicUsize>,
        dropped: Option<Arc<AtomicUsize>>,
    }

    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            if let Some(d) = &self.dropped {
                d.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn interleave_candidates_orders_preferred_first_and_alternates_families_without_dups() {
        let v4_a = addr("198.51.100.1:443");
        let v4_b = addr("198.51.100.2:443");
        let v6_a = addr("[2001:db8::1]:443");
        let v6_b = addr("[2001:db8::2]:443");
        let absent = addr("203.0.113.9:443");

        // Empty input stays empty even with preferred.
        assert!(interleave_candidates(vec![], None).is_empty());
        assert!(interleave_candidates(vec![], Some(v4_a)).is_empty());

        // No preferred: RFC 8305 prefers IPv6 first, then interleaves IPv6 / IPv4, deduped.
        assert_eq!(
            interleave_candidates(vec![v4_a, v4_b, v6_a, v6_b, v4_a, v6_a], None),
            vec![v6_a, v4_a, v6_b, v4_b]
        );

        // Preferred IPv4 present: placed first, followed by IPv6 then remaining IPv4/IPv6.
        assert_eq!(
            interleave_candidates(vec![v4_a, v6_a, v4_b, v6_b], Some(v4_b)),
            vec![v4_b, v6_a, v4_a, v6_b]
        );

        // Preferred IPv6 present: placed first, followed by IPv4 so alternate family is tried next.
        assert_eq!(
            interleave_candidates(vec![v4_a, v6_a, v4_b, v6_b], Some(v6_b)),
            vec![v6_b, v4_a, v6_a, v4_b]
        );

        // Absent preferred is never injected.
        assert_eq!(
            interleave_candidates(vec![v4_a, v6_a, v4_b], Some(absent)),
            vec![v6_a, v4_a, v4_b]
        );

        // Single-family list preserves order and promotes preferred.
        let v4_c = addr("198.51.100.3:443");
        assert_eq!(
            interleave_candidates(vec![v4_a, v4_b, v4_c], Some(v4_c)),
            vec![v4_c, v4_a, v4_b]
        );
    }

    #[test]
    fn last_good_addr_cache_respects_bounds_lru_ttl_invalidate_and_clear() {
        let cache = LastGoodAddrCache::with_capacity_and_ttl(3, Duration::from_secs(600));
        let t0 = Instant::now();
        let a1 = addr("198.51.100.1:443");
        let a2 = addr("198.51.100.2:443");
        let a3 = addr("198.51.100.3:443");
        let a4 = addr("198.51.100.4:443");

        assert!(cache.is_empty());
        cache.record_at("h1", a1, t0);
        cache.record_at("h2", a2, t0 + Duration::from_secs(1));
        cache.record_at("h3", a3, t0 + Duration::from_secs(2));
        assert_eq!(cache.len(), 3);

        // Touch h1 so h2 becomes the least-recently-used entry.
        assert_eq!(cache.get_at("h1", t0 + Duration::from_secs(3)), Some(a1));

        // Recording h4 evicts h2 (LRU), keeping h1 and h3.
        cache.record_at("h4", a4, t0 + Duration::from_secs(4));
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.get_at("h2", t0 + Duration::from_secs(5)), None);
        assert_eq!(cache.get_at("h1", t0 + Duration::from_secs(5)), Some(a1));
        assert_eq!(cache.get_at("h3", t0 + Duration::from_secs(5)), Some(a3));
        assert_eq!(cache.get_at("h4", t0 + Duration::from_secs(5)), Some(a4));

        // TTL expiry: after 10 minutes from t0, h1 has expired while h4 (recorded at t0+4s) is live.
        let t_expire = t0 + Duration::from_secs(601);
        assert_eq!(cache.get_at("h1", t_expire), None);
        assert_eq!(cache.get_at("h4", t_expire), Some(a4));

        // Invalidate and clear.
        cache.invalidate("h4");
        assert_eq!(cache.get_at("h4", t_expire), None);
        cache.clear();
        assert!(cache.is_empty());

        // Default cache enforces the 128-entry cap.
        let default_cache = LastGoodAddrCache::new();
        for i in 0..160u16 {
            default_cache.record(
                format!("host-{i}"),
                addr(&format!("198.51.100.1:{}", 1000 + i)),
            );
        }
        assert_eq!(default_cache.len(), DEFAULT_CACHE_MAX_ENTRIES);
        assert_eq!(default_cache.get("host-0"), None);
        assert!(default_cache.get("host-159").is_some());
    }

    #[tokio::test]
    async fn slow_blackholed_candidate_0_cancelled_by_fast_candidate_1() {
        let slow_addr = addr("[2001:db8::1]:443");
        let fast_addr = addr("198.51.100.1:443");

        let slow_dropped = Arc::new(AtomicBool::new(false));
        let slow_completed = Arc::new(AtomicBool::new(false));

        let started = Instant::now();
        let res = race_candidates(
            vec![slow_addr, fast_addr],
            Duration::from_secs(5),
            DEFAULT_STAGGER_DELAY,
            DEFAULT_MAX_CONCURRENT,
            {
                let slow_dropped = slow_dropped.clone();
                let slow_completed = slow_completed.clone();
                move |target| {
                    let slow_dropped = slow_dropped.clone();
                    let slow_completed = slow_completed.clone();
                    async move {
                        if target == slow_addr {
                            let _guard = DropFlag { flag: slow_dropped };
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            slow_completed.store(true, Ordering::SeqCst);
                            Ok::<_, &'static str>("slow")
                        } else {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok("fast")
                        }
                    }
                }
            },
        )
        .await;

        let elapsed = started.elapsed();
        assert_eq!(res, Ok((fast_addr, "fast")));
        assert!(
            elapsed < Duration::from_millis(500),
            "expected fast candidate 1 to win in < 500ms, took {elapsed:?}"
        );
        assert!(
            slow_dropped.load(Ordering::SeqCst),
            "losing slow candidate 0 must be cancelled and dropped"
        );
        assert!(
            !slow_completed.load(Ordering::SeqCst),
            "losing slow candidate 0 must not run to completion"
        );
    }

    #[tokio::test]
    async fn fast_candidate_0_wins_before_stagger_without_launching_candidate_1() {
        let c0 = addr("[2001:db8::1]:443");
        let c1 = addr("198.51.100.1:443");
        let c2 = addr("198.51.100.2:443");
        let launched = Arc::new(Mutex::new(Vec::new()));

        let started = Instant::now();
        let res = race_candidates(
            vec![c0, c1, c2],
            Duration::from_secs(2),
            DEFAULT_STAGGER_DELAY,
            DEFAULT_MAX_CONCURRENT,
            {
                let launched = launched.clone();
                move |target| {
                    launched.lock().unwrap().push(target);
                    async move {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok::<_, &'static str>("winner-0")
                    }
                }
            },
        )
        .await;

        let elapsed = started.elapsed();
        assert_eq!(res, Ok((c0, "winner-0")));
        assert_eq!(*launched.lock().unwrap(), vec![c0]);
        assert!(
            elapsed < DEFAULT_STAGGER_DELAY,
            "fast candidate 0 should finish before stagger delay, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn max_concurrency_never_exceeds_two_across_six_candidates() {
        let candidates: Vec<SocketAddr> = (1..=6u8)
            .map(|i| addr(&format!("198.51.100.{i}:443")))
            .collect();
        let winner = candidates[5];

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let launched = Arc::new(AtomicUsize::new(0));

        let res = race_candidates(
            candidates,
            Duration::from_secs(5),
            Duration::from_millis(25),
            2,
            {
                let in_flight = in_flight.clone();
                let peak_in_flight = peak_in_flight.clone();
                let launched = launched.clone();
                move |target| {
                    launched.fetch_add(1, Ordering::SeqCst);
                    let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak_in_flight.fetch_max(cur, Ordering::SeqCst);
                    let guard = InFlightGuard {
                        in_flight: in_flight.clone(),
                        dropped: None,
                    };
                    async move {
                        let _guard = guard;
                        if target == winner {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            Ok::<_, &'static str>("sixth-won")
                        } else {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            Err("dial failed")
                        }
                    }
                }
            },
        )
        .await;

        assert_eq!(res, Ok((winner, "sixth-won")));
        assert_eq!(launched.load(Ordering::SeqCst), 6);
        assert_eq!(
            peak_in_flight.load(Ordering::SeqCst),
            2,
            "concurrency must reach 2 and never exceed max_concurrent=2"
        );
        assert_eq!(
            in_flight.load(Ordering::SeqCst),
            0,
            "no in-flight tasks may remain after race_candidates returns"
        );
    }

    #[tokio::test]
    async fn preferred_last_working_address_is_tried_first_and_promoted_on_reuse() {
        let cache = LastGoodAddrCache::new();
        let v6_dead = addr("[2001:db8::1]:443");
        let v6_dead2 = addr("[2001:db8::2]:443");
        let v4_good = addr("198.51.100.1:443");
        let v4_backup = addr("198.51.100.2:443");
        let dns_addrs = vec![v6_dead, v6_dead2, v4_good, v4_backup];

        // Round 1: cold cache tries v6_dead first, staggers to v4_good, which wins.
        let ordered_r1 = interleave_candidates(dns_addrs.clone(), cache.get("vpn.example.test"));
        assert_eq!(ordered_r1, vec![v6_dead, v4_good, v6_dead2, v4_backup]);

        let launched_r1 = Arc::new(Mutex::new(Vec::new()));
        let (won_r1, _) = race_candidates(
            ordered_r1,
            Duration::from_secs(3),
            Duration::from_millis(60),
            2,
            {
                let launched_r1 = launched_r1.clone();
                move |target| {
                    launched_r1.lock().unwrap().push(target);
                    async move {
                        if target == v4_good {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            Ok::<_, &'static str>(())
                        } else {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            Err("blackholed")
                        }
                    }
                }
            },
        )
        .await
        .expect("round 1 should connect via v4_good");
        assert_eq!(won_r1, v4_good);
        assert_eq!(*launched_r1.lock().unwrap(), vec![v6_dead, v4_good]);
        cache.record("vpn.example.test", won_r1);

        // Round 2: warm cache promotes v4_good to index 0; it succeeds immediately without even
        // touching the blackholed IPv6 address.
        let ordered_r2 = interleave_candidates(dns_addrs, cache.get("vpn.example.test"));
        assert_eq!(ordered_r2, vec![v4_good, v6_dead, v4_backup, v6_dead2]);

        let launched_r2 = Arc::new(Mutex::new(Vec::new()));
        let (won_r2, _) = race_candidates(
            ordered_r2,
            Duration::from_secs(3),
            DEFAULT_STAGGER_DELAY,
            2,
            {
                let launched_r2 = launched_r2.clone();
                move |target| {
                    launched_r2.lock().unwrap().push(target);
                    async move {
                        if target == v4_good {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            Ok::<_, &'static str>(())
                        } else {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            Err("blackholed")
                        }
                    }
                }
            },
        )
        .await
        .expect("round 2 should connect immediately via cached v4_good");
        assert_eq!(won_r2, v4_good);
        assert_eq!(*launched_r2.lock().unwrap(), vec![v4_good]);
    }

    #[tokio::test]
    async fn total_budget_bounds_worst_case_when_all_candidates_stall() {
        let candidates = vec![
            addr("[2001:db8::1]:443"),
            addr("198.51.100.1:443"),
            addr("[2001:db8::2]:443"),
            addr("198.51.100.2:443"),
        ];
        let in_flight = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let budget = Duration::from_millis(180);

        let started = Instant::now();
        let res = race_candidates(candidates, budget, Duration::from_millis(40), 2, {
            let in_flight = in_flight.clone();
            let dropped = dropped.clone();
            move |_target| {
                in_flight.fetch_add(1, Ordering::SeqCst);
                let guard = InFlightGuard {
                    in_flight: in_flight.clone(),
                    dropped: Some(dropped.clone()),
                };
                async move {
                    let _guard = guard;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok::<(), &'static str>(())
                }
            }
        })
        .await;

        let elapsed = started.elapsed();
        assert_eq!(
            res,
            Err(RaceError::Timeout {
                budget,
                attempted: 2,
                last_error: None,
            })
        );
        assert!(
            elapsed < Duration::from_millis(450),
            "budget of {budget:?} must bound stalled dials, took {elapsed:?}"
        );
        assert_eq!(in_flight.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn immediate_failure_launches_next_candidate_without_waiting_stagger() {
        let bad = addr("[2001:db8::1]:443");
        let good = addr("198.51.100.1:443");

        let started = Instant::now();
        let res = race_candidates(
            vec![bad, good],
            Duration::from_secs(3),
            Duration::from_millis(600),
            2,
            move |target| async move {
                if target == bad {
                    Err("ENETUNREACH")
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok("recovered")
                }
            },
        )
        .await;

        let elapsed = started.elapsed();
        assert_eq!(res, Ok((good, "recovered")));
        assert!(
            elapsed < Duration::from_millis(200),
            "immediate failure must advance without waiting 600ms stagger, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn error_reporting_covers_empty_all_failed_and_timeout_with_last_error() {
        let empty: std::result::Result<(SocketAddr, ()), RaceError<&'static str>> =
            race_candidates(
                vec![],
                Duration::from_secs(1),
                DEFAULT_STAGGER_DELAY,
                2,
                |_a| async { Ok(()) },
            )
            .await;
        assert_eq!(empty, Err(RaceError::EmptyCandidates));

        let c0 = addr("198.51.100.1:443");
        let c1 = addr("198.51.100.2:443");
        let all_failed = race_candidates(
            vec![c0, c1],
            Duration::from_secs(2),
            Duration::from_millis(50),
            2,
            move |target| async move {
                if target == c0 {
                    Err::<(), _>("err-0")
                } else {
                    Err::<(), _>("err-1")
                }
            },
        )
        .await;
        assert_eq!(
            all_failed,
            Err(RaceError::AllFailed {
                attempted: 2,
                last_error: "err-1",
            })
        );

        let budget = Duration::from_millis(120);
        let timeout_with_err = race_candidates(
            vec![c0, c1],
            budget,
            Duration::from_millis(50),
            2,
            move |target| async move {
                if target == c0 {
                    Err::<(), _>("err-0")
                } else {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok(())
                }
            },
        )
        .await;
        assert_eq!(
            timeout_with_err,
            Err(RaceError::Timeout {
                budget,
                attempted: 2,
                last_error: Some("err-0"),
            })
        );

        let zero_budget = race_candidates(
            vec![c0],
            Duration::ZERO,
            DEFAULT_STAGGER_DELAY,
            2,
            |_a| async { Ok::<(), &'static str>(()) },
        )
        .await;
        assert_eq!(
            zero_budget,
            Err(RaceError::Timeout {
                budget: Duration::ZERO,
                attempted: 0,
                last_error: None,
            })
        );

        // max_concurrent == 0 is safely clamped to 1 rather than stalling.
        let clamped = race_candidates(
            vec![c0, c1],
            Duration::from_secs(1),
            Duration::from_millis(10),
            0,
            move |target| async move {
                if target == c0 {
                    Err("c0-failed")
                } else {
                    Ok("c1-ok")
                }
            },
        )
        .await;
        assert_eq!(clamped, Ok((c1, "c1-ok")));
    }

    #[test]
    fn cache_reclaims_expired_entries_before_evicting_live_entries() {
        let cache = LastGoodAddrCache::with_capacity_and_ttl(2, Duration::from_secs(60));
        let t0 = Instant::now();
        let a1 = addr("198.51.100.1:443");
        let a2 = addr("198.51.100.2:443");
        let a3 = addr("198.51.100.3:443");

        cache.record_at("expired", a1, t0);
        cache.record_at("live", a2, t0 + Duration::from_secs(30));

        // At t0 + 65s, "expired" is past TTL while "live" still has 25s remaining.
        // Recording "fresh" must reclaim "expired" rather than evicting "live".
        let t_later = t0 + Duration::from_secs(65);
        cache.record_at("fresh", a3, t_later);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get_at("expired", t_later), None);
        assert_eq!(cache.get_at("live", t_later), Some(a2));
        assert_eq!(cache.get_at("fresh", t_later), Some(a3));
    }
}
