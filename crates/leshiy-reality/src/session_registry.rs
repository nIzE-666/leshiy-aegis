//! Bounded server-side [`SessionRegistry`] for AEGIS Session Continuity (Stage 4.3).
//!
//! Enforces strict memory and concurrency caps so a 2 GB VPS cannot be exhausted by
//! orphaned continuity sessions, single-user session floods, or unbounded retransmit rings:
//!
//! - Global session limit (`max_sessions`)
//! - Per-user session limit (`max_sessions_per_user`)
//! - Aggregate retransmit/session buffer budget (`max_total_buffer_bytes`)
//! - Orphaned session cap & TTL (`max_orphaned_sessions`, `orphan_ttl`)
//! - Instant per-user revocation (`revoke_user`) that evicts and closes every session
//!   belonging to a revoked `short_id`

use leshiy_core::continuity::{ContinuityController, ContinuityState, SessionId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default upper bound on concurrent live continuity sessions (Small VPS / 2 GB RAM preset).
pub const DEFAULT_MAX_SESSIONS: usize = 128;

/// Default memory reservation accounted per registered continuity session (1 MiB:
/// 512 KiB [`leshiy_core::continuity::RetransmitRing`] + mux/channel queue headroom).
pub const DEFAULT_SESSION_BUFFER_BYTES: usize = 1024 * 1024;

/// Memory and concurrency caps enforced by [`SessionRegistry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryLimits {
    /// Maximum total concurrent continuity sessions across all users.
    pub max_sessions: usize,
    /// Maximum aggregate buffer memory budget across all registered sessions (bytes).
    pub max_total_buffer_bytes: usize,
    /// Maximum concurrent continuity sessions owned by a single `short_id`.
    pub max_sessions_per_user: usize,
    /// Maximum concurrent orphaned sessions (`ContinuityState::WaitingForCarrier`) retained
    /// simultaneously before oldest orphans are evicted and closed.
    pub max_orphaned_sessions: usize,
    /// Maximum time a session may remain orphaned (`WaitingForCarrier`) before eviction.
    pub orphan_ttl: Duration,
}

impl RegistryLimits {
    /// Safe defaults sized for a Small VPS (2 GB RAM):
    /// 128 sessions, 128 MiB buffer budget, 8 sessions/user, 32 orphans, 45s orphan TTL.
    pub const fn small_vps() -> Self {
        Self {
            max_sessions: 128,
            max_total_buffer_bytes: 128 * 1024 * 1024,
            max_sessions_per_user: 8,
            max_orphaned_sessions: 32,
            orphan_ttl: Duration::from_secs(45),
        }
    }

    /// Sizing preset for a Standard VPS (4–8 GB RAM):
    /// 512 sessions, 512 MiB buffer budget, 16 sessions/user, 128 orphans, 60s orphan TTL.
    pub const fn standard_vps() -> Self {
        Self {
            max_sessions: 512,
            max_total_buffer_bytes: 512 * 1024 * 1024,
            max_sessions_per_user: 16,
            max_orphaned_sessions: 128,
            orphan_ttl: Duration::from_secs(60),
        }
    }

    /// Sizing preset for a Performance VPS (16+ GB RAM):
    /// 2048 sessions, 2 GiB buffer budget, 32 sessions/user, 512 orphans, 90s orphan TTL.
    pub const fn performance_vps() -> Self {
        Self {
            max_sessions: 2048,
            max_total_buffer_bytes: 2usize.saturating_mul(1024 * 1024 * 1024),
            max_sessions_per_user: 32,
            max_orphaned_sessions: 512,
            orphan_ttl: Duration::from_secs(90),
        }
    }
}

impl Default for RegistryLimits {
    fn default() -> Self {
        Self::small_vps()
    }
}

/// Typed rejection reason returned by [`SessionRegistry::try_register`] and
/// [`SessionRegistry::try_register_with_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RegisterError {
    #[error("duplicate session_id")]
    DuplicateSession,
    #[error("global session cap reached ({limit})")]
    MaxSessionsReached { limit: usize },
    #[error("per-user session cap reached ({limit})")]
    MaxUserSessionsReached { limit: usize },
    #[error("total buffer memory budget exceeded ({used} + {requested} > {limit} bytes)")]
    MemoryBudgetExceeded {
        used: usize,
        requested: usize,
        limit: usize,
    },
}

struct SessionEntry {
    short_id: [u8; 8],
    controller: ContinuityController,
    buffer_bytes: usize,
    orphaned_since: Option<Instant>,
}

/// Thread-safe server registry mapping live [`SessionId`]s to their [`ContinuityController`]s,
/// enforcing global caps, per-user caps, aggregate buffer memory budgets, orphan TTL eviction,
/// and instant per-user revocation.
#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<HashMap<SessionId, SessionEntry>>>,
    limits: RegistryLimits,
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn spawn_close_all(controllers: Vec<ContinuityController>) {
    if controllers.is_empty() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        for ctrl in controllers {
            handle.spawn(async move {
                ctrl.close().await;
            });
        }
    }
}

impl SessionRegistry {
    /// Create a registry with [`RegistryLimits::default()`] (Small VPS / 2 GB RAM caps).
    pub fn new() -> Self {
        Self::with_limits(RegistryLimits::default())
    }

    /// Create a registry enforcing the provided [`RegistryLimits`].
    pub fn with_limits(limits: RegistryLimits) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            limits,
        }
    }

    /// Backward-compatible constructor creating a registry bounded to at most `max_sessions`
    /// concurrent live sessions (scaling memory and per-user caps safely to match).
    pub fn with_max_sessions(max_sessions: usize) -> Self {
        let defaults = RegistryLimits::small_vps();
        Self::with_limits(RegistryLimits {
            max_sessions,
            max_total_buffer_bytes: max_sessions
                .saturating_mul(DEFAULT_SESSION_BUFFER_BYTES)
                .max(defaults.max_total_buffer_bytes),
            max_sessions_per_user: max_sessions.max(defaults.max_sessions_per_user),
            max_orphaned_sessions: max_sessions.min(defaults.max_orphaned_sessions),
            orphan_ttl: defaults.orphan_ttl,
        })
    }

    /// Return the active [`RegistryLimits`] enforced by this registry.
    pub fn limits(&self) -> RegistryLimits {
        self.limits
    }

    /// Prune closed sessions, expire orphans past `orphan_ttl`, and evict oldest excess orphans
    /// above `max_orphaned_sessions`. Returns evicted controllers to close outside the lock.
    fn prune_locked(
        map: &mut HashMap<SessionId, SessionEntry>,
        limits: RegistryLimits,
        now: Instant,
    ) -> Vec<ContinuityController> {
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);

        let mut to_close = Vec::new();
        let mut expired_ids = Vec::new();
        let mut live_orphans: Vec<(SessionId, Instant)> = Vec::new();

        for (&sid, entry) in map.iter_mut() {
            match entry.controller.state() {
                ContinuityState::WaitingForCarrier { .. } => {
                    let since = *entry.orphaned_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= limits.orphan_ttl {
                        expired_ids.push(sid);
                    } else {
                        live_orphans.push((sid, since));
                    }
                }
                ContinuityState::Connected { .. } => {
                    entry.orphaned_since = None;
                }
                ContinuityState::Closed => {
                    expired_ids.push(sid);
                }
            }
        }

        for sid in expired_ids {
            if let Some(entry) = map.remove(&sid) {
                to_close.push(entry.controller);
            }
        }

        if live_orphans.len() > limits.max_orphaned_sessions {
            live_orphans.sort_by_key(|(_, since)| *since);
            let excess = live_orphans.len() - limits.max_orphaned_sessions;
            for (sid, _) in live_orphans.into_iter().take(excess) {
                if let Some(entry) = map.remove(&sid) {
                    to_close.push(entry.controller);
                }
            }
        }

        to_close
    }

    /// Register a newly established continuity session owned by `short_id` using
    /// [`DEFAULT_SESSION_BUFFER_BYTES`] as its buffer reservation.
    ///
    /// Returns `false` if any limit (`max_sessions`, `max_sessions_per_user`,
    /// `max_total_buffer_bytes`) or duplicate `session_id` check rejects the registration.
    pub fn register(
        &self,
        session_id: SessionId,
        short_id: [u8; 8],
        controller: ContinuityController,
    ) -> bool {
        self.try_register(session_id, short_id, controller).is_ok()
    }

    /// Register a session with an explicit per-session buffer budget reservation in bytes.
    pub fn register_with_budget(
        &self,
        session_id: SessionId,
        short_id: [u8; 8],
        controller: ContinuityController,
        buffer_bytes: usize,
    ) -> bool {
        self.try_register_with_budget(session_id, short_id, controller, buffer_bytes)
            .is_ok()
    }

    /// Like [`Self::register`], returning a structured [`RegisterError`] on rejection.
    pub fn try_register(
        &self,
        session_id: SessionId,
        short_id: [u8; 8],
        controller: ContinuityController,
    ) -> Result<(), RegisterError> {
        self.try_register_with_budget(
            session_id,
            short_id,
            controller,
            DEFAULT_SESSION_BUFFER_BYTES,
        )
    }

    /// Like [`Self::register_with_budget`], returning a structured [`RegisterError`] on rejection.
    pub fn try_register_with_budget(
        &self,
        session_id: SessionId,
        short_id: [u8; 8],
        controller: ContinuityController,
        buffer_bytes: usize,
    ) -> Result<(), RegisterError> {
        let now = Instant::now();
        let (result, evicted) = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let evicted = Self::prune_locked(&mut map, self.limits, now);

            let res = if map.contains_key(&session_id) {
                Err(RegisterError::DuplicateSession)
            } else if map.len() >= self.limits.max_sessions {
                Err(RegisterError::MaxSessionsReached {
                    limit: self.limits.max_sessions,
                })
            } else {
                let user_count = map.values().filter(|e| e.short_id == short_id).count();
                if user_count >= self.limits.max_sessions_per_user {
                    Err(RegisterError::MaxUserSessionsReached {
                        limit: self.limits.max_sessions_per_user,
                    })
                } else {
                    let used = map
                        .values()
                        .map(|e| e.buffer_bytes)
                        .fold(0usize, usize::saturating_add);
                    if used.saturating_add(buffer_bytes) > self.limits.max_total_buffer_bytes {
                        Err(RegisterError::MemoryBudgetExceeded {
                            used,
                            requested: buffer_bytes,
                            limit: self.limits.max_total_buffer_bytes,
                        })
                    } else {
                        let orphaned_since = matches!(
                            controller.state(),
                            ContinuityState::WaitingForCarrier { .. }
                        )
                        .then_some(now);
                        map.insert(
                            session_id,
                            SessionEntry {
                                short_id,
                                controller,
                                buffer_bytes,
                                orphaned_since,
                            },
                        );
                        Ok(())
                    }
                }
            };
            (res, evicted)
        };
        spawn_close_all(evicted);
        result
    }

    /// Look up a live session's [`ContinuityController`], verifying that it belongs to
    /// `short_id` (prevents cross-user session hijacking). Closed entries are pruned on hit.
    pub fn get_for_user(
        &self,
        session_id: &SessionId,
        short_id: &[u8; 8],
    ) -> Option<ContinuityController> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(session_id)?;
        if entry.controller.state() == ContinuityState::Closed {
            map.remove(session_id);
            return None;
        }
        if &entry.short_id != short_id {
            return None;
        }
        Some(entry.controller.clone())
    }

    /// Look up a live session's [`ContinuityController`] by `session_id`.
    pub fn get(&self, session_id: &SessionId) -> Option<ContinuityController> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(session_id)?;
        if entry.controller.state() == ContinuityState::Closed {
            map.remove(session_id);
            return None;
        }
        Some(entry.controller.clone())
    }

    /// Remove a session from the registry.
    pub fn remove(&self, session_id: &SessionId) -> Option<ContinuityController> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(session_id).map(|e| e.controller)
    }

    /// Immediately evict and close every live continuity session belonging to `short_id`.
    ///
    /// Returns the number of sessions evicted and scheduled for immediate shutdown. Any
    /// subsequent `Resume` handshake for those sessions is rejected instantly because their
    /// registry entries are removed synchronously before returning.
    pub fn revoke_user(&self, short_id: [u8; 8]) -> usize {
        let evicted = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
            let sids: Vec<SessionId> = map
                .iter()
                .filter(|(_, entry)| entry.short_id == short_id)
                .map(|(&sid, _)| sid)
                .collect();
            let mut controllers = Vec::with_capacity(sids.len());
            for sid in sids {
                if let Some(entry) = map.remove(&sid) {
                    controllers.push(entry.controller);
                }
            }
            controllers
        };
        let count = evicted.len();
        spawn_close_all(evicted);
        count
    }

    /// Drop all entries whose [`ContinuityController`] has reached [`ContinuityState::Closed`].
    /// Returns the number of pruned entries.
    pub fn prune_closed(&self) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = map.len();
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        before - map.len()
    }

    /// Prune closed sessions and evict/close orphaned sessions exceeding `orphan_ttl` or
    /// `max_orphaned_sessions`. Returns the number of evicted orphans.
    pub fn prune_orphans(&self) -> usize {
        self.prune_orphans_at(Instant::now())
    }

    fn prune_orphans_at(&self, now: Instant) -> usize {
        let evicted = {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_locked(&mut map, self.limits, now)
        };
        let count = evicted.len();
        spawn_close_all(evicted);
        count
    }

    /// Total buffer memory currently reserved across all live registered sessions (bytes).
    pub fn total_buffer_bytes(&self) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        map.values()
            .map(|e| e.buffer_bytes)
            .fold(0usize, usize::saturating_add)
    }

    /// Current number of live sessions owned by `short_id`.
    pub fn user_session_count(&self, short_id: &[u8; 8]) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        map.values().filter(|e| &e.short_id == short_id).count()
    }

    /// Current number of orphaned (`WaitingForCarrier`) sessions tracked in the registry.
    pub fn orphaned_count(&self) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        map.values()
            .filter(|e| {
                matches!(
                    e.controller.state(),
                    ContinuityState::WaitingForCarrier { .. }
                )
            })
            .count()
    }

    /// Current number of entries in the registry (pruning closed sessions first).
    pub fn len(&self) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.controller.state() != ContinuityState::Closed);
        map.len()
    }

    /// Returns `true` when no live sessions are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_core::continuity::{ContinuityConfig, ContinuityTransport};
    use leshiy_core::frame::Frame;
    use leshiy_core::mux::Role;
    use leshiy_core::transport::{FrameRead, FrameWrite};
    use tokio::sync::mpsc;

    struct ChanRead(mpsc::UnboundedReceiver<Frame>);
    impl FrameRead for ChanRead {
        async fn read_frame(&mut self) -> leshiy_core::Result<Frame> {
            self.0.recv().await.ok_or(leshiy_core::Error::Closed)
        }
    }

    struct ChanWrite(mpsc::UnboundedSender<Frame>);
    impl FrameWrite for ChanWrite {
        async fn write_frame(&mut self, frame: &Frame) -> leshiy_core::Result<()> {
            self.0
                .send(frame.clone())
                .map_err(|_| leshiy_core::Error::Closed)
        }
    }

    fn make_session() -> (
        SessionId,
        ContinuityTransport,
        ContinuityController,
        mpsc::UnboundedSender<Frame>,
    ) {
        let sid = SessionId::generate();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, _out_rx) = mpsc::unbounded_channel();
        let transport = ContinuityTransport::new(
            ChanRead(in_rx),
            ChanWrite(out_tx),
            ContinuityConfig::new(sid, [0x42; 32], Role::Server),
        );
        let ctrl = transport.controller();
        (sid, transport, ctrl, in_tx)
    }

    #[test]
    fn registry_limits_presets_and_small_vps_default() {
        let def = RegistryLimits::default();
        assert_eq!(def, RegistryLimits::small_vps());
        assert_eq!(def.max_sessions, 128);
        assert_eq!(def.max_total_buffer_bytes, 128 * 1024 * 1024);
        assert_eq!(def.max_sessions_per_user, 8);
        assert_eq!(def.max_orphaned_sessions, 32);
        assert_eq!(def.orphan_ttl, Duration::from_secs(45));

        let std_vps = RegistryLimits::standard_vps();
        assert!(std_vps.max_sessions > def.max_sessions);
        assert!(std_vps.max_total_buffer_bytes > def.max_total_buffer_bytes);
        assert!(std_vps.max_sessions_per_user > def.max_sessions_per_user);

        let perf = RegistryLimits::performance_vps();
        assert!(perf.max_sessions > std_vps.max_sessions);
        assert!(perf.max_total_buffer_bytes > std_vps.max_total_buffer_bytes);
        assert!(perf.max_sessions_per_user > std_vps.max_sessions_per_user);
    }

    #[tokio::test]
    async fn registry_enforces_per_user_cap_independently() {
        let limits = RegistryLimits {
            max_sessions: 10,
            max_total_buffer_bytes: 10 * DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 2,
            max_orphaned_sessions: 4,
            orphan_ttl: Duration::from_secs(45),
        };
        let reg = SessionRegistry::with_limits(limits);
        let user_a = [0xAAu8; 8];
        let user_b = [0xBBu8; 8];

        let (s1, _t1, c1, _tx1) = make_session();
        let (s2, _t2, c2, _tx2) = make_session();
        let (s3, _t3, c3, _tx3) = make_session();
        let (s4, _t4, c4, _tx4) = make_session();

        assert_eq!(reg.try_register(s1, user_a, c1.clone()), Ok(()));
        assert_eq!(reg.try_register(s2, user_a, c2.clone()), Ok(()));
        assert_eq!(reg.user_session_count(&user_a), 2);

        // Third session for user_a is rejected by per-user cap.
        assert_eq!(
            reg.try_register(s3, user_a, c3.clone()),
            Err(RegisterError::MaxUserSessionsReached { limit: 2 })
        );
        assert!(!reg.register(s3, user_a, c3.clone()));

        // A different user (user_b) is NOT blocked by user_a hitting its per-user cap.
        assert_eq!(reg.try_register(s4, user_b, c4.clone()), Ok(()));
        assert_eq!(reg.user_session_count(&user_b), 1);
        assert_eq!(reg.len(), 3);

        // Closing one of user_a's sessions frees a slot for s3.
        let mut st1 = c1.state_receiver();
        c1.close().await;
        let _ = st1.wait_for(|s| *s == ContinuityState::Closed).await;
        assert_eq!(reg.try_register(s3, user_a, c3.clone()), Ok(()));
        assert_eq!(reg.user_session_count(&user_a), 2);

        c2.close().await;
        c3.close().await;
        c4.close().await;
    }

    #[tokio::test]
    async fn registry_enforces_total_memory_budget_cap() {
        let budget_per_sess = 512 * 1024; // 512 KiB
        let limits = RegistryLimits {
            max_sessions: 100,
            max_total_buffer_bytes: 1024 * 1024, // 1 MiB total -> fits at most 2 * 512 KiB
            max_sessions_per_user: 10,
            max_orphaned_sessions: 10,
            orphan_ttl: Duration::from_secs(45),
        };
        let reg = SessionRegistry::with_limits(limits);
        let user_a = [1u8; 8];
        let user_b = [2u8; 8];

        let (s1, _t1, c1, _tx1) = make_session();
        let (s2, _t2, c2, _tx2) = make_session();
        let (s3, _t3, c3, _tx3) = make_session();

        assert_eq!(
            reg.try_register_with_budget(s1, user_a, c1.clone(), budget_per_sess),
            Ok(())
        );
        assert_eq!(
            reg.try_register_with_budget(s2, user_b, c2.clone(), budget_per_sess),
            Ok(())
        );
        assert_eq!(reg.total_buffer_bytes(), 1024 * 1024);

        // Even though max_sessions (100) and per-user cap (10) have plenty of room,
        // the total buffer budget (1 MiB) blocks the 3rd session.
        assert_eq!(
            reg.try_register_with_budget(s3, user_b, c3.clone(), budget_per_sess),
            Err(RegisterError::MemoryBudgetExceeded {
                used: 1024 * 1024,
                requested: budget_per_sess,
                limit: 1024 * 1024,
            })
        );

        // Closing s1 reclaims its 512 KiB budget and lets s3 register.
        let mut st1 = c1.state_receiver();
        c1.close().await;
        let _ = st1.wait_for(|s| *s == ContinuityState::Closed).await;
        assert_eq!(reg.total_buffer_bytes(), 512 * 1024);
        assert_eq!(
            reg.try_register_with_budget(s3, user_b, c3.clone(), budget_per_sess),
            Ok(())
        );
        assert_eq!(reg.total_buffer_bytes(), 1024 * 1024);

        c2.close().await;
        c3.close().await;
    }

    #[tokio::test]
    async fn registry_revoke_user_immediately_evicts_and_closes_only_target_user() {
        let reg = SessionRegistry::new();
        let revoked_user = [0xDEu8; 8];
        let innocent_user = [0x11u8; 8];

        let (sa1, _ta1, ca1, _txa1) = make_session();
        let (sa2, _ta2, ca2, _txa2) = make_session();
        let (sb1, _tb1, cb1, _txb1) = make_session();

        assert!(reg.register(sa1, revoked_user, ca1.clone()));
        assert!(reg.register(sa2, revoked_user, ca2.clone()));
        assert!(reg.register(sb1, innocent_user, cb1.clone()));
        assert_eq!(reg.len(), 3);
        assert_eq!(reg.total_buffer_bytes(), 3 * DEFAULT_SESSION_BUFFER_BYTES);

        let mut sta1 = ca1.state_receiver();
        let mut sta2 = ca2.state_receiver();

        // Instant revocation evicts both of revoked_user's sessions synchronously.
        let evicted = reg.revoke_user(revoked_user);
        assert_eq!(evicted, 2);
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.user_session_count(&revoked_user), 0);
        assert_eq!(reg.total_buffer_bytes(), DEFAULT_SESSION_BUFFER_BYTES);
        assert!(reg.get(&sa1).is_none());
        assert!(reg.get_for_user(&sa2, &revoked_user).is_none());

        // Both revoked controllers must transition promptly to ContinuityState::Closed.
        tokio::time::timeout(
            Duration::from_secs(2),
            sta1.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .expect("revoked session 1 did not close promptly")
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            sta2.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .expect("revoked session 2 did not close promptly")
        .unwrap();

        // Innocent user's session remains completely live and accessible.
        assert!(reg.get_for_user(&sb1, &innocent_user).is_some());
        assert_eq!(cb1.state(), ContinuityState::Connected { epoch: 0 });
        assert_eq!(reg.revoke_user(revoked_user), 0);

        cb1.close().await;
    }

    #[tokio::test]
    async fn registry_evicts_excess_and_expired_orphaned_sessions() {
        let limits = RegistryLimits {
            max_sessions: 16,
            max_total_buffer_bytes: 16 * DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 8,
            max_orphaned_sessions: 1,
            orphan_ttl: Duration::from_secs(30),
        };
        let reg = SessionRegistry::with_limits(limits);
        let user = [7u8; 8];

        let (s1, _t1, c1, tx1) = make_session();
        let (s2, _t2, c2, tx2) = make_session();

        assert!(reg.register(s1, user, c1.clone()));
        assert!(reg.register(s2, user, c2.clone()));

        let mut st1 = c1.state_receiver();
        let mut st2 = c2.state_receiver();

        // Drop carrier inputs -> both sessions enter WaitingForCarrier (orphaned).
        drop(tx1);
        tokio::time::timeout(
            Duration::from_secs(2),
            st1.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .unwrap()
        .unwrap();
        // Record s1's orphan timestamp first so s1 is strictly older than s2.
        let t0 = Instant::now();
        assert_eq!(reg.prune_orphans_at(t0), 0);
        assert_eq!(reg.orphaned_count(), 1);

        drop(tx2);
        tokio::time::timeout(
            Duration::from_secs(2),
            st2.wait_for(|s| matches!(s, ContinuityState::WaitingForCarrier { .. })),
        )
        .await
        .unwrap()
        .unwrap();

        // With max_orphaned_sessions == 1, pruning evicts the oldest orphan (s1) and closes it.
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(reg.prune_orphans_at(t1), 1);
        assert!(reg.get(&s1).is_none());
        assert!(reg.get(&s2).is_some());
        tokio::time::timeout(
            Duration::from_secs(2),
            st1.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .unwrap()
        .unwrap();

        // Once orphan_ttl (30s) elapses from t1, s2 is also evicted and closed.
        let t2 = t1 + Duration::from_secs(31);
        assert_eq!(reg.prune_orphans_at(t2), 1);
        assert!(reg.get(&s2).is_none());
        tokio::time::timeout(
            Duration::from_secs(2),
            st2.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .unwrap()
        .unwrap();
    }
}
