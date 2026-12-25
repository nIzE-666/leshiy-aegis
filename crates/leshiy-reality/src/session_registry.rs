//! Bounded server-side [`SessionRegistry`] for AEGIS Session Continuity (Stage 4.3 + Wave 3).
//!
//! Backed directly by Qeli's formal [`SessionLifecycle`] state machine, generation-stamped
//! [`ReapTicket`]s, exclusive [`ResumeReservation`]s, and affine [`OrphanLimiter`] /
//! [`OrphanLease`] admission control so a 2 GB VPS cannot be exhausted by orphaned continuity
//! sessions, concurrent double-resume races, stale reap timers, or revoked-user resumes:
//!
//! - Global session limit (`max_sessions`)
//! - Per-user session limit (`max_sessions_per_user`)
//! - Aggregate retransmit/session buffer budget (`max_total_buffer_bytes`)
//! - Orphaned session total, per-user, buffer-byte, and TTL bounds via [`OrphanLimiter`]
//! - Generation-guarded reaping via [`ReapTicket`] (`try_reap_session`)
//! - Exclusive resume reservations via [`ResumeReservation`] (`begin_resume_session` /
//!   `commit_resume_session` / `abort_resume_session`)
//! - Instant sticky per-user revocation (`revoke_user`) that revokes every [`SessionLifecycle`]
//!   (whether `Active`, `Detached`, or `Resuming`), frees orphan leases immediately, and closes
//!   every [`ContinuityController`] belonging to the revoked `short_id`

use leshiy_core::ResourceProfile;
use leshiy_core::continuity::{ContinuityController, ContinuityState, SessionId};
pub use leshiy_core::session_lifecycle::{
    LifecycleError, OrphanLease, OrphanLimiter, ReapTicket, ResumeReservation, SessionLifecycle,
    SessionState,
};
use std::collections::{HashMap, VecDeque};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Default upper bound on concurrent live continuity sessions (Small VPS / 2 GB RAM preset).
pub const DEFAULT_MAX_SESSIONS: usize = 128;

/// Default memory reservation accounted per registered continuity session (1 MiB:
/// 512 KiB [`leshiy_core::continuity::RetransmitRing`] + mux/channel queue headroom).
pub const DEFAULT_SESSION_BUFFER_BYTES: usize = 1024 * 1024;

/// Default aggregate pre-open client buffer byte cap per logical L2 session (1 MiB) (N4).
pub(crate) const MAX_SESSION_PRE_OPEN_BYTES: usize = 1024 * 1024;
/// Default aggregate pre-open client chunk count cap per logical L2 session (N4).
pub(crate) const MAX_SESSION_PRE_OPEN_CHUNKS: usize = 256;

#[derive(Debug, Default)]
struct PreOpenBudgetState {
    /// Committed buffered payload bytes currently held in queued `PreOpenChunk`s.
    used_bytes: usize,
    /// Committed buffered chunk slots currently held in queued `PreOpenChunk`s.
    used_chunks: usize,
    /// In-flight worst-case pre-reservations held while awaiting `recv_chunk()` (R4-03).
    /// Enforced against `max_bytes` / `max_chunks` (`used + pending <= max`) so concurrent
    /// streams can never TOCTOU-oversubscribe the budget while `used_bytes()` / `used_chunks()`
    /// continue to reflect actual buffered occupancy.
    pending_bytes: usize,
    pending_chunks: usize,
}

/// Hierarchical RAII byte + chunk-count budget bounding pre-open client buffers before egress open
/// completes (N4 / R4-03). Every reserved chunk returns an owned [`PreOpenPermit`] that decrements
/// both this budget and any parent (server-wide) budget immediately on shrink, flush, or
/// drop/cancellation and wakes waiters via [`tokio::sync::Notify`].
#[derive(Debug)]
pub(crate) struct PreOpenBudget {
    state: Mutex<PreOpenBudgetState>,
    max_bytes: usize,
    max_chunks: usize,
    parent: Option<Arc<PreOpenBudget>>,
    notify: tokio::sync::Notify,
}

/// RAII reservation of pre-open bytes and chunk count against a [`PreOpenBudget`].
#[derive(Debug)]
pub(crate) struct PreOpenPermit {
    budget: Arc<PreOpenBudget>,
    bytes: usize,
    chunks: usize,
    /// `true` while reserved in-flight before `recv_chunk()` returns; becomes `false` once
    /// [`Self::commit_bytes`] commits the actual chunk size into `used_bytes`/`used_chunks`.
    pending: bool,
}

impl PreOpenBudget {
    pub(crate) fn new(max_bytes: usize, max_chunks: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PreOpenBudgetState::default()),
            max_bytes,
            max_chunks,
            parent: None,
            notify: tokio::sync::Notify::new(),
        })
    }

    pub(crate) fn with_parent(
        max_bytes: usize,
        max_chunks: usize,
        parent: Arc<PreOpenBudget>,
    ) -> Arc<Self> {
        debug_assert!(
            parent.parent.is_none(),
            "PreOpenBudget hierarchy is at most two levels (session -> server)"
        );
        Arc::new(Self {
            state: Mutex::new(PreOpenBudgetState::default()),
            max_bytes,
            max_chunks,
            parent: Some(parent),
            notify: tokio::sync::Notify::new(),
        })
    }

    pub(crate) fn can_fit(&self, bytes: usize, chunks: usize) -> bool {
        bytes <= self.max_bytes
            && chunks <= self.max_chunks
            && self
                .parent
                .as_ref()
                .is_none_or(|p| p.can_fit(bytes, chunks))
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub(crate) fn parent_notified(&self) -> Option<tokio::sync::futures::Notified<'_>> {
        self.parent.as_ref().map(|p| p.notify.notified())
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn has_headroom(&self, bytes: usize, chunks: usize) -> bool {
        let ok_here = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.used_bytes
                .checked_add(st.pending_bytes)
                .and_then(|total| total.checked_add(bytes))
                .is_some_and(|b| b <= self.max_bytes)
                && st
                    .used_chunks
                    .checked_add(st.pending_chunks)
                    .and_then(|total| total.checked_add(chunks))
                    .is_some_and(|c| c <= self.max_chunks)
        };
        ok_here
            && self
                .parent
                .as_ref()
                .is_none_or(|p| p.has_headroom(bytes, chunks))
    }

    fn try_reserve_raw(&self, bytes: usize, chunks: usize, pending: bool) -> bool {
        // Strict child -> parent lock order guarantees deadlock-free atomic admission across
        // session and server budgets with zero tentative rollback and zero spurious wakeups (R4-03).
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(next_bytes) = st
            .used_bytes
            .checked_add(st.pending_bytes)
            .and_then(|total| total.checked_add(bytes))
        else {
            return false;
        };
        let Some(next_chunks) = st
            .used_chunks
            .checked_add(st.pending_chunks)
            .and_then(|total| total.checked_add(chunks))
        else {
            return false;
        };
        if next_bytes > self.max_bytes || next_chunks > self.max_chunks {
            return false;
        }
        if let Some(parent) = &self.parent
            && !parent.try_reserve_raw(bytes, chunks, pending)
        {
            return false;
        }
        if pending {
            st.pending_bytes += bytes;
            st.pending_chunks += chunks;
        } else {
            st.used_bytes += bytes;
            st.used_chunks += chunks;
        }
        true
    }

    /// Atomically reserve an in-flight pre-open permit BEFORE calling `stream.recv_chunk()`,
    /// preventing concurrent streams from racing between a headroom check and reservation (R4-03).
    pub(crate) fn try_reserve_pending(
        self: &Arc<Self>,
        bytes: usize,
        chunks: usize,
    ) -> Option<PreOpenPermit> {
        if self.try_reserve_raw(bytes, chunks, true) {
            Some(PreOpenPermit {
                budget: Arc::clone(self),
                bytes,
                chunks,
                pending: true,
            })
        } else {
            None
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn try_reserve(
        self: &Arc<Self>,
        bytes: usize,
        chunks: usize,
    ) -> Option<PreOpenPermit> {
        if self.try_reserve_raw(bytes, chunks, false) {
            Some(PreOpenPermit {
                budget: Arc::clone(self),
                bytes,
                chunks,
                pending: false,
            })
        } else {
            None
        }
    }

    fn commit_pending_shrink_raw(&self, old_bytes: usize, actual_bytes: usize, chunks: usize) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_bytes = st.pending_bytes.saturating_sub(old_bytes);
            st.pending_chunks = st.pending_chunks.saturating_sub(chunks);
            st.used_bytes += actual_bytes;
            st.used_chunks += chunks;
        }
        if let Some(parent) = &self.parent {
            parent.commit_pending_shrink_raw(old_bytes, actual_bytes, chunks);
        }
        if old_bytes > actual_bytes {
            self.notify.notify_waiters();
        }
    }

    fn release_raw(&self, bytes: usize, chunks: usize, pending: bool) {
        if bytes == 0 && chunks == 0 {
            return;
        }
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if pending {
                st.pending_bytes = st.pending_bytes.saturating_sub(bytes);
                st.pending_chunks = st.pending_chunks.saturating_sub(chunks);
            } else {
                st.used_bytes = st.used_bytes.saturating_sub(bytes);
                st.used_chunks = st.used_chunks.saturating_sub(chunks);
            }
        }
        if let Some(parent) = &self.parent {
            parent.release_raw(bytes, chunks, pending);
        }
        self.notify.notify_waiters();
    }

    pub(crate) fn used_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .used_bytes
    }

    pub(crate) fn used_chunks(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .used_chunks
    }

    #[cfg(test)]
    pub(crate) fn reserved_bytes(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.used_bytes.saturating_add(st.pending_bytes)
    }

    #[cfg(test)]
    pub(crate) fn reserved_chunks(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.used_chunks.saturating_add(st.pending_chunks)
    }
}

impl PreOpenPermit {
    /// Shrink this permit's byte reservation down to `actual_bytes` (`<= self.bytes`), returning
    /// unused bytes immediately to this budget and any parent budget and waking waiting streams
    /// (R4-03).
    #[allow(dead_code)]
    pub(crate) fn shrink_bytes(&mut self, actual_bytes: usize) {
        debug_assert!(actual_bytes <= self.bytes);
        let excess = self.bytes.saturating_sub(actual_bytes);
        if excess > 0 {
            self.bytes -= excess;
            self.budget.release_raw(excess, 0, self.pending);
        }
    }

    /// Atomically commit an in-flight pre-reservation to `actual_bytes` (shrinking and waking
    /// waiters when `actual_bytes <= self.bytes`, or expanding if a synthetic sub-frame stream cap
    /// reserved fewer bytes than `actual_bytes`) (R4-03). Returns `false` without mutating
    /// committed counters if expansion exceeds the budget.
    pub(crate) fn commit_bytes(&mut self, actual_bytes: usize) -> bool {
        if !self.pending {
            if actual_bytes <= self.bytes {
                self.shrink_bytes(actual_bytes);
                return true;
            }
            let extra = actual_bytes - self.bytes;
            if !self.budget.try_reserve_raw(extra, 0, false) {
                return false;
            }
            self.bytes = actual_bytes;
            return true;
        }
        if actual_bytes > self.bytes {
            let extra = actual_bytes - self.bytes;
            if !self.budget.try_reserve_raw(extra, 0, true) {
                return false;
            }
            self.bytes = actual_bytes;
        }
        self.budget
            .commit_pending_shrink_raw(self.bytes, actual_bytes, self.chunks);
        self.bytes = actual_bytes;
        self.pending = false;
        true
    }
}

impl Drop for PreOpenPermit {
    fn drop(&mut self) {
        if self.bytes > 0 || self.chunks > 0 {
            self.budget
                .release_raw(self.bytes, self.chunks, self.pending);
            self.bytes = 0;
            self.chunks = 0;
        }
    }
}

/// Minimum bounded capacity for terminal-state tombstones (revoked / expired / closed)
/// so late `commit_resume_session` or `begin_resume_session` calls return exact
/// [`LifecycleError::Revoked`] / [`LifecycleError::SessionExpired`] without unbounded growth.
const MIN_TERMINAL_TOMBSTONES: usize = 1024;

/// Memory and concurrency caps enforced by [`SessionRegistry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryLimits {
    /// Maximum total concurrent continuity sessions across all users.
    pub max_sessions: usize,
    /// Maximum aggregate buffer memory budget across all registered sessions (bytes).
    pub max_total_buffer_bytes: usize,
    /// Maximum concurrent continuity sessions owned by a single `short_id`.
    pub max_sessions_per_user: usize,
    /// Maximum concurrent orphaned sessions (`Detached` / `WaitingForCarrier`) retained
    /// simultaneously across all users.
    pub max_orphaned_sessions: usize,
    /// Maximum time a session may remain orphaned before reaping/eviction.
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

    /// Map a [`leshiy_core::ResourceProfile`] directly into concrete [`RegistryLimits`].
    pub const fn from_resource_profile(profile: ResourceProfile) -> Self {
        let lim = profile.limits();
        Self {
            max_sessions: lim.max_logical_sessions,
            max_total_buffer_bytes: lim.max_total_buffer_bytes,
            max_sessions_per_user: lim.max_sessions_per_user,
            max_orphaned_sessions: lim.max_orphaned_sessions,
            orphan_ttl: lim.orphan_ttl,
        }
    }

    /// Build a matching [`OrphanLimiter`] configured from these [`RegistryLimits`].
    ///
    /// When `self` matches one of the canonical [`ResourceProfile`] presets (`SmallVps`,
    /// `StandardVps`, `PerformanceVps`), uses the exact profile's [`OrphanLimiter`] caps
    /// (including `max_orphaned_per_user` and `max_orphan_buffer_bytes`). For custom
    /// [`RegistryLimits`], bounds per-user orphans by `min(max_sessions_per_user, max_orphaned_sessions)`
    /// and orphan buffer bytes by `min(max_orphaned_sessions * DEFAULT_SESSION_BUFFER_BYTES, max_total_buffer_bytes)`.
    pub fn orphan_limiter(&self) -> OrphanLimiter {
        for profile in [
            ResourceProfile::SmallVps,
            ResourceProfile::StandardVps,
            ResourceProfile::PerformanceVps,
        ] {
            if *self == Self::from_resource_profile(profile) {
                return profile.limits().orphan_limiter();
            }
        }
        let max_orphaned_per_user = if self.max_orphaned_sessions == 0 {
            0
        } else {
            self.max_sessions_per_user
                .min(self.max_orphaned_sessions)
                .max(1)
        };
        let max_orphan_buffer_bytes = self
            .max_orphaned_sessions
            .saturating_mul(DEFAULT_SESSION_BUFFER_BYTES)
            .min(self.max_total_buffer_bytes);
        OrphanLimiter::new(
            self.max_orphaned_sessions,
            max_orphaned_per_user,
            max_orphan_buffer_bytes,
            self.orphan_ttl,
        )
    }

    /// Infer the matching [`ResourceProfile`] tier from these [`RegistryLimits`], conservatively
    /// defaulting to [`ResourceProfile::SmallVps`] when the buffer budget is at or below 128 MiB.
    pub const fn inferred_resource_profile(&self) -> ResourceProfile {
        if self.max_total_buffer_bytes >= 1024 * 1024 * 1024 {
            ResourceProfile::PerformanceVps
        } else if self.max_total_buffer_bytes >= 512 * 1024 * 1024 {
            ResourceProfile::StandardVps
        } else {
            ResourceProfile::SmallVps
        }
    }

    /// Continuity [`leshiy_core::continuity::RetransmitRing`] capacity per logical session derived
    /// from the matching [`ResourceProfile`].
    pub const fn ring_bytes_per_session(&self) -> usize {
        self.inferred_resource_profile()
            .limits()
            .max_ring_bytes_per_session
    }

    /// Build [`leshiy_core::mux::MuxOptions`] enforcing this profile's `max_streams_per_session`
    /// (`512` on `SmallVps`) and aggregate session inbound buffer cap (`4 MiB` on `SmallVps`).
    pub fn mux_options(&self) -> leshiy_core::mux::MuxOptions {
        leshiy_core::mux::MuxOptions::aegis_for_resource_profile(self.inferred_resource_profile())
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TerminalRecord {
    state: SessionState,
    revoked: bool,
}

struct PriorActiveSnapshot {
    reservation: ResumeReservation,
    lifecycle: SessionLifecycle,
    old_carrier_stopped: bool,
}

struct CommittedResumeRollback {
    reservation: ResumeReservation,
    detached_lifecycle: SessionLifecycle,
    buffered_bytes: usize,
}

struct SessionEntry {
    short_id: [u8; 8],
    controller: ContinuityController,
    buffer_bytes: usize,
    lifecycle: SessionLifecycle,
    orphan_lease: Option<OrphanLease>,
    reap_ticket: Option<ReapTicket>,
    /// Pre-migration `Active` lifecycle saved during proactive make-before-break migration so an
    /// early abort (before the live carrier stops) restores `Active` with no TTL reap ticket
    /// instead of stranding a live session in `Detached` (R4-04).
    prior_active: Option<PriorActiveSnapshot>,
    /// Pre-commit `Detached` lifecycle saved during `commit_resume_session` so a post-commit
    /// teardown or `ResumeAck` write failure can roll the registry back to `Detached` at the
    /// previous epoch without losing orphan accounting or sticky revocation (R4-04).
    committed_rollback: Option<CommittedResumeRollback>,
}

struct RegistryState {
    sessions: HashMap<SessionId, SessionEntry>,
    terminal_states: HashMap<SessionId, TerminalRecord>,
    terminal_order: VecDeque<SessionId>,
    max_tombstones: usize,
}

impl RegistryState {
    fn new(max_sessions: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            terminal_states: HashMap::new(),
            terminal_order: VecDeque::new(),
            max_tombstones: max_sessions.saturating_mul(8).max(MIN_TERMINAL_TOMBSTONES),
        }
    }

    fn record_terminal(&mut self, sid: SessionId, state: SessionState, revoked: bool) {
        if let Some(existing) = self.terminal_states.get_mut(&sid) {
            existing.state = state;
            existing.revoked |= revoked;
            return;
        }
        while self.terminal_states.len() >= self.max_tombstones {
            let Some(oldest) = self.terminal_order.pop_front() else {
                break;
            };
            self.terminal_states.remove(&oldest);
        }
        self.terminal_states
            .insert(sid, TerminalRecord { state, revoked });
        self.terminal_order.push_back(sid);
    }

    fn missing_session_error(&self, sid: &SessionId) -> LifecycleError {
        match self.terminal_states.get(sid) {
            Some(rec) if rec.revoked => LifecycleError::Revoked,
            Some(rec) if rec.state == SessionState::Expired => LifecycleError::SessionExpired,
            _ => LifecycleError::SessionClosed,
        }
    }
}

/// Thread-safe server registry mapping live [`SessionId`]s to their [`ContinuityController`]s
/// and formal [`SessionLifecycle`] state machines, enforcing global caps, per-user caps,
/// aggregate buffer memory budgets, [`OrphanLimiter`] admission + TTL reaping, exclusive
/// [`ResumeReservation`] handovers (wrapped by RAII [`MigrationGuard`]), and instant sticky
/// per-user revocation.
#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<RegistryState>>,
    orphan_limiter: OrphanLimiter,
    limits: RegistryLimits,
    pre_open_budget: Arc<PreOpenBudget>,
}

/// RAII guard owning an exclusive in-flight [`ResumeReservation`] for carrier migration (M3 / R4-04).
///
/// Automatically aborts the reservation on [`Drop`] unless explicitly disarmed via
/// [`Self::commit`] (or [`Self::abort`]), restoring [`SessionState::Active`] (with no TTL reap
/// ticket) when a proactive migration from `Active` cancels BEFORE the previous carrier stopped,
/// or [`SessionState::Detached`] when the session was already detached or its old carrier stopped.
pub struct MigrationGuard {
    registry: SessionRegistry,
    reservation: Option<ResumeReservation>,
    controller: ContinuityController,
    prior_was_active: bool,
    old_carrier_stopped: Arc<AtomicBool>,
}

impl MigrationGuard {
    /// Borrow the target session's [`ContinuityController`].
    pub fn controller(&self) -> &ContinuityController {
        &self.controller
    }

    /// Inspect the active [`ResumeReservation`] while still armed.
    pub fn reservation(&self) -> Option<ResumeReservation> {
        self.reservation
    }

    /// Returns `true` if this migration started proactively while the session was still `Active`.
    pub fn prior_was_active(&self) -> bool {
        self.prior_was_active
    }

    /// Record that the previous live carrier has actually stopped so any subsequent abort
    /// transitions the registry to [`SessionState::Detached`] rather than restoring `Active`
    /// (R4-04).
    pub fn mark_old_carrier_stopped(&self) {
        self.old_carrier_stopped.store(true, Ordering::Release);
        if let Some(reservation) = self.reservation {
            self.registry.mark_resume_old_carrier_stopped(reservation);
        }
    }

    /// Commit the migration (`Resuming -> Active`), releasing any held [`OrphanLease`] and
    /// disarming automatic abort on drop.
    pub fn commit(mut self) -> Result<(), LifecycleError> {
        let reservation = self
            .reservation
            .take()
            .ok_or(LifecycleError::StaleReservation)?;
        self.registry.commit_resume_session(reservation)
    }

    /// Explicitly abort the migration (`Resuming -> Active` if `prior_was_active &&
    /// !old_carrier_stopped`, else `Resuming -> Detached`), disarming automatic abort on drop.
    pub fn abort(mut self) -> Result<(), LifecycleError> {
        let reservation = self
            .reservation
            .take()
            .ok_or(LifecycleError::StaleReservation)?;
        let old_stopped = self.old_carrier_stopped.load(Ordering::Acquire);
        self.registry
            .abort_resume_session_with_carrier_state(reservation, old_stopped)
    }

    /// Convert this guard into [`leshiy_core::continuity::SwapHooks`] plus a sticky
    /// `revoked_mid_swap` flag for [`ContinuityController::accept_resumed_carrier_with_hooks`]
    /// (R4-04):
    /// - If dropped before `on_commit` runs, [`Drop`] restores `Active` (when proactive and old
    ///   carrier never stopped) or `Detached`.
    /// - `on_commit` runs BEFORE stopping any live carrier and BEFORE writing `ResumeAck`.
    /// - `on_rollback` runs ONLY if `on_commit` succeeded and subsequent carrier teardown or
    ///   `ResumeAck` transmission failed, rolling back to `Detached` at the previous epoch.
    pub fn into_swap_hooks(self) -> (leshiy_core::continuity::SwapHooks, Arc<AtomicBool>) {
        let registry = self.registry.clone();
        let reservation = self.reservation;
        let revoked_mid_swap = Arc::new(AtomicBool::new(false));
        let revoked_flag = revoked_mid_swap.clone();
        let on_commit: leshiy_core::continuity::SwapCommitHook =
            Box::new(move || match self.commit() {
                Ok(()) => true,
                Err(LifecycleError::Revoked) => {
                    revoked_flag.store(true, Ordering::Release);
                    false
                }
                Err(_) => false,
            });
        let on_rollback: leshiy_core::continuity::SwapRollbackHook = Box::new(move || {
            if let Some(res) = reservation {
                let _ = registry.rollback_committed_resume_to_detached(res);
            }
        });
        (
            leshiy_core::continuity::SwapHooks {
                on_commit: Some(on_commit),
                on_rollback: Some(on_rollback),
            },
            revoked_mid_swap,
        )
    }
}

impl Drop for MigrationGuard {
    fn drop(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            let old_stopped = self.old_carrier_stopped.load(Ordering::Acquire);
            let _ = self
                .registry
                .abort_resume_session_with_carrier_state(reservation, old_stopped);
        }
    }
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

    /// Create a registry directly from a [`leshiy_core::ResourceProfile`], wiring both
    /// [`RegistryLimits`] and the exact profile-derived [`OrphanLimiter`].
    pub fn from_resource_profile(profile: ResourceProfile) -> Self {
        let limits = RegistryLimits::from_resource_profile(profile);
        let orphan_limiter = profile.limits().orphan_limiter();
        Self::with_limits_and_orphan_limiter(limits, orphan_limiter)
    }

    /// Create a registry enforcing the provided [`RegistryLimits`] and a matching
    /// [`OrphanLimiter`].
    pub fn with_limits(limits: RegistryLimits) -> Self {
        let orphan_limiter = limits.orphan_limiter();
        Self::with_limits_and_orphan_limiter(limits, orphan_limiter)
    }

    /// Create a registry with explicit [`RegistryLimits`] and an explicit [`OrphanLimiter`].
    pub fn with_limits_and_orphan_limiter(
        limits: RegistryLimits,
        orphan_limiter: OrphanLimiter,
    ) -> Self {
        let global_pre_open_bytes = (limits.max_total_buffer_bytes / 32)
            .clamp(MAX_SESSION_PRE_OPEN_BYTES, 16 * 1024 * 1024);
        let global_pre_open_chunks = limits
            .max_sessions
            .saturating_mul(8)
            .clamp(MAX_SESSION_PRE_OPEN_CHUNKS, 4096);
        Self {
            inner: Arc::new(Mutex::new(RegistryState::new(limits.max_sessions))),
            orphan_limiter,
            limits,
            pre_open_budget: PreOpenBudget::new(global_pre_open_bytes, global_pre_open_chunks),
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

    /// Return a reference to the underlying [`OrphanLimiter`].
    pub fn orphan_limiter(&self) -> &OrphanLimiter {
        &self.orphan_limiter
    }

    /// Return the server-wide RAII pre-open client buffer budget shared across all sessions (N4).
    pub(crate) fn pre_open_budget(&self) -> Arc<PreOpenBudget> {
        Arc::clone(&self.pre_open_budget)
    }

    /// Aggregate pre-open client payload bytes currently buffered across all live dials (N4).
    pub fn pre_open_buffered_bytes(&self) -> usize {
        self.pre_open_budget.used_bytes()
    }

    /// Aggregate pre-open client chunks currently buffered across all live dials (N4).
    pub fn pre_open_buffered_chunks(&self) -> usize {
        self.pre_open_budget.used_chunks()
    }

    /// Current monotonic lifecycle generation for a live `session_id`, or `None` if absent.
    pub fn session_generation(&self, session_id: &SessionId) -> Option<u64> {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state
            .sessions
            .get(session_id)
            .map(|entry| entry.lifecycle.generation())
    }

    /// Most recently committed lifecycle epoch for a live `session_id`, or `None` if absent.
    pub fn session_active_epoch(&self, session_id: &SessionId) -> Option<u64> {
        let state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state
            .sessions
            .get(session_id)
            .map(|entry| entry.lifecycle.active_epoch())
    }

    /// Remove all entries whose [`ContinuityController`] has reached [`ContinuityState::Closed`],
    /// closing their [`SessionLifecycle`] and releasing any held [`OrphanLease`]s.
    fn prune_closed_locked(state: &mut RegistryState) -> usize {
        let closed_ids: Vec<SessionId> = state
            .sessions
            .iter()
            .filter(|(_, entry)| {
                entry.controller.state() == ContinuityState::Closed || entry.lifecycle.is_terminal()
            })
            .map(|(&sid, _)| sid)
            .collect();
        let count = closed_ids.len();
        for sid in closed_ids {
            if let Some(mut entry) = state.sessions.remove(&sid) {
                let revoked = entry.lifecycle.is_revoked();
                if !entry.lifecycle.is_terminal() {
                    let _ = entry.lifecycle.close();
                }
                let final_state = entry.lifecycle.state();
                drop(entry.orphan_lease);
                state.record_terminal(sid, final_state, revoked);
            }
        }
        count
    }

    /// Evict all closed entries and all `Detached` entries whose `reap_deadline` has elapsed
    /// at `now`. Returns evicted controllers to close outside the lock.
    fn prune_expired_locked(state: &mut RegistryState, now: Instant) -> Vec<ContinuityController> {
        Self::prune_closed_locked(state);

        let due_tickets: Vec<ReapTicket> = state
            .sessions
            .values()
            .filter_map(|entry| {
                if entry.lifecycle.is_reap_due(now) {
                    entry
                        .reap_ticket
                        .or_else(|| entry.lifecycle.current_reap_ticket())
                } else {
                    None
                }
            })
            .collect();

        let mut to_close = Vec::with_capacity(due_tickets.len());
        for ticket in due_tickets {
            let reaped = state
                .sessions
                .get_mut(&ticket.session_id)
                .is_some_and(|entry| entry.lifecycle.try_reap_if_due(ticket, now));
            if reaped && let Some(entry) = state.sessions.remove(&ticket.session_id) {
                drop(entry.orphan_lease);
                state.record_terminal(ticket.session_id, SessionState::Expired, false);
                to_close.push(entry.controller);
            }
        }
        to_close
    }

    /// Find and reap the oldest `Detached` session (optionally restricted to `only_user`) to
    /// make room in [`OrphanLimiter`] during automatic `WaitingForCarrier` synchronization.
    fn evict_oldest_detached_locked(
        state: &mut RegistryState,
        only_user: Option<[u8; 8]>,
    ) -> Option<ContinuityController> {
        let victim_ticket = state
            .sessions
            .values()
            .filter(|entry| {
                entry.lifecycle.state() == SessionState::Detached
                    && only_user.is_none_or(|u| entry.short_id == u)
            })
            .min_by_key(|entry| {
                entry
                    .lifecycle
                    .reap_deadline()
                    .unwrap_or_else(|| entry.lifecycle.last_transition_at())
            })
            .and_then(|entry| {
                entry
                    .reap_ticket
                    .or_else(|| entry.lifecycle.current_reap_ticket())
            })?;

        let reaped = state
            .sessions
            .get_mut(&victim_ticket.session_id)
            .is_some_and(|entry| entry.lifecycle.try_reap(victim_ticket));
        if reaped && let Some(entry) = state.sessions.remove(&victim_ticket.session_id) {
            drop(entry.orphan_lease);
            state.record_terminal(victim_ticket.session_id, SessionState::Expired, false);
            return Some(entry.controller);
        }
        None
    }

    /// Prune closed sessions, expire orphans past `orphan_ttl`, sync any newly
    /// `WaitingForCarrier` controllers into `Detached` via [`OrphanLimiter`], and evict oldest
    /// excess orphans when `OrphanLimiter` is at capacity. Returns evicted controllers to close
    /// outside the lock.
    fn prune_locked(
        state: &mut RegistryState,
        limits: RegistryLimits,
        orphan_limiter: &OrphanLimiter,
        now: Instant,
    ) -> Vec<ContinuityController> {
        let mut to_close = Self::prune_expired_locked(state, now);

        // Identify Active sessions whose ContinuityController has transitioned to WaitingForCarrier.
        let newly_waiting: Vec<(SessionId, [u8; 8], usize)> = state
            .sessions
            .iter()
            .filter_map(|(&sid, entry)| {
                if entry.lifecycle.state() == SessionState::Active
                    && matches!(
                        entry.controller.state(),
                        ContinuityState::WaitingForCarrier { .. }
                    )
                {
                    let buffered = entry.controller.buffered_bytes().min(entry.buffer_bytes);
                    Some((sid, entry.short_id, buffered))
                } else {
                    None
                }
            })
            .collect();

        for (sid, short_id, buffered) in newly_waiting {
            // Attempt admission into OrphanLimiter; if full, evict oldest Detached orphan(s)
            // until admission succeeds or no older evictable orphan remains.
            let admitted_lease = loop {
                match orphan_limiter.try_admit(short_id, buffered) {
                    Ok(lease) => break Some(lease),
                    Err(LifecycleError::OrphanPerUserLimitExceeded { user_id, .. }) => {
                        if let Some(ctrl) = Self::evict_oldest_detached_locked(state, Some(user_id))
                        {
                            to_close.push(ctrl);
                        } else {
                            break None;
                        }
                    }
                    Err(
                        LifecycleError::OrphanTotalLimitExceeded { .. }
                        | LifecycleError::OrphanBufferLimitExceeded { .. },
                    ) => {
                        if let Some(ctrl) = Self::evict_oldest_detached_locked(state, None) {
                            to_close.push(ctrl);
                        } else {
                            break None;
                        }
                    }
                    Err(_) => break None,
                }
            };

            match admitted_lease {
                Some(lease) => {
                    if let Some(entry) = state.sessions.get_mut(&sid) {
                        let deadline = now + limits.orphan_ttl;
                        if let Ok(ticket) = entry.lifecycle.detach(deadline) {
                            entry.lifecycle.set_buffered_bytes(buffered);
                            entry.orphan_lease = Some(lease);
                            entry.reap_ticket = Some(ticket);
                            entry.prior_active = None;
                            entry.committed_rollback = None;
                        } else {
                            drop(lease);
                        }
                    } else {
                        drop(lease);
                    }
                }
                None => {
                    // Cannot admit this orphaned session within OrphanLimiter caps: evict it.
                    if let Some(mut entry) = state.sessions.remove(&sid) {
                        let _ = entry.lifecycle.close();
                        drop(entry.orphan_lease);
                        state.record_terminal(sid, SessionState::Expired, false);
                        to_close.push(entry.controller);
                    }
                }
            }
        }

        to_close
    }

    /// Register a newly established continuity session owned by `short_id` using
    /// [`DEFAULT_SESSION_BUFFER_BYTES`] as its buffer reservation.
    ///
    /// Creates a [`SessionLifecycle`] and transitions it `Connecting -> Active` at epoch `0`.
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
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let evicted = Self::prune_locked(&mut state, self.limits, &self.orphan_limiter, now);

            let res = if state.sessions.contains_key(&session_id)
                || state
                    .terminal_states
                    .get(&session_id)
                    .is_some_and(|r| r.revoked)
            {
                Err(RegisterError::DuplicateSession)
            } else if state.sessions.len() >= self.limits.max_sessions {
                Err(RegisterError::MaxSessionsReached {
                    limit: self.limits.max_sessions,
                })
            } else {
                let user_count = state
                    .sessions
                    .values()
                    .filter(|e| e.short_id == short_id)
                    .count();
                if user_count >= self.limits.max_sessions_per_user {
                    Err(RegisterError::MaxUserSessionsReached {
                        limit: self.limits.max_sessions_per_user,
                    })
                } else {
                    let used = state
                        .sessions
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
                        let mut lifecycle = SessionLifecycle::new(session_id, short_id);
                        let initial_epoch = u64::from(controller.epoch());
                        let _ = lifecycle.activate(initial_epoch);

                        let (orphan_lease, reap_ticket) = if matches!(
                            controller.state(),
                            ContinuityState::WaitingForCarrier { .. }
                        ) {
                            let buffered = controller.buffered_bytes().min(buffer_bytes);
                            if let Ok(lease) = self.orphan_limiter.try_admit(short_id, buffered) {
                                let deadline = now + self.limits.orphan_ttl;
                                if let Ok(ticket) = lifecycle.detach(deadline) {
                                    lifecycle.set_buffered_bytes(buffered);
                                    (Some(lease), Some(ticket))
                                } else {
                                    drop(lease);
                                    (None, None)
                                }
                            } else {
                                (None, None)
                            }
                        } else {
                            (None, None)
                        };

                        state.sessions.insert(
                            session_id,
                            SessionEntry {
                                short_id,
                                controller,
                                buffer_bytes,
                                lifecycle,
                                orphan_lease,
                                reap_ticket,
                                prior_active: None,
                                committed_rollback: None,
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

    /// Transition an `Active` session to `Detached`, admitting it through [`OrphanLimiter`]
    /// (automatically evicting expired orphans first!) and returning a generation-bound
    /// [`ReapTicket`].
    ///
    /// On any [`OrphanLimiter`] cap error (`OrphanTotalLimitExceeded`,
    /// `OrphanPerUserLimitExceeded`, `OrphanBufferLimitExceeded`), the session remains `Active`
    /// and zero orphan accounting is leaked.
    pub fn detach_session(
        &self,
        session_id: &SessionId,
        buffered_bytes: usize,
    ) -> Result<ReapTicket, LifecycleError> {
        let now = Instant::now();
        let (result, evicted) = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let evicted = Self::prune_expired_locked(&mut state, now);

            let res = (|| {
                let Some(entry) = state.sessions.get_mut(session_id) else {
                    return Err(state.missing_session_error(session_id));
                };

                if entry.lifecycle.is_revoked() {
                    return Err(LifecycleError::Revoked);
                }
                if entry.lifecycle.state() != SessionState::Active {
                    return Err(LifecycleError::InvalidTransition {
                        from: entry.lifecycle.state(),
                        to: SessionState::Detached,
                    });
                }

                let lease = self
                    .orphan_limiter
                    .try_admit(entry.short_id, buffered_bytes)?;
                let deadline = lease.deadline();
                let ticket = entry.lifecycle.detach(deadline)?;
                entry.lifecycle.set_buffered_bytes(buffered_bytes);
                entry.orphan_lease = Some(lease);
                entry.reap_ticket = Some(ticket);
                entry.prior_active = None;
                entry.committed_rollback = None;
                Ok(ticket)
            })();
            (res, evicted)
        };
        spawn_close_all(evicted);
        result
    }

    /// Ensure an already-`Detached` session holds an [`OrphanLease`] (admitting through
    /// [`OrphanLimiter`] if none is held yet) and return its current generation-bound
    /// [`ReapTicket`] so orphan watchers can arm TTL reaping even after a post-stop migration
    /// rollback already placed the session in `Detached` (R4-04).
    pub fn ensure_detached_reap_ticket(
        &self,
        session_id: &SessionId,
        buffered_bytes: usize,
    ) -> Result<ReapTicket, LifecycleError> {
        let now = Instant::now();
        let (result, evicted) = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let evicted = Self::prune_expired_locked(&mut state, now);
            let res = (|| {
                let Some(entry) = state.sessions.get_mut(session_id) else {
                    return Err(state.missing_session_error(session_id));
                };
                if entry.lifecycle.is_revoked() {
                    return Err(LifecycleError::Revoked);
                }
                if entry.lifecycle.state() != SessionState::Detached {
                    return Err(LifecycleError::InvalidTransition {
                        from: entry.lifecycle.state(),
                        to: SessionState::Detached,
                    });
                }
                if entry.orphan_lease.is_none() {
                    let lease = self
                        .orphan_limiter
                        .try_admit(entry.short_id, buffered_bytes)?;
                    entry.lifecycle.set_buffered_bytes(buffered_bytes);
                    entry.orphan_lease = Some(lease);
                }
                let ticket = entry
                    .reap_ticket
                    .or_else(|| entry.lifecycle.current_reap_ticket())
                    .ok_or(LifecycleError::SessionClosed)?;
                entry.reap_ticket = Some(ticket);
                Ok(ticket)
            })();
            (res, evicted)
        };
        spawn_close_all(evicted);
        result
    }

    fn begin_resume_session_inner(
        &self,
        session_id: &SessionId,
        short_id: &[u8; 8],
        next_epoch: u64,
    ) -> Result<(ResumeReservation, ContinuityController, bool), LifecycleError> {
        let now = Instant::now();
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.sessions.get_mut(session_id) else {
            return Err(state.missing_session_error(session_id));
        };
        if entry.lifecycle.is_revoked() {
            return Err(LifecycleError::Revoked);
        }
        if &entry.short_id != short_id {
            // Prevent cross-user session hijacking without leaking session existence.
            return Err(LifecycleError::SessionClosed);
        }
        if entry.controller.state() == ContinuityState::Closed {
            let mut removed = state.sessions.remove(session_id).unwrap();
            let revoked = removed.lifecycle.is_revoked();
            if !removed.lifecycle.is_terminal() {
                let _ = removed.lifecycle.close();
            }
            drop(removed.orphan_lease);
            state.record_terminal(*session_id, SessionState::Closed, revoked);
            return Err(if revoked {
                LifecycleError::Revoked
            } else {
                LifecycleError::SessionClosed
            });
        }

        // Support proactive make-before-break carrier rotation (e.g. micro-pool rotation or
        // Wi-Fi -> 4G handover) when the previous carrier is still Active. Validate epoch
        // monotonicity and snapshot the Active lifecycle BEFORE transitioning so an early abort
        // (while the old carrier is still alive) restores `Active` without stranding a live
        // session in `Detached` with a TTL reap ticket (R4-04).
        let prior_active_lifecycle = if entry.lifecycle.state() == SessionState::Active {
            if next_epoch <= entry.lifecycle.active_epoch() {
                return Err(LifecycleError::StaleEpoch {
                    current: entry.lifecycle.active_epoch(),
                    provided: next_epoch,
                });
            }
            let snapshot = entry.lifecycle.clone();
            let ticket = entry.lifecycle.detach(now + self.limits.orphan_ttl)?;
            entry.reap_ticket = Some(ticket);
            Some(snapshot)
        } else {
            None
        };

        let reservation = entry.lifecycle.begin_resume(next_epoch)?;
        let prior_was_active = prior_active_lifecycle.is_some();
        entry.committed_rollback = None;
        entry.prior_active = prior_active_lifecycle.map(|lifecycle| PriorActiveSnapshot {
            reservation,
            lifecycle,
            old_carrier_stopped: false,
        });
        Ok((reservation, entry.controller.clone(), prior_was_active))
    }

    /// Atomically begin resuming a session belonging to `short_id` at `next_epoch`, returning
    /// an exclusive [`ResumeReservation`] and the session's [`ContinuityController`].
    ///
    /// Enforces all Qeli safety invariants:
    /// - Rejects concurrent double-resume with [`LifecycleError::ResumeInProgress`].
    /// - Rejects revoked sessions with [`LifecycleError::Revoked`].
    /// - Rejects expired sessions with [`LifecycleError::SessionExpired`].
    /// - Rejects cross-user hijack attempts (`short_id` mismatch) without mutating state.
    /// - Rejects non-monotonic epochs with [`LifecycleError::StaleEpoch`].
    /// - Supports proactive make-before-break migration from `Active` (preserving a snapshot of
    ///   the `Active` lifecycle so an abort before the old carrier stops restores `Active` without
    ///   leaving a TTL reap ticket behind) (R4-04).
    pub fn begin_resume_session(
        &self,
        session_id: &SessionId,
        short_id: &[u8; 8],
        next_epoch: u64,
    ) -> Result<(ResumeReservation, ContinuityController), LifecycleError> {
        let (reservation, controller, _) =
            self.begin_resume_session_inner(session_id, short_id, next_epoch)?;
        Ok((reservation, controller))
    }

    /// Atomically begin a carrier migration for `session_id` owned by `short_id` at `next_epoch`,
    /// returning an RAII [`MigrationGuard`] that automatically aborts on drop unless explicitly
    /// disarmed via [`MigrationGuard::commit`] (M3 / R4-04).
    pub fn begin_migration(
        &self,
        session_id: &SessionId,
        short_id: &[u8; 8],
        next_epoch: u64,
    ) -> Result<MigrationGuard, LifecycleError> {
        let (reservation, controller, prior_was_active) =
            self.begin_resume_session_inner(session_id, short_id, next_epoch)?;
        Ok(MigrationGuard {
            registry: self.clone(),
            reservation: Some(reservation),
            controller,
            prior_was_active,
            old_carrier_stopped: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Mark an in-flight proactive resume reservation as having stopped its previous live carrier,
    /// so any subsequent abort transitions to `Detached` instead of restoring `Active` (R4-04).
    pub fn mark_resume_old_carrier_stopped(&self, reservation: ResumeReservation) {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.sessions.get_mut(&reservation.session_id)
            && let Some(snap) = entry.prior_active.as_mut()
            && snap.reservation == reservation
        {
            snap.old_carrier_stopped = true;
        }
    }

    /// Commit an in-flight [`ResumeReservation`] (`Resuming -> Active`), bumping generation so
    /// any pre-resume [`ReapTicket`] is permanently invalidated and releasing any held
    /// [`OrphanLease`] exactly once.
    ///
    /// Returns [`LifecycleError::Revoked`] if the owning user was revoked while resume was
    /// in flight.
    pub fn commit_resume_session(
        &self,
        reservation: ResumeReservation,
    ) -> Result<(), LifecycleError> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.sessions.get_mut(&reservation.session_id) else {
            return Err(state.missing_session_error(&reservation.session_id));
        };
        // Prepare a Detached rollback snapshot BEFORE committing so a post-commit teardown or
        // `ResumeAck` write failure can cleanly restore `Detached` at the previous epoch (R4-04).
        let mut detached_lifecycle = entry.lifecycle.clone();
        let saved_buffered_bytes = entry.lifecycle.buffered_bytes();
        let can_rollback = detached_lifecycle.abort_resume(reservation).is_ok();

        entry.lifecycle.commit_resume(reservation)?;
        // Release the affine OrphanLease exactly once on transition back to Active.
        entry.orphan_lease.take();
        entry.reap_ticket = None;
        entry.prior_active = None;
        entry.lifecycle.set_buffered_bytes(0);
        entry.committed_rollback = can_rollback.then_some(CommittedResumeRollback {
            reservation,
            detached_lifecycle,
            buffered_bytes: saved_buffered_bytes,
        });
        Ok(())
    }

    /// Roll back a just-committed [`ResumeReservation`] to [`SessionState::Detached`] at the
    /// previous epoch when post-commit carrier teardown or `ResumeAck` transmission fails before
    /// the new carrier activates (R4-04). Sticky revocation is always preserved.
    pub fn rollback_committed_resume_to_detached(
        &self,
        reservation: ResumeReservation,
    ) -> Result<(), LifecycleError> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.sessions.get_mut(&reservation.session_id) else {
            return Err(state.missing_session_error(&reservation.session_id));
        };
        if entry.lifecycle.is_revoked() {
            return Err(LifecycleError::Revoked);
        }
        let Some(rollback) = entry.committed_rollback.take() else {
            return Err(LifecycleError::StaleReservation);
        };
        if rollback.reservation != reservation {
            return Err(LifecycleError::StaleReservation);
        }
        entry.lifecycle = rollback.detached_lifecycle;
        entry.reap_ticket = entry.lifecycle.current_reap_ticket();
        let buffered = if rollback.buffered_bytes > 0 {
            rollback.buffered_bytes
        } else {
            entry.controller.buffered_bytes().min(entry.buffer_bytes)
        };
        if entry.orphan_lease.is_none()
            && let Ok(lease) = self.orphan_limiter.try_admit(entry.short_id, buffered)
        {
            entry.lifecycle.set_buffered_bytes(buffered);
            entry.orphan_lease = Some(lease);
        }
        Ok(())
    }

    fn abort_resume_session_with_carrier_state(
        &self,
        reservation: ResumeReservation,
        old_carrier_stopped: bool,
    ) -> Result<(), LifecycleError> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.sessions.get_mut(&reservation.session_id) else {
            return Err(state.missing_session_error(&reservation.session_id));
        };
        if entry.lifecycle.is_revoked() {
            return Err(LifecycleError::Revoked);
        }
        entry.lifecycle.abort_resume(reservation)?;
        let prior = entry.prior_active.take();
        if let Some(snap) = prior
            && snap.reservation == reservation
            && !old_carrier_stopped
            && !snap.old_carrier_stopped
            && matches!(entry.controller.state(), ContinuityState::Connected { .. })
        {
            // Proactive migration aborted before the previous live carrier stopped: restore the
            // exact `Active` lifecycle with no TTL reap ticket so the live session is never
            // evicted by orphan TTL expiry (R4-04).
            entry.lifecycle = snap.lifecycle;
            entry.reap_ticket = None;
            return Ok(());
        }
        entry.reap_ticket = entry.lifecycle.current_reap_ticket();
        if entry.orphan_lease.is_none() {
            let buffered = entry.controller.buffered_bytes().min(entry.buffer_bytes);
            if let Ok(lease) = self.orphan_limiter.try_admit(entry.short_id, buffered) {
                entry.lifecycle.set_buffered_bytes(buffered);
                entry.orphan_lease = Some(lease);
            }
        }
        Ok(())
    }

    /// Abort a failed [`ResumeReservation`] (`Resuming -> Active` when a proactive migration
    /// aborted before the live carrier stopped, otherwise `Resuming -> Detached`), releasing the
    /// reservation cleanly so a subsequent retry or reap can proceed (R4-04).
    ///
    /// A duplicate or stale abort returns [`LifecycleError::StaleReservation`] without altering
    /// state or orphan counters. Returns [`LifecycleError::Revoked`] if the owning user was
    /// revoked while resume was in flight.
    pub fn abort_resume_session(
        &self,
        reservation: ResumeReservation,
    ) -> Result<(), LifecycleError> {
        self.abort_resume_session_with_carrier_state(reservation, false)
    }

    /// Attempt to reap a detached session using a generation-stamped [`ReapTicket`].
    ///
    /// Returns `true` and evicts + closes the session **only** if the session is still in
    /// [`SessionState::Detached`] at the exact generation carried by `ticket`. Stale tickets
    /// from before a resume or re-detach return `false` without disturbing the live session.
    pub fn try_reap_session(&self, ticket: ReapTicket) -> bool {
        let evicted = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = state.sessions.get_mut(&ticket.session_id) else {
                return false;
            };
            if !entry.lifecycle.try_reap(ticket) {
                return false;
            }
            let entry = state.sessions.remove(&ticket.session_id).unwrap();
            // Dropping `entry.orphan_lease` releases the OrphanLimiter lease exactly once.
            drop(entry.orphan_lease);
            state.record_terminal(ticket.session_id, SessionState::Expired, false);
            entry.controller
        };
        spawn_close_all(vec![evicted]);
        true
    }

    /// Return the current [`SessionState`] of `session_id` (including recently recorded
    /// terminal states such as `Expired` or revoked `Closed`), or `None` if unknown.
    pub fn lifecycle_state(&self, session_id: &SessionId) -> Option<SessionState> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.sessions.get(session_id) {
            if entry.controller.state() == ContinuityState::Closed {
                let mut removed = state.sessions.remove(session_id).unwrap();
                let revoked = removed.lifecycle.is_revoked();
                if !removed.lifecycle.is_terminal() {
                    let _ = removed.lifecycle.close();
                }
                let final_state = removed.lifecycle.state();
                drop(removed.orphan_lease);
                state.record_terminal(*session_id, final_state, revoked);
                return Some(final_state);
            }
            return Some(entry.lifecycle.state());
        }
        state.terminal_states.get(session_id).map(|rec| rec.state)
    }

    /// Current number of active orphaned sessions tracked by [`OrphanLimiter`]
    /// (pruning closed controllers first so their leases are released promptly).
    pub fn active_orphans(&self) -> usize {
        {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_closed_locked(&mut state);
        }
        self.orphan_limiter.active_orphans()
    }

    /// Aggregate buffered bytes currently reserved across active orphaned sessions in
    /// [`OrphanLimiter`] (pruning closed controllers first).
    pub fn orphan_buffer_bytes(&self) -> usize {
        {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_closed_locked(&mut state);
        }
        self.orphan_limiter.active_buffer_bytes()
    }

    /// Look up a live session's [`ContinuityController`], verifying that it belongs to
    /// `short_id` (prevents cross-user session hijacking). Closed/revoked entries are pruned.
    pub fn get_for_user(
        &self,
        session_id: &SessionId,
        short_id: &[u8; 8],
    ) -> Option<ContinuityController> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.sessions.get(session_id)?;
        if entry.controller.state() == ContinuityState::Closed
            || entry.lifecycle.is_revoked()
            || entry.lifecycle.is_terminal()
        {
            let mut removed = state.sessions.remove(session_id).unwrap();
            let revoked = removed.lifecycle.is_revoked();
            if !removed.lifecycle.is_terminal() {
                let _ = removed.lifecycle.close();
            }
            let final_state = removed.lifecycle.state();
            drop(removed.orphan_lease);
            state.record_terminal(*session_id, final_state, revoked);
            return None;
        }
        if &entry.short_id != short_id {
            return None;
        }
        Some(entry.controller.clone())
    }

    /// Look up a live session's [`ContinuityController`] by `session_id`.
    pub fn get(&self, session_id: &SessionId) -> Option<ContinuityController> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.sessions.get(session_id)?;
        if entry.controller.state() == ContinuityState::Closed
            || entry.lifecycle.is_revoked()
            || entry.lifecycle.is_terminal()
        {
            let mut removed = state.sessions.remove(session_id).unwrap();
            let revoked = removed.lifecycle.is_revoked();
            if !removed.lifecycle.is_terminal() {
                let _ = removed.lifecycle.close();
            }
            let final_state = removed.lifecycle.state();
            drop(removed.orphan_lease);
            state.record_terminal(*session_id, final_state, revoked);
            return None;
        }
        Some(entry.controller.clone())
    }

    /// Remove a session from the registry, closing its [`SessionLifecycle`] and releasing any
    /// held [`OrphanLease`].
    pub fn remove(&self, session_id: &SessionId) -> Option<ContinuityController> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.sessions.remove(session_id).map(|mut entry| {
            let revoked = entry.lifecycle.is_revoked();
            if !entry.lifecycle.is_terminal() {
                let _ = entry.lifecycle.close();
            }
            let final_state = entry.lifecycle.state();
            drop(entry.orphan_lease);
            state.record_terminal(*session_id, final_state, revoked);
            entry.controller
        })
    }

    /// Immediately revoke, evict, and close EVERY live continuity session belonging to `short_id`
    /// — regardless of whether each session is currently `Active`, `Detached`, or `Resuming`.
    ///
    /// Calls [`SessionLifecycle::revoke`] on every matching session, releases any held
    /// [`OrphanLease`]s immediately, records sticky revocation tombstones so any in-flight
    /// [`ResumeReservation`] fails with [`LifecycleError::Revoked`], and schedules immediate
    /// shutdown of every [`ContinuityController`].
    pub fn revoke_user(&self, short_id: [u8; 8]) -> usize {
        let evicted = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_closed_locked(&mut state);
            let sids: Vec<SessionId> = state
                .sessions
                .iter()
                .filter(|(_, entry)| entry.short_id == short_id)
                .map(|(&sid, _)| sid)
                .collect();
            let mut controllers = Vec::with_capacity(sids.len());
            for sid in sids {
                if let Some(mut entry) = state.sessions.remove(&sid) {
                    entry.lifecycle.revoke();
                    drop(entry.orphan_lease);
                    state.record_terminal(sid, SessionState::Closed, true);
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
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_closed_locked(&mut state)
    }

    /// Prune closed sessions and evict/close orphaned sessions exceeding `orphan_ttl` or
    /// `max_orphaned_sessions`. Returns the number of evicted orphans.
    pub fn prune_orphans(&self) -> usize {
        self.prune_orphans_at(Instant::now())
    }

    pub(crate) fn prune_orphans_at(&self, now: Instant) -> usize {
        let evicted = {
            let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_locked(&mut state, self.limits, &self.orphan_limiter, now)
        };
        let count = evicted.len();
        spawn_close_all(evicted);
        count
    }

    /// Total buffer memory currently reserved across all live registered sessions (bytes).
    pub fn total_buffer_bytes(&self) -> usize {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_closed_locked(&mut state);
        state
            .sessions
            .values()
            .map(|e| e.buffer_bytes)
            .fold(0usize, usize::saturating_add)
    }

    /// Current number of live sessions owned by `short_id`.
    pub fn user_session_count(&self, short_id: &[u8; 8]) -> usize {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_closed_locked(&mut state);
        state
            .sessions
            .values()
            .filter(|e| &e.short_id == short_id)
            .count()
    }

    /// Current number of orphaned (`Detached` or `WaitingForCarrier`) sessions tracked in the
    /// registry.
    pub fn orphaned_count(&self) -> usize {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_closed_locked(&mut state);
        state
            .sessions
            .values()
            .filter(|e| {
                e.lifecycle.state() == SessionState::Detached
                    || matches!(
                        e.controller.state(),
                        ContinuityState::WaitingForCarrier { .. }
                    )
            })
            .count()
    }

    /// Current number of live entries in the registry (pruning closed sessions first).
    pub fn len(&self) -> usize {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_closed_locked(&mut state);
        state.sessions.len()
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

    #[test]
    fn from_resource_profile_maps_limits_and_orphan_limiter() {
        for profile in [
            ResourceProfile::SmallVps,
            ResourceProfile::StandardVps,
            ResourceProfile::PerformanceVps,
        ] {
            let expected = profile.limits();
            let reg_limits = RegistryLimits::from_resource_profile(profile);
            assert_eq!(reg_limits.max_sessions, expected.max_logical_sessions);
            assert_eq!(
                reg_limits.max_total_buffer_bytes,
                expected.max_total_buffer_bytes
            );
            assert_eq!(
                reg_limits.max_sessions_per_user,
                expected.max_sessions_per_user
            );
            assert_eq!(
                reg_limits.max_orphaned_sessions,
                expected.max_orphaned_sessions
            );
            assert_eq!(reg_limits.orphan_ttl, expected.orphan_ttl);

            // Both `with_limits(from_resource_profile)` and `from_resource_profile` wire exact
            // OrphanLimiter caps (including per-user orphan cap and orphan buffer byte budget).
            for reg in [
                SessionRegistry::with_limits(reg_limits),
                SessionRegistry::from_resource_profile(profile),
            ] {
                let lim = reg.orphan_limiter();
                assert_eq!(lim.max_orphaned_total(), expected.max_orphaned_sessions);
                assert_eq!(lim.max_orphaned_per_user(), expected.max_orphaned_per_user);
                assert_eq!(
                    lim.max_orphan_buffer_bytes(),
                    expected.max_orphan_buffer_bytes()
                );
                assert_eq!(lim.max_orphan_ttl(), expected.orphan_ttl);
            }
        }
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
        assert_eq!(reg.lifecycle_state(&s1), Some(SessionState::Active));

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
        assert_eq!(reg.lifecycle_state(&sa1), Some(SessionState::Closed));
        assert_eq!(reg.lifecycle_state(&sa2), Some(SessionState::Closed));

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
        assert_eq!(reg.lifecycle_state(&sb1), Some(SessionState::Active));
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
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.lifecycle_state(&s1), Some(SessionState::Detached));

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
        assert_eq!(reg.lifecycle_state(&s1), Some(SessionState::Expired));
        assert!(reg.get(&s2).is_some());
        assert_eq!(reg.lifecycle_state(&s2), Some(SessionState::Detached));
        assert_eq!(reg.active_orphans(), 1);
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
        assert_eq!(reg.lifecycle_state(&s2), Some(SessionState::Expired));
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);
        tokio::time::timeout(
            Duration::from_secs(2),
            st2.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .unwrap()
        .unwrap();
    }

    // --- Qeli SessionLifecycle + OrphanLimiter Race-Condition Tests (Problem #5) ----------------

    /// Qeli Race #1: A stale `ReapTicket` minted before a live resume MUST NOT evict the
    /// resumed `Active` session — nor even after the session detaches a second time at a newer
    /// generation!
    #[tokio::test]
    async fn qeli_stale_reap_ticket_does_not_evict_resumed_session() {
        let reg = SessionRegistry::from_resource_profile(ResourceProfile::SmallVps);
        let user = [0x12u8; 8];
        let (sid, _t, ctrl, _tx) = make_session();

        reg.try_register(sid, user, ctrl.clone()).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));

        // Detach #1 -> Detached + OrphanLease held.
        let stale_ticket = reg.detach_session(&sid, 16 * 1024).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 16 * 1024);

        // Begin resume -> Resuming. Reap ticket cannot fire while resume is in flight.
        let (res, _) = reg.begin_resume_session(&sid, &user, 1).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));
        assert!(!reg.try_reap_session(stale_ticket));
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));

        // Commit resume -> Active at epoch 1; OrphanLease freed exactly once.
        reg.commit_resume_session(res).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);

        // Delayed reap timer fires with pre-resume ticket -> MUST NOT evict resumed session!
        assert!(!reg.try_reap_session(stale_ticket));
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert!(reg.get_for_user(&sid, &user).is_some());
        assert_eq!(ctrl.state(), ContinuityState::Connected { epoch: 0 });

        // Detach #2 mints a newer generation ticket -> stale ticket STILL cannot reap!
        let fresh_ticket = reg.detach_session(&sid, 8 * 1024).unwrap();
        assert_ne!(fresh_ticket.generation, stale_ticket.generation);
        assert!(!reg.try_reap_session(stale_ticket));
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 8 * 1024);

        // Only the fresh ticket for the current generation can reap and release the lease.
        let mut st = ctrl.state_receiver();
        assert!(reg.try_reap_session(fresh_ticket));
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Expired));
        assert!(reg.get(&sid).is_none());
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);
        // Double reap is a clean no-op.
        assert!(!reg.try_reap_session(fresh_ticket));

        tokio::time::timeout(
            Duration::from_secs(2),
            st.wait_for(|s| *s == ContinuityState::Closed),
        )
        .await
        .unwrap()
        .unwrap();
    }

    /// Qeli Race #2: Concurrent double-resume is rejected atomically with
    /// `LifecycleError::ResumeInProgress`, and failed resume (`abort_resume_session`) releases
    /// the reservation cleanly so a retry succeeds without leaking orphan leases.
    #[tokio::test]
    async fn qeli_concurrent_double_resume_rejected_and_abort_releases_cleanly() {
        let reg = SessionRegistry::from_resource_profile(ResourceProfile::SmallVps);
        let user = [0x34u8; 8];
        let attacker = [0x99u8; 8];
        let (sid, _t, ctrl, _tx) = make_session();

        reg.try_register(sid, user, ctrl.clone()).unwrap();
        let ticket = reg.detach_session(&sid, 32 * 1024).unwrap();
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 32 * 1024);

        // Cross-user hijack rejected without disturbing Detached state.
        assert_eq!(
            reg.begin_resume_session(&sid, &attacker, 1).err(),
            Some(LifecycleError::SessionClosed)
        );
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));

        // First caller acquires exclusive ResumeReservation.
        let (res1, _) = reg.begin_resume_session(&sid, &user, 1).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));

        // Concurrent second caller is rejected cleanly with ResumeInProgress.
        assert_eq!(
            reg.begin_resume_session(&sid, &user, 1).err(),
            Some(LifecycleError::ResumeInProgress)
        );
        assert_eq!(
            reg.begin_resume_session(&sid, &user, 2).err(),
            Some(LifecycleError::ResumeInProgress)
        );

        // Failed resume aborts cleanly back to Detached, keeping orphan lease accounted.
        reg.abort_resume_session(res1).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 32 * 1024);

        // Double-abort is rejected with StaleReservation and never underflows counters.
        assert_eq!(
            reg.abort_resume_session(res1),
            Err(LifecycleError::StaleReservation)
        );
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 32 * 1024);

        // Retry gets a fresh reservation_id; stale `res1` cannot interfere with `res2`.
        let (res2, _) = reg.begin_resume_session(&sid, &user, 1).unwrap();
        assert_ne!(res1.reservation_id(), res2.reservation_id());
        assert_eq!(
            reg.commit_resume_session(res1),
            Err(LifecycleError::StaleReservation)
        );
        assert_eq!(
            reg.abort_resume_session(res1),
            Err(LifecycleError::StaleReservation)
        );

        // Committing `res2` promotes to Active and frees the OrphanLease exactly once.
        reg.commit_resume_session(res2).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);
        assert!(!reg.try_reap_session(ticket));

        // Re-committing `res2` is rejected cleanly.
        assert_eq!(
            reg.commit_resume_session(res2),
            Err(LifecycleError::StaleReservation)
        );

        ctrl.close().await;
    }

    /// Qeli Race #3: `revoke_user` revokes EVERY session of that user (Active, Detached, AND
    /// Resuming), frees orphan leases immediately, closes controllers, and permanently prevents
    /// an in-flight `ResumeReservation` from committing.
    #[tokio::test]
    async fn qeli_revoke_user_prevents_in_flight_resume_reservation_from_committing() {
        let reg = SessionRegistry::from_resource_profile(ResourceProfile::SmallVps);
        let user = [0x56u8; 8];
        let innocent = [0x78u8; 8];

        let (s_active, _ta, c_active, _txa) = make_session();
        let (s_detached, _td, c_detached, _txd) = make_session();
        let (s_resuming, _tr, c_resuming, _txr) = make_session();
        let (s_innocent, _ti, c_innocent, _txi) = make_session();

        reg.try_register(s_active, user, c_active.clone()).unwrap();
        reg.try_register(s_detached, user, c_detached.clone())
            .unwrap();
        reg.try_register(s_resuming, user, c_resuming.clone())
            .unwrap();
        reg.try_register(s_innocent, innocent, c_innocent.clone())
            .unwrap();

        let detached_ticket = reg.detach_session(&s_detached, 12 * 1024).unwrap();
        let resuming_ticket = reg.detach_session(&s_resuming, 20 * 1024).unwrap();
        let (in_flight_res, _) = reg.begin_resume_session(&s_resuming, &user, 1).unwrap();
        let innocent_ticket = reg.detach_session(&s_innocent, 4 * 1024).unwrap();

        assert_eq!(reg.lifecycle_state(&s_active), Some(SessionState::Active));
        assert_eq!(
            reg.lifecycle_state(&s_detached),
            Some(SessionState::Detached)
        );
        assert_eq!(
            reg.lifecycle_state(&s_resuming),
            Some(SessionState::Resuming)
        );
        assert_eq!(reg.active_orphans(), 3);
        assert_eq!(reg.orphan_buffer_bytes(), 36 * 1024);

        let st_a = c_active.state_receiver();
        let st_d = c_detached.state_receiver();
        let st_r = c_resuming.state_receiver();

        // Admin revokes `user` while `s_resuming` holds an in-flight ResumeReservation!
        assert_eq!(reg.revoke_user(user), 3);

        // Orphan leases for `s_detached` and `s_resuming` are freed immediately; only innocent remains.
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 4 * 1024);
        assert_eq!(reg.len(), 1);

        // All three revoked sessions report Closed and NEVER allow commit/abort/resume/reap.
        for sid in [s_active, s_detached, s_resuming] {
            assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Closed));
            assert!(reg.get(&sid).is_none());
            assert_eq!(
                reg.begin_resume_session(&sid, &user, 2).err(),
                Some(LifecycleError::Revoked)
            );
        }
        assert_eq!(
            reg.commit_resume_session(in_flight_res),
            Err(LifecycleError::Revoked)
        );
        assert_eq!(
            reg.abort_resume_session(in_flight_res),
            Err(LifecycleError::Revoked)
        );
        assert!(!reg.try_reap_session(detached_ticket));
        assert!(!reg.try_reap_session(resuming_ticket));

        // All three revoked ContinuityControllers shut down promptly.
        for mut st in [st_a, st_d, st_r] {
            tokio::time::timeout(
                Duration::from_secs(2),
                st.wait_for(|s| *s == ContinuityState::Closed),
            )
            .await
            .unwrap()
            .unwrap();
        }

        // Innocent user's detached session can still resume cleanly and free its lease once.
        let (inn_res, _) = reg.begin_resume_session(&s_innocent, &innocent, 1).unwrap();
        reg.commit_resume_session(inn_res).unwrap();
        assert_eq!(reg.lifecycle_state(&s_innocent), Some(SessionState::Active));
        assert!(!reg.try_reap_session(innocent_ticket));
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);

        c_innocent.close().await;
    }

    /// Qeli Race #4: `OrphanLimiter` bounds total orphans, per-user orphans, and aggregate
    /// orphan buffer bytes, automatically evicts expired orphans before rejecting `detach_session`,
    /// and frees leases exactly once on resume or reap.
    #[tokio::test]
    async fn qeli_orphan_limiter_bounds_orphans_evicts_expired_and_frees_leases_once() {
        let orphan_limiter = OrphanLimiter::new(3, 2, 1000, Duration::from_millis(40));
        let limits = RegistryLimits {
            max_sessions: 16,
            max_total_buffer_bytes: 16 * DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 8,
            max_orphaned_sessions: 3,
            orphan_ttl: Duration::from_millis(40),
        };
        let reg = SessionRegistry::with_limits_and_orphan_limiter(limits, orphan_limiter);
        let u1 = [1u8; 8];
        let u2 = [2u8; 8];
        let u3 = [3u8; 8];

        let (s1, _t1, c1, _tx1) = make_session();
        let (s2, _t2, c2, _tx2) = make_session();
        let (s3, _t3, c3, _tx3) = make_session();
        let (s4, _t4, c4, _tx4) = make_session();
        let (s5, _t5, c5, _tx5) = make_session();

        for (sid, user, ctrl) in [
            (s1, u1, c1.clone()),
            (s2, u1, c2.clone()),
            (s3, u1, c3.clone()),
            (s4, u2, c4.clone()),
            (s5, u3, c5.clone()),
        ] {
            reg.try_register(sid, user, ctrl).unwrap();
        }

        // Per-user orphan cap (2): u1's 3rd detach fails cleanly without mutating state or leaking.
        let t1 = reg.detach_session(&s1, 300).unwrap();
        let t2 = reg.detach_session(&s2, 300).unwrap();
        assert_eq!(
            reg.detach_session(&s3, 100),
            Err(LifecycleError::OrphanPerUserLimitExceeded {
                user_id: u1,
                active: 2,
                limit: 2,
            })
        );
        assert_eq!(reg.lifecycle_state(&s3), Some(SessionState::Active));
        assert_eq!(reg.active_orphans(), 2);
        assert_eq!(reg.orphan_buffer_bytes(), 600);

        // Buffer byte cap (1000): u2 requesting 401 bytes (600 + 401 > 1000) fails cleanly.
        assert_eq!(
            reg.detach_session(&s4, 401),
            Err(LifecycleError::OrphanBufferLimitExceeded {
                active: 600,
                requested: 401,
                limit: 1000,
            })
        );
        assert_eq!(reg.lifecycle_state(&s4), Some(SessionState::Active));

        // u2 requesting 400 bytes hits exact total cap (3) and buffer cap (1000).
        let t4 = reg.detach_session(&s4, 400).unwrap();
        assert_eq!(reg.active_orphans(), 3);
        assert_eq!(reg.orphan_buffer_bytes(), 1000);

        // Total orphan cap (3): u3 rejected cleanly while orphans are unexpired.
        assert_eq!(
            reg.detach_session(&s5, 0),
            Err(LifecycleError::OrphanTotalLimitExceeded {
                active: 3,
                limit: 3,
            })
        );

        // Reaping s1 frees exactly 1 orphan slot & 300 bytes; resuming s2 frees 1 slot & 300 bytes.
        assert!(reg.try_reap_session(t1));
        assert!(!reg.try_reap_session(t1)); // idempotent
        assert_eq!(reg.active_orphans(), 2);
        assert_eq!(reg.orphan_buffer_bytes(), 700);

        let (res2, _) = reg.begin_resume_session(&s2, &u1, 1).unwrap();
        reg.commit_resume_session(res2).unwrap();
        assert!(!reg.try_reap_session(t2));
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 400);

        // Wait past orphan_ttl (40ms): detaching s5 automatically evicts expired s4 first!
        tokio::time::sleep(Duration::from_millis(60)).await;
        let t5 = reg.detach_session(&s5, 900).unwrap();
        assert_eq!(reg.lifecycle_state(&s4), Some(SessionState::Expired));
        assert!(!reg.try_reap_session(t4));
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 900);

        assert!(reg.try_reap_session(t5));
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);

        for c in [c1, c2, c3, c4, c5] {
            c.close().await;
        }
    }

    #[tokio::test]
    async fn migration_guard_auto_aborts_on_drop_and_commit_disarms_drop() {
        let reg = SessionRegistry::from_resource_profile(ResourceProfile::SmallVps);
        let user = [0xA1u8; 8];
        let (sid, _t, ctrl, _tx) = make_session();

        reg.try_register(sid, user, ctrl.clone()).unwrap();
        let ticket = reg.detach_session(&sid, 16 * 1024).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(reg.active_orphans(), 1);

        // 1. Acquire MigrationGuard and drop it WITHOUT calling commit() (simulating cancelled
        //    future between begin_migration, controller handover, and commit).
        {
            let guard = reg.begin_migration(&sid, &user, 1).unwrap();
            assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));
            assert!(guard.reservation().is_some());
            // Concurrent attempt is blocked while guard is live.
            assert_eq!(
                reg.begin_migration(&sid, &user, 1).err(),
                Some(LifecycleError::ResumeInProgress)
            );
        }
        // Drop automatically called abort_resume_session -> back to Detached, never stuck!
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(reg.active_orphans(), 1);
        assert_eq!(reg.orphan_buffer_bytes(), 16 * 1024);

        // 2. Subsequent retry acquires a fresh guard and commits cleanly -> Active, orphan freed.
        let guard2 = reg.begin_migration(&sid, &user, 1).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));
        guard2.commit().unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.active_orphans(), 0);
        assert_eq!(reg.orphan_buffer_bytes(), 0);
        assert!(!reg.try_reap_session(ticket));

        // 3. Proactive migration from Active dropped BEFORE the live carrier stops restores Active
        //    (with no TTL reap ticket) and allows clean repeated migrations to epoch 2 & 3 (R4-04).
        {
            let _cancelled_proactive = reg.begin_migration(&sid, &user, 2).unwrap();
            assert!(_cancelled_proactive.prior_was_active());
            assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));
        }
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.active_orphans(), 0);

        let retry_ep2 = reg.begin_migration(&sid, &user, 2).unwrap();
        retry_ep2.commit().unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));

        // 4. Proactive migration where the old carrier DID stop before drop transitions to
        //    Detached properly and still allows clean retry to epoch 3 (R4-04).
        {
            let stopped_proactive = reg.begin_migration(&sid, &user, 3).unwrap();
            assert!(stopped_proactive.prior_was_active());
            stopped_proactive.mark_old_carrier_stopped();
        }
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));

        let ep3 = reg.begin_migration(&sid, &user, 3).unwrap();
        ep3.commit().unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.active_orphans(), 0);

        ctrl.close().await;
    }

    #[tokio::test]
    async fn r5_r404_proactive_migration_cancel_stays_active_past_ttl_and_post_stop_abort_detaches()
    {
        let limits = RegistryLimits {
            max_sessions: 16,
            max_total_buffer_bytes: 16 * DEFAULT_SESSION_BUFFER_BYTES,
            max_sessions_per_user: 8,
            max_orphaned_sessions: 8,
            orphan_ttl: Duration::from_millis(50),
        };
        let reg = SessionRegistry::with_limits(limits);
        let user = [0xB4u8; 8];
        let (sid, _t, ctrl, _tx) = make_session();

        reg.try_register(sid, user, ctrl.clone()).unwrap();
        let gen0 = reg.session_generation(&sid).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));

        // 1. Proactive migration from Active dropped BEFORE old carrier stops -> restores Active
        //    at exact original generation with NO TTL reap ticket.
        {
            let guard = reg.begin_migration(&sid, &user, 1).unwrap();
            assert!(guard.prior_was_active());
            assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Resuming));
        }
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.session_generation(&sid), Some(gen0));
        assert_eq!(reg.session_active_epoch(&sid), Some(0));
        assert_eq!(reg.active_orphans(), 0);

        // Advance well past orphan_ttl: live Active session MUST NOT be evicted!
        let far_future = Instant::now() + Duration::from_secs(60);
        assert_eq!(reg.prune_orphans_at(far_future), 0);
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert!(reg.get_for_user(&sid, &user).is_some());
        assert_eq!(ctrl.state(), ContinuityState::Connected { epoch: 0 });

        // 2. Post-commit rollback (simulating old carrier stopped + ResumeAck write failure)
        //    restores Detached at epoch 0 so retry at epoch 1 succeeds cleanly.
        let guard = reg.begin_migration(&sid, &user, 1).unwrap();
        let res1 = guard.reservation().unwrap();
        guard.commit().unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.session_active_epoch(&sid), Some(1));

        reg.rollback_committed_resume_to_detached(res1).unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Detached));
        assert_eq!(reg.session_active_epoch(&sid), Some(0));
        assert_eq!(reg.active_orphans(), 1);

        // Retry at epoch 1 now succeeds cleanly and frees the orphan lease once!
        let retry = reg.begin_migration(&sid, &user, 1).unwrap();
        retry.commit().unwrap();
        assert_eq!(reg.lifecycle_state(&sid), Some(SessionState::Active));
        assert_eq!(reg.session_active_epoch(&sid), Some(1));
        assert_eq!(reg.active_orphans(), 0);

        ctrl.close().await;
    }
}
