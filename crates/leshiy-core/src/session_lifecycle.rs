//! Formal logical session lifecycle state machine and orphan resource limiter.
//!
//! Inspired by Qeli's generation-tokenized session lifecycle, this module decouples logical
//! session ownership from transient carrier tasks so that concurrent carrier migration,
//! delayed reap timers, failed resume attempts, and immediate administrative revocation
//! cannot race into duplicate active sessions, premature reaping, or orphan buffer leaks.
//!
//! # State Graph
//!
//! ```text
//! Connecting ──activate()──► Active ──begin_drain()──► Draining ──complete_drain()──► Closed
//!                              │  ▲
//!                      detach()│  │commit_resume()
//!                              ▼  │
//!                           Detached ◄──abort_resume()── Resuming
//!                              │  ▲                         ▲
//!                              │  └────begin_resume()───────┘
//!                    try_reap()│
//!                              ▼
//!                           Expired ──close()──► Closed
//!
//! (Any state) ──revoke()──► Closed [revoked = true]
//! ```
//!
//! # Safety Invariants
//!
//! - **Generation tokens**: Every `activate`, `detach`, `commit_resume`, `try_reap`,
//!   `begin_drain`, `complete_drain`, `close`, and `revoke` advances `generation`. A stale
//!   [`ReapTicket`] from an earlier `Detached` phase can never reap a resumed or re-detached
//!   session.
//! - **Exclusive resume reservation**: At most one [`ResumeReservation`] can be active at a time
//!   (`Detached -> Resuming`). A second concurrent [`SessionLifecycle::begin_resume`] is rejected
//!   with [`LifecycleError::ResumeInProgress`]. Every reservation also carries a monotonic private
//!   `reservation_id`, so an aborted reservation can never interfere with a later resume attempt.
//! - **Sticky revocation**: Once [`SessionLifecycle::revoke`] is called, `revoked` stays `true`
//!   permanently and all subsequent activation or resume operations fail with
//!   [`LifecycleError::Revoked`], even when presenting a previously issued reservation.
//! - **Affine orphan leases**: [`OrphanLimiter::try_admit`] returns a non-`Clone`, `Drop`-safe
//!   [`OrphanLease`] that releases total, per-user, and buffer-byte accounting exactly once —
//!   whether released explicitly via [`OrphanLimiter::release`] or dropped on an error path.

use crate::continuity::SessionId;
use core::fmt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Compact 8-byte user identifier (`short_id`).
pub type UserId = [u8; 8];

/// Formal lifecycle state of a logical AEGIS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Initial handshake / authentication is in progress.
    Connecting,
    /// Carrier is attached and forwarding frames at `active_epoch`.
    Active,
    /// Carrier detached; logical session is retained in orphan state awaiting resume or reap.
    Detached,
    /// A single replacement carrier holds a [`ResumeReservation`] and is completing resume.
    Resuming,
    /// Graceful shutdown in progress; no new streams/resumes accepted.
    Draining,
    /// Reap deadline elapsed while detached; awaiting final teardown.
    Expired,
    /// Terminal closed state (either clean teardown or administrative revocation).
    Closed,
}

impl SessionState {
    /// Returns `true` if the state is terminal (`Expired` or `Closed`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Expired | Self::Closed)
    }

    /// Lowercase canonical state name for logs and metrics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Active => "active",
            Self::Detached => "detached",
            Self::Resuming => "resuming",
            Self::Draining => "draining",
            Self::Expired => "expired",
            Self::Closed => "closed",
        }
    }
}

impl fmt::Display for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced by [`SessionLifecycle`] state transitions and [`OrphanLimiter`] admission.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LifecycleError {
    /// Session was administratively revoked and cannot be activated or resumed.
    #[error("session has been revoked")]
    Revoked,
    /// Another carrier is already holding the exclusive resume reservation.
    #[error("resume already in progress")]
    ResumeInProgress,
    /// The presented [`ResumeReservation`] is stale, already consumed, or no longer active.
    #[error("stale or already consumed resume reservation")]
    StaleReservation,
    /// The presented [`ResumeReservation`] belongs to a different [`SessionId`].
    #[error("resume reservation session mismatch (expected {expected}, got {got})")]
    SessionMismatch { expected: SessionId, got: SessionId },
    /// Operation cannot proceed because the session has already expired.
    #[error("session has expired")]
    SessionExpired,
    /// Operation cannot proceed because the session is already closed.
    #[error("session is closed")]
    SessionClosed,
    /// Requested resume epoch is not strictly greater than the current active epoch.
    #[error("stale resume epoch {provided} (active epoch is {current})")]
    StaleEpoch { current: u64, provided: u64 },
    /// Transition is disallowed from the current [`SessionState`].
    #[error("invalid lifecycle transition from {from} to {to}")]
    InvalidTransition {
        from: SessionState,
        to: SessionState,
    },
    /// Global orphaned session limit has been reached.
    #[error("orphan total limit exceeded ({active}/{limit})")]
    OrphanTotalLimitExceeded { active: usize, limit: usize },
    /// Per-user orphaned session limit has been reached.
    #[error("orphan per-user limit exceeded ({active}/{limit})")]
    OrphanPerUserLimitExceeded {
        user_id: UserId,
        active: usize,
        limit: usize,
    },
    /// Global orphan buffer byte budget would be exceeded.
    #[error(
        "orphan buffer limit exceeded (active {active} + requested {requested} > limit {limit})"
    )]
    OrphanBufferLimitExceeded {
        active: usize,
        requested: usize,
        limit: usize,
    },
}

/// Typed, generation-stamped capability issued by [`SessionLifecycle::detach`].
///
/// Passing this ticket to [`SessionLifecycle::try_reap`] succeeds **only** if the session is
/// still in [`SessionState::Detached`] at the exact same `generation` (i.e. it was never resumed
/// or re-detached since this ticket was minted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReapTicket {
    pub session_id: SessionId,
    pub generation: u64,
}

/// Exclusive reservation capability issued by [`SessionLifecycle::begin_resume`].
///
/// Consumed by either [`SessionLifecycle::commit_resume`] (promoting the session back to
/// [`SessionState::Active`] and bumping `generation`) or [`SessionLifecycle::abort_resume`]
/// (returning the session to [`SessionState::Detached`] while invalidating this reservation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResumeReservation {
    pub session_id: SessionId,
    pub generation: u64,
    pub next_epoch: u64,
    reservation_id: u64,
}

impl ResumeReservation {
    /// Monotonic per-session reservation identifier distinguishing retries at the same generation.
    pub const fn reservation_id(&self) -> u64 {
        self.reservation_id
    }
}

/// Generation-guarded logical session lifecycle state machine.
#[derive(Debug, Clone)]
pub struct SessionLifecycle {
    session_id: SessionId,
    user_id: UserId,
    state: SessionState,
    generation: u64,
    active_epoch: u64,
    revoked: bool,
    created_at: Instant,
    last_transition_at: Instant,
    reap_deadline: Option<Instant>,
    buffered_bytes: usize,
    reservation_seq: u64,
    active_reservation: Option<ResumeReservation>,
}

impl SessionLifecycle {
    /// Create a new logical session lifecycle starting in [`SessionState::Connecting`].
    pub fn new(session_id: SessionId, user_id: UserId) -> Self {
        let now = Instant::now();
        Self {
            session_id,
            user_id,
            state: SessionState::Connecting,
            generation: 0,
            active_epoch: 0,
            revoked: false,
            created_at: now,
            last_transition_at: now,
            reap_deadline: None,
            buffered_bytes: 0,
            reservation_seq: 0,
            active_reservation: None,
        }
    }

    /// Logical session identifier.
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Owning user `short_id` (`[u8; 8]`).
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// Current lifecycle state.
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Current monotonic generation token.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Most recently activated or committed carrier epoch.
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Returns `true` if [`Self::revoke`] has been called on this session.
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Timestamp when this session lifecycle was created.
    pub const fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Timestamp of the most recent state transition.
    pub const fn last_transition_at(&self) -> Instant {
        self.last_transition_at
    }

    /// Deadline after which a detached session is eligible for reaping, if currently detached or resuming.
    pub const fn reap_deadline(&self) -> Option<Instant> {
        self.reap_deadline
    }

    /// Currently tracked buffered byte count (e.g. retransmit ring occupancy).
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Update the tracked buffered byte count for this session.
    pub fn set_buffered_bytes(&mut self, buffered_bytes: usize) {
        self.buffered_bytes = buffered_bytes;
    }

    /// Returns `true` if the session is in a terminal state (`Expired` or `Closed`).
    pub const fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }

    /// Returns `true` if a resume reservation is currently outstanding.
    pub const fn has_pending_resume(&self) -> bool {
        self.active_reservation.is_some()
    }

    /// Returns `true` if the session is detached and its `reap_deadline` has elapsed at `now`.
    pub fn is_reap_due(&self, now: Instant) -> bool {
        self.state == SessionState::Detached && self.reap_deadline.is_some_and(|d| now >= d)
    }

    /// Returns a [`ReapTicket`] matching the current generation if the session is currently `Detached`.
    pub fn current_reap_ticket(&self) -> Option<ReapTicket> {
        if self.state == SessionState::Detached && !self.revoked {
            Some(ReapTicket {
                session_id: self.session_id,
                generation: self.generation,
            })
        } else {
            None
        }
    }

    /// Transition `Connecting -> Active` at the initial carrier `epoch`.
    pub fn activate(&mut self, epoch: u64) -> Result<(), LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        if self.state != SessionState::Connecting {
            return Err(LifecycleError::InvalidTransition {
                from: self.state,
                to: SessionState::Active,
            });
        }
        self.state = SessionState::Active;
        self.active_epoch = epoch;
        self.bump_generation();
        self.last_transition_at = Instant::now();
        Ok(())
    }

    /// Transition `Active -> Detached`, recording `reap_deadline` and issuing a typed [`ReapTicket`].
    pub fn detach(&mut self, reap_deadline: Instant) -> Result<ReapTicket, LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        if self.state != SessionState::Active {
            return Err(LifecycleError::InvalidTransition {
                from: self.state,
                to: SessionState::Detached,
            });
        }
        self.state = SessionState::Detached;
        self.reap_deadline = Some(reap_deadline);
        self.bump_generation();
        self.last_transition_at = Instant::now();
        Ok(ReapTicket {
            session_id: self.session_id,
            generation: self.generation,
        })
    }

    /// Transition `Detached -> Resuming`, issuing an exclusive [`ResumeReservation`].
    ///
    /// Rejects concurrent resume attempts with [`LifecycleError::ResumeInProgress`], revoked
    /// sessions with [`LifecycleError::Revoked`], expired/closed sessions with
    /// [`LifecycleError::SessionExpired`] / [`LifecycleError::SessionClosed`], and non-monotonic
    /// epochs with [`LifecycleError::StaleEpoch`].
    pub fn begin_resume(&mut self, next_epoch: u64) -> Result<ResumeReservation, LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        match self.state {
            SessionState::Detached => {}
            SessionState::Resuming => return Err(LifecycleError::ResumeInProgress),
            SessionState::Expired => return Err(LifecycleError::SessionExpired),
            SessionState::Closed => return Err(LifecycleError::SessionClosed),
            other => {
                return Err(LifecycleError::InvalidTransition {
                    from: other,
                    to: SessionState::Resuming,
                });
            }
        }
        if next_epoch <= self.active_epoch {
            return Err(LifecycleError::StaleEpoch {
                current: self.active_epoch,
                provided: next_epoch,
            });
        }
        self.reservation_seq = self.reservation_seq.wrapping_add(1);
        let reservation = ResumeReservation {
            session_id: self.session_id,
            generation: self.generation,
            next_epoch,
            reservation_id: self.reservation_seq,
        };
        self.active_reservation = Some(reservation);
        self.state = SessionState::Resuming;
        self.last_transition_at = Instant::now();
        Ok(reservation)
    }

    /// Transition `Resuming -> Active`, validating `reservation` and bumping `generation` so that
    /// any [`ReapTicket`] issued prior to this resume is permanently invalidated.
    pub fn commit_resume(&mut self, reservation: ResumeReservation) -> Result<(), LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        if reservation.session_id != self.session_id {
            return Err(LifecycleError::SessionMismatch {
                expected: self.session_id,
                got: reservation.session_id,
            });
        }
        if self.state != SessionState::Resuming
            || self.active_reservation != Some(reservation)
            || reservation.generation != self.generation
        {
            return Err(LifecycleError::StaleReservation);
        }
        self.active_reservation = None;
        self.active_epoch = reservation.next_epoch;
        self.reap_deadline = None;
        self.state = SessionState::Active;
        self.bump_generation();
        self.last_transition_at = Instant::now();
        Ok(())
    }

    /// Transition `Resuming -> Detached`, releasing `reservation` exactly once.
    ///
    /// A duplicate or stale abort returns [`LifecycleError::StaleReservation`] without altering
    /// state. The detached generation is intentionally preserved so the original [`ReapTicket`]
    /// from [`Self::detach`] remains valid if no subsequent resume succeeds.
    pub fn abort_resume(&mut self, reservation: ResumeReservation) -> Result<(), LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        if reservation.session_id != self.session_id {
            return Err(LifecycleError::SessionMismatch {
                expected: self.session_id,
                got: reservation.session_id,
            });
        }
        if self.state != SessionState::Resuming
            || self.active_reservation != Some(reservation)
            || reservation.generation != self.generation
        {
            return Err(LifecycleError::StaleReservation);
        }
        self.active_reservation = None;
        self.state = SessionState::Detached;
        self.last_transition_at = Instant::now();
        Ok(())
    }

    /// Attempt to reap a detached session (`Detached -> Expired`).
    ///
    /// Returns `true` and transitions to [`SessionState::Expired`] **only** if the session is not
    /// revoked, is currently in [`SessionState::Detached`], and `ticket` matches both `session_id`
    /// and the current `generation`. Returns `false` without mutating state if the session has
    /// already resumed, is actively resuming, or has moved to a newer generation.
    pub fn try_reap(&mut self, ticket: ReapTicket) -> bool {
        if self.revoked
            || self.state != SessionState::Detached
            || ticket.session_id != self.session_id
            || ticket.generation != self.generation
        {
            return false;
        }
        self.state = SessionState::Expired;
        self.reap_deadline = None;
        self.bump_generation();
        self.last_transition_at = Instant::now();
        true
    }

    /// Clock-gated variant of [`Self::try_reap`] that also checks `is_reap_due(now)`.
    pub fn try_reap_if_due(&mut self, ticket: ReapTicket, now: Instant) -> bool {
        if !self.is_reap_due(now) {
            return false;
        }
        self.try_reap(ticket)
    }

    /// Transition `Active -> Draining` to begin graceful shutdown.
    pub fn begin_drain(&mut self) -> Result<(), LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        if self.state != SessionState::Active {
            return Err(LifecycleError::InvalidTransition {
                from: self.state,
                to: SessionState::Draining,
            });
        }
        self.state = SessionState::Draining;
        self.bump_generation();
        self.last_transition_at = Instant::now();
        Ok(())
    }

    /// Transition `Draining -> Closed` once all in-flight streams have drained.
    pub fn complete_drain(&mut self) -> Result<(), LifecycleError> {
        if self.revoked {
            return Err(LifecycleError::Revoked);
        }
        if self.state != SessionState::Draining {
            return Err(LifecycleError::InvalidTransition {
                from: self.state,
                to: SessionState::Closed,
            });
        }
        self.state = SessionState::Closed;
        self.reap_deadline = None;
        self.active_reservation = None;
        self.buffered_bytes = 0;
        self.bump_generation();
        self.last_transition_at = Instant::now();
        Ok(())
    }

    /// Finalize a session into [`SessionState::Closed`] (e.g. `Expired -> Closed` after reaping,
    /// or direct teardown from any non-closed state).
    pub fn close(&mut self) -> Result<(), LifecycleError> {
        if self.state == SessionState::Closed {
            return Err(LifecycleError::SessionClosed);
        }
        self.state = SessionState::Closed;
        self.reap_deadline = None;
        self.active_reservation = None;
        self.buffered_bytes = 0;
        self.bump_generation();
        self.last_transition_at = Instant::now();
        Ok(())
    }

    /// Administratively revoke the session immediately from any state.
    ///
    /// Marks `revoked = true`, transitions to [`SessionState::Closed`], clears any in-flight
    /// reservation or reap deadline, and advances `generation`. Any subsequent `activate`,
    /// `begin_resume`, `commit_resume`, or `abort_resume` will fail with
    /// [`LifecycleError::Revoked`].
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.state = SessionState::Closed;
        self.reap_deadline = None;
        self.active_reservation = None;
        self.buffered_bytes = 0;
        self.bump_generation();
        self.last_transition_at = Instant::now();
    }

    #[inline]
    fn bump_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
}

#[derive(Debug, Default)]
struct OrphanAccounting {
    active_orphans: usize,
    active_buffer_bytes: usize,
    per_user: HashMap<UserId, usize>,
}

/// Concurrency-safe admission controller bounding orphaned (detached) sessions and their
/// retained retransmit buffers across all users and per individual user.
///
/// Cloning an [`OrphanLimiter`] produces another handle to the same underlying accounting state.
#[derive(Debug, Clone)]
pub struct OrphanLimiter {
    max_orphaned_total: usize,
    max_orphaned_per_user: usize,
    max_orphan_buffer_bytes: usize,
    max_orphan_ttl: Duration,
    inner: Arc<Mutex<OrphanAccounting>>,
}

impl OrphanLimiter {
    /// Construct a new [`OrphanLimiter`] with explicit global, per-user, buffer-byte, and TTL caps.
    pub fn new(
        max_orphaned_total: usize,
        max_orphaned_per_user: usize,
        max_orphan_buffer_bytes: usize,
        max_orphan_ttl: Duration,
    ) -> Self {
        Self {
            max_orphaned_total,
            max_orphaned_per_user,
            max_orphan_buffer_bytes,
            max_orphan_ttl,
            inner: Arc::new(Mutex::new(OrphanAccounting::default())),
        }
    }

    /// Maximum simultaneous orphaned sessions across all users.
    pub const fn max_orphaned_total(&self) -> usize {
        self.max_orphaned_total
    }

    /// Maximum simultaneous orphaned sessions per `user_id`.
    pub const fn max_orphaned_per_user(&self) -> usize {
        self.max_orphaned_per_user
    }

    /// Maximum aggregate buffered bytes retained across all orphaned sessions.
    pub const fn max_orphan_buffer_bytes(&self) -> usize {
        self.max_orphan_buffer_bytes
    }

    /// Maximum TTL before an orphaned session must be reaped.
    pub const fn max_orphan_ttl(&self) -> Duration {
        self.max_orphan_ttl
    }

    /// Atomically check total, per-user, and buffer-byte caps, returning an affine [`OrphanLease`]
    /// on success. On any limit failure, no counters are mutated and no state is leaked.
    pub fn try_admit(
        &self,
        user_id: UserId,
        buffered_bytes: usize,
    ) -> Result<OrphanLease, LifecycleError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if guard.active_orphans >= self.max_orphaned_total {
            return Err(LifecycleError::OrphanTotalLimitExceeded {
                active: guard.active_orphans,
                limit: self.max_orphaned_total,
            });
        }

        let user_active = guard.per_user.get(&user_id).copied().unwrap_or(0);
        if user_active >= self.max_orphaned_per_user {
            return Err(LifecycleError::OrphanPerUserLimitExceeded {
                user_id,
                active: user_active,
                limit: self.max_orphaned_per_user,
            });
        }

        let next_buffer_bytes = guard
            .active_buffer_bytes
            .checked_add(buffered_bytes)
            .filter(|&sum| sum <= self.max_orphan_buffer_bytes)
            .ok_or(LifecycleError::OrphanBufferLimitExceeded {
                active: guard.active_buffer_bytes,
                requested: buffered_bytes,
                limit: self.max_orphan_buffer_bytes,
            })?;

        guard.active_orphans += 1;
        guard.active_buffer_bytes = next_buffer_bytes;
        *guard.per_user.entry(user_id).or_insert(0) += 1;

        Ok(OrphanLease {
            inner: Some(Arc::clone(&self.inner)),
            max_orphan_buffer_bytes: self.max_orphan_buffer_bytes,
            user_id,
            buffered_bytes,
            admitted_at: Instant::now(),
            ttl: self.max_orphan_ttl,
        })
    }

    /// Explicitly release an [`OrphanLease`], decrementing all counters exactly once.
    ///
    /// Dropping an [`OrphanLease`] without calling `release` performs the exact same cleanup,
    /// guaranteeing zero leaks even on failed resume paths or panics.
    pub fn release(&self, mut lease: OrphanLease) {
        lease.release_once();
    }

    /// Number of currently active orphaned sessions across all users.
    pub fn active_orphans(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_orphans
    }

    /// Aggregate buffered bytes currently reserved by active orphaned sessions.
    pub fn active_buffer_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_buffer_bytes
    }

    /// Number of currently active orphaned sessions belonging to `user_id`.
    pub fn user_orphans(&self, user_id: UserId) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .per_user
            .get(&user_id)
            .copied()
            .unwrap_or(0)
    }
}

/// Affine (`!Clone`, `Drop`-safe) resource lease proving admission into an [`OrphanLimiter`].
///
/// Guarantees that total orphan count, per-user orphan count, and reserved buffer bytes are
/// freed **exactly once**, whether via [`OrphanLimiter::release`], [`OrphanLease::release`],
/// or automatic [`Drop`].
#[derive(Debug)]
pub struct OrphanLease {
    inner: Option<Arc<Mutex<OrphanAccounting>>>,
    max_orphan_buffer_bytes: usize,
    user_id: UserId,
    buffered_bytes: usize,
    admitted_at: Instant,
    ttl: Duration,
}

impl OrphanLease {
    /// Owning user `short_id` for this orphan lease.
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// Buffered bytes currently accounted to this lease.
    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Timestamp when this lease was admitted.
    pub const fn admitted_at(&self) -> Instant {
        self.admitted_at
    }

    /// Deadline after which this orphan lease expires (`admitted_at + ttl`).
    pub fn deadline(&self) -> Instant {
        self.admitted_at + self.ttl
    }

    /// Returns `true` if `now` is at or past [`Self::deadline`].
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline()
    }

    /// Atomically adjust the buffered bytes accounted to this lease, respecting the limiter's
    /// `max_orphan_buffer_bytes` cap. Shrinking always succeeds.
    pub fn try_update_buffered_bytes(&mut self, new_bytes: usize) -> Result<(), LifecycleError> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(());
        };
        let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        if new_bytes <= self.buffered_bytes {
            let delta = self.buffered_bytes - new_bytes;
            guard.active_buffer_bytes = guard.active_buffer_bytes.saturating_sub(delta);
            self.buffered_bytes = new_bytes;
            return Ok(());
        }
        let delta = new_bytes - self.buffered_bytes;
        let next_total = guard
            .active_buffer_bytes
            .checked_add(delta)
            .filter(|&sum| sum <= self.max_orphan_buffer_bytes)
            .ok_or(LifecycleError::OrphanBufferLimitExceeded {
                active: guard.active_buffer_bytes,
                requested: delta,
                limit: self.max_orphan_buffer_bytes,
            })?;
        guard.active_buffer_bytes = next_total;
        self.buffered_bytes = new_bytes;
        Ok(())
    }

    /// Explicitly release this lease now instead of waiting for [`Drop`].
    pub fn release(mut self) {
        self.release_once();
    }

    fn release_once(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        debug_assert!(guard.active_orphans >= 1, "orphan count underflow");
        debug_assert!(
            guard.active_buffer_bytes >= self.buffered_bytes,
            "orphan buffer bytes underflow"
        );
        guard.active_orphans = guard.active_orphans.saturating_sub(1);
        guard.active_buffer_bytes = guard
            .active_buffer_bytes
            .saturating_sub(self.buffered_bytes);
        if let Some(count) = guard.per_user.get_mut(&self.user_id) {
            debug_assert!(*count >= 1, "per-user orphan count underflow");
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_user.remove(&self.user_id);
            }
        }
    }
}

impl Drop for OrphanLease {
    fn drop(&mut self) {
        self.release_once();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    fn sid(byte: u8) -> SessionId {
        SessionId([byte; 16])
    }

    fn uid(byte: u8) -> UserId {
        [byte; 8]
    }

    /// Scenario 1: A stale `ReapTicket` from before resume CANNOT delete a resumed `Active`
    /// session, nor a session that later detaches again at a newer generation.
    #[test]
    fn stale_reap_ticket_cannot_delete_resumed_session() {
        let mut lc = SessionLifecycle::new(sid(1), uid(1));
        lc.activate(1).unwrap();
        let stale_ticket = lc.detach(Instant::now() + Duration::from_secs(30)).unwrap();
        assert_eq!(lc.state(), SessionState::Detached);

        let res = lc.begin_resume(2).unwrap();
        assert_eq!(lc.state(), SessionState::Resuming);
        // Reaping while resume is actively in flight must fail.
        assert!(!lc.try_reap(stale_ticket));
        assert_eq!(lc.state(), SessionState::Resuming);

        lc.commit_resume(res).unwrap();
        assert_eq!(lc.state(), SessionState::Active);
        assert_eq!(lc.active_epoch(), 2);
        assert!(lc.generation() > stale_ticket.generation);

        // Delayed reap timer fires with pre-resume ticket -> MUST be rejected.
        assert!(!lc.try_reap(stale_ticket));
        assert_eq!(lc.state(), SessionState::Active);

        // Even after detaching a second time, the old ticket from detach #1 STILL cannot reap!
        let fresh_ticket = lc.detach(Instant::now() + Duration::from_secs(30)).unwrap();
        assert_ne!(fresh_ticket.generation, stale_ticket.generation);
        assert!(!lc.try_reap(stale_ticket));
        assert_eq!(lc.state(), SessionState::Detached);

        // Only the fresh ticket for the current generation can reap.
        assert!(lc.try_reap(fresh_ticket));
        assert_eq!(lc.state(), SessionState::Expired);
    }

    /// Scenario 2: Concurrent `begin_resume` calls reject the second caller with
    /// `LifecycleError::ResumeInProgress`, never creating two active instances.
    #[test]
    fn concurrent_begin_resume_rejects_second_caller() {
        let mut lc = SessionLifecycle::new(sid(2), uid(2));
        lc.activate(1).unwrap();
        lc.detach(Instant::now() + Duration::from_secs(30)).unwrap();

        let first = lc.begin_resume(2).unwrap();
        assert_eq!(lc.state(), SessionState::Resuming);
        assert!(lc.has_pending_resume());

        let second = lc.begin_resume(2);
        assert_eq!(second, Err(LifecycleError::ResumeInProgress));
        let third = lc.begin_resume(3);
        assert_eq!(third, Err(LifecycleError::ResumeInProgress));

        // Only the holder of `first` can commit, and committing twice is rejected.
        lc.commit_resume(first).unwrap();
        assert_eq!(lc.state(), SessionState::Active);
        assert_eq!(lc.active_epoch(), 2);
        assert_eq!(
            lc.commit_resume(first),
            Err(LifecycleError::StaleReservation)
        );
    }

    /// Scenario 3: A revoked session CANNOT reactivate or resume even with a valid prior
    /// reservation or from `Connecting` / `Detached` / `Resuming`.
    #[test]
    fn revoked_session_cannot_reactivate_or_resume() {
        // Case A: Revoked while `Resuming` with an otherwise valid reservation in hand.
        let mut lc = SessionLifecycle::new(sid(3), uid(3));
        lc.activate(1).unwrap();
        let ticket = lc.detach(Instant::now() + Duration::from_secs(30)).unwrap();
        let reservation = lc.begin_resume(2).unwrap();

        lc.revoke();
        assert!(lc.is_revoked());
        assert_eq!(lc.state(), SessionState::Closed);
        assert!(!lc.has_pending_resume());

        assert_eq!(lc.commit_resume(reservation), Err(LifecycleError::Revoked));
        assert_eq!(lc.abort_resume(reservation), Err(LifecycleError::Revoked));
        assert_eq!(lc.begin_resume(3), Err(LifecycleError::Revoked));
        assert_eq!(lc.activate(3), Err(LifecycleError::Revoked));
        assert!(!lc.try_reap(ticket));
        assert_eq!(lc.state(), SessionState::Closed);

        // Case B: Revoked while `Connecting` before activation.
        let mut connecting = SessionLifecycle::new(sid(4), uid(3));
        connecting.revoke();
        assert!(connecting.is_revoked());
        assert_eq!(connecting.state(), SessionState::Closed);
        assert_eq!(connecting.activate(0), Err(LifecycleError::Revoked));
        assert_eq!(connecting.begin_resume(1), Err(LifecycleError::Revoked));
    }

    /// Scenario 4: Failed resume (`abort_resume`) frees the reservation and orphan lease
    /// exactly once; double-abort returns `StaleReservation` and never underflows counters.
    #[test]
    fn failed_resume_frees_reservation_and_orphan_lease_exactly_once() {
        let limiter = OrphanLimiter::new(4, 2, 1024 * 1024, Duration::from_secs(45));
        let user = uid(4);
        let mut lc = SessionLifecycle::new(sid(5), user);
        lc.set_buffered_bytes(16 * 1024);
        lc.activate(1).unwrap();
        let ticket = lc.detach(Instant::now() + Duration::from_secs(45)).unwrap();

        let mut lease_slot = Some(limiter.try_admit(user, lc.buffered_bytes()).unwrap());
        assert_eq!(limiter.active_orphans(), 1);
        assert_eq!(limiter.user_orphans(user), 1);
        assert_eq!(limiter.active_buffer_bytes(), 16 * 1024);

        let res1 = lc.begin_resume(2).unwrap();
        assert_eq!(lc.state(), SessionState::Resuming);

        // First abort succeeds and releases both reservation and orphan lease.
        lc.abort_resume(res1).unwrap();
        if let Some(lease) = lease_slot.take() {
            limiter.release(lease);
        }
        assert_eq!(lc.state(), SessionState::Detached);
        assert!(!lc.has_pending_resume());
        assert_eq!(limiter.active_orphans(), 0);
        assert_eq!(limiter.user_orphans(user), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);

        // Double-abort MUST fail with `StaleReservation` and MUST NOT underflow counters.
        assert_eq!(lc.abort_resume(res1), Err(LifecycleError::StaleReservation));
        assert!(lease_slot.is_none());
        assert_eq!(limiter.active_orphans(), 0);
        assert_eq!(limiter.user_orphans(user), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);

        // A retry reservation gets a distinct `reservation_id`, so stale `res1` cannot abort it.
        let res2 = lc.begin_resume(2).unwrap();
        assert_ne!(res1.reservation_id(), res2.reservation_id());
        assert_eq!(lc.abort_resume(res1), Err(LifecycleError::StaleReservation));
        assert_eq!(
            lc.commit_resume(res1),
            Err(LifecycleError::StaleReservation)
        );
        assert_eq!(lc.state(), SessionState::Resuming);

        // Aborting `res2` returns to `Detached`, and the original `ticket` can still reap cleanly.
        lc.abort_resume(res2).unwrap();
        assert_eq!(lc.state(), SessionState::Detached);
        assert!(lc.try_reap(ticket));
        assert_eq!(lc.state(), SessionState::Expired);
    }

    /// Scenario 4b: Dropping an `OrphanLease` on an error path automatically frees resources
    /// exactly once without explicit `release()`.
    #[test]
    fn orphan_lease_drop_releases_exactly_once() {
        let limiter = OrphanLimiter::new(2, 2, 64 * 1024, Duration::from_secs(30));
        let user = uid(9);
        {
            let lease = limiter.try_admit(user, 32 * 1024).unwrap();
            assert_eq!(limiter.active_orphans(), 1);
            assert_eq!(limiter.user_orphans(user), 1);
            assert_eq!(limiter.active_buffer_bytes(), 32 * 1024);
            drop(lease);
        }
        assert_eq!(limiter.active_orphans(), 0);
        assert_eq!(limiter.user_orphans(user), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);
    }

    /// Scenario 5: Exceeding `OrphanLimiter` total, per-user, and buffer limits cleanly rejects
    /// without leaking or leaving dangling state.
    #[test]
    fn orphan_limiter_enforces_total_per_user_and_buffer_caps() {
        let limiter = OrphanLimiter::new(3, 2, 1000, Duration::from_secs(45));
        let u1 = uid(1);
        let u2 = uid(2);
        let u3 = uid(3);

        // Per-user cap (2): third session for u1 must fail without altering counters.
        let l1 = limiter.try_admit(u1, 200).unwrap();
        let l2 = limiter.try_admit(u1, 200).unwrap();
        assert_eq!(
            limiter.try_admit(u1, 100).unwrap_err(),
            LifecycleError::OrphanPerUserLimitExceeded {
                user_id: u1,
                active: 2,
                limit: 2,
            }
        );
        assert_eq!(limiter.active_orphans(), 2);
        assert_eq!(limiter.user_orphans(u1), 2);
        assert_eq!(limiter.active_buffer_bytes(), 400);

        // Buffer byte cap (1000): 400 + 601 > 1000 must fail cleanly; usize::MAX overflow also rejected.
        assert_eq!(
            limiter.try_admit(u2, 601).unwrap_err(),
            LifecycleError::OrphanBufferLimitExceeded {
                active: 400,
                requested: 601,
                limit: 1000,
            }
        );
        assert_eq!(
            limiter.try_admit(u2, usize::MAX).unwrap_err(),
            LifecycleError::OrphanBufferLimitExceeded {
                active: 400,
                requested: usize::MAX,
                limit: 1000,
            }
        );
        assert_eq!(limiter.active_orphans(), 2);
        assert_eq!(limiter.user_orphans(u2), 0);
        assert_eq!(limiter.active_buffer_bytes(), 400);

        // Admitting exactly up to total cap (3) and buffer cap (1000) succeeds.
        let l3 = limiter.try_admit(u2, 600).unwrap();
        assert_eq!(limiter.active_orphans(), 3);
        assert_eq!(limiter.active_buffer_bytes(), 1000);

        // Total cap (3): u3 must be rejected cleanly.
        assert_eq!(
            limiter.try_admit(u3, 0).unwrap_err(),
            LifecycleError::OrphanTotalLimitExceeded {
                active: 3,
                limit: 3,
            }
        );
        assert_eq!(limiter.active_orphans(), 3);
        assert_eq!(limiter.user_orphans(u3), 0);

        // Releasing all leases restores every counter to zero with no dangling entries.
        limiter.release(l1);
        assert_eq!(limiter.active_orphans(), 2);
        assert_eq!(limiter.user_orphans(u1), 1);
        assert_eq!(limiter.active_buffer_bytes(), 800);

        limiter.release(l2);
        limiter.release(l3);
        assert_eq!(limiter.active_orphans(), 0);
        assert_eq!(limiter.user_orphans(u1), 0);
        assert_eq!(limiter.user_orphans(u2), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);
    }

    /// Scenario 6: Full happy-path transitions including `Draining -> Closed` and
    /// `Detached -> Expired -> Closed`.
    #[test]
    fn happy_path_drain_and_expire_transitions() {
        // Path A: Connecting -> Active -> Detached -> Resuming -> Active -> Draining -> Closed.
        let mut lc_drain = SessionLifecycle::new(sid(10), uid(10));
        assert_eq!(lc_drain.state(), SessionState::Connecting);
        assert!(!lc_drain.is_terminal());

        lc_drain.activate(0).unwrap();
        assert_eq!(lc_drain.state(), SessionState::Active);
        assert_eq!(lc_drain.active_epoch(), 0);

        let ticket = lc_drain
            .detach(Instant::now() + Duration::from_secs(45))
            .unwrap();
        assert_eq!(lc_drain.state(), SessionState::Detached);
        assert_eq!(lc_drain.current_reap_ticket(), Some(ticket));

        let res = lc_drain.begin_resume(1).unwrap();
        assert_eq!(lc_drain.state(), SessionState::Resuming);
        lc_drain.commit_resume(res).unwrap();
        assert_eq!(lc_drain.state(), SessionState::Active);
        assert_eq!(lc_drain.active_epoch(), 1);
        assert_eq!(lc_drain.reap_deadline(), None);

        lc_drain.begin_drain().unwrap();
        assert_eq!(lc_drain.state(), SessionState::Draining);
        assert_eq!(
            lc_drain.begin_resume(2),
            Err(LifecycleError::InvalidTransition {
                from: SessionState::Draining,
                to: SessionState::Resuming,
            })
        );
        lc_drain.complete_drain().unwrap();
        assert_eq!(lc_drain.state(), SessionState::Closed);
        assert!(lc_drain.is_terminal());
        assert_eq!(lc_drain.begin_resume(2), Err(LifecycleError::SessionClosed));

        // Path B: Connecting -> Active -> Detached -> Expired -> Closed.
        let mut lc_expire = SessionLifecycle::new(sid(11), uid(11));
        lc_expire.activate(1).unwrap();
        let deadline = Instant::now() + Duration::from_secs(45);
        let ticket = lc_expire.detach(deadline).unwrap();
        assert!(!lc_expire.is_reap_due(deadline - Duration::from_secs(1)));
        assert!(lc_expire.is_reap_due(deadline));

        assert!(lc_expire.try_reap(ticket));
        assert_eq!(lc_expire.state(), SessionState::Expired);
        assert!(lc_expire.is_terminal());
        assert_eq!(
            lc_expire.begin_resume(2),
            Err(LifecycleError::SessionExpired)
        );
        // Double reap is a clean no-op.
        assert!(!lc_expire.try_reap(ticket));

        lc_expire.close().unwrap();
        assert_eq!(lc_expire.state(), SessionState::Closed);
        assert_eq!(lc_expire.close(), Err(LifecycleError::SessionClosed));
    }

    #[test]
    fn cross_session_tickets_and_stale_epochs_rejected() {
        let mut s1 = SessionLifecycle::new(sid(20), uid(1));
        let mut s2 = SessionLifecycle::new(sid(21), uid(1));
        s1.activate(5).unwrap();
        s2.activate(5).unwrap();

        let t1 = s1.detach(Instant::now() + Duration::from_secs(30)).unwrap();
        let _t2 = s2.detach(Instant::now() + Duration::from_secs(30)).unwrap();

        // Ticket from s1 must NEVER reap s2 even when generations happen to match.
        assert_eq!(t1.generation, s2.generation());
        assert!(!s2.try_reap(t1));
        assert_eq!(s2.state(), SessionState::Detached);

        // Non-monotonic epochs are rejected without mutating state.
        assert_eq!(
            s1.begin_resume(5),
            Err(LifecycleError::StaleEpoch {
                current: 5,
                provided: 5,
            })
        );
        assert_eq!(
            s1.begin_resume(4),
            Err(LifecycleError::StaleEpoch {
                current: 5,
                provided: 4,
            })
        );
        assert_eq!(s1.state(), SessionState::Detached);

        // Reservation from s1 cannot be committed or aborted on s2.
        let r1 = s1.begin_resume(6).unwrap();
        assert_eq!(
            s2.commit_resume(r1),
            Err(LifecycleError::SessionMismatch {
                expected: sid(21),
                got: sid(20),
            })
        );
        assert_eq!(
            s2.abort_resume(r1),
            Err(LifecycleError::SessionMismatch {
                expected: sid(21),
                got: sid(20),
            })
        );
    }

    #[test]
    fn orphan_lease_buffer_updates_respect_budget() {
        let limiter = OrphanLimiter::new(4, 4, 1024, Duration::from_secs(30));
        let mut lease = limiter.try_admit(uid(7), 512).unwrap();
        assert_eq!(limiter.active_buffer_bytes(), 512);

        lease.try_update_buffered_bytes(1024).unwrap();
        assert_eq!(lease.buffered_bytes(), 1024);
        assert_eq!(limiter.active_buffer_bytes(), 1024);

        assert_eq!(
            lease.try_update_buffered_bytes(1025),
            Err(LifecycleError::OrphanBufferLimitExceeded {
                active: 1024,
                requested: 1,
                limit: 1024,
            })
        );
        assert_eq!(limiter.active_buffer_bytes(), 1024);

        lease.try_update_buffered_bytes(256).unwrap();
        assert_eq!(limiter.active_buffer_bytes(), 256);

        lease.release();
        assert_eq!(limiter.active_buffer_bytes(), 0);
        assert_eq!(limiter.active_orphans(), 0);
    }

    #[test]
    fn session_state_serde_roundtrip() {
        let states = [
            SessionState::Connecting,
            SessionState::Active,
            SessionState::Detached,
            SessionState::Resuming,
            SessionState::Draining,
            SessionState::Expired,
            SessionState::Closed,
        ];
        for state in states {
            let json = serde_json::to_string(&state).unwrap();
            let decoded: SessionState = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, state);
            assert_eq!(json, format!("\"{}\"", state));
        }
    }

    #[test]
    fn orphan_limiter_concurrent_admission_never_exceeds_caps() {
        let limiter = OrphanLimiter::new(8, 2, 8 * 1024, Duration::from_secs(30));
        let threads = 16;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);

        for i in 0..threads {
            let lim = limiter.clone();
            let bar = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let user = uid((i % 6) as u8);
                bar.wait();
                let lease = lim.try_admit(user, 1024);
                assert!(lim.active_orphans() <= 8);
                assert!(lim.active_buffer_bytes() <= 8 * 1024);
                assert!(lim.user_orphans(user) <= 2);
                // Keep lease alive across a second barrier so admissions overlap.
                bar.wait();
                let admitted = lease.is_ok();
                drop(lease);
                admitted
            }));
        }

        let admitted_count: usize = handles
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(admitted_count, 8);
        assert_eq!(limiter.active_orphans(), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);
    }
}
