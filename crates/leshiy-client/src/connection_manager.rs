//! Unified [`ConnectionManager`] implementing TrustTunnel-inspired staggered transport racing
//! with bounded concurrency, typed [`ConnectionFailure`] handling, instant cancellation, and
//! [`DecisionLog`] instrumentation.
//!
//! ## Safety & Security Invariants
//! - **Never replays user data**: racing operates strictly at the transport handshake / control
//!   tunnel establishment layer; application stream payloads are never duplicated.
//! - **Never weakens authentication or certificate verification**: [`ConnectionFailure::AuthenticationFailed`]
//!   and [`ConnectionFailure::CertificateMismatch`] abort the entire race immediately without
//!   falling back to lower-priority or alternative paths.
//! - **Bounded concurrency**: at most `max_concurrent` (default `2`) transport dials run at once,
//!   preventing burst-triggered DPI freezes.

use crate::failure::ConnectionFailure;
use crate::health::{DecisionEvent, DecisionLog, TransportKind};
use crate::ladder::AegisTier;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

/// Default total wall-clock budget for a staggered transport race (8 seconds).
pub const DEFAULT_DIAL_BUDGET_TOTAL: Duration = Duration::from_secs(8);
/// Default delay before launching the next fallback candidate if the primary hasn't connected (600ms).
pub const DEFAULT_DIAL_STAGGER_DELAY: Duration = Duration::from_millis(600);
/// Default maximum number of concurrent transport dial attempts (2).
pub const DEFAULT_DIAL_MAX_CONCURRENT: usize = 2;

/// Timing and concurrency budget governing [`ConnectionManager::race_transports`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialBudget {
    /// Total deadline for the entire race across all candidates (default `8s`).
    pub total: Duration,
    /// Delay before starting the next candidate when the active attempt is slow (default `600ms`).
    pub stagger_delay: Duration,
    /// Maximum simultaneous in-flight dial attempts (default `2`, clamped to `>= 1`).
    pub max_concurrent: usize,
}

impl Default for DialBudget {
    fn default() -> Self {
        Self {
            total: DEFAULT_DIAL_BUDGET_TOTAL,
            stagger_delay: DEFAULT_DIAL_STAGGER_DELAY,
            max_concurrent: DEFAULT_DIAL_MAX_CONCURRENT,
        }
    }
}

/// Candidate transport entry participating in a staggered race.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportCandidate {
    /// Human-readable transport identifier (e.g. `"l1_quic_v2"`, `"l2_reality"`).
    pub name: String,
    /// Optional AEGIS ladder tier associated with this candidate.
    pub tier: Option<AegisTier>,
    /// Underlying TCP or UDP transport layer.
    pub transport_kind: TransportKind,
    /// Selection priority (lower value = tried first).
    pub priority: u32,
}

impl TransportCandidate {
    pub fn new(name: impl Into<String>, transport_kind: TransportKind, priority: u32) -> Self {
        Self {
            name: name.into(),
            tier: None,
            transport_kind,
            priority,
        }
    }

    pub fn from_tier(tier: AegisTier, priority: u32) -> Self {
        let transport_kind = match tier {
            AegisTier::L1QuicV2 | AegisTier::L4DnsEmergency => TransportKind::Udp,
            AegisTier::L2Reality | AegisTier::L3MicroPool => TransportKind::Tcp,
        };
        Self {
            name: tier.as_str().to_string(),
            tier: Some(tier),
            transport_kind,
            priority,
        }
    }
}

/// Terminal disposition of a single candidate in a [`ConnectionManager::race_transports`] run.
///
/// Explicitly distinguishes candidates that never started, lost a race to a faster winner,
/// exceeded the race deadline, returned an explicit [`ConnectionFailure`], or were stopped by
/// external cancellation so callers never conflate a cancelled loser with a proven blackout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateStatus {
    /// Candidate was never spawned before the race ended or aborted.
    NotStarted,
    /// Candidate completed successfully after the recorded duration.
    Succeeded(Duration),
    /// Candidate was still in-flight and was aborted because another candidate won first.
    CancelledByWinner,
    /// Candidate was still in-flight when the race's total dial budget expired.
    TimedOut,
    /// Candidate completed with an explicit [`ConnectionFailure`] (including its own timeout).
    ExplicitError(ConnectionFailure),
    /// Candidate was in-flight and stopped due to external cancellation or a fatal route abort.
    CancelledExternally,
}

impl CandidateStatus {
    fn to_compat_outcome(self) -> std::result::Result<Duration, ConnectionFailure> {
        match self {
            Self::Succeeded(elapsed) => Ok(elapsed),
            Self::ExplicitError(failure) => Err(failure),
            Self::TimedOut => Err(ConnectionFailure::Timeout),
            Self::NotStarted | Self::CancelledByWinner | Self::CancelledExternally => {
                Err(ConnectionFailure::UserCancelled)
            }
        }
    }
}

/// Per-candidate outcome recorded during a race.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRecord {
    pub candidate_name: String,
    pub outcome: std::result::Result<Duration, ConnectionFailure>,
    pub status: CandidateStatus,
    /// Wall-clock dwell time this candidate spent in-flight (`None` if [`CandidateStatus::NotStarted`]).
    pub dwell_elapsed: Option<Duration>,
}

impl AttemptRecord {
    fn from_status(
        candidate_name: String,
        status: CandidateStatus,
        dwell_elapsed: Option<Duration>,
    ) -> Self {
        Self {
            candidate_name,
            outcome: status.to_compat_outcome(),
            status,
            dwell_elapsed,
        }
    }
}

/// Winning result returned by [`ConnectionManager::race_transports`].
#[derive(Debug)]
pub struct RaceOutcome<T> {
    pub value: T,
    pub winner_index: usize,
    pub winner_name: String,
    pub elapsed: Duration,
    pub attempts: Vec<AttemptRecord>,
}

impl<T> RaceOutcome<T> {
    /// Look up the full [`AttemptRecord`] recorded for `name` in this race.
    pub fn attempt_of(&self, name: &str) -> Option<&AttemptRecord> {
        self.attempts.iter().find(|a| a.candidate_name == name)
    }

    /// Look up the final [`CandidateStatus`] recorded for `name` in this race.
    pub fn status_of(&self, name: &str) -> Option<CandidateStatus> {
        self.attempt_of(name).map(|a| a.status)
    }
}

/// Error returned when no candidate succeeded within [`DialBudget`] or a fatal/cancel condition
/// aborted the race.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaceError {
    pub primary_failure: ConnectionFailure,
    pub attempts: Vec<AttemptRecord>,
    pub elapsed: Duration,
}

impl RaceError {
    /// Look up the full [`AttemptRecord`] recorded for `name` in this race.
    pub fn attempt_of(&self, name: &str) -> Option<&AttemptRecord> {
        self.attempts.iter().find(|a| a.candidate_name == name)
    }

    /// Look up the final [`CandidateStatus`] recorded for `name` in this race.
    pub fn status_of(&self, name: &str) -> Option<CandidateStatus> {
        self.attempt_of(name).map(|a| a.status)
    }
}

/// Cloneable, race-free cancellation handle for aborting in-flight dials immediately.
#[derive(Clone, Debug)]
pub struct CancelToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    /// Trigger cancellation, immediately waking every waiter.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if [`Self::cancel`] has already been called.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Resolves immediately if already cancelled, or as soon as [`Self::cancel`] is called.
    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        let _ = rx.wait_for(|&v| v).await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    NotStarted,
    InFlight,
    Finished(CandidateStatus),
}

type InFlightOutcome<T> = (
    usize,
    usize,
    String,
    Instant,
    std::result::Result<T, ConnectionFailure>,
);

/// Unified connection coordinator managing staggered fallback racing and decision telemetry.
#[derive(Clone, Debug)]
pub struct ConnectionManager {
    budget: DialBudget,
    decision_log: Arc<Mutex<DecisionLog>>,
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new(DialBudget::default())
    }
}

impl ConnectionManager {
    pub fn new(budget: DialBudget) -> Self {
        Self {
            budget: DialBudget {
                max_concurrent: budget.max_concurrent.max(1),
                ..budget
            },
            decision_log: Arc::new(Mutex::new(DecisionLog::new())),
        }
    }

    pub fn with_decision_log(budget: DialBudget, decision_log: Arc<Mutex<DecisionLog>>) -> Self {
        Self {
            budget: DialBudget {
                max_concurrent: budget.max_concurrent.max(1),
                ..budget
            },
            decision_log,
        }
    }

    pub fn budget(&self) -> DialBudget {
        self.budget
    }

    pub fn decision_log(&self) -> Arc<Mutex<DecisionLog>> {
        Arc::clone(&self.decision_log)
    }

    fn record_decision(
        &self,
        reason_code: &str,
        summary: String,
        server_id: Option<String>,
        previous_server_id: Option<String>,
    ) {
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut log = self.decision_log.lock().unwrap_or_else(|e| e.into_inner());
        log.push(DecisionEvent {
            timestamp_unix,
            summary,
            reason_code: reason_code.to_string(),
            server_id,
            previous_server_id,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_remaining(
        &self,
        ordered: &[(usize, TransportCandidate)],
        slot_states: &mut [SlotState],
        slot_started_at: &[Option<Instant>],
        attempts: &mut Vec<AttemptRecord>,
        in_flight_status: CandidateStatus,
        winner_name: Option<&str>,
        not_started_reason: &str,
    ) {
        let now = Instant::now();
        for (pos, (_orig_idx, cand)) in ordered.iter().enumerate() {
            match slot_states[pos] {
                SlotState::Finished(_) => {}
                SlotState::InFlight => {
                    let dwell =
                        slot_started_at[pos].map(|started| now.saturating_duration_since(started));
                    slot_states[pos] = SlotState::Finished(in_flight_status);
                    attempts.push(AttemptRecord::from_status(
                        cand.name.clone(),
                        in_flight_status,
                        dwell,
                    ));
                    match in_flight_status {
                        CandidateStatus::CancelledByWinner => {
                            let winner = winner_name.unwrap_or("другой транспорт");
                            self.record_decision(
                                "candidate_cancelled_by_winner",
                                format!("Транспорт {} отменён из-за победы {winner}", cand.name),
                                Some(cand.name.clone()),
                                winner_name.map(ToOwned::to_owned),
                            );
                        }
                        CandidateStatus::TimedOut => {
                            self.record_decision(
                                "candidate_timed_out",
                                format!(
                                    "Транспорт {} не ответил к общему дедлайну ({} мс)",
                                    cand.name,
                                    self.budget.total.as_millis()
                                ),
                                Some(cand.name.clone()),
                                None,
                            );
                        }
                        CandidateStatus::CancelledExternally => {
                            self.record_decision(
                                "candidate_cancelled_externally",
                                format!("Попытка {} остановлена внешней отменой", cand.name),
                                Some(cand.name.clone()),
                                None,
                            );
                        }
                        CandidateStatus::NotStarted
                        | CandidateStatus::Succeeded(_)
                        | CandidateStatus::ExplicitError(_) => {}
                    }
                }
                SlotState::NotStarted => {
                    slot_states[pos] = SlotState::Finished(CandidateStatus::NotStarted);
                    attempts.push(AttemptRecord::from_status(
                        cand.name.clone(),
                        CandidateStatus::NotStarted,
                        None,
                    ));
                    self.record_decision(
                        "candidate_not_started",
                        format!(
                            "Транспорт {} не запускался ({not_started_reason})",
                            cand.name
                        ),
                        Some(cand.name.clone()),
                        winner_name.map(ToOwned::to_owned),
                    );
                }
            }
        }
    }

    /// Race ordered transport candidates using TrustTunnel-style staggered fallback:
    ///
    /// 1. Starts the highest-priority candidate first.
    /// 2. Launches the next candidate (up to `max_concurrent`, default `2`) as soon as either
    ///    `stagger_delay` elapses OR an active attempt hits an immediate hard failure
    ///    (`AddressUnreachable` / `ServerUnavailable`) or leaves zero in-flight tasks.
    /// 3. Aborts and drops every losing task as soon as the first verified winner succeeds,
    ///    recording in-flight losers as [`CandidateStatus::CancelledByWinner`] and unstarted
    ///    candidates as [`CandidateStatus::NotStarted`].
    /// 4. Aborts immediately on `UserCancelled`, `AuthenticationFailed`, `CertificateMismatch`,
    ///    or `InvalidConfiguration` — never downgrading to weaker/alternate paths on security errors.
    pub async fn race_transports<T, F, Fut>(
        &self,
        candidates: Vec<TransportCandidate>,
        cancel: CancelToken,
        dial_fn: F,
    ) -> std::result::Result<RaceOutcome<T>, RaceError>
    where
        T: Send + 'static,
        F: Fn(TransportCandidate) -> Fut,
        Fut: Future<Output = std::result::Result<T, ConnectionFailure>> + Send + 'static,
    {
        let race_start = Instant::now();

        // Preserve original index on priority ties so deterministic ordering is guaranteed.
        let mut ordered: Vec<(usize, TransportCandidate)> =
            candidates.into_iter().enumerate().collect();
        ordered.sort_by_key(|(orig_idx, c)| (c.priority, *orig_idx));

        let mut attempts = Vec::with_capacity(ordered.len());
        let mut slot_states = vec![SlotState::NotStarted; ordered.len()];
        let mut slot_started_at: Vec<Option<Instant>> = vec![None; ordered.len()];

        if cancel.is_cancelled() {
            self.finalize_remaining(
                &ordered,
                &mut slot_states,
                &slot_started_at,
                &mut attempts,
                CandidateStatus::CancelledExternally,
                None,
                "отменено до запуска",
            );
            self.record_decision(
                "user_cancelled",
                "Подключение отменено пользователем до запуска транспортов".into(),
                None,
                None,
            );
            return Err(RaceError {
                primary_failure: ConnectionFailure::UserCancelled,
                attempts,
                elapsed: race_start.elapsed(),
            });
        }

        if ordered.is_empty() {
            self.record_decision(
                "invalid_configuration",
                "Нет доступных транспортных кандидатов для подключения".into(),
                None,
                None,
            );
            return Err(RaceError {
                primary_failure: ConnectionFailure::InvalidConfiguration,
                attempts,
                elapsed: race_start.elapsed(),
            });
        }

        let max_concurrent = self.budget.max_concurrent.max(1);
        let total_deadline = race_start + self.budget.total;
        let mut in_flight: JoinSet<InFlightOutcome<T>> = JoinSet::new();
        let mut in_flight_slots: HashMap<tokio::task::Id, usize> = HashMap::new();

        let mut next_pos = 0usize;
        let mut stagger_deadline: Option<Instant> = None;
        let mut first_failure: Option<ConnectionFailure> = None;
        let mut last_failure: Option<ConnectionFailure> = None;

        // Launch highest-priority candidate immediately.
        let first_pos = next_pos;
        let (first_idx, first_cand) = ordered[first_pos].clone();
        next_pos += 1;
        slot_states[first_pos] = SlotState::InFlight;
        slot_started_at[first_pos] = Some(Instant::now());
        let handle = spawn_candidate(&mut in_flight, first_pos, first_idx, first_cand, &dial_fn);
        in_flight_slots.insert(handle.id(), first_pos);
        if next_pos < ordered.len() {
            stagger_deadline = Some(Instant::now() + self.budget.stagger_delay);
        }

        while !in_flight.is_empty() || next_pos < ordered.len() {
            // If all in-flight attempts completed and more candidates remain, launch next right away.
            if in_flight.is_empty() && next_pos < ordered.len() {
                let pos = next_pos;
                let (idx, cand) = ordered[pos].clone();
                next_pos += 1;
                slot_states[pos] = SlotState::InFlight;
                slot_started_at[pos] = Some(Instant::now());
                let handle = spawn_candidate(&mut in_flight, pos, idx, cand, &dial_fn);
                in_flight_slots.insert(handle.id(), pos);
                stagger_deadline = if next_pos < ordered.len() {
                    Some(Instant::now() + self.budget.stagger_delay)
                } else {
                    None
                };
            }

            let can_stagger_launch = stagger_deadline.is_some()
                && next_pos < ordered.len()
                && in_flight.len() < max_concurrent;
            let stagger_target = stagger_deadline.unwrap_or(total_deadline);

            tokio::select! {
                biased;

                () = cancel.cancelled() => {
                    in_flight.shutdown().await;
                    self.finalize_remaining(
                        &ordered,
                        &mut slot_states,
                        &slot_started_at,
                        &mut attempts,
                        CandidateStatus::CancelledExternally,
                        None,
                        "отменено пользователем",
                    );
                    self.record_decision(
                        "user_cancelled",
                        "Подключение отменено пользователем; все попытки остановлены".into(),
                        None,
                        None,
                    );
                    return Err(RaceError {
                        primary_failure: ConnectionFailure::UserCancelled,
                        attempts,
                        elapsed: race_start.elapsed(),
                    });
                }

                () = tokio::time::sleep_until(total_deadline) => {
                    in_flight.shutdown().await;
                    let failure = ConnectionFailure::Timeout;
                    self.finalize_remaining(
                        &ordered,
                        &mut slot_states,
                        &slot_started_at,
                        &mut attempts,
                        CandidateStatus::TimedOut,
                        None,
                        "исчерпан общий бюджет подключения",
                    );
                    self.record_decision(
                        "dial_budget_exhausted",
                        format!(
                            "Исчерпан бюджет подключения ({} мс)",
                            self.budget.total.as_millis()
                        ),
                        None,
                        None,
                    );
                    return Err(RaceError {
                        primary_failure: failure,
                        attempts,
                        elapsed: race_start.elapsed(),
                    });
                }

                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    match joined {
                        Ok((pos, winner_idx, winner_name, started, Ok(value))) => {
                            let cand_elapsed = started.elapsed();
                            let status = CandidateStatus::Succeeded(cand_elapsed);
                            slot_states[pos] = SlotState::Finished(status);
                            attempts.push(AttemptRecord::from_status(
                                winner_name.clone(),
                                status,
                                Some(cand_elapsed),
                            ));
                            // Cancel and cleanly drop all losing in-flight tasks.
                            in_flight.shutdown().await;
                            let not_started_ctx = format!("победил {winner_name}");
                            self.finalize_remaining(
                                &ordered,
                                &mut slot_states,
                                &slot_started_at,
                                &mut attempts,
                                CandidateStatus::CancelledByWinner,
                                Some(&winner_name),
                                &not_started_ctx,
                            );
                            self.record_decision(
                                "transport_selected",
                                format!(
                                    "Транспорт {winner_name} подключён за {} мс",
                                    cand_elapsed.as_millis()
                                ),
                                Some(winner_name.clone()),
                                None,
                            );
                            return Ok(RaceOutcome {
                                value,
                                winner_index: winner_idx,
                                winner_name,
                                elapsed: race_start.elapsed(),
                                attempts,
                            });
                        }
                        Ok((pos, _idx, name, started, Err(failure))) => {
                            let status = CandidateStatus::ExplicitError(failure);
                            slot_states[pos] = SlotState::Finished(status);
                            attempts.push(AttemptRecord::from_status(
                                name.clone(),
                                status,
                                Some(started.elapsed()),
                            ));

                            // Security / config / user-cancel errors abort immediately — NEVER
                            // fall back across failed auth or certificate validation.
                            if failure.is_fatal_for_route() {
                                in_flight.shutdown().await;
                                let fatal_ctx = format!("критическая ошибка {name}: {}", failure.as_str());
                                self.finalize_remaining(
                                    &ordered,
                                    &mut slot_states,
                                    &slot_started_at,
                                    &mut attempts,
                                    CandidateStatus::CancelledExternally,
                                    None,
                                    &fatal_ctx,
                                );
                                self.record_decision(
                                    "fatal_transport_failure",
                                    format!(
                                        "Критическая ошибка транспорта {name} ({}): перебор остановлен",
                                        failure.as_str()
                                    ),
                                    Some(name),
                                    None,
                                );
                                return Err(RaceError {
                                    primary_failure: failure,
                                    attempts,
                                    elapsed: race_start.elapsed(),
                                });
                            }

                            if failure == ConnectionFailure::Timeout {
                                self.record_decision(
                                    "candidate_timed_out",
                                    format!("Транспорт {name} не ответил к своему дедлайну (timeout)"),
                                    Some(name.clone()),
                                    None,
                                );
                            } else {
                                self.record_decision(
                                    "candidate_error",
                                    format!(
                                        "Транспорт {name} завершился явной ошибкой ({})",
                                        failure.as_str()
                                    ),
                                    Some(name.clone()),
                                    None,
                                );
                            }

                            if first_failure.is_none() {
                                first_failure = Some(failure);
                            }
                            last_failure = Some(failure);

                            // Immediate fallback on hard failure or whenever no attempt remains
                            // in-flight (or stagger delay has already elapsed while slot was full).
                            let stagger_due = stagger_deadline
                                .is_some_and(|d| Instant::now() >= d);
                            let launch_immediately = next_pos < ordered.len()
                                && in_flight.len() < max_concurrent
                                && (failure.is_immediate_hard_failure()
                                    || in_flight.is_empty()
                                    || stagger_due);
                            if launch_immediately {
                                let pos = next_pos;
                                let (idx, cand) = ordered[pos].clone();
                                let next_name = cand.name.clone();
                                next_pos += 1;
                                slot_states[pos] = SlotState::InFlight;
                                slot_started_at[pos] = Some(Instant::now());
                                let handle = spawn_candidate(&mut in_flight, pos, idx, cand, &dial_fn);
                                in_flight_slots.insert(handle.id(), pos);
                                stagger_deadline = if next_pos < ordered.len() {
                                    Some(Instant::now() + self.budget.stagger_delay)
                                } else {
                                    None
                                };
                                self.record_decision(
                                    "immediate_fallback",
                                    format!(
                                        "Сбой {name} ({}): немедленный переход на {next_name}",
                                        failure.as_str()
                                    ),
                                    Some(next_name),
                                    Some(name),
                                );
                            }
                        }
                        Err(join_err) => {
                            let failure = ConnectionFailure::InternalError;
                            if let Some(pos) = in_flight_slots.remove(&join_err.id()) {
                                let name = ordered[pos].1.name.clone();
                                let status = CandidateStatus::ExplicitError(failure);
                                slot_states[pos] = SlotState::Finished(status);
                                let dwell = slot_started_at[pos].map(|s| s.elapsed());
                                attempts.push(AttemptRecord::from_status(
                                    name.clone(),
                                    status,
                                    dwell,
                                ));
                                self.record_decision(
                                    "candidate_error",
                                    format!("Транспорт {name} завершился внутренней ошибкой"),
                                    Some(name),
                                    None,
                                );
                            }
                            if first_failure.is_none() {
                                first_failure = Some(failure);
                            }
                            last_failure = Some(failure);
                        }
                    }
                }

                () = tokio::time::sleep_until(stagger_target), if can_stagger_launch => {
                    let pos = next_pos;
                    let (idx, cand) = ordered[pos].clone();
                    let next_name = cand.name.clone();
                    next_pos += 1;
                    slot_states[pos] = SlotState::InFlight;
                    slot_started_at[pos] = Some(Instant::now());
                    let handle = spawn_candidate(&mut in_flight, pos, idx, cand, &dial_fn);
                    in_flight_slots.insert(handle.id(), pos);
                    stagger_deadline = if next_pos < ordered.len() {
                        Some(Instant::now() + self.budget.stagger_delay)
                    } else {
                        None
                    };
                    self.record_decision(
                        "staggered_fallback",
                        format!(
                            "Запущен резервный транспорт {next_name} после {} мс ожидания",
                            self.budget.stagger_delay.as_millis()
                        ),
                        Some(next_name),
                        None,
                    );
                }
            }
        }

        let primary_failure = first_failure
            .or(last_failure)
            .unwrap_or(ConnectionFailure::ServerUnavailable);
        self.finalize_remaining(
            &ordered,
            &mut slot_states,
            &slot_started_at,
            &mut attempts,
            CandidateStatus::ExplicitError(primary_failure),
            None,
            "все попытки завершились ошибкой",
        );
        self.record_decision(
            "all_transports_failed",
            format!(
                "Все транспортные кандидаты завершились ошибкой ({})",
                primary_failure.as_str()
            ),
            None,
            None,
        );
        Err(RaceError {
            primary_failure,
            attempts,
            elapsed: race_start.elapsed(),
        })
    }
}

fn spawn_candidate<T, F, Fut>(
    in_flight: &mut JoinSet<InFlightOutcome<T>>,
    pos: usize,
    idx: usize,
    cand: TransportCandidate,
    dial_fn: &F,
) -> AbortHandle
where
    T: Send + 'static,
    F: Fn(TransportCandidate) -> Fut,
    Fut: Future<Output = std::result::Result<T, ConnectionFailure>> + Send + 'static,
{
    let name = cand.name.clone();
    let started = Instant::now();
    let fut = dial_fn(cand);
    in_flight.spawn(async move {
        let res = fut.await;
        (pos, idx, name, started, res)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn candidates_ab() -> Vec<TransportCandidate> {
        vec![
            TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
            TransportCandidate::from_tier(AegisTier::L2Reality, 1),
        ]
    }

    #[tokio::test]
    async fn fast_primary_wins_alone_without_starting_fallback() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(4),
            stagger_delay: Duration::from_millis(600),
            max_concurrent: 2,
        });
        let started = Arc::new(AtomicUsize::new(0));
        let started_ref = Arc::clone(&started);

        let outcome = mgr
            .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                let s = Arc::clone(&started_ref);
                async move {
                    s.fetch_add(1, Ordering::SeqCst);
                    if cand.name == "l1_quic_v2" {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok("quic-ok")
                    } else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok("reality-ok")
                    }
                }
            })
            .await
            .expect("fast primary must win");

        assert_eq!(outcome.value, "quic-ok");
        assert_eq!(outcome.winner_name, "l1_quic_v2");
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert!(outcome.elapsed < Duration::from_millis(300));
        assert!(!mgr.decision_log().lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn slow_primary_triggers_staggered_fallback_around_600ms_and_cancels_loser() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(5),
            stagger_delay: Duration::from_millis(600),
            max_concurrent: 2,
        });
        let primary_dropped = Arc::new(AtomicUsize::new(0));
        let dropped_ref = Arc::clone(&primary_dropped);

        let outcome = mgr
            .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                let d = Arc::clone(&dropped_ref);
                async move {
                    if cand.name == "l1_quic_v2" {
                        let _guard = DropCounter(d);
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok("quic-late")
                    } else {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        Ok("reality-fast")
                    }
                }
            })
            .await
            .expect("staggered fallback must win");

        assert_eq!(outcome.value, "reality-fast");
        assert_eq!(outcome.winner_name, "l2_reality");
        assert!(
            outcome.elapsed >= Duration::from_millis(580)
                && outcome.elapsed < Duration::from_millis(1200),
            "expected stagger around 600ms, got {:?}",
            outcome.elapsed
        );
        assert_eq!(
            primary_dropped.load(Ordering::SeqCst),
            1,
            "losing primary attempt must be cancelled and dropped"
        );
    }

    #[tokio::test]
    async fn hard_failure_triggers_immediate_fallback_without_waiting_stagger_delay() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(6),
            stagger_delay: Duration::from_secs(4),
            max_concurrent: 2,
        });

        for hard_err in [
            ConnectionFailure::AddressUnreachable,
            ConnectionFailure::ServerUnavailable,
        ] {
            let outcome = mgr
                .race_transports(
                    candidates_ab(),
                    CancelToken::new(),
                    move |cand| async move {
                        if cand.name == "l1_quic_v2" {
                            Err(hard_err)
                        } else {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            Ok("fallback-ok")
                        }
                    },
                )
                .await
                .expect("hard failure must immediately trigger fallback");

            assert_eq!(outcome.value, "fallback-ok");
            assert!(
                outcome.elapsed < Duration::from_millis(400),
                "hard failure {hard_err:?} waited for stagger_delay: {:?}",
                outcome.elapsed
            );
        }
    }

    #[tokio::test]
    async fn user_cancelled_aborts_all_attempts_within_50ms() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(8),
            stagger_delay: Duration::from_millis(10),
            max_concurrent: 2,
        });
        let cancel = CancelToken::new();
        let cancel_trigger = cancel.clone();
        let dropped = Arc::new(AtomicUsize::new(0));
        let dropped_ref = Arc::clone(&dropped);

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });

        let start = Instant::now();
        let err = mgr
            .race_transports(candidates_ab(), cancel, move |_cand| {
                let d = Arc::clone(&dropped_ref);
                async move {
                    let _guard = DropCounter(d);
                    std::future::pending::<std::result::Result<(), ConnectionFailure>>().await
                }
            })
            .await
            .expect_err("cancelled race must error");

        let total_elapsed = start.elapsed();
        assert_eq!(err.primary_failure, ConnectionFailure::UserCancelled);
        // Trigger fired at 40ms; abort + cleanup must finish well within <50ms of cancel (<90ms total).
        assert!(
            total_elapsed < Duration::from_millis(90),
            "cancellation took too long: {total_elapsed:?}"
        );
        assert!(
            dropped.load(Ordering::SeqCst) >= 1,
            "in-flight tasks must be aborted and dropped"
        );
    }

    #[tokio::test]
    async fn auth_and_certificate_failures_abort_immediately_without_fallback() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(5),
            stagger_delay: Duration::from_millis(500),
            max_concurrent: 2,
        });

        for fatal in [
            ConnectionFailure::AuthenticationFailed,
            ConnectionFailure::CertificateMismatch,
        ] {
            let fallback_invoked = Arc::new(AtomicUsize::new(0));
            let fb_ref = Arc::clone(&fallback_invoked);

            let err = mgr
                .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                    let fb = Arc::clone(&fb_ref);
                    async move {
                        if cand.name == "l1_quic_v2" {
                            Err(fatal)
                        } else {
                            fb.fetch_add(1, Ordering::SeqCst);
                            Ok("must-never-be-chosen")
                        }
                    }
                })
                .await
                .expect_err("security failure must not fall back");

            assert_eq!(err.primary_failure, fatal);
            assert_eq!(
                fallback_invoked.load(Ordering::SeqCst),
                0,
                "fatal {fatal:?} must never fall back to subsequent candidates"
            );
        }
    }

    #[tokio::test]
    async fn max_concurrent_is_strictly_enforced() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(3),
            stagger_delay: Duration::from_millis(20),
            max_concurrent: 2,
        });
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let active_ref = Arc::clone(&active);
        let peak_ref = Arc::clone(&peak);

        let cands = vec![
            TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
            TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            TransportCandidate::from_tier(AegisTier::L3MicroPool, 2),
            TransportCandidate::from_tier(AegisTier::L4DnsEmergency, 3),
        ];

        let outcome = mgr
            .race_transports(cands, CancelToken::new(), move |cand| {
                let a = Arc::clone(&active_ref);
                let p = Arc::clone(&peak_ref);
                async move {
                    let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                    p.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    a.fetch_sub(1, Ordering::SeqCst);
                    if cand.name == "l3_micro_pool" {
                        Ok("tier3-ok")
                    } else {
                        Err(ConnectionFailure::Timeout)
                    }
                }
            })
            .await
            .expect("third candidate should succeed once slot opens");

        assert_eq!(outcome.value, "tier3-ok");
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "max_concurrent=2 violated: peak={}",
            peak.load(Ordering::SeqCst)
        );
    }

    // ---- Phase 09: Deterministic candidate-status & clock tests ----

    #[tokio::test]
    async fn deterministic_fast_l1_wins_before_stagger_and_l2_not_started() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(2),
            stagger_delay: Duration::from_millis(400),
            max_concurrent: 2,
        });
        let l2_started = Arc::new(AtomicUsize::new(0));
        let l2_ref = Arc::clone(&l2_started);

        let outcome = mgr
            .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                let l2 = Arc::clone(&l2_ref);
                async move {
                    if cand.name == "l1_quic_v2" {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok("l1-fast")
                    } else {
                        l2.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok("l2-unused")
                    }
                }
            })
            .await
            .expect("fast L1 must win before stagger");

        assert_eq!(outcome.value, "l1-fast");
        assert_eq!(outcome.winner_name, "l1_quic_v2");
        assert!(outcome.elapsed < Duration::from_millis(300));
        assert_eq!(l2_started.load(Ordering::SeqCst), 0);
        assert!(matches!(
            outcome.status_of("l1_quic_v2"),
            Some(CandidateStatus::Succeeded(_))
        ));
        assert_eq!(
            outcome.status_of("l2_reality"),
            Some(CandidateStatus::NotStarted)
        );
        assert_eq!(outcome.attempts.len(), 2);

        let events = mgr.decision_log().lock().unwrap().recent(10);
        assert_eq!(events[0].reason_code, "transport_selected");
        assert!(
            events
                .iter()
                .any(|e| e.reason_code == "candidate_not_started")
        );
        assert!(!events.iter().any(|e| e.reason_code == "staggered_fallback"));
    }

    #[tokio::test]
    async fn deterministic_slow_working_l1_wins_after_stagger_and_cancels_l2_by_winner() {
        // Synchronize L1 completion strictly AFTER staggered L2 has started (equivalent to
        // L1 completing at 750ms > 600ms stagger while L2 is still handshaking).
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(3),
            stagger_delay: Duration::from_millis(50),
            max_concurrent: 2,
        });
        let l2_dropped = Arc::new(AtomicUsize::new(0));
        let l2_drop_ref = Arc::clone(&l2_dropped);
        let l2_started = Arc::new(tokio::sync::Notify::new());
        let l2_started_ref = Arc::clone(&l2_started);

        let outcome = mgr
            .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                let d = Arc::clone(&l2_drop_ref);
                let l2_sig = Arc::clone(&l2_started_ref);
                async move {
                    if cand.name == "l1_quic_v2" {
                        l2_sig.notified().await;
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok("l1-slow-ok")
                    } else {
                        let _guard = DropCounter(d);
                        l2_sig.notify_one();
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok("l2-later")
                    }
                }
            })
            .await
            .expect("slow-but-working L1 must beat slower L2 after stagger");

        assert_eq!(outcome.value, "l1-slow-ok");
        assert_eq!(outcome.winner_name, "l1_quic_v2");
        assert!(outcome.elapsed >= Duration::from_millis(50));
        assert_eq!(l2_dropped.load(Ordering::SeqCst), 1);
        assert!(matches!(
            outcome.status_of("l1_quic_v2"),
            Some(CandidateStatus::Succeeded(_))
        ));
        assert_eq!(
            outcome.status_of("l2_reality"),
            Some(CandidateStatus::CancelledByWinner)
        );
        assert_eq!(outcome.attempts.len(), 2);

        let events = mgr.decision_log().lock().unwrap().recent(10);
        assert_eq!(events[0].reason_code, "transport_selected");
        assert!(events.iter().any(|e| e.reason_code == "staggered_fallback"));
        assert!(
            events
                .iter()
                .any(|e| e.reason_code == "candidate_cancelled_by_winner")
        );
    }

    #[tokio::test]
    async fn deterministic_early_l2_win_marks_l1_cancelled_by_winner_not_timed_out() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(3),
            stagger_delay: Duration::from_millis(50),
            max_concurrent: 2,
        });
        let l1_dropped = Arc::new(AtomicUsize::new(0));
        let l1_drop_ref = Arc::clone(&l1_dropped);

        let outcome = mgr
            .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                let d = Arc::clone(&l1_drop_ref);
                async move {
                    if cand.name == "l1_quic_v2" {
                        let _guard = DropCounter(d);
                        std::future::pending::<std::result::Result<&str, ConnectionFailure>>().await
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok("l2-fast-win")
                    }
                }
            })
            .await
            .expect("early L2 win must succeed");

        assert_eq!(outcome.value, "l2-fast-win");
        assert_eq!(outcome.winner_name, "l2_reality");
        assert!(outcome.elapsed >= Duration::from_millis(50));
        assert_eq!(l1_dropped.load(Ordering::SeqCst), 1);
        assert_eq!(
            outcome.status_of("l1_quic_v2"),
            Some(CandidateStatus::CancelledByWinner)
        );
        assert_ne!(
            outcome.status_of("l1_quic_v2"),
            Some(CandidateStatus::TimedOut)
        );
        assert!(matches!(
            outcome.status_of("l2_reality"),
            Some(CandidateStatus::Succeeded(_))
        ));

        let events = mgr.decision_log().lock().unwrap().recent(10);
        assert!(
            events
                .iter()
                .any(|e| e.reason_code == "candidate_cancelled_by_winner")
        );
        assert!(
            !events
                .iter()
                .any(|e| e.reason_code == "dial_budget_exhausted")
        );
    }

    #[tokio::test]
    async fn deterministic_real_l1_timeout_vs_budget_exhaustion() {
        // Case 1: L1 explicitly times out before stagger -> ConnectionManager records
        // ExplicitError(Timeout) and launches L2 immediately (no CancelledByWinner!).
        let mgr_explicit = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(3),
            stagger_delay: Duration::from_millis(500),
            max_concurrent: 2,
        });
        let outcome = mgr_explicit
            .race_transports(candidates_ab(), CancelToken::new(), |cand| async move {
                if cand.name == "l1_quic_v2" {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Err(ConnectionFailure::Timeout)
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok("l2-after-l1-timeout")
                }
            })
            .await
            .expect("L2 should succeed after L1 explicit timeout");

        assert_eq!(outcome.winner_name, "l2_reality");
        assert_eq!(
            outcome.status_of("l1_quic_v2"),
            Some(CandidateStatus::ExplicitError(ConnectionFailure::Timeout))
        );
        assert!(matches!(
            outcome.status_of("l2_reality"),
            Some(CandidateStatus::Succeeded(_))
        ));
        let events_explicit = mgr_explicit.decision_log().lock().unwrap().recent(10);
        assert!(
            events_explicit
                .iter()
                .any(|e| e.reason_code == "candidate_timed_out")
        );

        // Case 2: Total dial budget expires while L1 and L2 are in-flight and L4 is unstarted ->
        // L1 & L2 are TimedOut, L4 is NotStarted, and DecisionLog records dial_budget_exhausted.
        let mgr_budget = ConnectionManager::new(DialBudget {
            total: Duration::from_millis(160),
            stagger_delay: Duration::from_millis(30),
            max_concurrent: 2,
        });
        let three_cands = vec![
            TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
            TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            TransportCandidate::from_tier(AegisTier::L4DnsEmergency, 2),
        ];
        let err = mgr_budget
            .race_transports(three_cands, CancelToken::new(), |_cand| async move {
                std::future::pending::<std::result::Result<(), ConnectionFailure>>().await
            })
            .await
            .expect_err("hanging candidates must exhaust dial budget");

        assert_eq!(err.primary_failure, ConnectionFailure::Timeout);
        assert!(err.elapsed >= Duration::from_millis(150));
        assert_eq!(err.attempts.len(), 3);
        assert_eq!(err.status_of("l1_quic_v2"), Some(CandidateStatus::TimedOut));
        assert_eq!(err.status_of("l2_reality"), Some(CandidateStatus::TimedOut));
        assert_eq!(
            err.status_of("l4_dns_emergency"),
            Some(CandidateStatus::NotStarted)
        );
        assert!(
            err.attempt_of("l1_quic_v2")
                .and_then(|a| a.dwell_elapsed)
                .is_some_and(|d| d >= Duration::from_millis(120))
        );
        assert!(
            err.attempt_of("l2_reality")
                .and_then(|a| a.dwell_elapsed)
                .is_some_and(|d| d >= Duration::from_millis(80))
        );
        assert_eq!(
            err.attempt_of("l4_dns_emergency")
                .and_then(|a| a.dwell_elapsed),
            None
        );
        let events_budget = mgr_budget.decision_log().lock().unwrap().recent(10);
        assert_eq!(events_budget[0].reason_code, "dial_budget_exhausted");
        assert!(
            events_budget
                .iter()
                .any(|e| e.reason_code == "candidate_not_started")
        );
    }

    #[tokio::test]
    async fn deterministic_external_cancel_records_cancelled_externally_and_not_started() {
        let mgr = ConnectionManager::new(DialBudget {
            total: Duration::from_secs(5),
            stagger_delay: Duration::from_millis(30),
            max_concurrent: 2,
        });
        let cancel = CancelToken::new();
        let cancel_trigger = cancel.clone();
        let l2_started = Arc::new(tokio::sync::Notify::new());
        let l2_started_waiter = Arc::clone(&l2_started);

        tokio::spawn(async move {
            l2_started_waiter.notified().await;
            cancel_trigger.cancel();
        });

        let cands = vec![
            TransportCandidate::from_tier(AegisTier::L1QuicV2, 0),
            TransportCandidate::from_tier(AegisTier::L2Reality, 1),
            TransportCandidate::from_tier(AegisTier::L4DnsEmergency, 2),
        ];

        let err = mgr
            .race_transports(cands, cancel, move |cand| {
                let l2_sig = Arc::clone(&l2_started);
                async move {
                    if cand.name == "l2_reality" {
                        l2_sig.notify_one();
                    }
                    std::future::pending::<std::result::Result<(), ConnectionFailure>>().await
                }
            })
            .await
            .expect_err("external cancel must abort race");

        assert_eq!(err.primary_failure, ConnectionFailure::UserCancelled);
        assert_eq!(err.attempts.len(), 3);
        assert_eq!(
            err.status_of("l1_quic_v2"),
            Some(CandidateStatus::CancelledExternally)
        );
        assert_eq!(
            err.status_of("l2_reality"),
            Some(CandidateStatus::CancelledExternally)
        );
        assert_eq!(
            err.status_of("l4_dns_emergency"),
            Some(CandidateStatus::NotStarted)
        );
        let events = mgr.decision_log().lock().unwrap().recent(10);
        assert_eq!(events[0].reason_code, "user_cancelled");
    }

    #[tokio::test]
    async fn deterministic_fatal_security_and_config_failures_record_l2_not_started() {
        let mgr = ConnectionManager::new(DialBudget::default());

        for fatal in [
            ConnectionFailure::AuthenticationFailed,
            ConnectionFailure::CertificateMismatch,
            ConnectionFailure::InvalidConfiguration,
        ] {
            let l2_called = Arc::new(AtomicUsize::new(0));
            let l2_ref = Arc::clone(&l2_called);

            let err = mgr
                .race_transports(candidates_ab(), CancelToken::new(), move |cand| {
                    let l2 = Arc::clone(&l2_ref);
                    async move {
                        if cand.name == "l1_quic_v2" {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            Err(fatal)
                        } else {
                            l2.fetch_add(1, Ordering::SeqCst);
                            Ok("never")
                        }
                    }
                })
                .await
                .expect_err("fatal failure must abort immediately");

            assert_eq!(err.primary_failure, fatal);
            assert_eq!(l2_called.load(Ordering::SeqCst), 0);
            assert_eq!(err.attempts.len(), 2);
            assert_eq!(
                err.status_of("l1_quic_v2"),
                Some(CandidateStatus::ExplicitError(fatal))
            );
            assert_eq!(
                err.status_of("l2_reality"),
                Some(CandidateStatus::NotStarted)
            );
        }
    }
}
