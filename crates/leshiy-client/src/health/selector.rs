//! TiredVPN-inspired adaptive endpoint selector with hysteresis, minimum hold-time,
//! per-network cooldowns, country/manual pinning, and automatic return to preferred server.

use crate::failure::ConnectionFailure;
use crate::health::DecisionEvent;
use crate::health::DecisionLog;
use crate::health::cooldown::{CooldownConfig, CooldownTable};
use crate::health::endpoint::{EndpointMetrics, ProbeSample};
use crate::health::history::HealthHistory;
use crate::health::network::{NetworkFingerprint, TransportKind};
use crate::health::scoring::{UsageProfile, score_endpoint};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default hysteresis score margin required before switching away from a healthy server.
pub const DEFAULT_HYSTERESIS_MARGIN: f64 = 12.0;
/// Default minimum time (seconds) to stay on a healthy server before switching.
pub const DEFAULT_MIN_HOLD_SECS: u64 = 120;
/// Default consecutive evaluations a challenger must beat the active server by `hysteresis_margin`.
pub const DEFAULT_SUSTAINED_CHECKS: u32 = 2;
/// Default minimum health score required for a preferred server to qualify for automatic return.
pub const DEFAULT_PREFERRED_RETURN_MIN_SCORE: f64 = 70.0;

/// User-controlled endpoint selection policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectorMode {
    /// Fully automatic selection across all configured candidates.
    #[default]
    Auto,
    /// Pin a specific server ID; automatic switching is suppressed.
    ManualPinned(String),
    /// Automatically choose the best server within a specific ISO country code (e.g. `"JP"`).
    CountryLocked(String),
    /// Disable automatic endpoint switching altogether.
    Disabled,
}

/// Static descriptor for a selectable server endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointCandidate {
    pub server_id: String,
    pub display_name: String,
    #[serde(default)]
    pub country_code: Option<String>,
    /// Lower priority value breaks ties in favor of more preferred servers.
    #[serde(default)]
    pub priority: u32,
}

impl EndpointCandidate {
    pub fn new(server_id: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            server_id: server_id.into(),
            display_name: display_name.into(),
            country_code: None,
            priority: 100,
        }
    }

    pub fn with_country(mut self, country_code: impl Into<String>) -> Self {
        self.country_code = Some(country_code.into());
        self
    }

    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }
}

/// Live evaluated snapshot of one candidate server for UI display and diagnostics.
#[derive(Clone, Debug, PartialEq)]
pub struct CandidateState {
    pub server_id: String,
    pub display_name: String,
    pub country_code: Option<String>,
    pub score: f64,
    pub in_cooldown: bool,
    pub cooldown_remaining_secs: u64,
    pub active: bool,
    pub preferred: bool,
    pub metrics: EndpointMetrics,
}

/// Tuning parameters for [`EndpointSelector`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SelectorConfig {
    /// Score advantage required for a challenger to replace a healthy active server (default `12.0`).
    pub hysteresis_margin: f64,
    /// Minimum hold duration in seconds before switching away from a healthy server (default `120`).
    pub min_hold_secs: u64,
    /// Consecutive `reconsider()` evaluations a challenger must hold the advantage (default `2`).
    pub sustained_advantage_checks: u32,
    /// Minimum score the preferred server must reach before automatic return triggers.
    pub preferred_return_min_score: f64,
    /// Tolerance margin when returning to preferred server (preferred returns if
    /// `preferred_score + tolerance >= current_score` and `preferred_score >= min_score`).
    pub preferred_return_tolerance: f64,
    /// Per-endpoint exponential backoff cooldown settings.
    pub cooldown: CooldownConfig,
}

impl Default for SelectorConfig {
    fn default() -> Self {
        Self {
            hysteresis_margin: DEFAULT_HYSTERESIS_MARGIN,
            min_hold_secs: DEFAULT_MIN_HOLD_SECS,
            sustained_advantage_checks: DEFAULT_SUSTAINED_CHECKS,
            preferred_return_min_score: DEFAULT_PREFERRED_RETURN_MIN_SCORE,
            preferred_return_tolerance: 5.0,
            cooldown: CooldownConfig::default(),
        }
    }
}

/// Result of [`EndpointSelector::reconsider`].
#[derive(Clone, Debug, PartialEq)]
pub struct SelectionDecision {
    pub selected_server_id: String,
    pub switched: bool,
    pub previous_server_id: Option<String>,
    pub reason_code: String,
    pub summary: String,
    pub score: f64,
}

/// TiredVPN-style adaptive endpoint selector.
#[derive(Clone, Debug)]
pub struct EndpointSelector {
    mode: SelectorMode,
    profile: UsageProfile,
    config: SelectorConfig,
    network: NetworkFingerprint,
    candidates: Vec<EndpointCandidate>,
    preferred_server_id: Option<String>,
    active_server_id: Option<String>,
    active_since_unix: u64,
    active_degraded: bool,
    challenger_streak: HashMap<String, u32>,
    preferred_return_streak: u32,
    history: HealthHistory,
    cooldowns: CooldownTable,
    decision_log: DecisionLog,
}

impl Default for EndpointSelector {
    fn default() -> Self {
        Self::new(
            SelectorMode::Auto,
            UsageProfile::Auto,
            SelectorConfig::default(),
        )
    }
}

impl EndpointSelector {
    pub fn new(mode: SelectorMode, profile: UsageProfile, config: SelectorConfig) -> Self {
        Self {
            mode,
            profile,
            config,
            network: NetworkFingerprint::unknown(),
            candidates: Vec::new(),
            preferred_server_id: None,
            active_server_id: None,
            active_since_unix: 0,
            active_degraded: false,
            challenger_streak: HashMap::new(),
            preferred_return_streak: 0,
            history: HealthHistory::new(),
            cooldowns: CooldownTable::new(),
            decision_log: DecisionLog::new(),
        }
    }

    pub fn with_state(
        mode: SelectorMode,
        profile: UsageProfile,
        config: SelectorConfig,
        history: HealthHistory,
        cooldowns: CooldownTable,
        decision_log: DecisionLog,
    ) -> Self {
        Self {
            history,
            cooldowns,
            decision_log,
            ..Self::new(mode, profile, config)
        }
    }

    pub fn set_candidates(&mut self, candidates: Vec<EndpointCandidate>) {
        self.candidates = candidates;
        if let Some(active) = &self.active_server_id
            && !self.candidates.iter().any(|c| &c.server_id == active)
        {
            self.active_server_id = None;
            self.active_since_unix = 0;
            self.active_degraded = false;
        }
    }

    pub fn set_preferred_server(&mut self, server_id: Option<String>) {
        self.preferred_server_id = server_id;
        self.preferred_return_streak = 0;
    }

    pub fn preferred_server(&self) -> Option<&str> {
        self.preferred_server_id.as_deref()
    }

    pub fn set_mode(&mut self, mode: SelectorMode) {
        self.mode = mode;
        self.challenger_streak.clear();
        self.preferred_return_streak = 0;
    }

    pub fn mode(&self) -> &SelectorMode {
        &self.mode
    }

    pub fn set_profile(&mut self, profile: UsageProfile) {
        self.profile = profile;
    }

    pub fn profile(&self) -> UsageProfile {
        self.profile
    }

    /// Switch the active network context. Clears transient challenger streaks so observations
    /// from the new network are evaluated cleanly without mixing prior-network bias.
    pub fn set_network(&mut self, network: NetworkFingerprint) {
        if self.network != network {
            self.network = network;
            self.challenger_streak.clear();
            self.preferred_return_streak = 0;
            self.active_degraded = false;
        }
    }

    pub fn network(&self) -> &NetworkFingerprint {
        &self.network
    }

    pub fn config(&self) -> &SelectorConfig {
        &self.config
    }

    pub fn candidates(&self) -> &[EndpointCandidate] {
        &self.candidates
    }

    pub fn active_server(&self) -> Option<&str> {
        self.active_server_id.as_deref()
    }

    /// Synchronize the currently active connected server ID (e.g. after seeding or live
    /// failover dial completion). Returns `true` if `server_id` exists among registered
    /// candidates.
    pub fn set_active_server(&mut self, server_id: &str, now_unix: u64) -> bool {
        if !self.candidates.iter().any(|c| c.server_id == server_id) {
            return false;
        }
        if self.active_server_id.as_deref() != Some(server_id) {
            self.active_server_id = Some(server_id.to_string());
            self.active_since_unix = now_unix;
            self.challenger_streak.clear();
            self.preferred_return_streak = 0;
        }
        self.active_degraded = false;
        true
    }

    pub fn history(&self) -> &HealthHistory {
        &self.history
    }

    pub fn history_mut(&mut self) -> &mut HealthHistory {
        &mut self.history
    }

    pub fn cooldowns(&self) -> &CooldownTable {
        &self.cooldowns
    }

    pub fn decision_log(&self) -> &DecisionLog {
        &self.decision_log
    }

    /// Record that a live session on `server_id` carried useful traffic.
    pub fn report_session_useful(
        &mut self,
        server_id: &str,
        transport: TransportKind,
        duration_secs: f64,
        goodput_kbps: Option<f64>,
        now_unix: u64,
    ) {
        self.history
            .get_or_insert_mut(&self.network, server_id, now_unix)
            .record_session_useful(transport, duration_secs, goodput_kbps, now_unix);
        self.cooldowns
            .record_success(&self.network, server_id, transport);
        if self.active_server_id.as_deref() == Some(server_id) {
            self.active_degraded = false;
        }
    }

    /// Record a probe measurement for `server_id`.
    pub fn report_probe(
        &mut self,
        server_id: &str,
        transport: TransportKind,
        sample: ProbeSample,
        now_unix: u64,
    ) {
        self.history
            .get_or_insert_mut(&self.network, server_id, now_unix)
            .record_probe(transport, &sample, now_unix);
        self.cooldowns
            .record_success(&self.network, server_id, transport);
    }

    /// Record a typed [`ConnectionFailure`] for `(server_id, transport)`.
    ///
    /// Local/lifecycle errors (`NetworkUnavailable`, `NetworkChanged`, `UserCancelled`,
    /// `DnsResolutionFailed`, `ResourceExhausted`, `InternalError`) do NOT put the server
    /// into cooldown, preventing false blacklisting when the user is simply offline.
    pub fn report_failure(
        &mut self,
        server_id: &str,
        transport: TransportKind,
        failure: ConnectionFailure,
        now_unix: u64,
    ) {
        if !failure.penalizes_endpoint() {
            return;
        }
        let metrics = self
            .history
            .get_or_insert_mut(&self.network, server_id, now_unix);
        metrics.record_failure(transport, now_unix);

        let cooldown_secs = self.cooldowns.record_failure(
            &self.network,
            server_id,
            transport,
            now_unix,
            &self.config.cooldown,
        );

        let is_active = self.active_server_id.as_deref() == Some(server_id);
        let fully_down =
            self.cooldowns
                .is_server_fully_cooling_down(&self.network, server_id, now_unix);
        if is_active && (failure.is_fatal_for_route() || fully_down || metrics.failure_streak >= 2)
        {
            self.active_degraded = true;
        }

        let label = self.display_name(server_id);
        self.decision_log.push(DecisionEvent {
            timestamp_unix: now_unix,
            summary: format!(
                "Сбой сервера {label} ({}): cooldown {cooldown_secs} с",
                failure.as_str()
            ),
            reason_code: format!("failure_{}", failure.as_str()),
            server_id: Some(server_id.to_string()),
            previous_server_id: self.active_server_id.clone(),
        });
    }

    /// Record a full-endpoint dial failure (e.g. `TransportPref::Auto` exhausted all transports
    /// on `server_id`), applying exponential backoff cooldown across both TCP and UDP so
    /// immediate failover triggers on the next [`Self::reconsider`].
    pub fn report_all_transports_failure(
        &mut self,
        server_id: &str,
        failure: ConnectionFailure,
        now_unix: u64,
    ) {
        if !failure.penalizes_endpoint() {
            return;
        }
        let metrics = self
            .history
            .get_or_insert_mut(&self.network, server_id, now_unix);
        metrics.record_failure(TransportKind::Tcp, now_unix);

        let tcp_cd = self.cooldowns.record_failure(
            &self.network,
            server_id,
            TransportKind::Tcp,
            now_unix,
            &self.config.cooldown,
        );
        let udp_cd = self.cooldowns.record_failure(
            &self.network,
            server_id,
            TransportKind::Udp,
            now_unix,
            &self.config.cooldown,
        );
        let cooldown_secs = tcp_cd.min(udp_cd);

        if self.active_server_id.as_deref() == Some(server_id) {
            self.active_degraded = true;
        }

        let label = self.display_name(server_id);
        self.decision_log.push(DecisionEvent {
            timestamp_unix: now_unix,
            summary: format!(
                "Сервер {label} недоступен по всем транспортам ({}): cooldown {cooldown_secs} с",
                failure.as_str()
            ),
            reason_code: format!("failure_{}", failure.as_str()),
            server_id: Some(server_id.to_string()),
            previous_server_id: self.active_server_id.clone(),
        });
    }

    /// Snapshot all candidates with their evaluated 0..100 score and cooldown status.
    pub fn candidate_states(&self, now_unix: u64) -> Vec<CandidateState> {
        self.candidates
            .iter()
            .map(|cand| self.evaluate_candidate(cand, now_unix))
            .collect()
    }

    /// Return the preferred server's [`CandidateState`] if it is eligible, healthy, out of
    /// cooldown, and NOT currently active (i.e. ready for automatic return).
    pub fn return_candidate(&self, now_unix: u64) -> Option<CandidateState> {
        let pref_id = self.preferred_server_id.as_deref()?;
        if self.active_server_id.as_deref() == Some(pref_id) {
            return None;
        }
        if matches!(
            self.mode,
            SelectorMode::Disabled | SelectorMode::ManualPinned(_)
        ) {
            return None;
        }
        let cand = self.candidates.iter().find(|c| c.server_id == pref_id)?;
        if !self.is_eligible(cand) {
            return None;
        }
        let state = self.evaluate_candidate(cand, now_unix);
        if state.in_cooldown || state.metrics.failure_streak > 0 {
            return None;
        }
        if state.score < self.config.preferred_return_min_score {
            return None;
        }
        Some(state)
    }

    /// Re-evaluate candidates at `now_unix` and decide whether to keep the active server or
    /// switch, respecting [`SelectorMode`], cooldowns, `min_hold_secs`, sustained hysteresis
    /// advantage, and automatic return to preferred server.
    pub fn reconsider(&mut self, now_unix: u64) -> Option<SelectionDecision> {
        if self.candidates.is_empty() {
            return None;
        }

        // 1. Disabled mode: never auto-switch once an active server is chosen.
        if matches!(self.mode, SelectorMode::Disabled) {
            let chosen = match &self.active_server_id {
                Some(id) => self.candidates.iter().find(|c| &c.server_id == id)?,
                None => &self.candidates[0],
            };
            let state = self.evaluate_candidate(chosen, now_unix);
            let switched = self.active_server_id.as_deref() != Some(chosen.server_id.as_str());
            if switched {
                self.active_server_id = Some(chosen.server_id.clone());
                self.active_since_unix = now_unix;
            }
            return Some(SelectionDecision {
                selected_server_id: chosen.server_id.clone(),
                switched,
                previous_server_id: None,
                reason_code: "selector_disabled".into(),
                summary: format!("Автовыбор отключён: активен сервер {}", chosen.display_name),
                score: state.score,
            });
        }

        // 2. ManualPinned mode: always select the pinned server if present.
        if let SelectorMode::ManualPinned(pinned_id) = &self.mode {
            let pinned_id = pinned_id.clone();
            let cand = self.candidates.iter().find(|c| c.server_id == pinned_id)?;
            let state = self.evaluate_candidate(cand, now_unix);
            let prev = self.active_server_id.clone();
            let switched = prev.as_deref() != Some(pinned_id.as_str());
            if switched {
                self.active_server_id = Some(pinned_id.clone());
                self.active_since_unix = now_unix;
                self.active_degraded = false;
                let summary = format!("Сервер {} закреплён вручную", cand.display_name);
                self.decision_log.push(DecisionEvent {
                    timestamp_unix: now_unix,
                    summary: summary.clone(),
                    reason_code: "manual_pinned".into(),
                    server_id: Some(pinned_id.clone()),
                    previous_server_id: prev.clone(),
                });
                return Some(SelectionDecision {
                    selected_server_id: pinned_id,
                    switched: true,
                    previous_server_id: prev,
                    reason_code: "manual_pinned".into(),
                    summary,
                    score: state.score,
                });
            }
            return Some(SelectionDecision {
                selected_server_id: pinned_id,
                switched: false,
                previous_server_id: prev,
                reason_code: "manual_pinned_hold".into(),
                summary: format!("Удерживается закреплённый сервер {}", cand.display_name),
                score: state.score,
            });
        }

        // 3. Gather eligible candidates under Auto / CountryLocked.
        let mut evaluated: Vec<(CandidateState, u32)> = self
            .candidates
            .iter()
            .filter(|c| self.is_eligible(c))
            .map(|c| (self.evaluate_candidate(c, now_unix), c.priority))
            .collect();
        if evaluated.is_empty() {
            return None;
        }

        // Prefer non-cooldown candidates; if every candidate is cooling down, fall back to the
        // one with the shortest remaining cooldown (then highest score).
        let any_ready = evaluated.iter().any(|(s, _)| !s.in_cooldown);
        evaluated.sort_by(|(a, pa), (b, pb)| {
            if any_ready {
                a.in_cooldown
                    .cmp(&b.in_cooldown)
                    .then_with(|| b.score.total_cmp(&a.score))
                    .then_with(|| pa.cmp(pb))
                    .then_with(|| a.server_id.cmp(&b.server_id))
            } else {
                a.cooldown_remaining_secs
                    .cmp(&b.cooldown_remaining_secs)
                    .then_with(|| b.score.total_cmp(&a.score))
                    .then_with(|| pa.cmp(pb))
                    .then_with(|| a.server_id.cmp(&b.server_id))
            }
        });

        let best = evaluated[0].0.clone();

        // 4. Initial selection when no active server is set yet.
        let Some(current_id) = self.active_server_id.clone() else {
            return Some(self.commit_switch(
                &best,
                None,
                "initial_auto_select",
                format_auto_selected_summary(&best),
                now_unix,
            ));
        };

        // 5. Check if current active server is still eligible and find its state.
        let current_state = evaluated
            .iter()
            .find(|(s, _)| s.server_id == current_id)
            .map(|(s, _)| s.clone());

        let Some(current) = current_state else {
            // Active server is no longer eligible (e.g. CountryLocked switched countries).
            return Some(self.commit_switch(
                &best,
                Some(current_id),
                "mode_constraint_switch",
                format!(
                    "Сервер {} выбран по фильтру региона: оценка {:.0}",
                    best.display_name, best.score
                ),
                now_unix,
            ));
        };

        // 6. Immediate failover when active server is degraded or in cooldown and a ready
        //    alternative exists.
        if (self.active_degraded || current.in_cooldown)
            && best.server_id != current.server_id
            && !best.in_cooldown
        {
            return Some(self.commit_switch(
                &best,
                Some(current.server_id),
                "failover_degraded_active",
                format!(
                    "Автопереключение на {} из-за сбоя {} (оценка {:.0})",
                    best.display_name, current.display_name, best.score
                ),
                now_unix,
            ));
        }

        // 7. Enforce minimum hold time before opportunistic switching.
        let effective_min_hold = self.config.min_hold_secs.max(self.profile.min_hold_secs());
        let held_secs = now_unix.saturating_sub(self.active_since_unix);
        if held_secs < effective_min_hold {
            self.challenger_streak.clear();
            self.preferred_return_streak = 0;
            return Some(SelectionDecision {
                selected_server_id: current.server_id,
                switched: false,
                previous_server_id: None,
                reason_code: "min_hold_active".into(),
                summary: format!(
                    "Удерживается сервер {} (осталось {} с минимального удержания)",
                    current.display_name,
                    effective_min_hold.saturating_sub(held_secs)
                ),
                score: current.score,
            });
        }

        let required_checks = self.config.sustained_advantage_checks.max(1);

        // 8. Automatic return to preferred server once it is healthy again.
        if let Some(pref) = self.return_candidate(now_unix)
            && pref.score + self.config.preferred_return_tolerance >= current.score
        {
            self.preferred_return_streak = self.preferred_return_streak.saturating_add(1);
            if self.preferred_return_streak >= required_checks {
                return Some(self.commit_switch(
                    &pref,
                    Some(current.server_id),
                    "preferred_return",
                    format!(
                        "Возврат на предпочтительный сервер {}: оценка {:.0}",
                        pref.display_name, pref.score
                    ),
                    now_unix,
                ));
            }
            return Some(SelectionDecision {
                selected_server_id: current.server_id,
                switched: false,
                previous_server_id: None,
                reason_code: "preferred_return_confirming".into(),
                summary: format!(
                    "Проверка стабильности предпочтительного сервера {} ({}/{})",
                    pref.display_name, self.preferred_return_streak, required_checks
                ),
                score: current.score,
            });
        } else {
            self.preferred_return_streak = 0;
        }

        // 9. Hysteresis-gated opportunistic switch to a significantly better server.
        let effective_hysteresis = self
            .config
            .hysteresis_margin
            .max(self.profile.hysteresis_margin());

        if best.server_id != current.server_id
            && !best.in_cooldown
            && best.score >= current.score + effective_hysteresis
        {
            let count = self
                .challenger_streak
                .entry(best.server_id.clone())
                .and_modify(|c| *c = c.saturating_add(1))
                .or_insert(1);
            let streak = *count;
            // Clear streaks for any other challengers.
            self.challenger_streak.retain(|k, _| k == &best.server_id);

            if streak >= required_checks {
                return Some(self.commit_switch(
                    &best,
                    Some(current.server_id),
                    "hysteresis_upgrade",
                    format_auto_selected_summary(&best),
                    now_unix,
                ));
            }

            return Some(SelectionDecision {
                selected_server_id: current.server_id,
                switched: false,
                previous_server_id: None,
                reason_code: "hysteresis_confirming".into(),
                summary: format!(
                    "Подтверждение преимущества сервера {} ({}/{})",
                    best.display_name, streak, required_checks
                ),
                score: current.score,
            });
        }

        // Active server stays within hysteresis band -> reset streaks and hold.
        self.challenger_streak.clear();
        Some(SelectionDecision {
            selected_server_id: current.server_id,
            switched: false,
            previous_server_id: None,
            reason_code: "hold_healthy".into(),
            summary: format!(
                "Активен сервер {}: оценка {:.0}",
                current.display_name, current.score
            ),
            score: current.score,
        })
    }

    fn commit_switch(
        &mut self,
        target: &CandidateState,
        previous: Option<String>,
        reason_code: &str,
        summary: String,
        now_unix: u64,
    ) -> SelectionDecision {
        self.active_server_id = Some(target.server_id.clone());
        self.active_since_unix = now_unix;
        self.active_degraded = false;
        self.challenger_streak.clear();
        self.preferred_return_streak = 0;

        self.decision_log.push(DecisionEvent {
            timestamp_unix: now_unix,
            summary: summary.clone(),
            reason_code: reason_code.to_string(),
            server_id: Some(target.server_id.clone()),
            previous_server_id: previous.clone(),
        });

        SelectionDecision {
            selected_server_id: target.server_id.clone(),
            switched: true,
            previous_server_id: previous,
            reason_code: reason_code.to_string(),
            summary,
            score: target.score,
        }
    }

    fn is_eligible(&self, cand: &EndpointCandidate) -> bool {
        match &self.mode {
            SelectorMode::Auto | SelectorMode::Disabled => true,
            SelectorMode::ManualPinned(id) => cand.server_id == *id,
            SelectorMode::CountryLocked(cc) => cand
                .country_code
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(cc)),
        }
    }

    fn evaluate_candidate(&self, cand: &EndpointCandidate, now_unix: u64) -> CandidateState {
        let metrics = self
            .history
            .get(&self.network, &cand.server_id)
            .cloned()
            .unwrap_or_default();
        let score = score_endpoint(&metrics, self.profile, now_unix).total;
        let cooldown_remaining =
            self.cooldowns
                .min_remaining_secs(&self.network, &cand.server_id, now_unix);
        let in_cooldown =
            self.cooldowns
                .is_server_fully_cooling_down(&self.network, &cand.server_id, now_unix);

        CandidateState {
            server_id: cand.server_id.clone(),
            display_name: cand.display_name.clone(),
            country_code: cand.country_code.clone(),
            score,
            in_cooldown,
            cooldown_remaining_secs: cooldown_remaining,
            active: self.active_server_id.as_deref() == Some(cand.server_id.as_str()),
            preferred: self.preferred_server_id.as_deref() == Some(cand.server_id.as_str()),
            metrics,
        }
    }

    fn display_name(&self, server_id: &str) -> String {
        self.candidates
            .iter()
            .find(|c| c.server_id == server_id)
            .map_or_else(|| server_id.to_string(), |c| c.display_name.clone())
    }
}

fn format_auto_selected_summary(state: &CandidateState) -> String {
    if let Some(rtt) = state.metrics.rtt_ms {
        format!(
            "Сервер {} выбран автоматически: RTT {:.0} мс",
            state.display_name, rtt
        )
    } else {
        format!(
            "Сервер {} выбран автоматически: оценка {:.0}",
            state.display_name, state.score
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::network::{InterfaceType, IpFamily};

    fn sample_candidates() -> Vec<EndpointCandidate> {
        vec![
            EndpointCandidate::new("jp-tokyo", "Япония")
                .with_country("JP")
                .with_priority(1),
            EndpointCandidate::new("de-fra", "Германия")
                .with_country("DE")
                .with_priority(2),
            EndpointCandidate::new("nl-ams", "Нидерланды")
                .with_country("NL")
                .with_priority(3),
        ]
    }

    #[test]
    fn hysteresis_and_min_hold_prevent_ping_pong_between_close_servers() {
        let mut sel = EndpointSelector::default();
        sel.set_network(NetworkFingerprint::from_typed(
            InterfaceType::Wifi,
            "home-gw",
            IpFamily::Ipv4,
        ));
        sel.set_candidates(sample_candidates());

        let t0 = 10_000;
        sel.report_probe(
            "jp-tokyo",
            TransportKind::Udp,
            ProbeSample {
                rtt_ms: Some(96.0),
                jitter_ms: Some(4.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(25_000.0),
                ..Default::default()
            },
            t0,
        );
        sel.report_probe(
            "de-fra",
            TransportKind::Udp,
            ProbeSample {
                rtt_ms: Some(120.0),
                jitter_ms: Some(8.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(20_000.0),
                ..Default::default()
            },
            t0,
        );

        let initial = sel.reconsider(t0).unwrap();
        assert_eq!(initial.selected_server_id, "jp-tokyo");
        assert!(initial.switched);
        assert!(initial.summary.contains("Япония"));
        assert!(initial.summary.contains("96 мс"));

        // Make de-fra slightly better (+5 pts, below +12 hysteresis) even after min-hold -> NO switch!
        let t1 = t0 + 200;
        sel.report_probe(
            "de-fra",
            TransportKind::Udp,
            ProbeSample {
                rtt_ms: Some(70.0),
                jitter_ms: Some(2.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(35_000.0),
                ..Default::default()
            },
            t1,
        );
        for step in 0..5 {
            let d = sel.reconsider(t1 + step * 10).unwrap();
            assert_eq!(
                d.selected_server_id, "jp-tokyo",
                "small score diff must not cause ping-pong"
            );
            assert!(!d.switched);
        }

        // Now degrade jp-tokyo heavily (high latency + packet loss), while inside min-hold first
        // vs after min-hold: wait until after min-hold and confirm sustained advantage switches.
        for i in 0..6 {
            sel.report_probe(
                "jp-tokyo",
                TransportKind::Udp,
                ProbeSample {
                    rtt_ms: Some(420.0),
                    jitter_ms: Some(80.0),
                    packet_loss_pct: Some(8.0),
                    goodput_kbps: Some(500.0),
                    ..Default::default()
                },
                t1 + 60 + i,
            );
        }

        // First check confirms streak 1/2 -> still holds.
        let check1 = sel.reconsider(t1 + 70).unwrap();
        assert!(!check1.switched);
        assert_eq!(check1.reason_code, "hysteresis_confirming");

        // Second sustained check >= +12 pts -> switches to de-fra!
        let check2 = sel.reconsider(t1 + 75).unwrap();
        assert!(check2.switched);
        assert_eq!(check2.selected_server_id, "de-fra");
        assert_eq!(check2.previous_server_id.as_deref(), Some("jp-tokyo"));
    }

    #[test]
    fn failover_on_degraded_server_and_automatic_return_to_preferred() {
        let mut sel = EndpointSelector::default();
        sel.set_candidates(sample_candidates());
        sel.set_preferred_server(Some("jp-tokyo".into()));

        let t0 = 20_000;
        sel.report_probe(
            "jp-tokyo",
            TransportKind::Tcp,
            ProbeSample {
                rtt_ms: Some(50.0),
                jitter_ms: Some(3.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(30_000.0),
                ..Default::default()
            },
            t0,
        );
        sel.report_probe(
            "de-fra",
            TransportKind::Tcp,
            ProbeSample {
                rtt_ms: Some(65.0),
                jitter_ms: Some(4.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(25_000.0),
                ..Default::default()
            },
            t0,
        );
        assert_eq!(sel.reconsider(t0).unwrap().selected_server_id, "jp-tokyo");

        // Fail BOTH UDP & TCP on jp-tokyo -> immediate failover to de-fra (bypasses 120s hold!).
        sel.report_failure(
            "jp-tokyo",
            TransportKind::Udp,
            ConnectionFailure::Timeout,
            t0 + 5,
        );
        sel.report_failure(
            "jp-tokyo",
            TransportKind::Tcp,
            ConnectionFailure::Timeout,
            t0 + 6,
        );
        let failover = sel.reconsider(t0 + 7).unwrap();
        assert!(failover.switched);
        assert_eq!(failover.selected_server_id, "de-fra");
        assert_eq!(failover.reason_code, "failover_degraded_active");
        // Preferred is in cooldown -> not yet a return candidate.
        assert!(sel.return_candidate(t0 + 10).is_none());

        // Later (past cooldown and min-hold), jp-tokyo recovers via healthy probes/sessions.
        let t_recover = t0 + 200;
        sel.report_probe(
            "jp-tokyo",
            TransportKind::Tcp,
            ProbeSample {
                rtt_ms: Some(45.0),
                jitter_ms: Some(2.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(35_000.0),
                ..Default::default()
            },
            t_recover,
        );
        sel.report_session_useful(
            "jp-tokyo",
            TransportKind::Udp,
            90.0,
            Some(35_000.0),
            t_recover,
        );

        let ret_cand = sel
            .return_candidate(t_recover)
            .expect("preferred should be ready");
        assert_eq!(ret_cand.server_id, "jp-tokyo");

        let c1 = sel.reconsider(t_recover).unwrap();
        assert!(!c1.switched);
        let c2 = sel.reconsider(t_recover + 10).unwrap();
        assert!(c2.switched);
        assert_eq!(c2.selected_server_id, "jp-tokyo");
        assert_eq!(c2.reason_code, "preferred_return");
    }

    #[test]
    fn manual_pinned_and_country_locked_modes_work() {
        let mut sel = EndpointSelector::default();
        sel.set_candidates(sample_candidates());
        sel.set_mode(SelectorMode::CountryLocked("NL".into()));
        let d = sel.reconsider(1000).unwrap();
        assert_eq!(d.selected_server_id, "nl-ams");

        sel.set_mode(SelectorMode::ManualPinned("de-fra".into()));
        let d2 = sel.reconsider(1005).unwrap();
        assert_eq!(d2.selected_server_id, "de-fra");
        assert!(d2.switched);
    }
}
