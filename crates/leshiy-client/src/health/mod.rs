//! TiredVPN-inspired adaptive endpoint health tracking, multi-factor scoring, per-network
//! cooldowns, bounded history, atomic persistence, and human-readable decision logging.

pub mod cooldown;
pub mod endpoint;
pub mod history;
pub mod network;
pub mod persistence;
pub mod scoring;
pub mod selector;

pub use cooldown::{
    CooldownConfig, CooldownState, CooldownTable, DEFAULT_COOLDOWN_BASE_SECS,
    DEFAULT_COOLDOWN_MAX_SECS, DEFAULT_COOLDOWN_MULTIPLIER,
};
pub use endpoint::{DEFAULT_EWMA_ALPHA, EndpointMetrics, ProbeSample, TransportStats};
pub use history::{
    DEFAULT_STALE_TTL_SECS, HealthHistory, MAX_NETWORKS, MAX_SERVERS_PER_NETWORK, NetworkHistory,
};
pub use network::{InterfaceType, IpFamily, NetworkFingerprint, TransportKind};
pub use persistence::{
    HEALTH_SNAPSHOT_VERSION, HealthSnapshot, load_health_snapshot, save_health_snapshot,
    try_load_health_snapshot,
};
pub use scoring::{ProfileWeights, ScoreBreakdown, UsageProfile, score_endpoint};
pub use selector::{
    CandidateState, DEFAULT_HYSTERESIS_MARGIN, DEFAULT_MIN_HOLD_SECS,
    DEFAULT_PREFERRED_RETURN_MIN_SCORE, DEFAULT_SUSTAINED_CHECKS, EndpointCandidate,
    EndpointSelector, SelectionDecision, SelectorConfig, SelectorMode,
};

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default maximum number of human-readable decisions retained in [`DecisionLog`].
pub const DEFAULT_DECISION_LOG_CAPACITY: usize = 100;

/// One human-readable automatic selection or fallback decision for diagnostics and UI history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvent {
    pub timestamp_unix: u64,
    pub summary: String,
    pub reason_code: String,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub previous_server_id: Option<String>,
}

/// Bounded ring buffer of the most recent automatic decisions (default: last 100 entries).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionLog {
    #[serde(default = "default_capacity")]
    max_entries: usize,
    #[serde(default)]
    events: VecDeque<DecisionEvent>,
}

fn default_capacity() -> usize {
    DEFAULT_DECISION_LOG_CAPACITY
}

impl Default for DecisionLog {
    fn default() -> Self {
        Self::new()
    }
}

impl DecisionLog {
    /// Create a decision log retaining the last [`DEFAULT_DECISION_LOG_CAPACITY`] (100) events.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_DECISION_LOG_CAPACITY)
    }

    /// Create a decision log retaining at most `max_entries` (minimum `1`) events.
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            events: VecDeque::with_capacity(cap.min(DEFAULT_DECISION_LOG_CAPACITY)),
        }
    }

    /// Append a [`DecisionEvent`], evicting the oldest entry if at capacity.
    pub fn push(&mut self, event: DecisionEvent) {
        let cap = self.max_entries.max(1);
        while self.events.len() >= cap {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// Convenience helper stamping `timestamp_unix` with the current wall clock.
    pub fn record(
        &mut self,
        reason_code: impl Into<String>,
        summary: impl Into<String>,
        server_id: Option<String>,
        previous_server_id: Option<String>,
    ) {
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.push(DecisionEvent {
            timestamp_unix,
            summary: summary.into(),
            reason_code: reason_code.into(),
            server_id,
            previous_server_id,
        });
    }

    /// All retained events in chronological order (oldest first).
    pub fn entries(&self) -> &VecDeque<DecisionEvent> {
        &self.events
    }

    /// Return up to `limit` most recent events (newest first).
    pub fn recent(&self, limit: usize) -> Vec<DecisionEvent> {
        self.events.iter().rev().take(limit).cloned().collect()
    }

    pub fn capacity(&self) -> usize {
        self.max_entries.max(1)
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    /// Trim excess entries after deserializing an externally modified file.
    pub fn enforce_bounds(&mut self) {
        if self.max_entries == 0 {
            self.max_entries = DEFAULT_DECISION_LOG_CAPACITY;
        }
        while self.events.len() > self.max_entries {
            self.events.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_log_is_bounded_ring_of_100() {
        let mut log = DecisionLog::new();
        assert_eq!(log.capacity(), 100);
        for i in 0..135u64 {
            log.push(DecisionEvent {
                timestamp_unix: i,
                summary: format!("Сервер Япония выбран автоматически: RTT {} мс", 50 + i),
                reason_code: "auto_select".into(),
                server_id: Some("jp-tokyo".into()),
                previous_server_id: None,
            });
        }
        assert_eq!(log.len(), 100);
        assert_eq!(log.entries().front().unwrap().timestamp_unix, 35);
        assert_eq!(log.entries().back().unwrap().timestamp_unix, 134);
        assert_eq!(log.recent(2)[0].timestamp_unix, 134);
        assert_eq!(log.recent(2)[1].timestamp_unix, 133);
    }
}
