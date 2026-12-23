//! Per-endpoint EWMA telemetry with separate TCP and UDP statistics.

use crate::health::network::TransportKind;
use serde::{Deserialize, Serialize};

/// Default EWMA smoothing factor (weights recent observations while resisting single-probe spikes).
pub const DEFAULT_EWMA_ALPHA: f64 = 0.25;

/// Single probe measurement reported to [`EndpointMetrics::record_probe`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProbeSample {
    /// Measured round-trip latency in milliseconds.
    pub rtt_ms: Option<f64>,
    /// Measured latency jitter in milliseconds (if `None`, derived from `|rtt_ms - prev_rtt|`).
    pub jitter_ms: Option<f64>,
    /// Observed packet loss percentage in `0.0..=100.0`.
    pub packet_loss_pct: Option<f64>,
    /// Observed application goodput in kbps.
    pub goodput_kbps: Option<f64>,
    /// TLS/QUIC handshake duration in milliseconds.
    pub handshake_ms: Option<f64>,
    /// DNS resolution latency in milliseconds.
    pub dns_latency_ms: Option<f64>,
}

/// Separate per-transport (TCP or UDP) EWMA telemetry.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TransportStats {
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub packet_loss_pct: f64,
    #[serde(default)]
    pub goodput_kbps: Option<f64>,
    #[serde(default)]
    pub handshake_ms: Option<f64>,
    #[serde(default)]
    pub dns_latency_ms: Option<f64>,
    #[serde(default)]
    pub session_lifetime_secs: f64,
    #[serde(default)]
    pub ewma_success_rate: Option<f64>,
    #[serde(default)]
    pub reconnect_count: u32,
    #[serde(default)]
    pub failure_streak: u32,
    #[serde(default)]
    pub success_count: u64,
    #[serde(default)]
    pub failure_count: u64,
    #[serde(default)]
    pub last_success_unix: Option<u64>,
    #[serde(default)]
    pub last_failure_unix: Option<u64>,
    #[serde(default)]
    pub last_updated_unix: u64,
}

impl TransportStats {
    /// Update EWMA metrics from a probe sample.
    pub fn record_probe(&mut self, sample: &ProbeSample, now_unix: u64) {
        if let Some(rtt) = sanitize_non_negative(sample.rtt_ms) {
            if sample.jitter_ms.is_none()
                && let Some(prev) = self.rtt_ms
            {
                let delta = (rtt - prev).abs();
                self.jitter_ms = Some(ewma(self.jitter_ms, delta, DEFAULT_EWMA_ALPHA));
            }
            self.rtt_ms = Some(ewma(self.rtt_ms, rtt, DEFAULT_EWMA_ALPHA));
        }
        if let Some(jitter) = sanitize_non_negative(sample.jitter_ms) {
            self.jitter_ms = Some(ewma(self.jitter_ms, jitter, DEFAULT_EWMA_ALPHA));
        }
        if let Some(loss) = sanitize_non_negative(sample.packet_loss_pct) {
            let clamped = loss.clamp(0.0, 100.0);
            self.packet_loss_pct = if self.success_count == 0 && self.failure_count == 0 {
                clamped
            } else {
                ewma(Some(self.packet_loss_pct), clamped, DEFAULT_EWMA_ALPHA)
            };
        }
        if let Some(goodput) = sanitize_non_negative(sample.goodput_kbps) {
            self.goodput_kbps = Some(ewma(self.goodput_kbps, goodput, DEFAULT_EWMA_ALPHA));
        }
        if let Some(hs) = sanitize_non_negative(sample.handshake_ms) {
            self.handshake_ms = Some(ewma(self.handshake_ms, hs, DEFAULT_EWMA_ALPHA));
        }
        if let Some(dns) = sanitize_non_negative(sample.dns_latency_ms) {
            self.dns_latency_ms = Some(ewma(self.dns_latency_ms, dns, DEFAULT_EWMA_ALPHA));
        }

        self.ewma_success_rate = Some(ewma(self.ewma_success_rate, 1.0, 0.35));
        self.success_count = self.success_count.saturating_add(1);
        self.failure_streak = 0;
        self.last_success_unix = Some(now_unix);
        self.last_updated_unix = now_unix;
    }

    /// Record a useful live session (actual traffic forwarded over this transport).
    pub fn record_session_useful(
        &mut self,
        duration_secs: f64,
        goodput_kbps: Option<f64>,
        now_unix: u64,
    ) {
        if let Some(dur) = sanitize_non_negative(Some(duration_secs)) {
            self.session_lifetime_secs = if self.session_lifetime_secs <= 0.0 {
                dur
            } else {
                ewma(Some(self.session_lifetime_secs), dur, DEFAULT_EWMA_ALPHA)
            };
            // Sustained stable sessions gradually forgive old reconnect churn.
            if dur >= 60.0 && self.reconnect_count > 0 {
                self.reconnect_count = self.reconnect_count.saturating_sub(1);
            }
        }
        if let Some(gp) = sanitize_non_negative(goodput_kbps) {
            self.goodput_kbps = Some(ewma(self.goodput_kbps, gp, DEFAULT_EWMA_ALPHA));
        }
        self.ewma_success_rate = Some(ewma(self.ewma_success_rate, 1.0, 0.50));
        self.success_count = self.success_count.saturating_add(1);
        self.failure_streak = 0;
        self.last_success_unix = Some(now_unix);
        self.last_updated_unix = now_unix;
    }

    /// Record a transport failure.
    pub fn record_failure(&mut self, now_unix: u64) {
        self.ewma_success_rate = Some(ewma(self.ewma_success_rate, 0.0, 0.35));
        self.failure_count = self.failure_count.saturating_add(1);
        self.failure_streak = self.failure_streak.saturating_add(1);
        self.last_failure_unix = Some(now_unix);
        self.last_updated_unix = now_unix;
    }

    /// Record a reconnect event on this transport (used for churn penalty in scoring).
    pub fn record_reconnect(&mut self, now_unix: u64) {
        self.reconnect_count = self.reconnect_count.saturating_add(1);
        self.last_updated_unix = now_unix;
    }
}

/// Aggregated endpoint health telemetry with separate TCP and UDP statistics.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EndpointMetrics {
    /// EWMA round-trip latency in milliseconds.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// EWMA latency jitter in milliseconds.
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    /// EWMA packet loss percentage (`0.0..=100.0`).
    #[serde(default)]
    pub packet_loss_pct: f64,
    /// EWMA application goodput in kbps.
    #[serde(default)]
    pub goodput_kbps: Option<f64>,
    /// EWMA handshake latency in milliseconds.
    #[serde(default)]
    pub handshake_ms: Option<f64>,
    /// EWMA DNS resolution latency in milliseconds.
    #[serde(default)]
    pub dns_latency_ms: Option<f64>,
    /// EWMA useful session lifetime in seconds.
    #[serde(default)]
    pub session_lifetime_secs: f64,
    /// EWMA recent success rate in `0.0..=1.0` so recovered servers heal smoothly.
    #[serde(default)]
    pub ewma_success_rate: Option<f64>,
    /// Recent reconnect churn counter.
    #[serde(default)]
    pub reconnect_count: u32,
    /// Consecutive failure streak across active attempts.
    #[serde(default)]
    pub failure_streak: u32,
    /// Total successful probes/sessions.
    #[serde(default)]
    pub success_count: u64,
    /// Total failures.
    #[serde(default)]
    pub failure_count: u64,
    /// Unix timestamp (seconds) of the last successful probe or useful session.
    #[serde(default)]
    pub last_success_unix: Option<u64>,
    /// Unix timestamp (seconds) of the last update.
    #[serde(default)]
    pub last_updated_unix: u64,
    /// Independent TCP transport statistics.
    #[serde(default)]
    pub tcp: TransportStats,
    /// Independent UDP transport statistics.
    #[serde(default)]
    pub udp: TransportStats,
}

impl EndpointMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow per-transport stats for `kind`.
    pub fn transport_stats(&self, kind: TransportKind) -> &TransportStats {
        match kind {
            TransportKind::Tcp => &self.tcp,
            TransportKind::Udp => &self.udp,
        }
    }

    /// Mutably borrow per-transport stats for `kind`.
    pub fn transport_stats_mut(&mut self, kind: TransportKind) -> &mut TransportStats {
        match kind {
            TransportKind::Tcp => &mut self.tcp,
            TransportKind::Udp => &mut self.udp,
        }
    }

    /// Record a probe measurement for `transport` and refresh top-level EWMA aggregates.
    pub fn record_probe(&mut self, transport: TransportKind, sample: &ProbeSample, now_unix: u64) {
        self.transport_stats_mut(transport)
            .record_probe(sample, now_unix);

        if let Some(rtt) = sanitize_non_negative(sample.rtt_ms) {
            if sample.jitter_ms.is_none()
                && let Some(prev) = self.rtt_ms
            {
                let delta = (rtt - prev).abs();
                self.jitter_ms = Some(ewma(self.jitter_ms, delta, DEFAULT_EWMA_ALPHA));
            }
            self.rtt_ms = Some(ewma(self.rtt_ms, rtt, DEFAULT_EWMA_ALPHA));
        }
        if let Some(jitter) = sanitize_non_negative(sample.jitter_ms) {
            self.jitter_ms = Some(ewma(self.jitter_ms, jitter, DEFAULT_EWMA_ALPHA));
        }
        if let Some(loss) = sanitize_non_negative(sample.packet_loss_pct) {
            let clamped = loss.clamp(0.0, 100.0);
            self.packet_loss_pct = if self.success_count == 0 && self.failure_count == 0 {
                clamped
            } else {
                ewma(Some(self.packet_loss_pct), clamped, DEFAULT_EWMA_ALPHA)
            };
        }
        if let Some(goodput) = sanitize_non_negative(sample.goodput_kbps) {
            self.goodput_kbps = Some(ewma(self.goodput_kbps, goodput, DEFAULT_EWMA_ALPHA));
        }
        if let Some(hs) = sanitize_non_negative(sample.handshake_ms) {
            self.handshake_ms = Some(ewma(self.handshake_ms, hs, DEFAULT_EWMA_ALPHA));
        }
        if let Some(dns) = sanitize_non_negative(sample.dns_latency_ms) {
            self.dns_latency_ms = Some(ewma(self.dns_latency_ms, dns, DEFAULT_EWMA_ALPHA));
        }

        self.ewma_success_rate = Some(ewma(self.ewma_success_rate, 1.0, 0.35));
        self.success_count = self.success_count.saturating_add(1);
        self.failure_streak = 0;
        self.last_success_unix = Some(now_unix);
        self.last_updated_unix = now_unix;
    }

    /// Record a useful live session on `transport` (resetting failure streak).
    pub fn record_session_useful(
        &mut self,
        transport: TransportKind,
        duration_secs: f64,
        goodput_kbps: Option<f64>,
        now_unix: u64,
    ) {
        self.transport_stats_mut(transport).record_session_useful(
            duration_secs,
            goodput_kbps,
            now_unix,
        );

        if let Some(dur) = sanitize_non_negative(Some(duration_secs)) {
            self.session_lifetime_secs = if self.session_lifetime_secs <= 0.0 {
                dur
            } else {
                ewma(Some(self.session_lifetime_secs), dur, DEFAULT_EWMA_ALPHA)
            };
            if dur >= 60.0 && self.reconnect_count > 0 {
                self.reconnect_count = self.reconnect_count.saturating_sub(1);
            }
        }
        if let Some(gp) = sanitize_non_negative(goodput_kbps) {
            self.goodput_kbps = Some(ewma(self.goodput_kbps, gp, DEFAULT_EWMA_ALPHA));
        }
        self.ewma_success_rate = Some(ewma(self.ewma_success_rate, 1.0, 0.50));
        self.success_count = self.success_count.saturating_add(1);
        self.failure_streak = 0;
        self.last_success_unix = Some(now_unix);
        self.last_updated_unix = now_unix;
    }

    /// Record a failure on `transport`.
    pub fn record_failure(&mut self, transport: TransportKind, now_unix: u64) {
        self.transport_stats_mut(transport).record_failure(now_unix);
        self.ewma_success_rate = Some(ewma(self.ewma_success_rate, 0.0, 0.35));
        self.failure_count = self.failure_count.saturating_add(1);
        self.failure_streak = self.failure_streak.saturating_add(1);
        self.last_updated_unix = now_unix;
    }

    /// Record a reconnect churn event on `transport`.
    pub fn record_reconnect(&mut self, transport: TransportKind, now_unix: u64) {
        self.transport_stats_mut(transport)
            .record_reconnect(now_unix);
        self.reconnect_count = self.reconnect_count.saturating_add(1);
        self.last_updated_unix = now_unix;
    }

    /// Seconds elapsed since the most recent observation on this endpoint.
    pub fn age_secs(&self, now_unix: u64) -> u64 {
        let reference = self
            .last_success_unix
            .map_or(self.last_updated_unix, |s| s.max(self.last_updated_unix));
        if reference == 0 {
            0
        } else {
            now_unix.saturating_sub(reference)
        }
    }
}

fn ewma(prev: Option<f64>, sample: f64, alpha: f64) -> f64 {
    match prev {
        Some(p) if p.is_finite() => (alpha * sample) + ((1.0 - alpha) * p),
        _ => sample,
    }
}

fn sanitize_non_negative(val: Option<f64>) -> Option<f64> {
    val.filter(|v| v.is_finite() && *v >= 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma_updates_and_separates_tcp_from_udp_stats() {
        let mut m = EndpointMetrics::new();
        m.record_probe(
            TransportKind::Udp,
            &ProbeSample {
                rtt_ms: Some(40.0),
                jitter_ms: Some(4.0),
                packet_loss_pct: Some(0.5),
                goodput_kbps: Some(20_000.0),
                handshake_ms: Some(45.0),
                dns_latency_ms: Some(12.0),
            },
            1000,
        );
        m.record_probe(
            TransportKind::Tcp,
            &ProbeSample {
                rtt_ms: Some(80.0),
                jitter_ms: None, // derived from delta
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(12_000.0),
                handshake_ms: Some(110.0),
                dns_latency_ms: None,
            },
            1010,
        );

        assert_eq!(m.udp.rtt_ms, Some(40.0));
        assert_eq!(m.tcp.rtt_ms, Some(80.0));
        assert_eq!(m.udp.handshake_ms, Some(45.0));
        assert_eq!(m.tcp.handshake_ms, Some(110.0));
        // Aggregate EWMA: 0.25 * 80 + 0.75 * 40 = 50.0
        assert!((m.rtt_ms.unwrap() - 50.0).abs() < 1e-6);
        assert_eq!(m.last_success_unix, Some(1010));

        // Failure increments streak; useful session clears it.
        m.record_failure(TransportKind::Udp, 1020);
        assert_eq!(m.failure_streak, 1);
        assert_eq!(m.udp.failure_streak, 1);
        assert_eq!(m.tcp.failure_streak, 0);

        m.record_reconnect(TransportKind::Tcp, 1025);
        assert_eq!(m.reconnect_count, 1);
        m.record_session_useful(TransportKind::Tcp, 180.0, Some(18_000.0), 1200);
        assert_eq!(m.failure_streak, 0);
        assert_eq!(m.reconnect_count, 0); // stable >=60s session forgives 1 churn
        assert!(m.session_lifetime_secs > 100.0);
    }
}
