//! Multi-factor normalized 0..100 endpoint scoring with usage profiles, reconnect churn
//! penalty, and stale-observation age decay.

use crate::health::endpoint::EndpointMetrics;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Neutral fallback sub-score for an unmeasured dimension.
const NEUTRAL_SCORE: f64 = 50.0;
/// Half-life (seconds) for exponential age decay toward a stale baseline (2 hours).
const AGE_DECAY_HALF_LIFE_SECS: f64 = 7200.0;
/// Maximum reconnect churn penalty deducted from the composite score.
const MAX_CHURN_PENALTY: f64 = 30.0;
/// Penalty points deducted per recent reconnect event.
const CHURN_PENALTY_PER_RECONNECT: f64 = 4.0;

/// User-selectable optimization profile influencing score weights, probe cadence, and
/// anti-flap switching thresholds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageProfile {
    /// Balanced everyday browsing/streaming/calls (`0.25/0.25/0.20/0.15/0.15`).
    #[default]
    Auto,
    /// Minimizes latency and jitter for online gaming and real-time voice/video.
    Gaming,
    /// Prioritizes sustained goodput/bandwidth for high-bitrate video streaming.
    Video,
    /// Prioritizes connection reliability and low packet loss for SSH/calls/work.
    Work,
    /// Reduces background probing cadence and raises switch hysteresis to save battery.
    BatterySaver,
}

/// Normalized weights summing to `1.0` for `S = w_l*L + w_r*R + w_b*B + w_j*J + w_a*A`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ProfileWeights {
    pub latency: f64,
    pub reliability: f64,
    pub bandwidth: f64,
    pub jitter: f64,
    pub availability: f64,
}

impl UsageProfile {
    /// Return normalized composite weights `(w_l, w_r, w_b, w_j, w_a)` summing to `1.0`.
    pub const fn weights(self) -> ProfileWeights {
        match self {
            Self::Auto => ProfileWeights {
                latency: 0.25,
                reliability: 0.25,
                bandwidth: 0.20,
                jitter: 0.15,
                availability: 0.15,
            },
            Self::Gaming => ProfileWeights {
                latency: 0.35,
                reliability: 0.20,
                bandwidth: 0.10,
                jitter: 0.25,
                availability: 0.10,
            },
            Self::Video => ProfileWeights {
                latency: 0.15,
                reliability: 0.20,
                bandwidth: 0.40,
                jitter: 0.10,
                availability: 0.15,
            },
            Self::Work => ProfileWeights {
                latency: 0.20,
                reliability: 0.35,
                bandwidth: 0.15,
                jitter: 0.15,
                availability: 0.15,
            },
            Self::BatterySaver => ProfileWeights {
                latency: 0.20,
                reliability: 0.30,
                bandwidth: 0.15,
                jitter: 0.10,
                availability: 0.25,
            },
        }
    }

    /// Recommended active probe cadence for this profile (`BatterySaver` probes much less often).
    pub const fn probe_interval(self) -> Duration {
        match self {
            Self::Auto => Duration::from_secs(60),
            Self::Gaming => Duration::from_secs(30),
            Self::Video => Duration::from_secs(60),
            Self::Work => Duration::from_secs(45),
            Self::BatterySaver => Duration::from_secs(240),
        }
    }

    /// Minimum score advantage required before automatically switching servers.
    pub const fn hysteresis_margin(self) -> f64 {
        match self {
            Self::BatterySaver => 18.0,
            _ => 12.0,
        }
    }

    /// Minimum hold duration (seconds) on a healthy server before switching to another.
    pub const fn min_hold_secs(self) -> u64 {
        match self {
            Self::BatterySaver => 300,
            _ => 120,
        }
    }
}

/// Detailed 0..100 score decomposition for diagnostics and unit tests.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScoreBreakdown {
    /// Final composite score in `0.0..=100.0`.
    pub total: f64,
    /// Latency sub-score `L` (`0..=100`).
    pub latency: f64,
    /// Reliability sub-score `R` (`0..=100`).
    pub reliability: f64,
    /// Bandwidth / goodput sub-score `B` (`0..=100`).
    pub bandwidth: f64,
    /// Jitter sub-score `J` (`0..=100`).
    pub jitter: f64,
    /// Availability sub-score `A` (`0..=100`).
    pub availability: f64,
    /// Points deducted for reconnect churn.
    pub churn_penalty: f64,
    /// Exponential freshness factor in `(0.0, 1.0]` (`1.0` = fresh observation).
    pub freshness: f64,
}

/// Compute normalized `0..=100` score breakdown for `metrics` under `profile` at `now_unix`.
pub fn score_endpoint(
    metrics: &EndpointMetrics,
    profile: UsageProfile,
    now_unix: u64,
) -> ScoreBreakdown {
    let w = profile.weights();

    let latency = score_latency(metrics.rtt_ms, metrics.handshake_ms, metrics.dns_latency_ms);
    let reliability = score_reliability(metrics);
    let bandwidth = score_bandwidth(metrics.goodput_kbps);
    let jitter = score_jitter(metrics.jitter_ms);
    let availability = score_availability(metrics);

    let weighted = w.latency * latency
        + w.reliability * reliability
        + w.bandwidth * bandwidth
        + w.jitter * jitter
        + w.availability * availability;

    let churn_penalty =
        (f64::from(metrics.reconnect_count) * CHURN_PENALTY_PER_RECONNECT).min(MAX_CHURN_PENALTY);
    let after_churn = (weighted - churn_penalty).clamp(0.0, 100.0);

    // Apply age decay when observations become stale: decays smoothly toward a conservative
    // stale baseline (45.0) so fresh healthy endpoints outrank stale measurements while old
    // failures can also recover over time.
    let age_secs = metrics.age_secs(now_unix) as f64;
    let freshness = if metrics.last_updated_unix == 0 {
        1.0
    } else {
        (-age_secs * std::f64::consts::LN_2 / AGE_DECAY_HALF_LIFE_SECS)
            .exp()
            .clamp(0.05, 1.0)
    };
    const STALE_BASELINE: f64 = 45.0;
    let total = if metrics.last_updated_unix == 0 {
        after_churn
    } else {
        (freshness * after_churn + (1.0 - freshness) * STALE_BASELINE).clamp(0.0, 100.0)
    };

    ScoreBreakdown {
        total: sanitize_score(total),
        latency: sanitize_score(latency),
        reliability: sanitize_score(reliability),
        bandwidth: sanitize_score(bandwidth),
        jitter: sanitize_score(jitter),
        availability: sanitize_score(availability),
        churn_penalty,
        freshness,
    }
}

fn score_latency(rtt_ms: Option<f64>, handshake_ms: Option<f64>, dns_ms: Option<f64>) -> f64 {
    let Some(rtt) = rtt_ms.filter(|v| v.is_finite() && *v >= 0.0) else {
        return NEUTRAL_SCORE;
    };
    // 0..=20ms => 100, 100ms => ~83, 250ms => ~52, 500ms => 0.
    let rtt_score = if rtt <= 20.0 {
        100.0
    } else {
        (100.0 - ((rtt - 20.0) / 480.0) * 100.0).clamp(0.0, 100.0)
    };

    // Gently incorporate handshake & DNS latency when observed (small secondary drag).
    let hs_penalty = handshake_ms
        .filter(|v| v.is_finite() && *v > 150.0)
        .map_or(0.0, |hs| ((hs - 150.0) / 60.0).min(15.0));
    let dns_penalty = dns_ms
        .filter(|v| v.is_finite() && *v > 80.0)
        .map_or(0.0, |dns| ((dns - 80.0) / 40.0).min(10.0));

    (rtt_score - hs_penalty - dns_penalty).clamp(0.0, 100.0)
}

fn score_reliability(metrics: &EndpointMetrics) -> f64 {
    let total_obs = metrics.success_count.saturating_add(metrics.failure_count);
    if total_obs == 0 && metrics.packet_loss_pct <= 0.0 {
        return NEUTRAL_SCORE;
    }

    let success_ratio = if let Some(rate) = metrics.ewma_success_rate.filter(|v| v.is_finite()) {
        rate.clamp(0.0, 1.0) * 100.0
    } else if total_obs > 0 {
        (metrics.success_count as f64 / total_obs as f64) * 100.0
    } else {
        100.0
    };
    // Packet loss hits reliability hard: 5% loss => -35 pts, >=15% loss => -100 pts.
    let loss_penalty = (metrics.packet_loss_pct.clamp(0.0, 100.0) * 7.0).min(100.0);
    let streak_penalty = (f64::from(metrics.failure_streak) * 15.0).min(75.0);
    // Modest stability bonus for proven long-lived sessions (up to +8 pts).
    let lifetime_bonus = (metrics.session_lifetime_secs / 60.0).clamp(0.0, 8.0);

    (success_ratio - loss_penalty - streak_penalty + lifetime_bonus).clamp(0.0, 100.0)
}

fn score_bandwidth(goodput_kbps: Option<f64>) -> f64 {
    let Some(kbps) = goodput_kbps.filter(|v| v.is_finite() && *v >= 0.0) else {
        return NEUTRAL_SCORE;
    };
    if kbps <= 0.0 {
        return 0.0;
    }
    // Logarithmic curve from ~100 kbps (~20) to >=50_000 kbps (100).
    let log_val = (1.0 + kbps).ln();
    let max_log = (1.0_f64 + 50_000.0).ln();
    ((log_val / max_log) * 100.0).clamp(0.0, 100.0)
}

fn score_jitter(jitter_ms: Option<f64>) -> f64 {
    let Some(jitter) = jitter_ms.filter(|v| v.is_finite() && *v >= 0.0) else {
        return NEUTRAL_SCORE;
    };
    if jitter <= 2.0 {
        100.0
    } else {
        (100.0 - ((jitter - 2.0) / 118.0) * 100.0).clamp(0.0, 100.0)
    }
}

fn score_availability(metrics: &EndpointMetrics) -> f64 {
    if metrics.last_success_unix.is_none() && metrics.failure_count == 0 {
        return NEUTRAL_SCORE;
    }
    if metrics.failure_streak == 0 && metrics.last_success_unix.is_some() {
        100.0
    } else {
        let base = if metrics.last_success_unix.is_some() {
            85.0
        } else {
            40.0
        };
        (base - f64::from(metrics.failure_streak) * 25.0).clamp(0.0, 100.0)
    }
}

fn sanitize_score(val: f64) -> f64 {
    if val.is_finite() {
        val.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::endpoint::ProbeSample;
    use crate::health::network::TransportKind;

    #[test]
    fn all_profile_weights_sum_to_one() {
        for profile in [
            UsageProfile::Auto,
            UsageProfile::Gaming,
            UsageProfile::Video,
            UsageProfile::Work,
            UsageProfile::BatterySaver,
        ] {
            let w = profile.weights();
            let sum = w.latency + w.reliability + w.bandwidth + w.jitter + w.availability;
            assert!(
                (sum - 1.0).abs() < 1e-9,
                "weights for {profile:?} summed to {sum}"
            );
        }

        // Exact Auto weights check.
        let auto = UsageProfile::Auto.weights();
        assert_eq!(auto.latency, 0.25);
        assert_eq!(auto.reliability, 0.25);
        assert_eq!(auto.bandwidth, 0.20);
        assert_eq!(auto.jitter, 0.15);
        assert_eq!(auto.availability, 0.15);

        // BatterySaver must probe less often and require stronger hysteresis.
        assert!(UsageProfile::BatterySaver.probe_interval() > UsageProfile::Auto.probe_interval());
        assert!(
            UsageProfile::BatterySaver.hysteresis_margin() > UsageProfile::Auto.hysteresis_margin()
        );
        assert!(UsageProfile::BatterySaver.min_hold_secs() > UsageProfile::Auto.min_hold_secs());
    }

    #[test]
    fn gaming_prefers_low_latency_while_video_prefers_high_bandwidth() {
        let now = 10_000;
        let mut fast_narrow = EndpointMetrics::new();
        fast_narrow.record_probe(
            TransportKind::Udp,
            &ProbeSample {
                rtt_ms: Some(25.0),
                jitter_ms: Some(2.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(2_000.0),
                handshake_ms: Some(30.0),
                dns_latency_ms: Some(10.0),
            },
            now,
        );

        let mut slow_wide = EndpointMetrics::new();
        slow_wide.record_probe(
            TransportKind::Udp,
            &ProbeSample {
                rtt_ms: Some(190.0),
                jitter_ms: Some(35.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(60_000.0),
                handshake_ms: Some(120.0),
                dns_latency_ms: Some(20.0),
            },
            now,
        );

        let g_fast = score_endpoint(&fast_narrow, UsageProfile::Gaming, now).total;
        let g_wide = score_endpoint(&slow_wide, UsageProfile::Gaming, now).total;
        assert!(
            g_fast > g_wide,
            "Gaming should prefer low-RTT/low-jitter ({g_fast} vs {g_wide})"
        );

        let v_fast = score_endpoint(&fast_narrow, UsageProfile::Video, now).total;
        let v_wide = score_endpoint(&slow_wide, UsageProfile::Video, now).total;
        // Video puts 0.40 weight on bandwidth vs Gaming's 0.10.
        assert!(
            (v_wide - v_fast) > (g_wide - g_fast),
            "Video must weight bandwidth much higher than Gaming"
        );
    }

    #[test]
    fn reconnect_churn_and_age_decay_reduce_score() {
        let t0 = 50_000;
        let mut healthy = EndpointMetrics::new();
        healthy.record_probe(
            TransportKind::Tcp,
            &ProbeSample {
                rtt_ms: Some(40.0),
                jitter_ms: Some(3.0),
                packet_loss_pct: Some(0.0),
                goodput_kbps: Some(30_000.0),
                handshake_ms: Some(50.0),
                dns_latency_ms: Some(15.0),
            },
            t0,
        );

        let fresh = score_endpoint(&healthy, UsageProfile::Auto, t0);
        let stale = score_endpoint(&healthy, UsageProfile::Auto, t0 + 6 * 3600);
        assert!(
            fresh.total > stale.total + 15.0,
            "stale score should decay significantly: fresh={} stale={}",
            fresh.total,
            stale.total
        );
        assert!(stale.freshness < 0.2);

        let mut churny = healthy.clone();
        for _ in 0..5 {
            churny.record_reconnect(TransportKind::Tcp, t0);
        }
        let churn_score = score_endpoint(&churny, UsageProfile::Auto, t0);
        assert!(
            churn_score.total < fresh.total - 15.0,
            "reconnect churn should penalize score: fresh={} churn={}",
            fresh.total,
            churn_score.total
        );
        assert_eq!(churn_score.churn_penalty, 20.0);
    }
}
