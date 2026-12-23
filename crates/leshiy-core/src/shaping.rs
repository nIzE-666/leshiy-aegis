//! Traffic shaping primitives for Leshiy-AEGIS:
//! - Bidirectional Early Padding (breaks TLS-in-TLS / early record-size sequence fingerprints
//!   without any fixed cleartext length header).
//! - Doze-aware jittered keepalive intervals (eliminates fixed-period metronome signatures).

use crate::frame::{Frame, FrameType, MAX_FRAME_PAYLOAD};
use bytes::Bytes;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use std::time::Duration;

/// Default AEGIS keepalive jitter (±35% around the base interval, e.g. 9.75s–20.25s for 15s).
pub const DEFAULT_KEEPALIVE_JITTER_PCT: u8 = 35;

/// Configuration for bidirectional early-session padding.
///
/// For the first `initial_frames` outbound frames of a session (or newly migrated carrier),
/// [`PaddingState`] generates a companion non-critical [`FrameType::Padding`] frame whose
/// payload length is drawn uniformly from `[min_pad, max_pad]` (clamped to [`MAX_FRAME_PAYLOAD`])
/// and filled with CSPRNG bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarlyPaddingConfig {
    pub enabled: bool,
    pub initial_frames: u32,
    pub min_pad: usize,
    pub max_pad: usize,
}

impl Default for EarlyPaddingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_frames: 12,
            min_pad: 64,
            max_pad: 768,
        }
    }
}

impl EarlyPaddingConfig {
    /// Returns a configuration with early padding disabled.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

/// Generate a single non-critical [`FrameType::Padding`] frame (`stream_id = 0`) with a
/// CSPRNG-filled payload whose length lies in `[min_pad, max_pad]` clamped to
/// [`MAX_FRAME_PAYLOAD`].
///
/// The buffer is zero-initialized before filling with [`OsRng`], so uninitialized memory can
/// never leak onto the wire.
pub fn make_padding_frame(min_pad: usize, max_pad: usize) -> Frame {
    let lo = min_pad.min(MAX_FRAME_PAYLOAD);
    let hi = max_pad.min(MAX_FRAME_PAYLOAD).max(lo);
    let len = if lo == hi {
        lo
    } else {
        OsRng.gen_range(lo..=hi)
    };
    let mut buf = vec![0u8; len];
    if !buf.is_empty() {
        OsRng.fill_bytes(&mut buf);
    }
    Frame {
        stream_id: 0,
        ftype: FrameType::Padding as u8,
        payload: Bytes::from(buf),
    }
}

/// Per-session/per-carrier early-padding generator.
#[derive(Clone, Debug)]
pub struct PaddingState {
    config: EarlyPaddingConfig,
    frames_padded: u32,
}

impl PaddingState {
    /// Create a new padding state from `config`.
    pub fn new(config: EarlyPaddingConfig) -> Self {
        Self {
            config,
            frames_padded: 0,
        }
    }

    /// Returns `true` if early padding will still be emitted for the next outbound frame.
    pub fn is_active(&self) -> bool {
        self.config.enabled && self.frames_padded < self.config.initial_frames
    }

    /// Number of early-padding frames already emitted in the current window.
    pub fn frames_padded(&self) -> u32 {
        self.frames_padded
    }

    /// Remaining early-padding frames to emit in the current window.
    pub fn remaining(&self) -> u32 {
        if !self.config.enabled {
            0
        } else {
            self.config
                .initial_frames
                .saturating_sub(self.frames_padded)
        }
    }

    /// Reset the counter so a fresh early-padding burst is emitted (e.g. after carrier migration).
    pub fn reset(&mut self) {
        self.frames_padded = 0;
    }

    /// Return the next randomized [`FrameType::Padding`] frame if still within the
    /// `initial_frames` window, advancing the internal counter. Returns `None` once disabled or
    /// exhausted.
    pub fn next_padding_frame(&mut self) -> Option<Frame> {
        if !self.is_active() {
            return None;
        }
        self.frames_padded += 1;
        Some(make_padding_frame(self.config.min_pad, self.config.max_pad))
    }
}

/// Apply uniform random ±`jitter_pct`% jitter to `base` using [`OsRng`].
///
/// - When `jitter_pct == 0` or `base.is_zero()`, returns `base` unchanged.
/// - `jitter_pct` is clamped to `99` so a non-zero `base` never collapses to `Duration::ZERO`.
/// - Designed to defeat fixed-period keepalive fingerprinting (e.g. an exact 15.0s metronome)
///   while preserving Doze-aware wake semantics.
pub fn jittered_interval(base: Duration, jitter_pct: u8) -> Duration {
    if jitter_pct == 0 || base.is_zero() {
        return base;
    }
    let pct = u128::from(jitter_pct.min(99));
    let base_ns = base.as_nanos();
    let delta = base_ns.saturating_mul(pct) / 100;
    if delta == 0 {
        return base;
    }
    let low = base_ns.saturating_sub(delta).max(1);
    let max_duration_ns = u128::from(u64::MAX) * 1_000_000_000 + 999_999_999;
    let high = base_ns.saturating_add(delta).min(max_duration_ns);
    let span = high.saturating_sub(low);
    let chosen_ns = if span == 0 {
        low
    } else if span <= u128::from(u64::MAX) {
        low + u128::from(OsRng.gen_range(0..=(span as u64)))
    } else {
        // Fallback for astronomically large durations (>584 years): jitter in seconds.
        let low_s = (low / 1_000_000_000) as u64;
        let high_s = (high / 1_000_000_000) as u64;
        u128::from(OsRng.gen_range(low_s..=high_s)) * 1_000_000_000
    };
    let secs = (chosen_ns / 1_000_000_000) as u64;
    let nanos = (chosen_ns % 1_000_000_000) as u32;
    Duration::new(secs, nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::is_critical;

    #[test]
    fn default_early_padding_config_matches_spec() {
        let cfg = EarlyPaddingConfig::default();
        assert!(cfg.enabled);
        assert_eq!(cfg.initial_frames, 12);
        assert_eq!(cfg.min_pad, 64);
        assert_eq!(cfg.max_pad, 768);
    }

    #[test]
    fn padding_state_emits_initial_frames_then_stops() {
        let cfg = EarlyPaddingConfig::default();
        let mut st = PaddingState::new(cfg);
        assert!(st.is_active());
        assert_eq!(st.remaining(), 12);

        let mut seen_lengths = std::collections::HashSet::new();
        let mut prev_payload: Option<Bytes> = None;
        for i in 0..12 {
            let f = st
                .next_padding_frame()
                .expect("expected padding frame within initial_frames");
            assert_eq!(f.stream_id, 0);
            assert_eq!(f.ftype, FrameType::Padding as u8);
            assert!(!is_critical(f.ftype));
            assert!(f.payload.len() >= cfg.min_pad);
            assert!(f.payload.len() <= cfg.max_pad);
            assert!(f.payload.len() <= MAX_FRAME_PAYLOAD);
            assert!(
                f.payload.iter().any(|&b| b != 0),
                "CSPRNG padding payload should not be all zeros"
            );
            if let Some(prev) = &prev_payload {
                assert_ne!(prev, &f.payload, "consecutive padding payloads must vary");
            }
            prev_payload = Some(f.payload);
            seen_lengths.insert(prev_payload.as_ref().unwrap().len());
            assert_eq!(st.frames_padded(), i + 1);
            assert_eq!(st.remaining(), 12 - (i + 1));
        }

        assert!(!st.is_active());
        assert_eq!(st.remaining(), 0);
        assert!(st.next_padding_frame().is_none());
        assert!(
            seen_lengths.len() > 1,
            "padding lengths should vary across 12 frames"
        );

        st.reset();
        assert!(st.is_active());
        assert_eq!(st.remaining(), 12);
        assert!(st.next_padding_frame().is_some());
    }

    #[test]
    fn disabled_padding_emits_nothing() {
        let mut st = PaddingState::new(EarlyPaddingConfig::disabled());
        assert!(!st.is_active());
        assert_eq!(st.remaining(), 0);
        assert!(st.next_padding_frame().is_none());
    }

    #[test]
    fn padding_clamps_to_max_frame_payload_and_handles_inverted_bounds() {
        let f = make_padding_frame(MAX_FRAME_PAYLOAD + 5000, MAX_FRAME_PAYLOAD + 9000);
        assert_eq!(f.payload.len(), MAX_FRAME_PAYLOAD);

        // Inverted min > max does not panic; clamps high = max(lo, hi) = lo.
        let f2 = make_padding_frame(200, 50);
        assert_eq!(f2.payload.len(), 200);
    }

    #[test]
    fn jittered_interval_respects_bounds_and_varies() {
        let base = Duration::from_secs(15);
        assert_eq!(jittered_interval(base, 0), base);
        assert_eq!(jittered_interval(Duration::ZERO, 35), Duration::ZERO);

        let low = Duration::from_millis(9_750);
        let high = Duration::from_millis(20_250);
        let mut min_seen = Duration::MAX;
        let mut max_seen = Duration::ZERO;
        for _ in 0..200 {
            let d = jittered_interval(base, DEFAULT_KEEPALIVE_JITTER_PCT);
            assert!(
                d >= low && d <= high,
                "sample {d:?} outside [{low:?}, {high:?}]"
            );
            min_seen = min_seen.min(d);
            max_seen = max_seen.max(d);
        }
        assert!(
            max_seen > min_seen,
            "jittered intervals must vary (min={min_seen:?}, max={max_seen:?})"
        );

        // Extreme jitter_pct >= 100 must never produce Duration::ZERO for non-zero base.
        for _ in 0..50 {
            assert!(!jittered_interval(Duration::from_millis(10), 255).is_zero());
        }
    }
}
