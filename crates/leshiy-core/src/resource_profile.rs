//! Server VPS resource profiles and bounded memory/session admission limits.
//!
//! Designed so that the default [`ResourceProfile::SmallVps`] profile runs safely on a
//! 1–2 GB RAM VPS without risk of OOM under orphan-session storms or bursty retransmit
//! buffering, while [`ResourceProfile::StandardVps`] and [`ResourceProfile::PerformanceVps`]
//! scale cleanly onto larger servers.

use crate::session_lifecycle::OrphanLimiter;
use core::fmt;
use core::str::FromStr;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const GIB: usize = 1024 * 1024 * 1024;

/// Error returned when parsing an unrecognized [`ResourceProfile`] string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown resource profile '{0}' (expected one of: small, standard, performance)")]
pub struct ParseResourceProfileError(pub String);

/// Pre-tuned server resource profile sizing session, stream, orphan, and buffer budgets.
///
/// Defaults to [`Self::SmallVps`] for safe operation on 2 GB RAM virtual private servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ResourceProfile {
    /// Conservative profile for 1–2 GB RAM VPS nodes (default).
    #[default]
    #[serde(
        rename = "small",
        alias = "small_vps",
        alias = "small-vps",
        alias = "SmallVps"
    )]
    SmallVps,
    /// Balanced profile for 4–8 GB RAM VPS nodes.
    #[serde(
        rename = "standard",
        alias = "standard_vps",
        alias = "standard-vps",
        alias = "StandardVps"
    )]
    StandardVps,
    /// High-capacity profile for 8+ GB RAM / dedicated servers.
    #[serde(
        rename = "performance",
        alias = "performance_vps",
        alias = "performance-vps",
        alias = "PerformanceVps"
    )]
    PerformanceVps,
}

impl ResourceProfile {
    /// Canonical lowercase profile name (`"small"`, `"standard"`, or `"performance"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmallVps => "small",
            Self::StandardVps => "standard",
            Self::PerformanceVps => "performance",
        }
    }

    /// Resolve this profile into its concrete [`ResourceLimits`].
    pub const fn limits(&self) -> ResourceLimits {
        match self {
            Self::SmallVps => ResourceLimits {
                max_logical_sessions: 128,
                max_total_buffer_bytes: 128 * MIB,
                max_ring_bytes_per_session: 512 * KIB,
                max_sessions_per_user: 8,
                max_orphaned_sessions: 32,
                max_orphaned_per_user: 4,
                max_streams_per_session: 512,
                orphan_ttl: Duration::from_secs(45),
                lightweight_metrics: true,
            },
            Self::StandardVps => ResourceLimits {
                max_logical_sessions: 512,
                max_total_buffer_bytes: 512 * MIB,
                max_ring_bytes_per_session: 512 * KIB,
                max_sessions_per_user: 16,
                max_orphaned_sessions: 128,
                max_orphaned_per_user: 8,
                max_streams_per_session: 1024,
                orphan_ttl: Duration::from_secs(60),
                lightweight_metrics: false,
            },
            Self::PerformanceVps => ResourceLimits {
                max_logical_sessions: 1024,
                max_total_buffer_bytes: GIB,
                max_ring_bytes_per_session: MIB,
                max_sessions_per_user: 32,
                max_orphaned_sessions: 256,
                max_orphaned_per_user: 16,
                max_streams_per_session: 2048,
                orphan_ttl: Duration::from_secs(90),
                lightweight_metrics: false,
            },
        }
    }
}

impl fmt::Display for ResourceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ResourceProfile {
    type Err = ParseResourceProfileError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "small" | "small_vps" | "small-vps" => Ok(Self::SmallVps),
            "standard" | "standard_vps" | "standard-vps" => Ok(Self::StandardVps),
            "performance" | "performance_vps" | "performance-vps" => Ok(Self::PerformanceVps),
            _ => Err(ParseResourceProfileError(s.to_owned())),
        }
    }
}

/// Concrete server-side admission and memory limits derived from a [`ResourceProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum concurrent logical AEGIS sessions (active + detached + resuming).
    pub max_logical_sessions: usize,
    /// Hard upper bound on total aggregate buffered bytes across all logical sessions.
    pub max_total_buffer_bytes: usize,
    /// Maximum continuity retransmit ring capacity per logical session.
    pub max_ring_bytes_per_session: usize,
    /// Maximum simultaneous logical sessions owned by a single `user_id` (`short_id`).
    pub max_sessions_per_user: usize,
    /// Maximum simultaneous orphaned (detached) sessions across all users.
    pub max_orphaned_sessions: usize,
    /// Maximum simultaneous orphaned (detached) sessions per `user_id`.
    pub max_orphaned_per_user: usize,
    /// Maximum concurrent multiplexed streams per logical session.
    pub max_streams_per_session: usize,
    /// Maximum duration an orphaned session is retained before reaping.
    pub orphan_ttl: Duration,
    /// When `true`, favor low-overhead counters over high-cardinality histograms.
    pub lightweight_metrics: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        ResourceProfile::default().limits()
    }
}

impl ResourceLimits {
    /// Theoretical worst-case aggregate retransmit ring memory across all logical sessions
    /// (`max_logical_sessions * max_ring_bytes_per_session`).
    pub const fn worst_case_ring_budget_bytes(&self) -> usize {
        self.max_logical_sessions
            .saturating_mul(self.max_ring_bytes_per_session)
    }

    /// Maximum aggregate buffer bytes permitted across orphaned sessions
    /// (`min(max_orphaned_sessions * max_ring_bytes_per_session, max_total_buffer_bytes)`).
    pub const fn max_orphan_buffer_bytes(&self) -> usize {
        let orphan_rings = self
            .max_orphaned_sessions
            .saturating_mul(self.max_ring_bytes_per_session);
        if orphan_rings < self.max_total_buffer_bytes {
            orphan_rings
        } else {
            self.max_total_buffer_bytes
        }
    }

    /// Construct a matching [`OrphanLimiter`] configured from these resource limits.
    pub fn orphan_limiter(&self) -> OrphanLimiter {
        OrphanLimiter::new(
            self.max_orphaned_sessions,
            self.max_orphaned_per_user,
            self.max_orphan_buffer_bytes(),
            self.orphan_ttl,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_is_small_vps() {
        assert_eq!(ResourceProfile::default(), ResourceProfile::SmallVps);
        assert_eq!(
            ResourceLimits::default(),
            ResourceProfile::SmallVps.limits()
        );
    }

    #[test]
    fn small_vps_worst_case_ring_budget_stays_within_128_mib() {
        let limits = ResourceProfile::SmallVps.limits();
        assert_eq!(limits.max_logical_sessions, 128);
        assert_eq!(limits.max_total_buffer_bytes, 128 * MIB);
        assert_eq!(limits.max_ring_bytes_per_session, 512 * KIB);
        assert_eq!(limits.max_sessions_per_user, 8);
        assert_eq!(limits.max_orphaned_sessions, 32);
        assert_eq!(limits.max_orphaned_per_user, 4);
        assert_eq!(limits.max_streams_per_session, 512);
        assert_eq!(limits.orphan_ttl, Duration::from_secs(45));
        assert!(limits.lightweight_metrics);

        // Single-direction retransmit rings across all 128 sessions = 64 MiB <= 128 MiB.
        let worst_case = limits.worst_case_ring_budget_bytes();
        assert_eq!(worst_case, 64 * MIB);
        assert!(worst_case <= 128 * MIB);
        assert!(worst_case <= limits.max_total_buffer_bytes);

        // Even accounting for paired inbound+outbound buffers (2x ring per session),
        // SmallVps still fits strictly within the 128 MiB total buffer ceiling.
        assert!(worst_case * 2 <= 128 * MIB);

        // Orphan worst-case buffer cap is 32 * 512 KiB = 16 MiB, leaving >= 112 MiB for active sessions.
        assert_eq!(limits.max_orphan_buffer_bytes(), 16 * MIB);
        assert!(limits.max_orphan_buffer_bytes() < limits.max_total_buffer_bytes);
    }

    #[test]
    fn all_profiles_have_exact_configured_limits_and_bounded_ring_budgets() {
        let standard = ResourceProfile::StandardVps.limits();
        assert_eq!(standard.max_logical_sessions, 512);
        assert_eq!(standard.max_total_buffer_bytes, 512 * MIB);
        assert_eq!(standard.max_ring_bytes_per_session, 512 * KIB);
        assert_eq!(standard.max_sessions_per_user, 16);
        assert_eq!(standard.max_orphaned_sessions, 128);
        assert_eq!(standard.max_orphaned_per_user, 8);
        assert_eq!(standard.max_streams_per_session, 1024);
        assert_eq!(standard.orphan_ttl, Duration::from_secs(60));
        assert!(!standard.lightweight_metrics);
        assert!(standard.worst_case_ring_budget_bytes() <= standard.max_total_buffer_bytes);

        let perf = ResourceProfile::PerformanceVps.limits();
        assert_eq!(perf.max_logical_sessions, 1024);
        assert_eq!(perf.max_total_buffer_bytes, GIB);
        assert_eq!(perf.max_ring_bytes_per_session, MIB);
        assert_eq!(perf.max_sessions_per_user, 32);
        assert_eq!(perf.max_orphaned_sessions, 256);
        assert_eq!(perf.max_orphaned_per_user, 16);
        assert_eq!(perf.max_streams_per_session, 2048);
        assert_eq!(perf.orphan_ttl, Duration::from_secs(90));
        assert!(!perf.lightweight_metrics);
        assert!(perf.worst_case_ring_budget_bytes() <= perf.max_total_buffer_bytes);
    }

    #[test]
    fn parse_display_and_serde_roundtrip() {
        let cases = [
            ("small", ResourceProfile::SmallVps),
            ("standard", ResourceProfile::StandardVps),
            ("performance", ResourceProfile::PerformanceVps),
        ];

        for (name, expected) in cases {
            assert_eq!(name.parse::<ResourceProfile>().unwrap(), expected);
            assert_eq!(
                name.to_ascii_uppercase()
                    .parse::<ResourceProfile>()
                    .unwrap(),
                expected
            );
            assert_eq!(expected.to_string(), name);

            let json = serde_json::to_string(&expected).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let decoded: ResourceProfile = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, expected);
        }

        // Aliases deserialize cleanly too.
        assert_eq!(
            serde_json::from_str::<ResourceProfile>("\"SmallVps\"").unwrap(),
            ResourceProfile::SmallVps
        );
        assert_eq!(
            serde_json::from_str::<ResourceProfile>("\"standard-vps\"").unwrap(),
            ResourceProfile::StandardVps
        );
        assert_eq!(
            serde_json::from_str::<ResourceProfile>("\"performance_vps\"").unwrap(),
            ResourceProfile::PerformanceVps
        );

        assert!("unknown".parse::<ResourceProfile>().is_err());
        assert!("".parse::<ResourceProfile>().is_err());
    }

    #[test]
    fn orphan_limiter_factory_matches_profile_limits() {
        let limits = ResourceProfile::SmallVps.limits();
        let limiter = limits.orphan_limiter();

        assert_eq!(limiter.max_orphaned_total(), limits.max_orphaned_sessions);
        assert_eq!(
            limiter.max_orphaned_per_user(),
            limits.max_orphaned_per_user
        );
        assert_eq!(
            limiter.max_orphan_buffer_bytes(),
            limits.max_orphan_buffer_bytes()
        );
        assert_eq!(limiter.max_orphan_ttl(), limits.orphan_ttl);

        // Admit up to per-user orphan cap (4) at max ring size per session, then reject the 5th.
        let user = [0xAA; 8];
        let mut leases = Vec::new();
        for _ in 0..limits.max_orphaned_per_user {
            leases.push(
                limiter
                    .try_admit(user, limits.max_ring_bytes_per_session)
                    .unwrap(),
            );
        }
        assert!(
            limiter
                .try_admit(user, limits.max_ring_bytes_per_session)
                .is_err()
        );
        assert_eq!(limiter.user_orphans(user), 4);
        assert_eq!(
            limiter.active_buffer_bytes(),
            4 * limits.max_ring_bytes_per_session
        );

        drop(leases);
        assert_eq!(limiter.active_orphans(), 0);
        assert_eq!(limiter.active_buffer_bytes(), 0);
    }
}
