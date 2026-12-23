//! Exponential backoff cooldowns per `(network_fingerprint, server_id, transport_kind)`.

use crate::health::network::{NetworkFingerprint, TransportKind};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default initial cooldown duration after the first failure (15 seconds).
pub const DEFAULT_COOLDOWN_BASE_SECS: u64 = 15;
/// Default maximum cooldown ceiling (1 hour).
pub const DEFAULT_COOLDOWN_MAX_SECS: u64 = 3600;
/// Default exponential backoff multiplier (`base * 2^(failures - 1)`).
pub const DEFAULT_COOLDOWN_MULTIPLIER: u32 = 2;

/// Tuning parameters for per-endpoint exponential backoff cooldowns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownConfig {
    pub base_secs: u64,
    pub max_secs: u64,
    pub multiplier: u32,
}

impl Default for CooldownConfig {
    fn default() -> Self {
        Self {
            base_secs: DEFAULT_COOLDOWN_BASE_SECS,
            max_secs: DEFAULT_COOLDOWN_MAX_SECS,
            multiplier: DEFAULT_COOLDOWN_MULTIPLIER,
        }
    }
}

/// Exponential backoff state for a single `(network_fingerprint, server_id, transport_kind)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownState {
    pub consecutive_failures: u32,
    pub cooldown_until_unix: Option<u64>,
    pub last_failure_unix: Option<u64>,
}

impl CooldownState {
    /// Record a failure at `now_unix`, advancing exponential backoff up to `cfg.max_secs`,
    /// and return the applied cooldown duration in seconds.
    pub fn record_failure(&mut self, now_unix: u64, cfg: &CooldownConfig) -> u64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_failure_unix = Some(now_unix);

        let mult = u64::from(cfg.multiplier.max(1));
        let exp = self.consecutive_failures.saturating_sub(1).min(20);
        let factor = mult.saturating_pow(exp);
        let delay = cfg
            .base_secs
            .saturating_mul(factor)
            .min(cfg.max_secs.max(cfg.base_secs));
        self.cooldown_until_unix = Some(now_unix.saturating_add(delay));
        delay
    }

    /// Reset backoff completely after a verified success.
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.cooldown_until_unix = None;
    }

    /// Returns `true` if `now_unix` is still inside the active cooldown window.
    pub fn is_cooling_down(&self, now_unix: u64) -> bool {
        self.cooldown_until_unix
            .is_some_and(|until| now_unix < until)
    }

    /// Remaining cooldown seconds at `now_unix` (`0` if not cooling down).
    pub fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.cooldown_until_unix
            .map_or(0, |until| until.saturating_sub(now_unix))
    }
}

/// Composite lookup table keyed by `(NetworkFingerprint, server_id, TransportKind)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownTable {
    entries: HashMap<String, CooldownState>,
}

impl CooldownTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(network: &NetworkFingerprint, server_id: &str, transport: TransportKind) -> String {
        format!(
            "{}::{}::{}",
            network.as_str(),
            server_id,
            transport.as_str()
        )
    }

    /// Record a failure for `(network, server_id, transport)` and return applied cooldown secs.
    pub fn record_failure(
        &mut self,
        network: &NetworkFingerprint,
        server_id: &str,
        transport: TransportKind,
        now_unix: u64,
        cfg: &CooldownConfig,
    ) -> u64 {
        let k = Self::key(network, server_id, transport);
        self.entries
            .entry(k)
            .or_default()
            .record_failure(now_unix, cfg)
    }

    /// Reset cooldown state on success for `(network, server_id, transport)`.
    pub fn record_success(
        &mut self,
        network: &NetworkFingerprint,
        server_id: &str,
        transport: TransportKind,
    ) {
        let k = Self::key(network, server_id, transport);
        if let Some(state) = self.entries.get_mut(&k) {
            state.record_success();
        }
    }

    /// Return cooldown state for `(network, server_id, transport)` if present.
    pub fn get(
        &self,
        network: &NetworkFingerprint,
        server_id: &str,
        transport: TransportKind,
    ) -> Option<&CooldownState> {
        let k = Self::key(network, server_id, transport);
        self.entries.get(&k)
    }

    /// Returns `true` if `(network, server_id, transport)` is currently cooling down.
    pub fn is_cooling_down(
        &self,
        network: &NetworkFingerprint,
        server_id: &str,
        transport: TransportKind,
        now_unix: u64,
    ) -> bool {
        self.get(network, server_id, transport)
            .is_some_and(|s| s.is_cooling_down(now_unix))
    }

    /// Returns `true` if BOTH TCP and UDP are cooling down for `(network, server_id)`.
    pub fn is_server_fully_cooling_down(
        &self,
        network: &NetworkFingerprint,
        server_id: &str,
        now_unix: u64,
    ) -> bool {
        self.is_cooling_down(network, server_id, TransportKind::Tcp, now_unix)
            && self.is_cooling_down(network, server_id, TransportKind::Udp, now_unix)
    }

    /// Remaining cooldown seconds for `(network, server_id, transport)`.
    pub fn remaining_secs(
        &self,
        network: &NetworkFingerprint,
        server_id: &str,
        transport: TransportKind,
        now_unix: u64,
    ) -> u64 {
        self.get(network, server_id, transport)
            .map_or(0, |s| s.remaining_secs(now_unix))
    }

    /// Shortest active remaining cooldown across TCP and UDP for `(network, server_id)`, or `0`
    /// if at least one transport is ready.
    pub fn min_remaining_secs(
        &self,
        network: &NetworkFingerprint,
        server_id: &str,
        now_unix: u64,
    ) -> u64 {
        let tcp = self.remaining_secs(network, server_id, TransportKind::Tcp, now_unix);
        let udp = self.remaining_secs(network, server_id, TransportKind::Udp, now_unix);
        tcp.min(udp)
    }

    /// Remove all cooldown entries belonging to `network`.
    pub fn clear_network(&mut self, network: &NetworkFingerprint) {
        let prefix = format!("{}::", network.as_str());
        self.entries.retain(|k, _| !k.starts_with(&prefix));
    }

    /// Clear all cooldowns across every network.
    pub fn clear_all(&mut self) {
        self.entries.clear();
    }

    /// Drop expired entries whose cooldown window has already elapsed and had no recent failure.
    pub fn prune_expired(&mut self, now_unix: u64, stale_after_secs: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, state| {
            if state.is_cooling_down(now_unix) {
                return true;
            }
            state
                .last_failure_unix
                .is_some_and(|ts| now_unix.saturating_sub(ts) < stale_after_secs)
        });
        before.saturating_sub(self.entries.len())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::network::{InterfaceType, IpFamily};

    #[test]
    fn exponential_backoff_caps_and_resets_on_success() {
        let cfg = CooldownConfig {
            base_secs: 10,
            max_secs: 50,
            multiplier: 2,
        };
        let mut table = CooldownTable::new();
        let wifi = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw1", IpFamily::Ipv4);
        let lte = NetworkFingerprint::from_typed(InterfaceType::Cellular, "gw2", IpFamily::Ipv4);

        assert_eq!(
            table.record_failure(&wifi, "jp-1", TransportKind::Udp, 100, &cfg),
            10
        );
        assert!(table.is_cooling_down(&wifi, "jp-1", TransportKind::Udp, 109));
        assert!(!table.is_cooling_down(&wifi, "jp-1", TransportKind::Udp, 110));
        // Isolated by transport and by network!
        assert!(!table.is_cooling_down(&wifi, "jp-1", TransportKind::Tcp, 105));
        assert!(!table.is_cooling_down(&lte, "jp-1", TransportKind::Udp, 105));

        // Exponential growth with cap at 50s.
        assert_eq!(
            table.record_failure(&wifi, "jp-1", TransportKind::Udp, 110, &cfg),
            20
        );
        assert_eq!(
            table.record_failure(&wifi, "jp-1", TransportKind::Udp, 130, &cfg),
            40
        );
        assert_eq!(
            table.record_failure(&wifi, "jp-1", TransportKind::Udp, 170, &cfg),
            50
        );
        assert_eq!(
            table.record_failure(&wifi, "jp-1", TransportKind::Udp, 220, &cfg),
            50
        );

        // Success resets streak and cooldown immediately.
        table.record_success(&wifi, "jp-1", TransportKind::Udp);
        assert!(!table.is_cooling_down(&wifi, "jp-1", TransportKind::Udp, 225));
        assert_eq!(
            table.record_failure(&wifi, "jp-1", TransportKind::Udp, 230, &cfg),
            10
        );
    }
}
