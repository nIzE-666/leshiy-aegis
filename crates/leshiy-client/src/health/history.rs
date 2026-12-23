//! Bounded per-network endpoint telemetry history (max 32 networks × 64 servers) with
//! stale-entry pruning and manual reset.

use crate::health::endpoint::EndpointMetrics;
use crate::health::network::NetworkFingerprint;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Maximum distinct network fingerprints retained in history (LRU eviction by `last_seen_unix`).
pub const MAX_NETWORKS: usize = 32;
/// Maximum distinct servers retained per network fingerprint.
pub const MAX_SERVERS_PER_NETWORK: usize = 64;
/// Default stale entry expiration window (7 days).
pub const DEFAULT_STALE_TTL_SECS: u64 = 7 * 24 * 3600;

/// Server telemetry map scoped to a single anonymized [`NetworkFingerprint`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkHistory {
    pub network: NetworkFingerprint,
    pub last_seen_unix: u64,
    pub servers: HashMap<String, EndpointMetrics>,
}

/// Bounded per-network health history map (`<= 32` networks, `<= 64` servers per network).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HealthHistory {
    networks: HashMap<String, NetworkHistory>,
}

impl HealthHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up metrics for `(network, server_id)` if recorded.
    pub fn get(&self, network: &NetworkFingerprint, server_id: &str) -> Option<&EndpointMetrics> {
        self.networks
            .get(network.as_str())
            .and_then(|net| net.servers.get(server_id))
    }

    /// Mutably fetch or create metrics for `(network, server_id)`, enforcing the
    /// `MAX_NETWORKS` (32) and `MAX_SERVERS_PER_NETWORK` (64) bounds via oldest-entry eviction.
    pub fn get_or_insert_mut(
        &mut self,
        network: &NetworkFingerprint,
        server_id: &str,
        now_unix: u64,
    ) -> &mut EndpointMetrics {
        let net_key = network.as_str().to_string();
        if !self.networks.contains_key(&net_key) && self.networks.len() >= MAX_NETWORKS {
            self.evict_oldest_network();
        }

        let net_hist = self
            .networks
            .entry(net_key)
            .or_insert_with(|| NetworkHistory {
                network: network.clone(),
                last_seen_unix: now_unix,
                servers: HashMap::new(),
            });
        net_hist.last_seen_unix = net_hist.last_seen_unix.max(now_unix);

        if !net_hist.servers.contains_key(server_id)
            && net_hist.servers.len() >= MAX_SERVERS_PER_NETWORK
        {
            evict_oldest_server(&mut net_hist.servers);
        }

        net_hist.servers.entry(server_id.to_string()).or_default()
    }

    /// Inspect all server metrics recorded under `network`.
    pub fn network_servers(
        &self,
        network: &NetworkFingerprint,
    ) -> Option<&HashMap<String, EndpointMetrics>> {
        self.networks.get(network.as_str()).map(|n| &n.servers)
    }

    /// Number of distinct networks currently stored (`<= MAX_NETWORKS`).
    pub fn network_count(&self) -> usize {
        self.networks.len()
    }

    /// Number of distinct servers stored under `network` (`<= MAX_SERVERS_PER_NETWORK`).
    pub fn server_count(&self, network: &NetworkFingerprint) -> usize {
        self.networks
            .get(network.as_str())
            .map_or(0, |n| n.servers.len())
    }

    /// Remove server observations older than `max_age_secs` and drop empty or stale networks.
    /// Returns the total number of server entries pruned.
    pub fn prune_stale(&mut self, now_unix: u64, max_age_secs: u64) -> usize {
        let mut removed = 0usize;
        self.networks.retain(|_, net| {
            let before = net.servers.len();
            net.servers
                .retain(|_, metrics| metrics.age_secs(now_unix) <= max_age_secs);
            removed = removed.saturating_add(before.saturating_sub(net.servers.len()));
            !net.servers.is_empty() && now_unix.saturating_sub(net.last_seen_unix) <= max_age_secs
        });
        removed
    }

    /// Manually clear all stored metrics for a single `network`.
    pub fn reset_network(&mut self, network: &NetworkFingerprint) {
        self.networks.remove(network.as_str());
    }

    /// Manually clear all stored health history across every network.
    pub fn reset_all(&mut self) {
        self.networks.clear();
    }

    /// Enforce capacity bounds after deserializing an external/older snapshot file.
    pub fn enforce_bounds(&mut self) {
        while self.networks.len() > MAX_NETWORKS {
            self.evict_oldest_network();
        }
        for net in self.networks.values_mut() {
            while net.servers.len() > MAX_SERVERS_PER_NETWORK {
                evict_oldest_server(&mut net.servers);
            }
        }
    }

    fn evict_oldest_network(&mut self) {
        if let Some(oldest) = self
            .networks
            .iter()
            .min_by_key(|(k, v)| (v.last_seen_unix, k.as_str()))
            .map(|(k, _)| k.clone())
        {
            self.networks.remove(&oldest);
        }
    }
}

fn evict_oldest_server(servers: &mut HashMap<String, EndpointMetrics>) {
    if let Some(oldest) = servers
        .iter()
        .min_by_key(|(k, v)| (v.last_updated_unix, k.as_str()))
        .map(|(k, _)| k.clone())
    {
        servers.remove(&oldest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::endpoint::ProbeSample;
    use crate::health::network::{InterfaceType, IpFamily, TransportKind};

    #[test]
    fn enforces_32_networks_by_64_servers_bounds_and_prunes_stale() {
        let mut hist = HealthHistory::new();

        // Insert 40 distinct networks -> bounded at 32.
        for i in 0..40u64 {
            let fp = NetworkFingerprint::from_typed(
                InterfaceType::Wifi,
                &format!("gw-{i}"),
                IpFamily::Ipv4,
            );
            hist.get_or_insert_mut(&fp, "srv-0", 1000 + i).record_probe(
                TransportKind::Tcp,
                &ProbeSample {
                    rtt_ms: Some(50.0),
                    ..Default::default()
                },
                1000 + i,
            );
        }
        assert_eq!(hist.network_count(), MAX_NETWORKS);

        // Oldest network (gw-0) was evicted; newest (gw-39) remains.
        let oldest = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw-0", IpFamily::Ipv4);
        let newest = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw-39", IpFamily::Ipv4);
        assert!(hist.network_servers(&oldest).is_none());
        assert!(hist.network_servers(&newest).is_some());

        // Insert 80 servers into `newest` -> bounded at 64.
        for s in 0..80u64 {
            hist.get_or_insert_mut(&newest, &format!("srv-{s}"), 2000 + s)
                .record_probe(
                    TransportKind::Udp,
                    &ProbeSample {
                        rtt_ms: Some(40.0),
                        ..Default::default()
                    },
                    2000 + s,
                );
        }
        assert_eq!(hist.server_count(&newest), MAX_SERVERS_PER_NETWORK);

        // Prune stale entries older than 500s.
        let pruned = hist.prune_stale(5000, 500);
        assert!(pruned > 0);
        assert_eq!(hist.network_count(), 0);

        // Manual reset_network & reset_all.
        hist.get_or_insert_mut(&newest, "srv-a", 6000);
        hist.get_or_insert_mut(&oldest, "srv-b", 6000);
        hist.reset_network(&newest);
        assert_eq!(hist.server_count(&newest), 0);
        assert_eq!(hist.server_count(&oldest), 1);
        hist.reset_all();
        assert_eq!(hist.network_count(), 0);
    }
}
