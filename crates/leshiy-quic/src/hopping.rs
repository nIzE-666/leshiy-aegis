//! Deterministic HKDF/HMAC-SHA256 port hopping for QUIC endpoints.
//!
//! Defeats 4-tuple stateful blocking (e.g., TSPU 420-second flow bans) by deriving a shared
//! time-slotted port schedule from a 32-byte secret and providing instant non-repeating
//! emergency port jumps when a path stalls or times out.

use crate::{QuicError, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;

type HmacSha256 = Hmac<Sha256>;

const HKDF_SALT: &[u8] = b"leshiy-quic-port-hop-v1";
const MAX_HMAC_RETRIES: u32 = 64;

/// Configuration for deterministic port hopping over `[min_port..=max_port]`.
#[derive(Clone, PartialEq, Eq)]
pub struct PortHopConfig {
    /// Inclusive lower bound of the hopping port range (must be >= 1 and <= `max_port`).
    pub min_port: u16,
    /// Inclusive upper bound of the hopping port range.
    pub max_port: u16,
    /// Duration of each time slot in seconds (must be >= 1).
    pub interval_secs: u64,
    /// 32-byte shared secret shared between client and server.
    pub secret: [u8; 32],
}

impl fmt::Debug for PortHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortHopConfig")
            .field("min_port", &self.min_port)
            .field("max_port", &self.max_port)
            .field("interval_secs", &self.interval_secs)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Deterministic port hopper with emergency non-repeating jump state.
#[derive(Clone)]
pub struct PortHopper {
    config: PortHopConfig,
    /// Domain-separated 32-byte key expanded via HKDF-SHA256 from `config.secret`.
    hop_key: [u8; 32],
    /// Slot in which emergency hops are currently being tracked.
    emergency_slot: Option<u64>,
    /// Monotonic emergency derivation attempt counter within `emergency_slot`.
    emergency_attempt: u32,
    /// Ports already used (or banned) within `emergency_slot`.
    used_in_window: HashSet<u16>,
    /// Most recently returned emergency port (never repeated consecutively when range > 1).
    last_port: Option<u16>,
}

impl fmt::Debug for PortHopper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortHopper")
            .field("config", &self.config)
            .field("emergency_slot", &self.emergency_slot)
            .field("emergency_attempt", &self.emergency_attempt)
            .field("used_in_window_len", &self.used_in_window.len())
            .field("last_port", &self.last_port)
            .finish()
    }
}

impl PortHopper {
    /// Validate `config` and initialize a [`PortHopper`].
    pub fn new(config: PortHopConfig) -> Result<Self> {
        if config.min_port == 0 {
            return Err(QuicError::Protocol("min_port must be >= 1".into()));
        }
        if config.min_port > config.max_port {
            return Err(QuicError::Protocol(format!(
                "min_port ({}) must be <= max_port ({})",
                config.min_port, config.max_port
            )));
        }
        if config.interval_secs == 0 {
            return Err(QuicError::Protocol("interval_secs must be >= 1".into()));
        }

        // Expand a domain-separated key bound to the range and interval via HKDF-SHA256.
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &config.secret);
        let mut info = [0u8; 12];
        info[0..2].copy_from_slice(&config.min_port.to_be_bytes());
        info[2..4].copy_from_slice(&config.max_port.to_be_bytes());
        info[4..12].copy_from_slice(&config.interval_secs.to_be_bytes());
        let mut hop_key = [0u8; 32];
        hk.expand(&info, &mut hop_key)
            .map_err(|_| QuicError::Protocol("HKDF expand failed".into()))?;

        Ok(Self {
            config,
            hop_key,
            emergency_slot: None,
            emergency_attempt: 0,
            used_in_window: HashSet::new(),
            last_port: None,
        })
    }

    /// Borrow the underlying [`PortHopConfig`].
    pub fn config(&self) -> &PortHopConfig {
        &self.config
    }

    /// Number of distinct ports in `[min_port..=max_port]`.
    #[inline]
    pub fn port_count(&self) -> usize {
        usize::from(self.config.max_port - self.config.min_port) + 1
    }

    /// Time slot index for `now_secs` (`now_secs / interval_secs`).
    #[inline]
    pub fn current_slot(&self, now_secs: u64) -> u64 {
        now_secs / self.config.interval_secs
    }

    /// Deterministically compute the scheduled port in `[min_port..=max_port]` for `now_secs`.
    ///
    /// Two peers sharing the same [`PortHopConfig`] and synchronized clocks within `interval_secs`
    /// always derive the exact same port.
    pub fn current_port(&self, now_secs: u64) -> u16 {
        let slot = self.current_slot(now_secs);
        self.derive_port(slot, 0)
    }

    /// Return the currently active port: the latest emergency port if an emergency hop occurred
    /// inside the current time slot, otherwise [`Self::current_port`].
    pub fn active_port(&self, now_secs: u64) -> u16 {
        let slot = self.current_slot(now_secs);
        if self.emergency_slot == Some(slot)
            && let Some(port) = self.last_port
        {
            return port;
        }
        self.current_port(now_secs)
    }

    /// Clear emergency hop tracking state (e.g. after confirming a fresh path is healthy).
    pub fn reset_emergency(&mut self) {
        self.emergency_slot = None;
        self.emergency_attempt = 0;
        self.used_in_window.clear();
        self.last_port = None;
    }

    /// Immediately jump to another port in `[min_port..=max_port]` on timeout or suspected
    /// 4-tuple ban (e.g. 420s TSPU block).
    ///
    /// Guarantees that within the same time window (`slot = now_secs / interval_secs`), neither
    /// the scheduled [`Self::current_port`] nor any previously returned emergency port is repeated
    /// until every port in the range has been tried; even after full range exhaustion, consecutive
    /// calls never repeat the immediately preceding port (when `min_port < max_port`).
    pub fn next_emergency_port(&mut self, now_secs: u64) -> u16 {
        let span = self.port_count();
        if span == 1 {
            self.last_port = Some(self.config.min_port);
            return self.config.min_port;
        }

        let slot = self.current_slot(now_secs);
        if self.emergency_slot != Some(slot) {
            self.emergency_slot = Some(slot);
            self.emergency_attempt = 0;
            self.used_in_window.clear();
            // Exclude the scheduled port of this slot (which just failed/stalled).
            self.used_in_window.insert(self.derive_port(slot, 0));
            // Also avoid landing immediately back on the previous slot's last emergency port
            // when the range has at least 3 ports (or if it happens to differ from scheduled).
            if let Some(prev) = self.last_port
                && self.used_in_window.len() < span
            {
                self.used_in_window.insert(prev);
            }
        }

        // If every port in the range has already been tried during this window, wrap cleanly while
        // still refusing to repeat the immediately preceding port.
        if self.used_in_window.len() >= span {
            self.used_in_window.clear();
            if let Some(prev) = self.last_port {
                self.used_in_window.insert(prev);
            }
        }

        let port = self.pick_unused_port(slot);
        self.used_in_window.insert(port);
        self.last_port = Some(port);
        port
    }

    /// Build an ordered list of up to `count` unique candidate [`SocketAddr`] endpoints for fast
    /// reconnect / connection migration, preserving `base_addr`'s IP family (IPv4 or IPv6).
    ///
    /// Index 0 is always `current_port(now_secs)`, followed by deterministic distinct fallback
    /// ports derived for the same time slot.
    pub fn candidate_addrs(
        &self,
        base_addr: SocketAddr,
        now_secs: u64,
        count: usize,
    ) -> Vec<SocketAddr> {
        let target = count.min(self.port_count());
        if target == 0 {
            return Vec::new();
        }

        let slot = self.current_slot(now_secs);
        let mut seen = HashSet::with_capacity(target);
        let mut out = Vec::with_capacity(target);

        let first = self.derive_port(slot, 0);
        seen.insert(first);
        out.push(SocketAddr::new(base_addr.ip(), first));

        let mut attempt: u32 = 0;
        let span = self.port_count();
        while out.len() < target {
            let mut found = None;
            for _ in 0..MAX_HMAC_RETRIES {
                attempt = attempt.wrapping_add(1);
                let cand = self.derive_port(slot, attempt);
                if seen.insert(cand) {
                    found = Some(cand);
                    break;
                }
            }
            let port = match found {
                Some(p) => p,
                None => {
                    // Deterministic linear probe from the last derived offset guarantees termination
                    // even when `target` is close to `span`.
                    let start = usize::from(self.derive_port(slot, attempt) - self.config.min_port);
                    let mut chosen = self.config.min_port;
                    for step in 0..span {
                        let cand = self.config.min_port + ((start + step) % span) as u16;
                        if seen.insert(cand) {
                            chosen = cand;
                            break;
                        }
                    }
                    chosen
                }
            };
            out.push(SocketAddr::new(base_addr.ip(), port));
        }

        out
    }

    fn pick_unused_port(&mut self, slot: u64) -> u16 {
        let span = self.port_count();
        for _ in 0..MAX_HMAC_RETRIES {
            self.emergency_attempt = self.emergency_attempt.wrapping_add(1);
            let cand = self.derive_port(slot, self.emergency_attempt);
            if !self.used_in_window.contains(&cand) {
                return cand;
            }
        }
        // Deterministic fallback scan when nearly all ports in a small range are already used.
        let start =
            usize::from(self.derive_port(slot, self.emergency_attempt) - self.config.min_port);
        for step in 0..span {
            let cand = self.config.min_port + ((start + step) % span) as u16;
            if !self.used_in_window.contains(&cand) {
                return cand;
            }
        }
        self.config.min_port
    }

    /// Derive a uniformly distributed port in `[min_port..=max_port]` via HMAC-SHA256 with
    /// unbiased rejection sampling (zero modulo bias).
    fn derive_port(&self, slot: u64, attempt: u32) -> u16 {
        let span = u32::from(self.config.max_port - self.config.min_port) + 1;
        if span == 1 {
            return self.config.min_port;
        }
        // Largest multiple of `span` that fits in 2^32.
        let limit: u64 = ((1u64 << 32) / u64::from(span)) * u64::from(span);
        let mut counter: u32 = 0;
        loop {
            let mut mac =
                HmacSha256::new_from_slice(&self.hop_key).expect("HMAC-SHA256 accepts 32-byte key");
            mac.update(&slot.to_be_bytes());
            mac.update(&attempt.to_be_bytes());
            mac.update(&counter.to_be_bytes());
            let digest = mac.finalize().into_bytes();

            for &chunk in digest.as_chunks::<4>().0 {
                let sample = u32::from_be_bytes(chunk);
                if u64::from(sample) < limit {
                    return self.config.min_port + (sample % span) as u16;
                }
            }
            counter = counter.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn sample_config() -> PortHopConfig {
        PortHopConfig {
            min_port: 20_000,
            max_port: 29_999,
            interval_secs: 60,
            secret: [0x42; 32],
        }
    }

    #[test]
    fn rejects_invalid_config() {
        assert!(
            PortHopper::new(PortHopConfig {
                min_port: 0,
                max_port: 1000,
                interval_secs: 60,
                secret: [1; 32],
            })
            .is_err()
        );
        assert!(
            PortHopper::new(PortHopConfig {
                min_port: 5000,
                max_port: 4999,
                interval_secs: 60,
                secret: [1; 32],
            })
            .is_err()
        );
        assert!(
            PortHopper::new(PortHopConfig {
                min_port: 5000,
                max_port: 6000,
                interval_secs: 0,
                secret: [1; 32],
            })
            .is_err()
        );
    }

    #[test]
    fn deterministic_across_instances_and_within_slot() {
        let cfg = sample_config();
        let a = PortHopper::new(cfg.clone()).unwrap();
        let b = PortHopper::new(cfg).unwrap();

        for slot in 0..100u64 {
            let t0 = slot * 60;
            let t_mid = t0 + 37;
            let t_end = t0 + 59;
            let p0 = a.current_port(t0);
            assert_eq!(p0, b.current_port(t0));
            assert_eq!(p0, a.current_port(t_mid));
            assert_eq!(p0, b.current_port(t_end));
            assert!((20_000..=29_999).contains(&p0));
        }

        // Different secrets produce different schedules.
        let mut other = sample_config();
        other.secret[0] ^= 0xff;
        let c = PortHopper::new(other).unwrap();
        let diffs = (0..50u64)
            .filter(|&s| a.current_port(s * 60) != c.current_port(s * 60))
            .count();
        assert!(
            diffs >= 45,
            "different secrets must diverge (diffs={diffs})"
        );
    }

    #[test]
    fn respects_exact_range_bounds_including_single_port_and_full_range() {
        let single = PortHopper::new(PortHopConfig {
            min_port: 443,
            max_port: 443,
            interval_secs: 30,
            secret: [7; 32],
        })
        .unwrap();
        for t in [0, 29, 30, 10_000] {
            assert_eq!(single.current_port(t), 443);
        }

        let narrow = PortHopper::new(PortHopConfig {
            min_port: 65_530,
            max_port: 65_535,
            interval_secs: 10,
            secret: [9; 32],
        })
        .unwrap();
        let mut seen = HashSet::new();
        for slot in 0..500u64 {
            let p = narrow.current_port(slot * 10);
            assert!((65_530..=65_535).contains(&p));
            seen.insert(p);
        }
        assert_eq!(seen.len(), 6, "all 6 ports in narrow range must be hit");

        let full = PortHopper::new(PortHopConfig {
            min_port: 1,
            max_port: u16::MAX,
            interval_secs: 1,
            secret: [0xAB; 32],
        })
        .unwrap();
        for slot in 0..1000u64 {
            assert!(full.current_port(slot) >= 1);
        }
    }

    #[test]
    fn distribution_is_uniform_across_buckets() {
        // 10 buckets across 10_000 slots -> expected 1_000 per bucket (stddev ~ 30).
        // Chi-squared with 9 DoF has p < 0.0001 only above ~33.7; we check < 40 and every
        // bucket within +-15% of mean.
        let hopper = PortHopper::new(PortHopConfig {
            min_port: 10_000,
            max_port: 19_999,
            interval_secs: 1,
            secret: [0x5A; 32],
        })
        .unwrap();
        let mut buckets = [0usize; 10];
        let total = 10_000usize;
        for slot in 0..total as u64 {
            let p = hopper.current_port(slot);
            assert!((10_000..=19_999).contains(&p));
            let idx = usize::from(p - 10_000) / 1_000;
            buckets[idx] += 1;
        }
        let expected = total as f64 / 10.0;
        let chi_sq: f64 = buckets
            .iter()
            .map(|&obs| {
                let diff = obs as f64 - expected;
                diff * diff / expected
            })
            .sum();
        for (i, &count) in buckets.iter().enumerate() {
            assert!(
                (850..=1150).contains(&count),
                "bucket {i} skewed: {count} (expected ~1000)"
            );
        }
        assert!(chi_sq < 40.0, "chi-squared too high: {chi_sq:.2}");
    }

    #[test]
    fn emergency_hop_never_repeats_within_window_or_consecutively() {
        // Small range of 8 ports: test full exhaustion + wrap-around.
        let mut hopper = PortHopper::new(PortHopConfig {
            min_port: 30_000,
            max_port: 30_007,
            interval_secs: 60,
            secret: [0xCC; 32],
        })
        .unwrap();
        let t = 1_200; // slot 20
        let scheduled = hopper.current_port(t);
        let mut visited = HashSet::new();
        visited.insert(scheduled);

        let mut prev = scheduled;
        // First 7 emergency hops must visit every remaining port in the range with zero repeats.
        for step in 0..7 {
            let p = hopper.next_emergency_port(t + step);
            assert!((30_000..=30_007).contains(&p));
            assert_ne!(p, prev, "emergency hop repeated immediately preceding port");
            assert!(
                visited.insert(p),
                "emergency hop repeated port {p} before exhausting window"
            );
            assert_eq!(hopper.active_port(t + step), p);
            prev = p;
        }
        assert_eq!(visited.len(), 8);

        // Even after exhausting the whole window, consecutive jumps never repeat the last port.
        for extra in 0..32 {
            let p = hopper.next_emergency_port(t + 10 + extra);
            assert!((30_000..=30_007).contains(&p));
            assert_ne!(
                p, prev,
                "post-exhaustion emergency hop repeated previous port"
            );
            prev = p;
        }

        // Advancing to the next slot resets the window and avoids immediate repeat of `prev`.
        let next_slot_t = t + 60;
        let next_p = hopper.next_emergency_port(next_slot_t);
        assert_ne!(next_p, hopper.current_port(next_slot_t));
        assert_ne!(next_p, prev);
    }

    #[test]
    fn candidate_addrs_are_ordered_unique_and_preserve_ip_family() {
        let hopper = PortHopper::new(PortHopConfig {
            min_port: 40_000,
            max_port: 40_004, // only 5 ports
            interval_secs: 30,
            secret: [0x11; 32],
        })
        .unwrap();

        let base_v4: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let cands = hopper.candidate_addrs(base_v4, 900, 10);
        // Capped at range size (5), all unique, index 0 == current_port.
        assert_eq!(cands.len(), 5);
        assert_eq!(cands[0].port(), hopper.current_port(900));
        let ports: HashSet<u16> = cands.iter().map(SocketAddr::port).collect();
        assert_eq!(ports.len(), 5);
        assert!(cands.iter().all(|a| a.ip() == base_v4.ip()));
        assert!(cands.iter().all(|a| (40_000..=40_004).contains(&a.port())));

        // IPv6 address preserved.
        let base_v6: SocketAddr = "[2001:db8::42]:443".parse().unwrap();
        let cands_v6 = hopper.candidate_addrs(base_v6, 900, 3);
        assert_eq!(cands_v6.len(), 3);
        assert!(cands_v6.iter().all(|a| a.ip() == base_v6.ip()));
        // Deterministic ordering matches IPv4 ports for the same time slot.
        assert_eq!(
            cands_v6.iter().map(SocketAddr::port).collect::<Vec<_>>(),
            cands[..3].iter().map(SocketAddr::port).collect::<Vec<_>>()
        );
    }

    #[test]
    fn debug_redacts_secret() {
        let cfg = sample_config();
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("66, 66, 66"));
    }
}
