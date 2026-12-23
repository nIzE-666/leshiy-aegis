//! Client-side Mini-Blockcheck with hard-coded `NEVER_AUTO_TUNNEL` protection for
//! Russian banks, government portals, marketplaces, telecoms, and domestic ecosystems.
//!
//! When a direct connection triggers a censorship signature ([`BlockTrigger`]),
//! [`MiniBlockcheck`] caches the domain for automatic tunneling for 24 hours — **except**
//! for any domain matching [`NEVER_AUTO_TUNNEL`], which must stay direct so banking apps,
//! Gosuslugi, and payment systems never see a foreign exit IP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default TTL for dynamically promoted `AUTO_TUNNEL` domains (24 hours).
pub const AUTO_TUNNEL_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Upper bound on cached dynamic entries to prevent unbounded memory growth.
const MAX_CACHE_ENTRIES: usize = 4096;

/// Hard-coded list of protected domestic banks, government services, marketplaces,
/// carriers, payment rails, and ecosystems that must **never** be auto-tunneled.
pub const NEVER_AUTO_TUNNEL: &[&str] = &[
    "sberbank.ru",
    "sber.ru",
    "tbank.ru",
    "tinkoff.ru",
    "vtb.ru",
    "alfabank.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "gosuslugi.ru",
    "nalog.gov.ru",
    "mos.ru",
    "ozon.ru",
    "wildberries.ru",
    "wb.ru",
    "avito.ru",
    "vk.com",
    "vk.ru",
    "yandex.ru",
    "ya.ru",
    "max.ru",
    "pochta.ru",
    "rzd.ru",
    "mts.ru",
    "megafon.ru",
    "beeline.ru",
    "tele2.ru",
    "t2.ru",
    "nspk.ru",
    "mironline.ru",
];

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn matches_domain(normalized: &str, protected: &str) -> bool {
    if normalized == protected {
        return true;
    }
    normalized
        .strip_suffix(protected)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Returns `true` if `domain` is in [`NEVER_AUTO_TUNNEL`] (exact match or `.domain`
/// subdomain, case-insensitive, stripping trailing dots).
pub fn is_never_auto_tunnel(domain: &str) -> bool {
    let norm = normalize_domain(domain);
    if norm.is_empty() {
        return false;
    }
    NEVER_AUTO_TUNNEL
        .iter()
        .any(|&protected| matches_domain(&norm, protected))
}

/// Censorship/interference signal detected on a direct connection attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum BlockTrigger {
    /// DNS returned a forged/sinkhole response (e.g. ISP blockpage IP or bogus NXDOMAIN).
    DnsPoisoned,
    /// Middlebox injected a TCP RST immediately after TLS ClientHello.
    TcpRstOnHello,
    /// TLS handshake stalled/blackholed without ServerHello.
    TlsHandshakeTimeout,
    /// Connection froze silently in the 10–32 KiB TSPU mid-stream cut corridor.
    Silent16KbFreeze,
}

/// Metadata stored for a dynamically promoted `AUTO_TUNNEL` domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoTunnelEntry {
    pub trigger: BlockTrigger,
    pub expires_at: Instant,
    pub hits: u32,
}

/// Thread-safe 24-hour cache of dynamically promoted `AUTO_TUNNEL` domains with
/// unconditional [`is_never_auto_tunnel`] enforcement.
#[derive(Clone, Debug)]
pub struct MiniBlockcheck {
    ttl: Duration,
    entries: Arc<Mutex<HashMap<String, AutoTunnelEntry>>>,
}

impl Default for MiniBlockcheck {
    fn default() -> Self {
        Self::new()
    }
}

impl MiniBlockcheck {
    /// Create a blockcheck cache with the default 24-hour TTL.
    pub fn new() -> Self {
        Self::with_ttl(AUTO_TUNNEL_TTL)
    }

    /// Create a blockcheck cache with a custom TTL.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Record a [`BlockTrigger`] for `domain`.
    ///
    /// Returns `false` and does **not** add `domain` when `domain` is empty or matches
    /// [`is_never_auto_tunnel`]. Returns `true` when `domain` is promoted/refreshed in
    /// the 24-hour `AUTO_TUNNEL` cache.
    pub fn record_trigger(&self, domain: &str, trigger: BlockTrigger) -> bool {
        self.record_trigger_at(domain, trigger, Instant::now())
    }

    pub fn record_trigger_at(&self, domain: &str, trigger: BlockTrigger, now: Instant) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() || is_never_auto_tunnel(&norm) {
            return false;
        }
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_CACHE_ENTRIES && !map.contains_key(&norm) {
            map.retain(|_, v| now < v.expires_at);
            if map.len() >= MAX_CACHE_ENTRIES
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        let expires_at = now + self.ttl;
        map.entry(norm)
            .and_modify(|e| {
                e.trigger = trigger;
                e.expires_at = expires_at;
                e.hits = e.hits.saturating_add(1);
            })
            .or_insert(AutoTunnelEntry {
                trigger,
                expires_at,
                hits: 1,
            });
        true
    }

    /// Returns `true` if `domain` is currently cached for automatic tunneling and not
    /// protected by [`is_never_auto_tunnel`].
    pub fn should_auto_tunnel(&self, domain: &str) -> bool {
        self.should_auto_tunnel_at(domain, Instant::now())
    }

    pub fn should_auto_tunnel_at(&self, domain: &str, now: Instant) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() || is_never_auto_tunnel(&norm) {
            return false;
        }
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&norm) {
            Some(entry) if now < entry.expires_at => true,
            Some(_) => {
                map.remove(&norm);
                false
            }
            None => false,
        }
    }

    /// Inspect the live cache entry for `domain`, if present and unexpired.
    pub fn get_entry(&self, domain: &str) -> Option<AutoTunnelEntry> {
        self.get_entry_at(domain, Instant::now())
    }

    pub fn get_entry_at(&self, domain: &str, now: Instant) -> Option<AutoTunnelEntry> {
        let norm = normalize_domain(domain);
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&norm).copied().filter(|e| now < e.expires_at)
    }

    /// Remove a domain from the dynamic `AUTO_TUNNEL` cache.
    pub fn remove(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&norm)
            .is_some()
    }

    /// Clear all cached entries.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Number of currently live (unexpired) domains in the cache.
    pub fn len(&self) -> usize {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now < v.expires_at);
        map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_auto_tunnel_protects_all_listed_domains_and_subdomains() {
        for &domain in NEVER_AUTO_TUNNEL {
            assert!(
                is_never_auto_tunnel(domain),
                "exact match must be protected: {domain}"
            );
            assert!(
                is_never_auto_tunnel(&format!("{domain}.")),
                "trailing dot must be protected: {domain}."
            );
            assert!(
                is_never_auto_tunnel(&format!("API.Sub.{domain}.").to_uppercase()),
                "uppercase subdomain with trailing dot must be protected: {domain}"
            );
            assert!(
                !is_never_auto_tunnel(&format!("not{domain}")),
                "lookalike without dot boundary must NOT match: not{domain}"
            );
        }

        // Spot-check key banks, government services, marketplaces, and carriers.
        for sample in [
            "online.sberbank.ru",
            "id.tbank.ru.",
            "LK.GOSUSLUGI.RU",
            "lknpd.nalog.gov.ru",
            "api.ozon.ru",
            "basket-01.wb.ru",
            "id.vk.com",
            "mail.yandex.ru",
            "pay.mironline.ru",
            "sbp.nspk.ru",
        ] {
            assert!(is_never_auto_tunnel(sample), "expected protected: {sample}");
        }

        // Non-protected domains and empty inputs.
        for allowed in [
            "",
            ".",
            "discord.com",
            "youtube.com",
            "github.com",
            "sberbank.ru.evil.com",
        ] {
            assert!(
                !is_never_auto_tunnel(allowed),
                "unexpectedly protected: {allowed}"
            );
        }
    }

    #[test]
    fn mini_blockcheck_refuses_protected_domains_and_expires_after_24h() {
        let bc = MiniBlockcheck::new();
        let t0 = Instant::now();

        // Protected bank / gov / marketplace domains are never added regardless of trigger.
        for (domain, trigger) in [
            ("online.sberbank.ru", BlockTrigger::TcpRstOnHello),
            ("GOSUSLUGI.RU.", BlockTrigger::DnsPoisoned),
            ("api.tbank.ru", BlockTrigger::TlsHandshakeTimeout),
            ("m.vk.ru", BlockTrigger::Silent16KbFreeze),
        ] {
            assert!(
                !bc.record_trigger_at(domain, trigger, t0),
                "must refuse protected domain {domain}"
            );
            assert!(!bc.should_auto_tunnel_at(domain, t0));
        }
        assert!(bc.is_empty());

        // Blocked foreign domain is promoted and normalized.
        assert!(bc.record_trigger_at("Discord.COM.", BlockTrigger::Silent16KbFreeze, t0));
        assert!(bc.should_auto_tunnel_at("discord.com", t0 + Duration::from_secs(60)));
        assert!(bc.should_auto_tunnel_at("DISCORD.COM.", t0 + Duration::from_secs(3600)));

        let entry = bc
            .get_entry_at("discord.com", t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(entry.trigger, BlockTrigger::Silent16KbFreeze);
        assert_eq!(entry.hits, 1);

        // Second trigger increments hits and refreshes TTL.
        let t1 = t0 + Duration::from_secs(3600);
        assert!(bc.record_trigger_at("discord.com", BlockTrigger::TcpRstOnHello, t1));
        let entry2 = bc.get_entry_at("discord.com", t1).unwrap();
        assert_eq!(entry2.trigger, BlockTrigger::TcpRstOnHello);
        assert_eq!(entry2.hits, 2);

        // Still active just before 24h from t1, expired at 24h from t1.
        assert!(
            bc.should_auto_tunnel_at("discord.com", t1 + AUTO_TUNNEL_TTL - Duration::from_secs(1))
        );
        assert!(!bc.should_auto_tunnel_at("discord.com", t1 + AUTO_TUNNEL_TTL));
    }
}
