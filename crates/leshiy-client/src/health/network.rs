//! Privacy-preserving network fingerprinting and transport kinds for per-network health isolation.
//!
//! [`NetworkFingerprint`] hashes `(interface_type, gateway_hash, ip_family)` with SHA-256 and
//! NEVER persists raw Wi-Fi SSIDs, BSSIDs, IP addresses, or personal identifiers.

use leshiy_tls::tls13::suite::CipherSuite;
use serde::{Deserialize, Serialize};
use std::fmt;

const GATEWAY_HASH_DOMAIN: &[u8] = b"leshiy-gw-v1\0";
const FINGERPRINT_HASH_DOMAIN: &[u8] = b"leshiy-netfp-v1\0";

/// Underlying transport layer tracked independently in endpoint metrics and cooldowns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Tcp,
    Udp,
}

impl TransportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Coarse OS network interface classification used as one non-identifying input to
/// [`NetworkFingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceType {
    Wifi,
    Cellular,
    Ethernet,
    Vpn,
    Loopback,
    Other,
}

impl InterfaceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Cellular => "cellular",
            Self::Ethernet => "ethernet",
            Self::Vpn => "vpn",
            Self::Loopback => "loopback",
            Self::Other => "other",
        }
    }
}

/// Active IP address family on the interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
    DualStack,
    Unknown,
}

impl IpFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::DualStack => "dual_stack",
            Self::Unknown => "unknown",
        }
    }
}

/// Anonymized SHA-256 fingerprint of a network environment derived strictly from
/// `(interface_type, gateway_hash, ip_family)`.
///
/// Guarantees that raw SSIDs, gateway IPs/MACs, or personal identifiers are never stored
/// in memory tables, logs, or persisted JSON files.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkFingerprint(String);

fn sha256_hex(parts: &[&[u8]]) -> String {
    let total_len: usize = parts.iter().map(|p| p.len()).sum();
    let mut buf = Vec::with_capacity(total_len);
    for part in parts {
        buf.extend_from_slice(part);
    }
    let digest = CipherSuite::ChaCha20Poly1305Sha256.hash(&buf);
    hex::encode(digest)
}

impl NetworkFingerprint {
    /// Compute an anonymized SHA-256 [`NetworkFingerprint`] from `(interface_type, gateway_hint,
    /// ip_family)`.
    ///
    /// `gateway_hint` (such as a gateway IP, MAC, or carrier route identifier) is first hashed
    /// with a dedicated domain prefix to obtain `gateway_hash`, and only the final 64-char hex
    /// SHA-256 digest is retained.
    pub fn from_components(interface_type: &str, gateway_hint: &str, ip_family: &str) -> Self {
        let iface = interface_type.trim().to_ascii_lowercase();
        let family = ip_family.trim().to_ascii_lowercase();
        let gw_trimmed = gateway_hint.trim();
        let gateway_hash = sha256_hex(&[GATEWAY_HASH_DOMAIN, gw_trimmed.as_bytes()]);
        let digest = sha256_hex(&[
            FINGERPRINT_HASH_DOMAIN,
            iface.as_bytes(),
            b"\0",
            gateway_hash.as_bytes(),
            b"\0",
            family.as_bytes(),
        ]);
        Self(digest)
    }

    /// Compute an anonymized [`NetworkFingerprint`] from typed [`InterfaceType`], gateway hint,
    /// and [`IpFamily`].
    pub fn from_typed(interface: InterfaceType, gateway_hint: &str, ip_family: IpFamily) -> Self {
        Self::from_components(interface.as_str(), gateway_hint, ip_family.as_str())
    }

    /// Construct from an already-computed `gateway_hash` (hex or opaque pre-hashed string).
    pub fn from_hashed_gateway(
        interface: InterfaceType,
        gateway_hash: &str,
        ip_family: IpFamily,
    ) -> Self {
        let digest = sha256_hex(&[
            FINGERPRINT_HASH_DOMAIN,
            interface.as_str().as_bytes(),
            b"\0",
            gateway_hash.trim().as_bytes(),
            b"\0",
            ip_family.as_str().as_bytes(),
        ]);
        Self(digest)
    }

    /// Deterministic fallback fingerprint when OS network metadata is unavailable.
    pub fn unknown() -> Self {
        Self::from_typed(InterfaceType::Other, "", IpFamily::Unknown)
    }

    /// Full 64-character lowercase hex SHA-256 fingerprint.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Abbreviated 12-character prefix suitable for concise human-readable diagnostics.
    pub fn short_id(&self) -> &str {
        let end = self.0.len().min(12);
        &self.0[..end]
    }
}

impl Default for NetworkFingerprint {
    fn default() -> Self {
        Self::unknown()
    }
}

impl AsRef<str> for NetworkFingerprint {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for NetworkFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_deterministic_sha256_and_never_leaks_raw_inputs() {
        let fp1 = NetworkFingerprint::from_typed(
            InterfaceType::Wifi,
            "HomeSecretWiFi-192.168.1.1-aa:bb:cc:dd:ee:ff",
            IpFamily::DualStack,
        );
        let fp2 = NetworkFingerprint::from_components(
            "WIFI",
            "HomeSecretWiFi-192.168.1.1-aa:bb:cc:dd:ee:ff",
            "dual_stack",
        );
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.as_str().len(), 64);
        assert!(fp1.as_str().chars().all(|c| c.is_ascii_hexdigit()));

        // Raw gateway/SSID strings must never appear in Display, Debug, or JSON.
        let json = serde_json::to_string(&fp1).unwrap();
        let dbg = format!("{fp1:?}");
        for forbidden in ["HomeSecretWiFi", "192.168.1.1", "aa:bb:cc", "wifi"] {
            assert!(!fp1.as_str().contains(forbidden));
            assert!(!json.contains(forbidden));
            assert!(!dbg.contains(forbidden));
        }

        // Changing any tuple component produces a distinct fingerprint.
        let cellular = NetworkFingerprint::from_typed(
            InterfaceType::Cellular,
            "HomeSecretWiFi-192.168.1.1-aa:bb:cc:dd:ee:ff",
            IpFamily::DualStack,
        );
        let ipv4_only = NetworkFingerprint::from_typed(
            InterfaceType::Wifi,
            "HomeSecretWiFi-192.168.1.1-aa:bb:cc:dd:ee:ff",
            IpFamily::Ipv4,
        );
        let other_gw =
            NetworkFingerprint::from_typed(InterfaceType::Wifi, "10.0.0.1", IpFamily::DualStack);
        assert_ne!(fp1, cellular);
        assert_ne!(fp1, ipv4_only);
        assert_ne!(fp1, other_gw);
    }
}
