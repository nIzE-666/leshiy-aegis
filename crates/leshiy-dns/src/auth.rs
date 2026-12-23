//! Per-device DNS tunnel credentials, HKDF key derivation, and instant revocation (Stage 7.3).
//!
//! Replaces a single shared server-wide DNS PSK with cryptographically independent per-device
//! keys derived via HKDF-SHA256 from `(master_key, short_id)`. Compromising or revoking one
//! device immediately cuts off that device without rotating keys for any other user.

use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

const DEVICE_PSK_INFO: &[u8] = b"leshiy-aegis-dns-device-psk-v1";

/// Deterministically derive a unique 32-byte per-device DNS tunnel PSK from `master_key`
/// and the device's 8-byte `short_id` using HKDF-SHA256.
pub fn derive_device_psk(master_key: &[u8], short_id: &[u8; 8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(short_id), master_key);
    let mut out = [0u8; 32];
    hk.expand(DEVICE_PSK_INFO, &mut out)
        .expect("32 is a valid HKDF-SHA256 output length");
    out
}

/// Per-device DNS tunnel credential entry.
#[derive(Clone, PartialEq, Eq)]
pub struct DnsDeviceCredential {
    pub device_id: [u8; 8],
    pub label: String,
    pub psk: [u8; 32],
    pub revoked: bool,
    pub expires_at_unix: Option<u64>,
}

impl fmt::Debug for DnsDeviceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsDeviceCredential")
            .field("device_id", &format_device_id(&self.device_id))
            .field("label", &self.label)
            .field("psk", &"<redacted>")
            .field("revoked", &self.revoked)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

fn format_device_id(id: &[u8; 8]) -> String {
    let mut s = String::with_capacity(16);
    for b in id {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Authoritative store resolving per-device DNS tunnel PSKs and checking revocation state.
pub trait DnsCredentialStore: Send + Sync {
    /// Resolve the active 32-byte PSK for `device_id`.
    ///
    /// Returns `None` if the device is unknown, revoked, suspended, or past `expires_at_unix`.
    fn resolve_key(&self, device_id: &[u8; 8]) -> Option<[u8; 32]>;

    /// Returns `true` if `device_id` has been revoked.
    fn is_revoked(&self, device_id: &[u8; 8]) -> bool;

    /// Enumerate currently active `(device_id, psk)` pairs eligible to authenticate new
    /// DNS tunnel sessions.
    fn active_device_keys(&self) -> Vec<([u8; 8], [u8; 32])> {
        Vec::new()
    }
}

#[derive(Clone)]
struct StoredDevice {
    credential: DnsDeviceCredential,
    suspended: bool,
}

impl StoredDevice {
    fn is_active_at(&self, now_unix: u64) -> bool {
        if self.credential.revoked || self.suspended {
            return false;
        }
        if let Some(exp) = self.credential.expires_at_unix
            && now_unix >= exp
        {
            return false;
        }
        true
    }
}

/// Thread-safe in-memory per-device DNS credential store backed by [`RwLock`].
#[derive(Default)]
pub struct InMemoryDnsCredentials {
    devices: RwLock<HashMap<[u8; 8], StoredDevice>>,
}

impl fmt::Debug for InMemoryDnsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.devices.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryDnsCredentials")
            .field("device_count", &count)
            .finish()
    }
}

impl InMemoryDnsCredentials {
    /// Create an empty credential store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a device credential. Newly added devices start unsuspended.
    pub fn add_device(&self, cred: DnsDeviceCredential) {
        let mut guard = self.devices.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            cred.device_id,
            StoredDevice {
                credential: cred,
                suspended: false,
            },
        );
    }

    /// Permanently revoke `device_id`. Returns `true` if the device existed.
    pub fn revoke_device(&self, device_id: &[u8; 8]) -> bool {
        let mut guard = self.devices.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(device_id) {
            entry.credential.revoked = true;
            true
        } else {
            false
        }
    }

    /// Temporarily suspend or unsuspend `device_id` without permanently revoking it.
    /// Returns `true` if the device existed.
    pub fn set_suspended(&self, device_id: &[u8; 8], suspended: bool) -> bool {
        let mut guard = self.devices.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(device_id) {
            entry.suspended = suspended;
            true
        } else {
            false
        }
    }

    /// Returns `true` if `device_id` exists and is currently suspended.
    pub fn is_suspended(&self, device_id: &[u8; 8]) -> bool {
        let guard = self.devices.read().unwrap_or_else(|e| e.into_inner());
        guard.get(device_id).is_some_and(|e| e.suspended)
    }

    /// Remove `device_id` entirely from the store.
    pub fn remove_device(&self, device_id: &[u8; 8]) -> Option<DnsDeviceCredential> {
        let mut guard = self.devices.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(device_id).map(|e| e.credential)
    }

    /// List all stored device credentials, sorted deterministically by `device_id`.
    pub fn list_devices(&self) -> Vec<DnsDeviceCredential> {
        let guard = self.devices.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<DnsDeviceCredential> =
            guard.values().map(|e| e.credential.clone()).collect();
        out.sort_by_key(|c| c.device_id);
        out
    }

    /// Resolve `device_id`'s key at an explicit UNIX timestamp `now_unix` (seconds).
    pub fn resolve_key_at(&self, device_id: &[u8; 8], now_unix: u64) -> Option<[u8; 32]> {
        let guard = self.devices.read().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get(device_id)?;
        entry.is_active_at(now_unix).then_some(entry.credential.psk)
    }

    /// Number of stored devices (active, suspended, expired, and revoked).
    pub fn len(&self) -> usize {
        self.devices.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns `true` when no devices are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl DnsCredentialStore for InMemoryDnsCredentials {
    fn resolve_key(&self, device_id: &[u8; 8]) -> Option<[u8; 32]> {
        self.resolve_key_at(device_id, now_unix_secs())
    }

    fn is_revoked(&self, device_id: &[u8; 8]) -> bool {
        let guard = self.devices.read().unwrap_or_else(|e| e.into_inner());
        guard.get(device_id).is_some_and(|e| e.credential.revoked)
    }

    fn active_device_keys(&self) -> Vec<([u8; 8], [u8; 32])> {
        let now = now_unix_secs();
        let guard = self.devices.read().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|e| e.is_active_at(now))
            .map(|e| (e.credential.device_id, e.credential.psk))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_device_psk_is_deterministic_and_isolated() {
        let master_a = [0x11u8; 32];
        let master_b = [0x22u8; 32];
        let dev1 = [1, 2, 3, 4, 5, 6, 7, 8];
        let dev2 = [8, 7, 6, 5, 4, 3, 2, 1];

        let k1 = derive_device_psk(&master_a, &dev1);
        let k1_again = derive_device_psk(&master_a, &dev1);
        let k2 = derive_device_psk(&master_a, &dev2);
        let k1_other_master = derive_device_psk(&master_b, &dev1);

        assert_eq!(k1, k1_again);
        assert_ne!(k1, k2);
        assert_ne!(k1, k1_other_master);
        assert_ne!(k1, master_a);
    }

    #[test]
    fn in_memory_credentials_lookup_suspension_expiry_and_revocation() {
        let store = InMemoryDnsCredentials::new();
        assert!(store.is_empty());

        let master = [0x42u8; 32];
        let dev_a = [0x01u8; 8];
        let dev_b = [0x02u8; 8];
        let dev_expired = [0x03u8; 8];
        let psk_a = derive_device_psk(&master, &dev_a);
        let psk_b = derive_device_psk(&master, &dev_b);
        let psk_exp = derive_device_psk(&master, &dev_expired);

        let cred_a = DnsDeviceCredential {
            device_id: dev_a,
            label: "Alice Phone".into(),
            psk: psk_a,
            revoked: false,
            expires_at_unix: Some(u64::MAX),
        };
        // Debug output must never leak raw PSK bytes.
        let dbg = format!("{cred_a:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("Alice Phone"));

        store.add_device(cred_a);
        store.add_device(DnsDeviceCredential {
            device_id: dev_b,
            label: "Bob Laptop".into(),
            psk: psk_b,
            revoked: false,
            expires_at_unix: None,
        });
        store.add_device(DnsDeviceCredential {
            device_id: dev_expired,
            label: "Trial Key".into(),
            psk: psk_exp,
            revoked: false,
            expires_at_unix: Some(1_000_000),
        });

        assert_eq!(store.len(), 3);
        assert_eq!(store.list_devices().len(), 3);
        assert_eq!(store.resolve_key(&dev_a), Some(psk_a));
        assert_eq!(store.resolve_key(&dev_b), Some(psk_b));
        assert_eq!(store.resolve_key(&[0xFF; 8]), None);

        // Expiry check: active before expiry, rejected at/after expiry.
        assert_eq!(store.resolve_key_at(&dev_expired, 999_999), Some(psk_exp));
        assert_eq!(store.resolve_key_at(&dev_expired, 1_000_000), None);
        assert_eq!(store.resolve_key(&dev_expired), None);
        assert!(!store.is_revoked(&dev_expired));

        // Temporary suspension blocks resolve_key without marking revoked, and can be lifted.
        assert!(store.set_suspended(&dev_a, true));
        assert!(store.is_suspended(&dev_a));
        assert!(!store.is_revoked(&dev_a));
        assert_eq!(store.resolve_key(&dev_a), None);

        assert!(store.set_suspended(&dev_a, false));
        assert!(!store.is_suspended(&dev_a));
        assert_eq!(store.resolve_key(&dev_a), Some(psk_a));

        // Permanent instant revocation blocks dev_a while leaving dev_b unaffected.
        assert!(store.revoke_device(&dev_a));
        assert!(store.is_revoked(&dev_a));
        assert_eq!(store.resolve_key(&dev_a), None);
        // Unsuspending a revoked device MUST NOT re-enable it.
        assert!(store.set_suspended(&dev_a, false));
        assert_eq!(store.resolve_key(&dev_a), None);

        // dev_b stays completely active.
        assert!(!store.is_revoked(&dev_b));
        assert_eq!(store.resolve_key(&dev_b), Some(psk_b));
        let active = store.active_device_keys();
        assert_eq!(active, vec![(dev_b, psk_b)]);

        // Unknown device revocation/suspension returns false cleanly.
        assert!(!store.revoke_device(&[0x99; 8]));
        assert!(!store.set_suspended(&[0x99; 8], true));
    }
}
