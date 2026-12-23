//! UniFFI-exposed profile store: multiple saved servers, persisted via encrypted split storage
//! (`profiles.meta.json` + ChaCha20-Poly1305 AEAD `profiles.secrets.enc`).
//! Wraps the tested `leshiy_client::ProfileStore` so the app owns no profile logic.
use crate::error::BridgeError;
use leshiy_client::{
    LEGACY_PROFILES_FILENAME, ProfileStore, SPLIT_META_FILENAME, SPLIT_SECRETS_FILENAME,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

/// A saved server, flattened for the UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    pub uri: String,
    pub is_active: bool,
}

/// Zeroizing wrapper around an optional external 256-bit AEAD profile key (e.g. Android Keystore).
struct ExternalKey(Option<[u8; 32]>);

impl ExternalKey {
    fn as_option(&self) -> Option<[u8; 32]> {
        self.0
    }

    fn replace(&mut self, next: Option<[u8; 32]>) {
        if let Some(ref mut old) = self.0 {
            old.zeroize();
        }
        self.0 = next;
    }
}

impl Drop for ExternalKey {
    fn drop(&mut self) {
        if let Some(ref mut old) = self.0 {
            old.zeroize();
        }
    }
}

struct ProfileState {
    store: ProfileStore,
    external_key: ExternalKey,
}

/// Resolve the split-store directory from a caller-provided `store_path`.
///
/// - `.../profiles.json` (Android's legacy `filesDir/profiles.json` path) resolves to its parent
///   directory (`filesDir`) so [`ProfileStore::load_or_migrate_split`] migrates `profiles.json`
///   in place into `profiles.meta.json` + `profiles.secrets.enc` and removes the plaintext file.
/// - Directory paths (no `.json` extension, or existing directories) are used directly.
/// - Any other `.json` file path resolves to a dedicated sibling `<stem>.aegis-store` directory
///   so independent test paths under a shared temp directory never collide.
fn resolve_store_dir(store_path: &Path) -> PathBuf {
    if store_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == LEGACY_PROFILES_FILENAME)
    {
        return store_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
    }
    if store_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return store_path.with_extension("aegis-store");
    }
    store_path.to_path_buf()
}

/// Persistent, thread-safe encrypted profile store over the app's private storage directory.
#[derive(uniffi::Object)]
pub struct ProfileManager {
    state: Mutex<ProfileState>,
    dir: PathBuf,
}

#[uniffi::export]
impl ProfileManager {
    /// Load (or automatically migrate legacy `profiles.json` to encrypted split storage, or start
    /// empty) from `store_path`.
    #[uniffi::constructor]
    pub fn new(store_path: String) -> Arc<Self> {
        let dir = resolve_store_dir(Path::new(&store_path));
        let store = match ProfileStore::load_or_migrate_split(&dir, None) {
            Ok((store, migrated)) => {
                if migrated {
                    tracing::info!(
                        dir = %dir.display(),
                        profiles = store.list().len(),
                        "migrated legacy plaintext profiles.json to encrypted split storage"
                    );
                }
                store
            }
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    %err,
                    "could not load encrypted profile store with default key; starting empty"
                );
                ProfileStore::default()
            }
        };
        Arc::new(Self {
            state: Mutex::new(ProfileState {
                store,
                external_key: ExternalKey(None),
            }),
            dir,
        })
    }

    /// Supply a 32-byte encryption key (e.g. derived/wrapped by Android Keystore) for sealing
    /// `profiles.secrets.enc`.
    ///
    /// - If the in-memory store is currently empty and encrypted/legacy files already exist on
    ///   disk, immediately loads (or migrates) them using `key`.
    /// - If profiles are already loaded in memory, re-seals the split store on disk under `key`.
    /// - Leaving this unset falls back to the `0o600` `.aegis-profile.key` inside app-private
    ///   storage.
    pub fn set_profile_key(&self, mut key: Vec<u8>) -> Result<(), BridgeError> {
        if key.len() != 32 {
            key.zeroize();
            return Err(BridgeError::Store {
                reason: format!("profile encryption key must be 32 bytes, got {}", key.len()),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&key);
        key.zeroize();

        let mut state = self.state.lock().unwrap();
        let has_on_disk = self.dir.join(SPLIT_META_FILENAME).exists()
            || self.dir.join(SPLIT_SECRETS_FILENAME).exists()
            || self.dir.join(LEGACY_PROFILES_FILENAME).exists();

        if state.store.list().is_empty() && has_on_disk {
            match ProfileStore::load_or_migrate_split(&self.dir, Some(arr)) {
                Ok((loaded, migrated)) => {
                    if migrated {
                        tracing::info!(
                            dir = %self.dir.display(),
                            profiles = loaded.list().len(),
                            "migrated legacy plaintext profiles.json using external profile key"
                        );
                    }
                    state.store = loaded;
                    state.external_key.replace(Some(arr));
                    arr.zeroize();
                    return Ok(());
                }
                Err(err) => {
                    arr.zeroize();
                    return Err(BridgeError::Store {
                        reason: err.to_string(),
                    });
                }
            }
        }

        state.external_key.replace(Some(arr));
        let persist_res = if !state.store.list().is_empty() || has_on_disk {
            self.persist_locked(&state)
        } else {
            Ok(())
        };
        arr.zeroize();
        persist_res
    }

    /// Validate + save a new profile; returns its id.
    pub fn add(&self, uri: String, name: String) -> Result<String, BridgeError> {
        let mut state = self.state.lock().unwrap();
        let id = state
            .store
            .import(&uri, &name)
            .map_err(|_| BridgeError::BadUri {
                reason: "invalid uri".into(),
            })?;
        self.persist_locked(&state)?;
        Ok(id)
    }

    pub fn list(&self) -> Vec<ProfileInfo> {
        let state = self.state.lock().unwrap();
        let active = state.store.active().map(|p| p.id.clone());
        state
            .store
            .list()
            .iter()
            .map(|p| ProfileInfo {
                id: p.id.clone(),
                name: p.name.clone(),
                uri: p.uri.clone(),
                is_active: active.as_deref() == Some(p.id.as_str()),
            })
            .collect()
    }

    pub fn remove(&self, id: String) -> Result<(), BridgeError> {
        let mut state = self.state.lock().unwrap();
        state.store.remove(&id);
        self.persist_locked(&state)
    }

    pub fn set_active(&self, id: String) -> Result<(), BridgeError> {
        let mut state = self.state.lock().unwrap();
        if !state.store.set_active(&id) {
            return Err(BridgeError::NoSuchProfile);
        }
        self.persist_locked(&state)
    }

    /// The active profile's URI, if one is selected.
    pub fn active_uri(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .store
            .active()
            .map(|p| p.uri.clone())
    }
}

impl ProfileManager {
    fn persist_locked(&self, state: &ProfileState) -> Result<(), BridgeError> {
        state
            .store
            .save_split_default(&self.dir, state.external_key.as_option())
            .map_err(|e| BridgeError::Store {
                reason: e.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::LOCAL_PROFILE_KEY_FILENAME;
    use leshiy_reality::config::{AegisUriOptions, DnsEndpoint, format_reality_uri_aegis};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_dir() -> PathBuf {
        // Unique per process + call, so parallel tests and leftover files from prior runs
        // never collide (a reused path would reload a stale store).
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "leshiy-pm-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn tmp() -> String {
        tmp_dir()
            .join(LEGACY_PROFILES_FILENAME)
            .to_string_lossy()
            .into_owned()
    }

    fn sample_uri() -> String {
        leshiy_reality::config::format_reality_uri(
            &[7u8; 32],
            "vps.example.com:443",
            "www.example.com",
            &[1, 2, 3, 4, 0, 0, 0, 0],
        )
    }

    fn full_secret_aegis_uri() -> String {
        let dns = DnsEndpoint {
            domain: "t.example.org".into(),
            resolvers: vec!["1.1.1.1:53".into()],
            psk: [0xCDu8; 32],
        };
        format_reality_uri_aegis(
            &[0x42u8; 32],
            "edge.example.net:443",
            "www.example.com",
            &[0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44],
            &AegisUriOptions {
                dns: Some(&dns),
                fingerprint: Some("firefox_pq"),
                ..Default::default()
            },
        )
    }

    #[test]
    fn add_list_activate_persists() {
        let dir = tmp_dir();
        let path = dir
            .join(LEGACY_PROFILES_FILENAME)
            .to_string_lossy()
            .into_owned();
        let pm = ProfileManager::new(path.clone());
        let id = pm.add(sample_uri(), "Frankfurt".into()).unwrap();
        assert_eq!(pm.list().len(), 1);
        pm.set_active(id).unwrap();
        assert_eq!(pm.active_uri(), Some(sample_uri()));

        // Encrypted split files exist, and no legacy plaintext profiles.json is created.
        assert!(!dir.join(LEGACY_PROFILES_FILENAME).exists());
        assert!(dir.join(SPLIT_META_FILENAME).exists());
        assert!(dir.join(SPLIT_SECRETS_FILENAME).exists());
        assert!(dir.join(LOCAL_PROFILE_KEY_FILENAME).exists());

        // A fresh manager over the same path decrypts and sees the persisted active profile.
        let pm2 = ProfileManager::new(path);
        assert!(pm2.list()[0].is_active);
        assert_eq!(pm2.active_uri(), Some(sample_uri()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrating_legacy_plaintext_profiles_leaves_zero_secrets_on_disk() {
        let dir = tmp_dir();
        let legacy_path = dir.join(LEGACY_PROFILES_FILENAME);
        let uri = full_secret_aegis_uri();

        // Extract raw secret components from the URI so we can prove none remain on disk.
        let userinfo = uri
            .strip_prefix("leshiy://")
            .unwrap()
            .split('@')
            .next()
            .unwrap()
            .to_string();
        let sid_hex = "deadbeef11223344";
        let dnsk_hex = "cd".repeat(32);
        assert!(uri.contains(&userinfo));
        assert!(uri.contains(sid_hex));
        assert!(uri.contains(&dnsk_hex));

        // Seed a legacy plaintext `profiles.json`.
        let mut legacy = ProfileStore::default();
        let id = legacy.import(&uri, "AEGIS Edge").unwrap();
        assert!(legacy.set_active(&id));
        legacy.save(&legacy_path).unwrap();
        assert!(legacy_path.exists());
        let legacy_raw = std::fs::read_to_string(&legacy_path).unwrap();
        assert!(legacy_raw.contains(&userinfo));

        // Opening ProfileManager migrates automatically and removes legacy plaintext `profiles.json`.
        let pm = ProfileManager::new(legacy_path.to_string_lossy().into_owned());
        assert_eq!(pm.list().len(), 1);
        assert!(pm.list()[0].is_active);
        assert_eq!(pm.active_uri().as_deref(), Some(uri.as_str()));

        assert!(
            !legacy_path.exists(),
            "legacy plaintext profiles.json must be removed after verified migration"
        );
        assert!(dir.join(SPLIT_META_FILENAME).exists());
        assert!(dir.join(SPLIT_SECRETS_FILENAME).exists());
        assert!(dir.join(LOCAL_PROFILE_KEY_FILENAME).exists());

        // Inspect EVERY file in the store directory (meta + secrets) for zero plaintext URI secrets.
        for filename in [SPLIT_META_FILENAME, SPLIT_SECRETS_FILENAME] {
            let content = std::fs::read_to_string(dir.join(filename)).unwrap();
            for secret in [&uri, &userinfo, sid_hex, &dnsk_hex] {
                assert!(
                    !content.contains(secret),
                    "plaintext secret leaked into {filename}: {secret}"
                );
            }
        }
        // Metadata still keeps non-secret display host redacted safely.
        let meta = std::fs::read_to_string(dir.join(SPLIT_META_FILENAME)).unwrap();
        assert!(meta.contains("edge.example.net:443"));
        assert!(meta.contains("AEGIS Edge"));

        // Fresh restart reloads the migrated encrypted store cleanly.
        let pm2 = ProfileManager::new(legacy_path.to_string_lossy().into_owned());
        assert_eq!(pm2.list().len(), 1);
        assert_eq!(pm2.active_uri().as_deref(), Some(uri.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_profile_key_uses_external_key_without_local_key_file() {
        let dir = tmp_dir();
        let path = dir
            .join(LEGACY_PROFILES_FILENAME)
            .to_string_lossy()
            .into_owned();
        let key = vec![0x5Au8; 32];
        let uri = full_secret_aegis_uri();

        let pm = ProfileManager::new(path.clone());
        pm.set_profile_key(key.clone()).unwrap();
        let id = pm.add(uri.clone(), "Keystore Edge".into()).unwrap();
        pm.set_active(id).unwrap();

        assert!(
            !dir.join(LOCAL_PROFILE_KEY_FILENAME).exists(),
            "external key mode must not create fallback .aegis-profile.key"
        );
        assert!(dir.join(SPLIT_META_FILENAME).exists());
        assert!(dir.join(SPLIT_SECRETS_FILENAME).exists());

        // Fresh manager without external key starts empty (cannot decrypt), then loads once
        // the 32-byte key is supplied via set_profile_key.
        let pm2 = ProfileManager::new(path);
        assert!(pm2.list().is_empty());
        pm2.set_profile_key(key).unwrap();
        assert_eq!(pm2.list().len(), 1);
        assert_eq!(pm2.active_uri().as_deref(), Some(uri.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_profile_key_rejects_wrong_length() {
        let pm = ProfileManager::new(tmp());
        assert!(matches!(
            pm.set_profile_key(vec![1, 2, 3]),
            Err(BridgeError::Store { .. })
        ));
    }

    #[test]
    fn add_rejects_garbage() {
        let pm = ProfileManager::new(tmp());
        assert!(matches!(
            pm.add("nope".into(), "x".into()),
            Err(BridgeError::BadUri { .. })
        ));
    }

    #[test]
    fn set_active_unknown_errs() {
        let pm = ProfileManager::new(tmp());
        assert!(matches!(
            pm.set_active("missing".into()),
            Err(BridgeError::NoSuchProfile)
        ));
    }
}
