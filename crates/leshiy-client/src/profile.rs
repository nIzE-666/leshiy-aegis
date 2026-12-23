//! Stored server configs ("profiles") and their hardened on-disk store.
//!
//! A profile wraps one `leshiy://` URI plus display metadata. Import validates the
//! URI through `leshiy-reality` so malformed links never enter the store.
//!
//! ## Hardening (Stage 8.2)
//! - [`redact_uri`] strips embedded public keys, `short_id`s, `dnsk` PSKs, and credentials
//!   before logging or surfacing errors while preserving scheme and `host:port`.
//! - [`ProfileStore::save`] writes atomically to a sibling temp file with `0o600` permissions
//!   on Unix, calls `sync_all()`, and performs an atomic `rename()`.
//! - [`ProfileStore::load`] / [`ProfileStore::load_or_empty_if_missing`] never silently swallow
//!   corrupt JSON: parse failures back up the corrupt file to `<path>.corrupt.<epoch_secs>` and
//!   return an explicit `Err(ClientError::Store(_))`.
//! - [`SecretEnvelope`] provides authenticated ChaCha20-Poly1305 AEAD protection for separating
//!   display metadata from encrypted secret URIs on disk ([`ProfileStore::save_split`] /
//!   [`ProfileStore::load_split`]).

use crate::error::{ClientError, Result};
use leshiy_reality::config::RealityUri;
use leshiy_tls::tls13::suite::CipherSuite;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const ENVELOPE_VERSION: u8 = 1;
const ENVELOPE_ALG: &str = "chacha20poly1305-sha256";
const ENVELOPE_KDF_DOMAIN: &[u8] = b"leshiy-secret-envelope-v1\0";
const SPLIT_STORE_VERSION: u32 = 1;

/// Legacy plaintext profile store filename (migrated automatically by [`ProfileStore::load_or_migrate_split`]).
pub const LEGACY_PROFILES_FILENAME: &str = "profiles.json";
/// Split store non-secret metadata filename (redacted URIs only).
pub const SPLIT_META_FILENAME: &str = "profiles.meta.json";
/// Split store ChaCha20-Poly1305 AEAD-encrypted secret URIs filename.
pub const SPLIT_SECRETS_FILENAME: &str = "profiles.secrets.enc";
/// Fallback local 256-bit key filename (`0o600` on Unix) used when no OS keystore key is supplied.
pub const LOCAL_PROFILE_KEY_FILENAME: &str = ".aegis-profile.key";

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "sid",
    "short_id",
    "shortid",
    "dnsk",
    "psk",
    "key",
    "pubkey",
    "pbk",
    "secret",
    "token",
    "password",
    "pass",
    "auth",
    "credential",
    "credentials",
];

/// Mask sensitive material (`pubkey` userinfo, `sid`, `dnsk`, credentials, tokens, keys) in a
/// `leshiy://` or generic URI while keeping the scheme and `host:port` visible for logs and
/// diagnostics.
pub fn redact_uri(uri: &str) -> String {
    let trimmed = uri.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<redacted-uri>".to_string();
    };
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return "<redacted-uri>".to_string();
    }

    // Strip any fragment (`#...`) so notes/labels cannot leak tokens.
    let (without_frag, _frag) = rest.split_once('#').unwrap_or((rest, ""));
    let (authority_and_path, query_opt) = match without_frag.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (without_frag, None),
    };

    let (authority, path) = match authority_and_path.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (authority_and_path, None),
    };

    let redacted_authority = match authority.rsplit_once('@') {
        Some((_userinfo, host_port)) => format!("<redacted>@{host_port}"),
        None => authority.to_string(),
    };

    let mut out = format!("{scheme}://{redacted_authority}");
    if let Some(p) = path {
        out.push('/');
        out.push_str(p);
    }

    if let Some(query) = query_opt {
        out.push('?');
        let mut first = true;
        for pair in query.split('&') {
            if !first {
                out.push('&');
            }
            first = false;
            if let Some((k, v)) = pair.split_once('=') {
                let lower_k = k.to_ascii_lowercase();
                if SENSITIVE_QUERY_KEYS.contains(&lower_k.as_str()) {
                    out.push_str(k);
                    out.push_str("=<redacted>");
                } else {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(v);
                }
            } else {
                out.push_str(pair);
            }
        }
    }

    out
}

/// One saved server configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Stable opaque id (UUID v4).
    pub id: String,
    /// User-facing label.
    pub name: String,
    /// The full `leshiy://` link (validated on import).
    pub uri: String,
    /// Unix seconds when imported.
    pub created_at: u64,
    /// Last measured latency in ms, if ever probed.
    pub last_latency_ms: Option<u32>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("uri", &redact_uri(&self.uri))
            .field("created_at", &self.created_at)
            .field("last_latency_ms", &self.last_latency_ms)
            .finish()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Profile {
    /// Build a validated profile from a `leshiy://` URI. Returns `InvalidUri` if the
    /// link does not parse — note the error carries no parse detail (no oracle).
    pub fn from_uri(uri: &str, name: &str) -> Result<Profile> {
        RealityUri::parse(uri).map_err(|_| ClientError::InvalidUri)?;
        Ok(Profile {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            uri: uri.to_string(),
            created_at: now_secs(),
            last_latency_ms: None,
        })
    }

    /// Return a log-safe representation of this profile's URI with secrets masked.
    pub fn redacted_uri(&self) -> String {
        redact_uri(&self.uri)
    }

    /// Extract non-secret display metadata suitable for storing separately from secret URIs.
    pub fn metadata(&self) -> ProfileMetadata {
        ProfileMetadata {
            id: self.id.clone(),
            name: self.name.clone(),
            created_at: self.created_at,
            last_latency_ms: self.last_latency_ms,
            redacted_uri: redact_uri(&self.uri),
        }
    }
}

/// Authenticated ChaCha20-Poly1305 AEAD envelope for protecting secret URIs on disk.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEnvelope {
    pub version: u8,
    pub alg: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl fmt::Debug for SecretEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEnvelope")
            .field("version", &self.version)
            .field("alg", &self.alg)
            .field("ciphertext_bytes", &(self.ciphertext_hex.len() / 2))
            .finish()
    }
}

impl SecretEnvelope {
    /// Derive a 32-byte AEAD key from caller-supplied secret material and domain context
    /// using domain-separated SHA-256.
    pub fn derive_key(master_material: &[u8], context: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(
            ENVELOPE_KDF_DOMAIN.len() + context.len() + 1 + master_material.len(),
        );
        buf.extend_from_slice(ENVELOPE_KDF_DOMAIN);
        buf.extend_from_slice(context);
        buf.push(0);
        buf.extend_from_slice(master_material);
        let digest = CipherSuite::ChaCha20Poly1305Sha256.hash(&buf);
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest[..32]);
        key
    }

    /// Seal `plaintext` with a fresh random 96-bit nonce and authenticated associated data `aad`.
    pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Self> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = CipherSuite::ChaCha20Poly1305Sha256
            .aead_seal(key, &nonce, aad, plaintext)
            .ok_or_else(|| ClientError::Store("secret envelope seal failed".into()))?;
        Ok(Self {
            version: ENVELOPE_VERSION,
            alg: ENVELOPE_ALG.to_string(),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ct),
        })
    }

    /// Authenticate and decrypt this envelope using `key` and `aad`.
    pub fn open(&self, key: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>> {
        if self.version != ENVELOPE_VERSION || self.alg != ENVELOPE_ALG {
            return Err(ClientError::Store(
                "unsupported secret envelope format".into(),
            ));
        }
        let nonce_bytes = hex::decode(&self.nonce_hex)
            .map_err(|_| ClientError::Store("invalid secret envelope nonce".into()))?;
        let nonce: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| ClientError::Store("invalid secret envelope nonce length".into()))?;
        let ct = hex::decode(&self.ciphertext_hex)
            .map_err(|_| ClientError::Store("invalid secret envelope ciphertext".into()))?;
        CipherSuite::ChaCha20Poly1305Sha256
            .aead_open(key, &nonce, aad, &ct)
            .ok_or_else(|| ClientError::Store("secret envelope authentication failed".into()))
    }

    /// Convenience helper sealing a UTF-8 string (such as a `leshiy://` URI).
    pub fn seal_str(key: &[u8; 32], aad: &[u8], plaintext: &str) -> Result<Self> {
        Self::seal(key, aad, plaintext.as_bytes())
    }

    /// Convenience helper opening a UTF-8 string.
    pub fn open_str(&self, key: &[u8; 32], aad: &[u8]) -> Result<String> {
        let bytes = self.open(key, aad)?;
        String::from_utf8(bytes)
            .map_err(|_| ClientError::Store("secret envelope plaintext is not valid UTF-8".into()))
    }
}

/// Non-secret profile display metadata for split metadata/secrets storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMetadata {
    pub id: String,
    pub name: String,
    pub created_at: u64,
    pub last_latency_ms: Option<u32>,
    pub redacted_uri: String,
}

/// On-disk metadata file containing zero secret keys, short IDs, or PSKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMetadataFile {
    pub version: u32,
    pub active_id: Option<String>,
    pub profiles: Vec<ProfileMetadata>,
}

/// Companion on-disk secret URI file storing AEAD-encrypted [`SecretEnvelope`]s keyed by profile ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSecretsFile {
    pub version: u32,
    pub secrets: HashMap<String, SecretEnvelope>,
}

fn corrupt_backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".corrupt.{}", now_secs()));
    PathBuf::from(os)
}

fn write_atomic_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profiles.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", uuid::Uuid::new_v4()));

    let write_res = write_private_file(&tmp, data);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ClientError::Io(e));
    }

    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

fn backup_corrupt_file(path: &Path, raw_bytes: &[u8]) -> PathBuf {
    let backup = corrupt_backup_path(path);
    // Use overwrite-safe write so repeated corrupt loads within the same second never fail.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(&backup) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
        }
        let _ = f.write_all(raw_bytes);
        let _ = f.sync_all();
    }
    backup
}

/// In-memory collection of profiles plus the currently-selected one.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileStore {
    profiles: Vec<Profile>,
    active_id: Option<String>,
}

impl ProfileStore {
    /// Validate `uri`, store a new profile, and return its id.
    pub fn import(&mut self, uri: &str, name: &str) -> Result<String> {
        let profile = Profile::from_uri(uri, name)?;
        let id = profile.id.clone();
        self.profiles.push(profile);
        Ok(id)
    }

    /// All stored profiles, in insertion order.
    pub fn list(&self) -> &[Profile] {
        &self.profiles
    }

    /// The active profile, if one is selected and still present.
    pub fn active(&self) -> Option<&Profile> {
        let id = self.active_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Select the active profile. Returns `false` if no profile has that id.
    pub fn set_active(&mut self, id: &str) -> bool {
        if self.profiles.iter().any(|p| p.id == id) {
            self.active_id = Some(id.to_string());
            true
        } else {
            false
        }
    }

    /// Rename a profile. Returns `false` if not found.
    pub fn rename(&mut self, id: &str, name: &str) -> bool {
        match self.profiles.iter_mut().find(|p| p.id == id) {
            Some(p) => {
                p.name = name.to_string();
                true
            }
            None => false,
        }
    }

    /// Load the store from `path`.
    ///
    /// Returns an empty store ONLY when `path` does not exist (`ErrorKind::NotFound`). On
    /// corrupt JSON, backs up the corrupt file to `<path>.corrupt.<epoch_secs>` and returns
    /// `Err(ClientError::Store(_))` so user profiles are never silently wiped.
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_or_empty_if_missing(path)
    }

    /// Explicitly load the store, returning an empty store ONLY on `ErrorKind::NotFound` and
    /// NEVER on corrupt JSON or other I/O errors. Corrupt files are preserved at
    /// `<path>.corrupt.<epoch_secs>`.
    pub fn load_or_empty_if_missing(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(store) => Ok(store),
                Err(e) => {
                    let backup = backup_corrupt_file(path, &bytes);
                    Err(ClientError::Store(format!(
                        "corrupt profile store backed up to {}: {e}",
                        backup.display()
                    )))
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(ClientError::Io(e)),
        }
    }

    /// Strict load that treats a missing file as an `Err(ClientError::Io(NotFound))` too.
    pub fn load_strict(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        match serde_json::from_slice(&bytes) {
            Ok(store) => Ok(store),
            Err(e) => {
                let backup = backup_corrupt_file(path, &bytes);
                Err(ClientError::Store(format!(
                    "corrupt profile store backed up to {}: {e}",
                    backup.display()
                )))
            }
        }
    }

    /// Persist the store to `path` atomically (write sibling temp file with `0o600` Unix
    /// permissions, `sync_all()`, then atomic `rename()`).
    pub fn save(&self, path: &Path) -> Result<()> {
        let data =
            serde_json::to_vec_pretty(self).map_err(|e| ClientError::Store(e.to_string()))?;
        write_atomic_private(path, &data)
    }

    /// Persist display metadata (redacted URIs only) and AEAD-encrypted secret URIs into two
    /// separate files atomically with `0o600` Unix permissions.
    pub fn save_split(
        &self,
        metadata_path: &Path,
        secrets_path: &Path,
        key: &[u8; 32],
    ) -> Result<()> {
        let mut secrets = HashMap::with_capacity(self.profiles.len());
        let mut profiles_meta = Vec::with_capacity(self.profiles.len());
        for p in &self.profiles {
            let env = SecretEnvelope::seal_str(key, p.id.as_bytes(), &p.uri)?;
            secrets.insert(p.id.clone(), env);
            profiles_meta.push(p.metadata());
        }

        let meta_file = ProfileMetadataFile {
            version: SPLIT_STORE_VERSION,
            active_id: self.active_id.clone(),
            profiles: profiles_meta,
        };
        let secrets_file = ProfileSecretsFile {
            version: SPLIT_STORE_VERSION,
            secrets,
        };

        let secrets_bytes = serde_json::to_vec_pretty(&secrets_file)
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let meta_bytes =
            serde_json::to_vec_pretty(&meta_file).map_err(|e| ClientError::Store(e.to_string()))?;

        // Persist secrets first so metadata never references missing envelopes.
        write_atomic_private(secrets_path, &secrets_bytes)?;
        write_atomic_private(metadata_path, &meta_bytes)?;
        Ok(())
    }

    /// Load a split metadata + AEAD-encrypted secrets store. Returns empty ONLY if both files
    /// are missing (`ErrorKind::NotFound`). Corrupt JSON or malformed envelope files are backed
    /// up to `<path>.corrupt.<epoch_secs>` and return an explicit error.
    pub fn load_split(metadata_path: &Path, secrets_path: &Path, key: &[u8; 32]) -> Result<Self> {
        let meta_bytes = match std::fs::read(metadata_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if secrets_path.exists() {
                    return Err(ClientError::Store(format!(
                        "missing profile metadata file {} while encrypted secrets file {} exists",
                        metadata_path.display(),
                        secrets_path.display()
                    )));
                }
                return Ok(Self::default());
            }
            Err(e) => return Err(ClientError::Io(e)),
        };
        let meta_file: ProfileMetadataFile = match serde_json::from_slice(&meta_bytes) {
            Ok(m) => m,
            Err(e) => {
                let backup = backup_corrupt_file(metadata_path, &meta_bytes);
                return Err(ClientError::Store(format!(
                    "corrupt profile metadata backed up to {}: {e}",
                    backup.display()
                )));
            }
        };

        let secrets_bytes = std::fs::read(secrets_path)?;
        let secrets_file: ProfileSecretsFile = match serde_json::from_slice(&secrets_bytes) {
            Ok(s) => s,
            Err(e) => {
                let backup = backup_corrupt_file(secrets_path, &secrets_bytes);
                return Err(ClientError::Store(format!(
                    "corrupt profile secrets backed up to {}: {e}",
                    backup.display()
                )));
            }
        };

        let mut profiles = Vec::with_capacity(meta_file.profiles.len());
        for m in meta_file.profiles {
            let env = secrets_file.secrets.get(&m.id).ok_or_else(|| {
                ClientError::Store(format!("missing secret URI for profile {}", m.id))
            })?;
            let uri = match env.open_str(key, m.id.as_bytes()) {
                Ok(uri) => uri,
                Err(ClientError::Store(msg))
                    if msg.contains("invalid secret envelope")
                        || msg.contains("unsupported secret envelope")
                        || msg.contains("not valid UTF-8") =>
                {
                    let backup = backup_corrupt_file(secrets_path, &secrets_bytes);
                    return Err(ClientError::Store(format!(
                        "corrupt profile secrets backed up to {}: {msg}",
                        backup.display()
                    )));
                }
                Err(e) => return Err(e),
            };
            profiles.push(Profile {
                id: m.id,
                name: m.name,
                uri,
                created_at: m.created_at,
                last_latency_ms: m.last_latency_ms,
            });
        }

        Ok(Self {
            profiles,
            active_id: meta_file.active_id,
        })
    }

    /// Load the encrypted split profile store from `dir` (`profiles.meta.json` +
    /// `profiles.secrets.enc`), automatically migrating a legacy plaintext `profiles.json`
    /// when present.
    ///
    /// Returns `(store, migrated)` where `migrated == true` indicates that a legacy
    /// `profiles.json` was atomically migrated to encrypted split storage, verified by
    /// round-trip decryption, and then removed.
    ///
    /// Key resolution:
    /// - Uses `external_key` (e.g. from OS Keychain / Keystore / DPAPI) when `Some`.
    /// - Otherwise loads (or atomically generates with `0o600` Unix permissions during
    ///   migration) a random 256-bit key in `dir/.aegis-profile.key`.
    pub fn load_or_migrate_split(
        dir: &Path,
        external_key: Option<[u8; 32]>,
    ) -> Result<(Self, bool)> {
        let meta_path = dir.join(SPLIT_META_FILENAME);
        let secrets_path = dir.join(SPLIT_SECRETS_FILENAME);
        let legacy_path = dir.join(LEGACY_PROFILES_FILENAME);

        if meta_path.exists() || secrets_path.exists() {
            let key = resolve_or_create_split_key(dir, external_key, false)?;
            let store = Self::load_split(&meta_path, &secrets_path, &key)?;
            return Ok((store, false));
        }

        if legacy_path.exists() {
            let legacy = Self::load_strict(&legacy_path)?;
            let key = resolve_or_create_split_key(dir, external_key, true)?;
            legacy.save_split(&meta_path, &secrets_path, &key)?;
            let verified = Self::load_split(&meta_path, &secrets_path, &key)?;
            if verified.profiles != legacy.profiles || verified.active_id != legacy.active_id {
                return Err(ClientError::Store(
                    "split profile store migration verification failed".into(),
                ));
            }
            std::fs::remove_file(&legacy_path)?;
            return Ok((verified, true));
        }

        Ok((Self::default(), false))
    }

    /// Persist this store into `dir` using the standard split encrypted filenames
    /// (`profiles.meta.json` + `profiles.secrets.enc`).
    ///
    /// Uses `external_key` if provided, or loads/atomically generates a 256-bit key in
    /// `dir/.aegis-profile.key` with strict `0o600` Unix permissions.
    pub fn save_split_default(&self, dir: &Path, external_key: Option<[u8; 32]>) -> Result<()> {
        let key = resolve_or_create_split_key(dir, external_key, true)?;
        let meta_path = dir.join(SPLIT_META_FILENAME);
        let secrets_path = dir.join(SPLIT_SECRETS_FILENAME);
        self.save_split(&meta_path, &secrets_path, &key)
    }

    /// Remove a profile. Clears the active pointer if it pointed at this one.
    /// Returns `false` if not found.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        let removed = self.profiles.len() != before;
        if removed && self.active_id.as_deref() == Some(id) {
            self.active_id = None;
        }
        removed
    }
}

fn resolve_or_create_split_key(
    dir: &Path,
    external_key: Option<[u8; 32]>,
    create_if_missing: bool,
) -> Result<[u8; 32]> {
    if let Some(key) = external_key {
        return Ok(key);
    }

    let key_path = dir.join(LOCAL_PROFILE_KEY_FILENAME);
    match std::fs::read(&key_path) {
        Ok(bytes) => {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(key);
            }
            if let Ok(text) = std::str::from_utf8(&bytes)
                && let Ok(decoded) = hex::decode(text.trim())
                && decoded.len() == 32
            {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(key);
            }
            let backup = backup_corrupt_file(&key_path, &bytes);
            Err(ClientError::Store(format!(
                "corrupt local profile key backed up to {}",
                backup.display()
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create_if_missing {
                return Err(ClientError::Store(format!(
                    "missing profile encryption key at {}",
                    key_path.display()
                )));
            }
            let mut key = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut key);
            write_atomic_private(&key_path, &key)?;
            Ok(key)
        }
        Err(e) => Err(ClientError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_reality::config::{
        AegisUriOptions, DnsEndpoint, format_reality_uri, format_reality_uri_aegis,
    };

    fn sample_uri() -> String {
        format_reality_uri(
            &[7u8; 32],
            "vps.example.com:443",
            "www.example.com",
            &[1, 2, 3, 4, 0, 0, 0, 0],
        )
    }

    fn full_aegis_sample_uri() -> String {
        let dns = DnsEndpoint {
            domain: "t.example.org".into(),
            resolvers: vec!["1.1.1.1:53".into()],
            psk: [0xABu8; 32],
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
    fn redact_uri_masks_pubkey_short_id_dnsk_and_credentials_keeping_scheme_and_host() {
        let uri = full_aegis_sample_uri();
        let redacted = redact_uri(&uri);

        assert!(redacted.starts_with("leshiy://<redacted>@edge.example.net:443?"));
        assert!(redacted.contains("sni=www.example.com"));
        assert!(redacted.contains("fp=firefox_pq"));
        assert!(redacted.contains("sid=<redacted>"));
        assert!(redacted.contains("dnsk=<redacted>"));
        // Verify raw secret substrings are completely absent.
        assert!(!redacted.contains("deadbeef11223344"));
        assert!(!redacted.contains("abababab"));

        // Generic URI with user:pass credentials and token query param.
        let generic = "https://alice:s3cr3t@api.example.com:8443/sub?token=xyz123&fmt=json#secret";
        let g_red = redact_uri(generic);
        assert_eq!(
            g_red,
            "https://<redacted>@api.example.com:8443/sub?token=<redacted>&fmt=json"
        );
        assert!(!g_red.contains("s3cr3t"));
        assert!(!g_red.contains("xyz123"));

        // Malformed URI with no scheme cannot leak raw secrets.
        assert_eq!(redact_uri("not-a-uri-with-secret-key"), "<redacted-uri>");

        // Profile::Debug must also redact URI.
        let p = Profile::from_uri(&uri, "Edge").unwrap();
        let dbg = format!("{p:?}");
        assert!(dbg.contains("edge.example.net:443"));
        assert!(!dbg.contains("deadbeef11223344"));
        assert!(!dbg.contains("abababab"));
    }

    #[test]
    fn from_uri_accepts_valid_link() {
        let p = Profile::from_uri(&sample_uri(), "Frankfurt").unwrap();
        assert_eq!(p.name, "Frankfurt");
        assert!(!p.id.is_empty());
        assert!(p.last_latency_ms.is_none());
    }

    #[test]
    fn from_uri_rejects_garbage() {
        assert!(matches!(
            Profile::from_uri("https://nope", "x"),
            Err(ClientError::InvalidUri)
        ));
    }

    #[test]
    fn ids_are_unique() {
        let a = Profile::from_uri(&sample_uri(), "a").unwrap();
        let b = Profile::from_uri(&sample_uri(), "b").unwrap();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn store_import_list_and_active() {
        let mut store = ProfileStore::default();
        assert_eq!(store.list().len(), 0);

        let id = store.import(&sample_uri(), "Frankfurt").unwrap();
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].name, "Frankfurt");

        // Garbage import is rejected and does not mutate the store.
        assert!(matches!(
            store.import("nope", "x"),
            Err(ClientError::InvalidUri)
        ));
        assert_eq!(store.list().len(), 1);

        // Activation.
        assert!(store.set_active(&id));
        assert_eq!(store.active().unwrap().id, id);
        assert!(!store.set_active("missing"));
    }

    #[test]
    fn store_rename_and_remove() {
        let mut store = ProfileStore::default();
        let id = store.import(&sample_uri(), "Old").unwrap();

        assert!(store.rename(&id, "New"));
        assert_eq!(store.list()[0].name, "New");
        assert!(!store.rename("missing", "x"));

        store.set_active(&id);
        assert!(store.remove(&id));
        assert_eq!(store.list().len(), 0);
        // Removing the active profile clears the active pointer.
        assert!(store.active().is_none());
        assert!(!store.remove(&id));
    }

    fn temp_path(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!("leshiy-test-{}-{suffix}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn load_missing_file_returns_empty() {
        let store = ProfileStore::load_or_empty_if_missing(&temp_path("missing.json")).unwrap();
        assert_eq!(store.list().len(), 0);
        assert!(store.active().is_none());
    }

    #[test]
    fn atomic_save_sets_0600_permissions_and_round_trips() {
        let path = temp_path("profiles.json");
        let mut store = ProfileStore::default();
        let id = store.import(&sample_uri(), "A").unwrap();
        store.set_active(&id);
        store.save(&path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "saved profile store must have 0o600 permissions"
            );
        }

        let reloaded = ProfileStore::load(&path).unwrap();
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.active().unwrap().id, id);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_corrupt_json_and_creates_backup_without_overwriting() {
        let dir = temp_path("corrupt-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.json");
        let corrupt_payload = b"{ not valid json -- user data preserved";
        std::fs::write(&path, corrupt_payload).unwrap();

        let err = ProfileStore::load_or_empty_if_missing(&path).unwrap_err();
        assert!(matches!(err, ClientError::Store(_)));

        // Original file is NOT wiped/overwritten.
        assert_eq!(std::fs::read(&path).unwrap(), corrupt_payload);

        // A `<path>.corrupt.<epoch_secs>` backup exists with identical bytes.
        let backups: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("profiles.json.corrupt."))
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected exactly one corrupt backup file");
        assert_eq!(std::fs::read(&backups[0]).unwrap(), corrupt_payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_envelope_and_split_storage_keep_metadata_free_of_secrets() {
        let key = SecretEnvelope::derive_key(b"device-local-secret-seed", b"profiles-v1");
        let wrong_key = SecretEnvelope::derive_key(b"wrong-seed", b"profiles-v1");

        let env = SecretEnvelope::seal_str(&key, b"prof-1", "leshiy://secret@host:443").unwrap();
        assert_eq!(
            env.open_str(&key, b"prof-1").unwrap(),
            "leshiy://secret@host:443"
        );
        assert!(env.open_str(&wrong_key, b"prof-1").is_err());
        assert!(env.open_str(&key, b"wrong-aad").is_err());

        // Split metadata vs encrypted secrets roundtrip.
        let dir = temp_path("split-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let meta_path = dir.join("profiles.meta.json");
        let secrets_path = dir.join("profiles.secrets.json");

        let uri = full_aegis_sample_uri();
        let mut store = ProfileStore::default();
        let id = store.import(&uri, "Tokyo").unwrap();
        store.set_active(&id);
        store.save_split(&meta_path, &secrets_path, &key).unwrap();

        // Metadata file must NOT contain raw secret values!
        let meta_text = std::fs::read_to_string(&meta_path).unwrap();
        assert!(meta_text.contains("Tokyo"));
        assert!(meta_text.contains("edge.example.net:443"));
        assert!(!meta_text.contains("deadbeef11223344"));
        assert!(!meta_text.contains("abababab"));

        // Secrets file must NOT contain plaintext URI!
        let secrets_text = std::fs::read_to_string(&secrets_path).unwrap();
        assert!(!secrets_text.contains("edge.example.net"));
        assert!(!secrets_text.contains("deadbeef11223344"));

        let loaded = ProfileStore::load_split(&meta_path, &secrets_path, &key).unwrap();
        assert_eq!(loaded.list().len(), 1);
        assert_eq!(loaded.list()[0].uri, uri);
        assert_eq!(loaded.active().unwrap().id, id);

        // Wrong key must fail cleanly.
        assert!(ProfileStore::load_split(&meta_path, &secrets_path, &wrong_key).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_profiles_migrate_to_encrypted_split_store_and_remove_plaintext() {
        let dir = temp_path("migrate-split");
        std::fs::create_dir_all(&dir).unwrap();
        let legacy_path = dir.join(LEGACY_PROFILES_FILENAME);
        let meta_path = dir.join(SPLIT_META_FILENAME);
        let secrets_path = dir.join(SPLIT_SECRETS_FILENAME);
        let key_path = dir.join(LOCAL_PROFILE_KEY_FILENAME);

        let uri = full_aegis_sample_uri();
        let mut legacy = ProfileStore::default();
        let id = legacy.import(&uri, "Frankfurt-AEGIS").unwrap();
        legacy.set_active(&id);
        legacy.save(&legacy_path).unwrap();
        assert!(legacy_path.exists());

        // Migrate automatically with local auto-generated key (external_key = None).
        let (migrated_store, migrated) = ProfileStore::load_or_migrate_split(&dir, None).unwrap();
        assert!(migrated, "expected migrated == true on first load");
        assert_eq!(migrated_store.list().len(), 1);
        assert_eq!(migrated_store.list()[0].uri, uri);
        assert_eq!(migrated_store.active().unwrap().id, id);

        // Legacy plaintext file MUST be removed after verified atomic write.
        assert!(
            !legacy_path.exists(),
            "legacy plaintext profiles.json must be removed after verified migration"
        );
        assert!(meta_path.exists());
        assert!(secrets_path.exists());
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&meta_path, &secrets_path, &key_path] {
                let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "file {} must have 0o600 permissions",
                    p.display()
                );
            }
        }

        // Plaintext URI and secrets MUST NOT appear anywhere in metadata or encrypted secrets!
        let meta_text = std::fs::read_to_string(&meta_path).unwrap();
        let secrets_text = std::fs::read_to_string(&secrets_path).unwrap();
        for forbidden in ["deadbeef11223344", "abababab", &uri] {
            assert!(
                !meta_text.contains(forbidden),
                "profiles.meta.json leaked secret substring {forbidden}"
            );
            assert!(
                !secrets_text.contains(forbidden),
                "profiles.secrets.enc leaked plaintext substring {forbidden}"
            );
        }
        assert!(meta_text.contains("Frankfurt-AEGIS"));
        assert!(!secrets_text.contains("edge.example.net"));

        // Subsequent load reads encrypted split files with migrated == false.
        let (reloaded, migrated_again) = ProfileStore::load_or_migrate_split(&dir, None).unwrap();
        assert!(!migrated_again);
        assert_eq!(reloaded.list(), migrated_store.list());
        assert_eq!(reloaded.active().unwrap().id, id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_store_external_key_roundtrip_and_wrong_key_fails_without_wiping_data() {
        let dir = temp_path("external-key-split");
        let external_key = SecretEnvelope::derive_key(b"os-keychain-master-secret", b"aegis-v1");
        let wrong_key = SecretEnvelope::derive_key(b"wrong-keychain-secret", b"aegis-v1");

        // Empty directory returns empty store with migrated == false and creates no key file.
        let (empty, migrated) =
            ProfileStore::load_or_migrate_split(&dir, Some(external_key)).unwrap();
        assert!(!migrated);
        assert!(empty.list().is_empty());

        let uri = full_aegis_sample_uri();
        let mut store = ProfileStore::default();
        let id = store.import(&uri, "Osaka").unwrap();
        store.set_active(&id);
        store.save_split_default(&dir, Some(external_key)).unwrap();

        // External key must NOT write a local .aegis-profile.key file.
        assert!(!dir.join(LOCAL_PROFILE_KEY_FILENAME).exists());

        let meta_before = std::fs::read(dir.join(SPLIT_META_FILENAME)).unwrap();
        let secrets_before = std::fs::read(dir.join(SPLIT_SECRETS_FILENAME)).unwrap();

        // Wrong external key must fail explicitly WITHOUT wiping or altering on-disk files.
        let err = ProfileStore::load_or_migrate_split(&dir, Some(wrong_key)).unwrap_err();
        assert!(matches!(err, ClientError::Store(_)));
        assert_eq!(
            std::fs::read(dir.join(SPLIT_META_FILENAME)).unwrap(),
            meta_before
        );
        assert_eq!(
            std::fs::read(dir.join(SPLIT_SECRETS_FILENAME)).unwrap(),
            secrets_before
        );

        // Correct external key still loads the intact store cleanly.
        let (loaded, migrated2) =
            ProfileStore::load_or_migrate_split(&dir, Some(external_key)).unwrap();
        assert!(!migrated2);
        assert_eq!(loaded.list().len(), 1);
        assert_eq!(loaded.list()[0].uri, uri);
        assert_eq!(loaded.active().unwrap().id, id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_encrypted_secrets_file_is_backed_up_and_returns_explicit_err() {
        let dir = temp_path("corrupt-enc-split");
        let key = SecretEnvelope::derive_key(b"corrupt-test-key", b"aegis-v1");

        let mut store = ProfileStore::default();
        let id = store.import(&full_aegis_sample_uri(), "Zurich").unwrap();
        store.set_active(&id);
        store.save_split_default(&dir, Some(key)).unwrap();

        let secrets_path = dir.join(SPLIT_SECRETS_FILENAME);
        let corrupt_bytes = b"{ truncated corrupt encrypted secrets file";
        std::fs::write(&secrets_path, corrupt_bytes).unwrap();

        let err = ProfileStore::load_or_migrate_split(&dir, Some(key)).unwrap_err();
        assert!(matches!(err, ClientError::Store(_)));

        // Original corrupt file is preserved intact.
        assert_eq!(std::fs::read(&secrets_path).unwrap(), corrupt_bytes);

        // A `profiles.secrets.enc.corrupt.<ts>` backup exists with identical bytes and 0o600 mode.
        let backups: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("profiles.secrets.enc.corrupt."))
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected exactly one corrupt backup file");
        assert_eq!(std::fs::read(&backups[0]).unwrap(), corrupt_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
