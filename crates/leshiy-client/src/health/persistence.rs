//! Atomic JSON persistence (`0o600` on Unix) and safe corrupt-file recovery for health state.

use crate::error::{ClientError, Result};
use crate::health::DecisionLog;
use crate::health::cooldown::CooldownTable;
use crate::health::history::HealthHistory;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current on-disk schema version for [`HealthSnapshot`].
pub const HEALTH_SNAPSHOT_VERSION: u32 = 1;

/// Serializable bundle of per-network health history, cooldowns, and decision log.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HealthSnapshot {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub history: HealthHistory,
    #[serde(default)]
    pub cooldowns: CooldownTable,
    #[serde(default)]
    pub decision_log: DecisionLog,
}

fn default_version() -> u32 {
    HEALTH_SNAPSHOT_VERSION
}

impl Default for HealthSnapshot {
    fn default() -> Self {
        Self {
            version: HEALTH_SNAPSHOT_VERSION,
            history: HealthHistory::new(),
            cooldowns: CooldownTable::new(),
            decision_log: DecisionLog::new(),
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn corrupt_backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".corrupt.{}", now_unix_secs()));
    PathBuf::from(os)
}

/// Atomically persist `snapshot` to `path` via a sibling temp file with `0o600` permissions
/// on Unix, `sync_all()`, and atomic `rename()`.
pub fn save_health_snapshot(path: &Path, snapshot: &HealthSnapshot) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let data =
        serde_json::to_vec_pretty(snapshot).map_err(|e| ClientError::Store(e.to_string()))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("health.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", uuid::Uuid::new_v4()));

    let write_res = write_private_file(&tmp, &data);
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

/// Load a [`HealthSnapshot`] from `path`, returning `Ok(default)` ONLY when the file does not
/// exist. On corrupt JSON, backs up the corrupt file to `<path>.corrupt.<epoch_secs>` and
/// returns `Err(ClientError::Store(_))`.
pub fn try_load_health_snapshot(path: &Path) -> Result<HealthSnapshot> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HealthSnapshot::default()),
        Err(e) => return Err(ClientError::Io(e)),
    };

    match serde_json::from_slice::<HealthSnapshot>(&bytes) {
        Ok(mut snap) => {
            snap.history.enforce_bounds();
            snap.decision_log.enforce_bounds();
            Ok(snap)
        }
        Err(parse_err) => {
            let backup = corrupt_backup_path(path);
            let _ = write_private_file(&backup, &bytes);
            Err(ClientError::Store(format!(
                "corrupt health snapshot backed up to {}: {parse_err}",
                backup.display()
            )))
        }
    }
}

/// Safe best-effort loader that NEVER panics or crashes on corrupt health telemetry files:
/// backs up corrupt files to `<path>.corrupt.<epoch_secs>` and recovers with an empty
/// [`HealthSnapshot`].
pub fn load_health_snapshot(path: &Path) -> HealthSnapshot {
    match try_load_health_snapshot(path) {
        Ok(snap) => snap,
        Err(err) => {
            tracing::warn!(path = %path.display(), %err, "recovering health store with empty state");
            HealthSnapshot::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::DecisionEvent;
    use crate::health::endpoint::ProbeSample;
    use crate::health::network::{InterfaceType, IpFamily, NetworkFingerprint, TransportKind};

    fn temp_health_path() -> PathBuf {
        std::env::temp_dir().join(format!("leshiy-health-test-{}.json", uuid::Uuid::new_v4()))
    }

    #[test]
    fn atomic_save_sets_0600_and_roundtrips() {
        let path = temp_health_path();
        let mut snap = HealthSnapshot::default();
        let fp = NetworkFingerprint::from_typed(InterfaceType::Wifi, "gw", IpFamily::Ipv4);
        snap.history
            .get_or_insert_mut(&fp, "jp-1", 5000)
            .record_probe(
                TransportKind::Udp,
                &ProbeSample {
                    rtt_ms: Some(88.0),
                    ..Default::default()
                },
                5000,
            );
        snap.decision_log.push(DecisionEvent {
            timestamp_unix: 5000,
            summary: "Сервер Япония выбран автоматически: RTT 88 мс".into(),
            reason_code: "initial_auto_select".into(),
            server_id: Some("jp-1".into()),
            previous_server_id: None,
        });

        save_health_snapshot(&path, &snap).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "health file must have 0o600 permissions");
        }

        let loaded = try_load_health_snapshot(&path).unwrap();
        assert_eq!(loaded, snap);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn corrupt_health_file_backs_up_and_recovers_without_panicking() {
        let path = temp_health_path();
        std::fs::write(&path, b"{ broken json !!!").unwrap();

        assert!(try_load_health_snapshot(&path).is_err());

        // Safe recovery never panics and returns a clean default snapshot.
        let recovered = load_health_snapshot(&path);
        assert_eq!(recovered.history.network_count(), 0);
        assert!(recovered.decision_log.is_empty());

        // Verify a `.corrupt.<epoch>` backup was created in the same directory.
        let parent = path.parent().unwrap();
        let prefix = format!("{}.corrupt.", path.file_name().unwrap().to_str().unwrap());
        let backups: Vec<PathBuf> = std::fs::read_dir(parent)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with(&prefix))
            })
            .collect();
        assert!(!backups.is_empty(), "corrupt health file must be backed up");

        let _ = std::fs::remove_file(&path);
        for b in backups {
            let _ = std::fs::remove_file(b);
        }
    }
}
