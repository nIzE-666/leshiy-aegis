//! Host-mutation operations behind a trait, so lifecycle orchestration is unit-testable
//! without root, systemd, or the network. `RealHostOps` executes real host/network effects;
//! tests use `MockHostOps`.
use crate::lifecycle::{
    VerificationMode, classify_github_http_status, curl_download_to_file, curl_fetch_to_bytes,
    find_release_asset_api_url, github_token_from_env,
};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::path::{Path, PathBuf};

pub trait HostOps {
    /// Is the systemd unit currently active?
    fn service_active(&self, unit: &str) -> bool;
    /// Run `systemctl <args>` and error on non-zero exit.
    fn systemctl(&self, args: &[&str]) -> Result<()>;
    /// Remove a file or directory; a missing path is success.
    fn remove_path(&self, path: &str) -> Result<()>;
    /// Best-effort revoke of the 443 tcp/udp firewall rule.
    fn firewall_revoke(&self) -> Result<()>;
    /// Download + verify (minisign unless [`VerificationMode::UnsignedPrerelease`], plus SHA-256)
    /// the release for `version` and atomically install the `leshiy` binary to `dest`.
    fn fetch_verified_binary(
        &self,
        repo: &str,
        version: &str,
        dest: &str,
        verification: &VerificationMode,
    ) -> Result<()>;
}

pub struct RealHostOps;

/// Temporary directory removed automatically when dropped.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create staging dir {}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Staging file in the destination directory removed on error/drop unless persisted via rename.
struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn create_in(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create install directory {}", dir.display()))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!(".leshiy.new.{}-{nanos}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        opts.open(&path)
            .with_context(|| format!("create staging file {}", path.display()))?;
        Ok(Self(Some(path)))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("staging file still active")
    }

    fn persist_rename(mut self, dest: &Path) -> Result<()> {
        let src = self.0.take().expect("staging file still active");
        if let Err(e) = std::fs::rename(&src, dest) {
            let _ = std::fs::remove_file(&src);
            return Err(e).with_context(|| {
                format!("atomically install {} -> {}", src.display(), dest.display())
            });
        }
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Compute lowercase hex SHA-256 of a file and compare against the exact entry in `SHA256SUMS`.
pub(crate) fn verify_sha256_manifest(
    sums_text: &str,
    filename: &str,
    file_path: &Path,
) -> Result<()> {
    let expected = sums_text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            (name == filename).then(|| hash.to_ascii_lowercase())
        })
        .ok_or_else(|| anyhow::anyhow!("SHA256SUMS has no entry for {filename}"))?;

    let mut file =
        std::fs::File::open(file_path).with_context(|| format!("open {}", file_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        anyhow::bail!("SHA-256 mismatch for {filename}: expected {expected}, got {actual}");
    }
    Ok(())
}

/// Download a release asset from GitHub, using the authenticated REST API asset URL when a
/// `GITHUB_TOKEN`/`GH_TOKEN` is set (required for private repos; bearer tokens are strictly
/// scoped to official GitHub HTTPS hosts and never forwarded on redirects).
fn download_github_release_asset(
    repo: &str,
    version: &str,
    asset: &str,
    out_path: &Path,
    token: Option<&str>,
    release_json: Option<&str>,
) -> Result<()> {
    if let Some(tok) = token {
        let json = release_json.ok_or_else(|| {
            anyhow::anyhow!("internal error: release metadata missing for authenticated download")
        })?;
        let api_url = find_release_asset_api_url(json, asset)?;
        let code =
            curl_download_to_file(&api_url, "application/octet-stream", Some(tok), out_path)?;
        classify_github_http_status(repo, code, &format!("asset {asset} ({version})"), true)?;
        return Ok(());
    }

    let url = format!("https://github.com/{repo}/releases/download/{version}/{asset}");
    let code = curl_download_to_file(&url, "application/octet-stream", None, out_path)?;
    classify_github_http_status(repo, code, &format!("asset {asset} ({version})"), false)?;
    Ok(())
}

impl HostOps for RealHostOps {
    fn service_active(&self, unit: &str) -> bool {
        std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn systemctl(&self, args: &[&str]) -> Result<()> {
        let st = std::process::Command::new("systemctl")
            .args(args)
            .status()
            .context("run systemctl")?;
        if !st.success() {
            anyhow::bail!("systemctl {args:?} failed");
        }
        Ok(())
    }

    fn remove_path(&self, path: &str) -> Result<()> {
        let p = Path::new(path);
        let res = if p.is_dir() {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        match res {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("remove {path}")),
        }
    }

    fn firewall_revoke(&self) -> Result<()> {
        // Best effort across ufw/firewalld; ignore failures (the rule may not exist).
        let sh = |program: &str, args: &[&str]| {
            let _ = std::process::Command::new(program).args(args).status();
        };
        sh("ufw", &["delete", "allow", "443/tcp"]);
        sh("ufw", &["delete", "allow", "443/udp"]);
        sh("firewall-cmd", &["--remove-port=443/tcp", "--permanent"]);
        sh("firewall-cmd", &["--remove-port=443/udp", "--permanent"]);
        sh("firewall-cmd", &["--reload"]);
        Ok(())
    }

    fn fetch_verified_binary(
        &self,
        repo: &str,
        version: &str,
        dest: &str,
        verification: &VerificationMode,
    ) -> Result<()> {
        let target = release_target(std::env::consts::OS, std::env::consts::ARCH)?;
        let dest_path = Path::new(dest);
        let dest_dir = dest_path.parent().unwrap_or_else(|| Path::new("."));

        if matches!(verification, VerificationMode::MinisignPubkey(_)) {
            let has_minisign = std::process::Command::new("minisign")
                .arg("-v")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok();
            if !has_minisign {
                anyhow::bail!(
                    "minisign is required to verify the release signature; install `minisign` and retry"
                );
            }
        }

        // Sweep stale staging files orphaned by an earlier SIGKILL, then allocate our
        // same-filesystem staging file up front so permission errors fail before downloading.
        if let Ok(entries) = std::fs::read_dir(dest_dir) {
            let cutoff = std::time::Duration::from_secs(300);
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with(".leshiy.new.")
                    && let Ok(meta) = entry.metadata()
                    && meta.is_file()
                    && meta
                        .modified()
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|age| age > cutoff)
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }

        let staging_file = TempFileGuard::create_in(dest_dir)?;
        let tmp = TempDirGuard::create("leshiy-release")?;
        let token = github_token_from_env();

        // For authenticated downloads (private repos), fetch release metadata once so we can
        // resolve each asset's REST API URL cleanly.
        let release_json = if let Some(ref tok) = token {
            let url = format!("https://api.github.com/repos/{repo}/releases/tags/{version}");
            let (code, body) = curl_fetch_to_bytes(&url, "application/vnd.github+json", Some(tok))?;
            classify_github_http_status(repo, code, &format!("release {version}"), true)?;
            Some(String::from_utf8(body).context("decode GitHub release metadata JSON as UTF-8")?)
        } else {
            None
        };

        let tarball_name = format!("leshiy-{version}-{target}.tar.gz");
        let tarball_path = tmp.path().join(&tarball_name);
        let sums_path = tmp.path().join("SHA256SUMS");

        download_github_release_asset(
            repo,
            version,
            &tarball_name,
            &tarball_path,
            token.as_deref(),
            release_json.as_deref(),
        )?;
        download_github_release_asset(
            repo,
            version,
            "SHA256SUMS",
            &sums_path,
            token.as_deref(),
            release_json.as_deref(),
        )?;

        match verification {
            VerificationMode::MinisignPubkey(pubkey) => {
                let sig_path = tmp.path().join("SHA256SUMS.minisig");
                download_github_release_asset(
                    repo,
                    version,
                    "SHA256SUMS.minisig",
                    &sig_path,
                    token.as_deref(),
                    release_json.as_deref(),
                )?;
                let st = std::process::Command::new("minisign")
                    .arg("-Vm")
                    .arg(&sums_path)
                    .arg("-P")
                    .arg(pubkey)
                    .arg("-x")
                    .arg(&sig_path)
                    .status()
                    .context("run minisign verification")?;
                if !st.success() {
                    anyhow::bail!(
                        "minisign signature verification FAILED for {repo} {version} — aborting"
                    );
                }
            }
            VerificationMode::UnsignedPrerelease => {
                crate::ui::warn(&format!(
                    "--allow-unsigned-prerelease active for {version}: skipping minisign signature \
                     verification (SHA-256 checksum is still enforced)"
                ));
            }
        }

        let sums_text = std::fs::read_to_string(&sums_path).context("read SHA256SUMS")?;
        verify_sha256_manifest(&sums_text, &tarball_name, &tarball_path)?;

        let tar_status = std::process::Command::new("tar")
            .arg("-C")
            .arg(tmp.path())
            .arg("-xzf")
            .arg(&tarball_path)
            .status()
            .context("extract release tarball")?;
        if !tar_status.success() {
            anyhow::bail!("failed to extract {tarball_name}");
        }

        let extracted = tmp.path().join("leshiy");
        let mut src = std::fs::File::open(&extracted)
            .with_context(|| format!("open extracted binary {}", extracted.display()))?;
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(staging_file.path())
            .with_context(|| format!("open staging file {}", staging_file.path().display()))?;
        std::io::copy(&mut src, &mut dst).context("copy binary to staging file")?;
        dst.sync_all().context("fsync staged binary")?;
        drop(dst);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(staging_file.path(), std::fs::Permissions::from_mode(0o755))
                .context("chmod 755 staged binary")?;
        }

        staging_file.persist_rename(dest_path)
    }
}

fn release_target(os: &str, arch: &str) -> Result<&'static str> {
    Ok(match (os, arch) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-musl",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        (os, arch) => anyhow::bail!("no release binary for {os}/{arch}; build from source"),
    })
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::cell::RefCell;

    /// Records every host call so orchestration order can be asserted.
    pub struct MockHostOps {
        pub active: bool,
        pub calls: RefCell<Vec<String>>,
    }
    impl MockHostOps {
        pub fn new(active: bool) -> Self {
            Self {
                active,
                calls: RefCell::new(Vec::new()),
            }
        }
        pub fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }
    impl HostOps for MockHostOps {
        fn service_active(&self, unit: &str) -> bool {
            self.calls.borrow_mut().push(format!("active:{unit}"));
            self.active
        }
        fn systemctl(&self, args: &[&str]) -> Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("systemctl:{}", args.join(" ")));
            Ok(())
        }
        fn remove_path(&self, path: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("remove:{path}"));
            Ok(())
        }
        fn firewall_revoke(&self) -> Result<()> {
            self.calls.borrow_mut().push("firewall_revoke".into());
            Ok(())
        }
        fn fetch_verified_binary(
            &self,
            repo: &str,
            version: &str,
            dest: &str,
            verification: &VerificationMode,
        ) -> Result<()> {
            let mode = match verification {
                VerificationMode::MinisignPubkey(k) => format!("key:{k}"),
                VerificationMode::UnsignedPrerelease => "unsigned-prerelease".to_string(),
            };
            self.calls
                .borrow_mut()
                .push(format!("fetch:{repo}:{version}:{mode}:{dest}"));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{release_target, verify_sha256_manifest};
    use sha2::{Digest, Sha256};

    #[test]
    fn release_target_matches_published_tarballs() {
        assert_eq!(
            release_target("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(
            release_target("linux", "aarch64").unwrap(),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            release_target("macos", "x86_64").unwrap(),
            "x86_64-apple-darwin"
        );
        assert_eq!(
            release_target("macos", "aarch64").unwrap(),
            "aarch64-apple-darwin"
        );
        assert!(release_target("windows", "x86_64").is_err());
        assert!(release_target("linux", "riscv64").is_err());
    }

    #[test]
    fn verify_sha256_manifest_checks_exact_filename_and_digest() {
        let dir = std::env::temp_dir().join(format!("leshiy-sha-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("leshiy-v2.0.0-x86_64-unknown-linux-musl.tar.gz");
        std::fs::write(&file, b"hello aegis release").unwrap();
        let digest = hex::encode(Sha256::digest(b"hello aegis release"));
        let sums = format!(
            "0000000000000000000000000000000000000000000000000000000000000000  leshiy-v2.0.0-x86_64-unknown-linux-musl.tar.gz.minisig\n\
             {digest}  leshiy-v2.0.0-x86_64-unknown-linux-musl.tar.gz\n"
        );
        verify_sha256_manifest(
            &sums,
            "leshiy-v2.0.0-x86_64-unknown-linux-musl.tar.gz",
            &file,
        )
        .unwrap();
        assert!(
            verify_sha256_manifest(&sums, "missing.tar.gz", &file).is_err(),
            "missing manifest entry must fail"
        );
        std::fs::write(&file, b"tampered").unwrap();
        assert!(
            verify_sha256_manifest(
                &sums,
                "leshiy-v2.0.0-x86_64-unknown-linux-musl.tar.gz",
                &file
            )
            .is_err(),
            "tampered payload must fail checksum"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
