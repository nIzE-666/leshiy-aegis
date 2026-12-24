//! Day-2 lifecycle orchestration over a `HostOps`. Decisions/sequencing are unit-tested
//! against a mock; the real host effects live in `RealHostOps`.
use crate::host::HostOps;
use crate::reality_config::RealityServerConfig;
use crate::ui;
use anyhow::{Context, Result};
use std::fmt;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// Default Leshiy-AEGIS release repository. `cli.rs` repeats the lowercase GHCR path because
/// `concat!` requires a literal.
pub const DEFAULT_REPO: &str = "nIzE-666/leshiy-aegis";

/// Explicit upstream compatibility repository, used ONLY when `--upstream-leshiy` is passed.
pub const UPSTREAM_COMPAT_REPO: &str = "bigunmd/leshiy";

/// Upstream `bigunmd/leshiy` minisign public key.
///
/// **NEVER** trusted for Leshiy-AEGIS releases: retained strictly to detect and reject
/// accidental reuse on AEGIS releases, and used as a fallback ONLY when `--upstream-leshiy`
/// is explicitly passed for upstream compatibility testing.
pub const UPSTREAM_LESHIY_MINISIGN_PUBKEY: &str =
    "RWTdtVTZBm+928JVtALfb1pBJf013uPjatAh3WwNV20EqaEoQmulZgXU";

/// Optional compile-time AEGIS minisign public key injected during signed CI builds.
pub const COMPILED_AEGIS_MINISIGN_PUBKEY: Option<&str> = option_env!("AEGIS_MINISIGN_PUBKEY");

/// Release verification policy resolved before downloading any binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationMode {
    /// Verify `SHA256SUMS.minisig` with this base64 minisign public key (`RW...`).
    MinisignPubkey(String),
    /// Skip minisign signature verification ONLY for prerelease tags containing `-` when
    /// `--allow-unsigned-prerelease` is explicitly passed (SHA-256 verification still enforced).
    UnsignedPrerelease,
}

/// Options governing release source and signature verification for `upgrade` / `update`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseOptions {
    /// Explicitly pull from upstream `bigunmd/leshiy` compatibility repo.
    pub upstream_leshiy: bool,
    /// Allow installing an unsigned prerelease (tag containing `-`) when no
    /// `AEGIS_MINISIGN_PUBKEY` is configured. Always refused for stable tags.
    pub allow_unsigned_prerelease: bool,
    /// Explicit rollback opt-in: allow installing a target version older than the
    /// currently running version (`--allow-downgrade` / `--force`).
    pub allow_downgrade: bool,
}

/// Typed error returned when GitHub returns HTTP `401`, `403`, or `404` on a release API
/// or asset request (typical when a private repository is queried without `GITHUB_TOKEN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateRepoAuthRequired {
    pub repo: String,
    pub status_code: u16,
    pub context: String,
    pub token_was_set: bool,
}

impl fmt::Display for PrivateRepoAuthRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.token_was_set {
            write!(
                f,
                "PrivateRepoAuthRequired: GitHub returned HTTP {} for {} ({}). \
                 This repository may be private — export GITHUB_TOKEN (or GH_TOKEN) with \
                 'Contents: Read' access to {} and retry (pass `sudo -E` when running as root), \
                 or make the repository public. See scripts/RELEASE.md for details.",
                self.status_code, self.context, self.repo, self.repo
            )
        } else {
            write!(
                f,
                "PrivateRepoAuthRequired: GitHub returned HTTP {} for {} ({}) even with \
                 GITHUB_TOKEN/GH_TOKEN set. Verify that the token is valid, has 'Contents: Read' \
                 access to {}, and that the release/asset exists.",
                self.status_code, self.context, self.repo, self.repo
            )
        }
    }
}

impl std::error::Error for PrivateRepoAuthRequired {}

/// Resolve the effective GitHub release repository without ever silently falling back to
/// `bigunmd/leshiy`.
pub fn resolve_release_repo(repo: &str, upstream_leshiy: bool) -> String {
    if upstream_leshiy {
        UPSTREAM_COMPAT_REPO.to_string()
    } else {
        repo.to_string()
    }
}

/// Returns `true` for prerelease tags containing `-` (e.g. `v2.0.0-rc.1`), and `false` for
/// stable tags (`v2.0.0`) or malformed boundary hyphens (`-rc1`, `v2.0.0-`).
pub fn is_prerelease_tag(version: &str) -> bool {
    let Some((prefix, suffix)) = version.split_once('-') else {
        return false;
    };
    !prefix.trim().is_empty() && !suffix.trim().is_empty()
}

/// Extract the bare `RW...` minisign public key line from either a single-line key or a
/// standard 2-line `minisign.pub` file.
pub fn extract_minisign_pubkey(raw: &str) -> Option<String> {
    raw.lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map(ToOwned::to_owned)
}

fn validate_minisign_pubkey_format(key: &str) -> Result<()> {
    let ok = key.starts_with("RW")
        && key.len() >= 16
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !ok {
        anyhow::bail!(
            "invalid AEGIS_MINISIGN_PUBKEY format (expected base64 minisign public key starting with 'RW'; see scripts/RELEASE.md)"
        );
    }
    Ok(())
}

/// Resolve the release signature verification mode (Problem #9: fail-closed AEGIS signing).
///
/// Policy:
/// 1. Runtime `AEGIS_MINISIGN_PUBKEY` overrides compile-time `option_env!("AEGIS_MINISIGN_PUBKEY")`.
/// 2. Upstream `bigunmd/leshiy`'s public key is **NEVER** accepted for AEGIS releases — even if
///    accidentally supplied in `AEGIS_MINISIGN_PUBKEY` — and is used as fallback ONLY when
///    `opts.upstream_leshiy && repo == UPSTREAM_COMPAT_REPO`.
/// 3. If no AEGIS pubkey is configured:
///    - Stable tags (no `-`) ALWAYS fail closed with instructions pointing to `scripts/RELEASE.md`.
///    - Prerelease tags (containing `-`) are accepted ONLY when `opts.allow_unsigned_prerelease`
///      is explicitly enabled (SHA-256 verification still runs).
pub fn resolve_verification_mode(
    repo: &str,
    version: &str,
    opts: &ReleaseOptions,
    runtime_pubkey: Option<&str>,
    compile_time_pubkey: Option<&str>,
) -> Result<VerificationMode> {
    let configured = runtime_pubkey
        .and_then(extract_minisign_pubkey)
        .or_else(|| compile_time_pubkey.and_then(extract_minisign_pubkey));

    if opts.upstream_leshiy && repo == UPSTREAM_COMPAT_REPO {
        let key = configured.unwrap_or_else(|| UPSTREAM_LESHIY_MINISIGN_PUBKEY.to_string());
        validate_minisign_pubkey_format(&key)?;
        return Ok(VerificationMode::MinisignPubkey(key));
    }

    if let Some(key) = configured {
        if key == UPSTREAM_LESHIY_MINISIGN_PUBKEY {
            anyhow::bail!(
                "refusing upstream bigunmd/leshiy minisign public key for AEGIS release ({repo} {version}): \
                 Leshiy-AEGIS never trusts upstream's signing key for AEGIS binaries. \
                 Generate a dedicated AEGIS signing keypair per scripts/RELEASE.md and configure AEGIS_MINISIGN_PUBKEY."
            );
        }
        validate_minisign_pubkey_format(&key)?;
        return Ok(VerificationMode::MinisignPubkey(key));
    }

    if opts.allow_unsigned_prerelease {
        if is_prerelease_tag(version) {
            return Ok(VerificationMode::UnsignedPrerelease);
        }
        anyhow::bail!(
            "--allow-unsigned-prerelease is only permitted for prerelease tags containing '-' \
             (e.g. v2.0.0-rc.1); stable release '{version}' requires a configured AEGIS_MINISIGN_PUBKEY \
             (see scripts/RELEASE.md)."
        );
    }

    anyhow::bail!(
        "refusing unsigned release install for {repo} ({version}): AEGIS_MINISIGN_PUBKEY is not configured.\n\
         Leshiy-AEGIS never trusts upstream bigunmd/leshiy's signing key for AEGIS binaries.\n\
         See scripts/RELEASE.md to configure your AEGIS minisign keypair, then:\n\
         \x20 1. Export AEGIS_MINISIGN_PUBKEY='<base64-pubkey>' (or build with AEGIS_MINISIGN_PUBKEY set), OR\n\
         \x20 2. For prerelease testing ONLY (tags containing '-'), pass --allow-unsigned-prerelease, OR\n\
         \x20 3. For upstream compatibility testing ONLY, pass --upstream-leshiy."
    )
}

/// Resolve release verification mode using the live process environment and compile-time key.
pub fn resolve_verification_mode_from_env(
    repo: &str,
    version: &str,
    opts: &ReleaseOptions,
) -> Result<VerificationMode> {
    let runtime = std::env::var("AEGIS_MINISIGN_PUBKEY").ok();
    resolve_verification_mode(
        repo,
        version,
        opts,
        runtime.as_deref(),
        COMPILED_AEGIS_MINISIGN_PUBKEY,
    )
}

/// Read an optional GitHub token from `GITHUB_TOKEN` or `GH_TOKEN` via an env accessor.
/// Rejects empty tokens or tokens containing control/whitespace/quote characters.
pub fn github_token_from(get: impl Fn(&str) -> Option<String>) -> Option<String> {
    for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Some(raw) = get(var) {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && !trimmed
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
            {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Read an optional GitHub token from `GITHUB_TOKEN` or `GH_TOKEN` in the process environment.
pub fn github_token_from_env() -> Option<String> {
    github_token_from(|k| std::env::var(k).ok())
}

/// Returns `true` ONLY for official GitHub HTTPS endpoints (`https://api.github.com/...` or
/// `https://github.com/...`) so `GITHUB_TOKEN`/`GH_TOKEN` can NEVER leak to non-GitHub hosts.
pub fn is_github_host_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let without_query = rest.split(['?', '#']).next().unwrap_or("");
    let Some((authority, _path)) = without_query.split_once('/') else {
        return false;
    };
    if authority.contains('@') || authority.contains(':') {
        return false;
    }
    authority.eq_ignore_ascii_case("api.github.com") || authority.eq_ignore_ascii_case("github.com")
}

/// Build an `Authorization: Bearer <token>` header ONLY when `url` points to a trusted GitHub
/// HTTPS host (`api.github.com` or `github.com`) and `token` is clean & non-empty.
pub fn scoped_github_auth_header(url: &str, token: Option<&str>) -> Option<String> {
    let tok = token.map(str::trim).filter(|t| {
        !t.is_empty()
            && !t
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '"' || c == '\\')
    })?;
    if !is_github_host_url(url) {
        return None;
    }
    Some(format!("Authorization: Bearer {tok}"))
}

/// Classify a GitHub HTTP response status code, returning [`PrivateRepoAuthRequired`] on
/// `401`, `403`, or `404`.
pub fn classify_github_http_status(
    repo: &str,
    status_code: u16,
    context: &str,
    token_was_set: bool,
) -> Result<()> {
    match status_code {
        200 => Ok(()),
        401 | 403 | 404 => Err(PrivateRepoAuthRequired {
            repo: repo.to_string(),
            status_code,
            context: context.to_string(),
            token_was_set,
        }
        .into()),
        other => anyhow::bail!("GitHub returned HTTP {other} for {context} ({repo})"),
    }
}

/// Returns `true` iff `tag` is a strictly stable server-train release tag (`vMAJOR.MINOR.PATCH`
/// with ASCII decimal digits only, no `-prerelease` suffix or `+build` metadata).
fn is_stable_server_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if !a.is_empty()
                && !b.is_empty()
                && !c.is_empty()
                && a.bytes().all(|x| x.is_ascii_digit())
                && b.bytes().all(|x| x.is_ascii_digit())
                && c.bytes().all(|x| x.is_ascii_digit())
    )
}

/// Parse the newest **stable** server-train release tag (`vX.Y.Z`, ignoring drafts, prereleases,
/// and `desktop-v*` / `android-v*` trains) from a GitHub `/releases` JSON array or
/// `/releases/latest` JSON object so betas never leak into the stable update channel.
pub fn parse_latest_server_tag(json_body: &str) -> Option<String> {
    let is_stable_entry = |entry: &serde_json::Value| -> Option<String> {
        if entry
            .get("draft")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return None;
        }
        let tag = entry.get("tag_name").and_then(|v| v.as_str())?;
        if !is_stable_server_tag(tag) {
            return None;
        }
        let is_pre = entry
            .get("prerelease")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| is_prerelease_tag(tag));
        (!is_pre).then(|| tag.to_string())
    };
    let val: serde_json::Value = serde_json::from_str(json_body).ok()?;
    if let Some(arr) = val.as_array() {
        return arr.iter().find_map(is_stable_entry);
    }
    is_stable_entry(&val)
}

/// Resolve the GitHub REST API asset URL (`https://api.github.com/repos/.../releases/assets/<id>`)
/// for `asset_name` from a `/releases/tags/<tag>` JSON payload.
pub fn find_release_asset_api_url(release_json: &str, asset_name: &str) -> Result<String> {
    let val: serde_json::Value =
        serde_json::from_str(release_json).context("parse GitHub release JSON")?;
    let assets = val
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow::anyhow!("GitHub release JSON missing assets array"))?;
    for asset in assets {
        let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name == asset_name {
            let url = asset
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("release asset '{asset_name}' missing API url"))?;
            if !is_github_host_url(url) {
                anyhow::bail!("refusing to send GitHub token to unexpected host: {url}");
            }
            return Ok(url.to_string());
        }
    }
    anyhow::bail!("asset '{asset_name}' not found in GitHub release")
}

/// Execute `curl` writing the response body to `out_path` and returning the HTTP status code.
///
/// Passes `Authorization: Bearer` via `curl -K -` (stdin) ONLY when `url` passes
/// [`scoped_github_auth_header`], so the token never appears in `ps` argv and is never sent to
/// non-GitHub hosts (and `--location-trusted` is never used, so redirects strip `Authorization`).
pub(crate) fn curl_download_to_file(
    url: &str,
    accept: &str,
    token: Option<&str>,
    out_path: &Path,
) -> Result<u16> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-L",
        "--retry",
        "3",
        "--retry-connrefused",
        "--connect-timeout",
        "30",
        "-H",
        &format!("Accept: {accept}"),
        "-H",
        "User-Agent: leshiy-aegis",
        "-w",
        "%{http_code}",
        "-o",
    ])
    .arg(out_path);

    let auth_header = scoped_github_auth_header(url, token);
    if auth_header.is_some() {
        cmd.args(["-K", "-"]);
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().context("spawn curl")?;
    if let Some(header) = auth_header
        && let Some(mut stdin) = child.stdin.take()
    {
        writeln!(stdin, "header = \"{header}\"").context("write curl auth config")?;
    }
    let out = child.wait_with_output().context("wait for curl")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("curl failed for {url}: {}", stderr.trim());
    }
    let code_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let code: u16 = code_str
        .parse()
        .with_context(|| format!("parse curl HTTP status code {code_str:?} for {url}"))?;
    Ok(code)
}

/// Fetch a GitHub API URL into memory and return `(http_status_code, body_bytes)`.
pub(crate) fn curl_fetch_to_bytes(
    url: &str,
    accept: &str,
    token: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("leshiy-gh-{}-{nanos}.tmp", std::process::id()));
    let code_res = curl_download_to_file(url, accept, token, &tmp);
    let bytes = std::fs::read(&tmp).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp);
    let code = code_res?;
    Ok((code, bytes))
}

/// A renderable snapshot of server state. Pure data → `render_status` is golden-testable.
pub struct StatusReport {
    pub active: bool,
    pub listen: String,
    pub dest: String,
    pub quic: bool,
    pub connector: bool,
}

pub fn render_status(r: &StatusReport) -> String {
    let onoff = |b: bool| if b { "yes" } else { "no" };
    format!(
        "{}{}\n{}{}\n{}{}\n{}{}\n{}{}",
        ui::label("service active: "),
        ui::value(onoff(r.active)),
        ui::label("listen:         "),
        r.listen,
        ui::label("dest (cloak):   "),
        r.dest,
        ui::label("quic:           "),
        ui::value(onoff(r.quic)),
        ui::label("connector:      "),
        ui::value(onoff(r.connector)),
    )
}

/// Stop + remove the service and binary. Removes the config dir only when `purge` is set
/// (so identity/keys are never deleted silently).
pub fn uninstall(config: &str, purge: bool, host: &dyn HostOps) -> Result<()> {
    // Stop+disable is best-effort (service may already be gone).
    let _ = host.systemctl(&["disable", "--now", "leshiy"]);
    host.remove_path("/etc/systemd/system/leshiy.service")?;
    let _ = host.systemctl(&["daemon-reload"]);
    let _ = host.firewall_revoke();
    host.remove_path("/usr/local/bin/leshiy")?;
    if purge {
        let dir = Path::new(config)
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && p.as_os_str() != "/")
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/etc/leshiy".into());
        host.remove_path(&dir)?;
        ui::ok(&format!("purged {dir}"));
    } else {
        ui::ok("removed service + binary; kept config (use --purge to remove it)");
    }
    Ok(())
}

/// Guard against silent downgrade to an older SemVer release without explicit rollback opt-in.
///
/// Fails closed if either version is unparseable (M14): an unparseable target is always rejected,
/// and an unparseable running version is refused unless `allow_downgrade` is explicitly set.
pub fn check_version_transition(
    target: &str,
    current: &str,
    allow_downgrade: bool,
    flag_hint: &str,
) -> Result<()> {
    let target_sv = SemVer::parse(target).ok_or_else(|| {
        anyhow::anyhow!(
            "refusing transition to invalid SemVer target version {target:?} \
             (expected [v]MAJOR.MINOR.PATCH[-prerelease][+build])"
        )
    })?;
    let Some(current_sv) = SemVer::parse(current) else {
        if allow_downgrade {
            return Ok(());
        }
        anyhow::bail!(
            "cannot verify SemVer order against running version {current:?}; refusing automatic \
             transition to {target} — pass {flag_hint} to explicitly override"
        );
    };
    if !allow_downgrade && target_sv < current_sv {
        anyhow::bail!(
            "{target} is older than the running {current}; every release carries the same \
             signature, so a valid signature alone cannot stop a rollback to a known-bad \
             build — pass {flag_hint} if you meant it"
        );
    }
    Ok(())
}

/// Fetch+verify the release binary for `version` using explicit [`ReleaseOptions`] and restart
/// the systemd service onto it.
///
/// Refuses silent downgrades below the currently running version unless `opts.allow_downgrade`
/// is explicitly set (matching client `update` semantics).
pub fn upgrade_with_options(
    repo: &str,
    version: &str,
    opts: &ReleaseOptions,
    host: &dyn HostOps,
) -> Result<()> {
    validate_repo(repo)?;
    validate_version(version)?;
    check_version_transition(
        version,
        env!("CARGO_PKG_VERSION"),
        opts.allow_downgrade,
        "--allow-downgrade",
    )?;
    let verification = resolve_verification_mode_from_env(repo, version, opts)?;
    upgrade_with_verification(repo, version, opts.allow_downgrade, &verification, host)
}

/// Core `upgrade` orchestration with an already-resolved [`VerificationMode`].
pub fn upgrade_with_verification(
    repo: &str,
    version: &str,
    allow_downgrade: bool,
    verification: &VerificationMode,
    host: &dyn HostOps,
) -> Result<()> {
    upgrade_with_verification_from(
        repo,
        version,
        env!("CARGO_PKG_VERSION"),
        allow_downgrade,
        verification,
        host,
    )
}

/// Testable core `upgrade` orchestration comparing `version` against an explicit `current_version`.
pub fn upgrade_with_verification_from(
    repo: &str,
    version: &str,
    current_version: &str,
    allow_downgrade: bool,
    verification: &VerificationMode,
    host: &dyn HostOps,
) -> Result<()> {
    validate_repo(repo)?;
    validate_version(version)?;
    check_version_transition(
        version,
        current_version,
        allow_downgrade,
        "--allow-downgrade",
    )?;
    host.fetch_verified_binary(repo, version, "/usr/local/bin/leshiy", verification)?;
    host.systemctl(&["restart", "leshiy"])?;
    ui::ok(&format!("upgraded to {version} and restarted"));
    Ok(())
}

/// Replace the **running** binary with a verified release using explicit [`ReleaseOptions`].
///
/// Distinct from [`upgrade_with_options`], which manages the server: there is no service to
/// restart here, because the thing being replaced is the caller. `rename(2)` leaves this process
/// on the old inode, so the new build only takes effect on the next invocation.
pub fn update_with_options(
    repo: &str,
    version: &str,
    dest: &Path,
    force: bool,
    opts: &ReleaseOptions,
    host: &dyn HostOps,
) -> Result<()> {
    validate_repo(repo)?;
    validate_version(version)?;
    let allow_downgrade = force || opts.allow_downgrade;
    check_version_transition(
        version,
        env!("CARGO_PKG_VERSION"),
        allow_downgrade,
        "--force",
    )?;
    let verification = resolve_verification_mode_from_env(repo, version, opts)?;
    update_with_verification(repo, version, dest, allow_downgrade, &verification, host)
}

/// Core `update` orchestration with an already-resolved [`VerificationMode`].
pub fn update_with_verification(
    repo: &str,
    version: &str,
    dest: &Path,
    force: bool,
    verification: &VerificationMode,
    host: &dyn HostOps,
) -> Result<()> {
    validate_repo(repo)?;
    validate_version(version)?;
    check_version_transition(version, env!("CARGO_PKG_VERSION"), force, "--force")?;
    ensure_replaceable(dest)?;
    let dest_str = dest
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("binary path is not valid UTF-8: {}", dest.display()))?;
    host.fetch_verified_binary(repo, version, dest_str, verification)?;
    ui::ok(&format!("updated {} to {version}", dest.display()));
    ui::hint("restart any running leshiy process to pick up the new build");
    Ok(())
}

/// Path of the running binary, for in-place replacement.
pub fn self_path() -> Result<std::path::PathBuf> {
    let p = std::env::current_exe().context("resolve the running binary path")?;
    validate_self_path(&p)?;
    Ok(p)
}

/// Reject a `current_exe()` we must not overwrite. Linux resolves `/proc/self/exe` to a
/// magic symlink whose target gains a `" (deleted)"` suffix once the file is unlinked —
/// Rust does not strip it, so replacing that path would create a bizarrely-named file
/// instead of updating anything.
fn validate_self_path(p: &Path) -> Result<()> {
    let s = p.to_string_lossy();
    if s.ends_with(" (deleted)") {
        anyhow::bail!("the running binary was already replaced or removed ({s}); re-run update");
    }
    if !p.is_absolute() {
        anyhow::bail!("could not resolve an absolute path for the running binary ({s})");
    }
    Ok(())
}

/// `rename(2)` needs write permission on the destination *directory*, not on the file, so
/// probe the directory rather than testing the binary's own mode. Failing here with
/// guidance is deliberate: auto-escalating would run a freshly downloaded binary as root.
fn ensure_replaceable(dest: &Path) -> Result<()> {
    let dir = dest.parent().unwrap_or_else(|| Path::new("."));
    let probe = dir.join(format!(".leshiy.probe.{}", std::process::id()));
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) => anyhow::bail!(
            "cannot replace {} ({e}); re-run as the owner of {}, e.g. sudo leshiy update",
            dest.display(),
            dir.display()
        ),
    }
}

/// Split plain `v1.11.3` / `1.11.3` into `(major, minor, patch)`.
#[cfg(test)]
fn version_parts(v: &str) -> Option<(u64, u64, u64)> {
    let semver = SemVer::parse(v)?;
    semver
        .prerelease
        .is_none()
        .then_some((semver.major, semver.minor, semver.patch))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for PrereleaseIdent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
            // SemVer 2.0.0 §11.4.3: numeric identifiers always sort below non-numeric.
            (Self::Num(_), Self::Alpha(_)) => std::cmp::Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => std::cmp::Ordering::Greater,
        }
    }
}

impl PartialOrd for PrereleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    /// `None` for stable releases (higher precedence than any `Some(prerelease)`).
    prerelease: Option<Vec<PrereleaseIdent>>,
}

impl SemVer {
    fn parse(raw: &str) -> Option<Self> {
        let stripped = raw.strip_prefix('v').unwrap_or(raw);
        let (without_build, build_raw) = match stripped.split_once('+') {
            Some((before, build)) => (before, Some(build)),
            None => (stripped, None),
        };
        if let Some(build) = build_raw {
            if build.is_empty() {
                return None;
            }
            for part in build.split('.') {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return None;
                }
            }
        }
        let (core, pre_raw) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut it = core.split('.');
        let mut next = || {
            let part = it.next()?;
            if part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
            {
                return None;
            }
            part.parse::<u64>().ok()
        };
        let (major, minor, patch) = (next()?, next()?, next()?);
        if it.next().is_some() {
            return None;
        }
        let prerelease = match pre_raw {
            None => None,
            Some(pre) => {
                if pre.is_empty() {
                    return None;
                }
                let mut idents = Vec::new();
                for part in pre.split('.') {
                    if part.is_empty()
                        || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return None;
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        if part.len() > 1 && part.starts_with('0') {
                            return None;
                        }
                        idents.push(PrereleaseIdent::Num(part.parse::<u64>().ok()?));
                    } else {
                        idents.push(PrereleaseIdent::Alpha(part.to_string()));
                    }
                }
                Some(idents)
            }
        };
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Compare two SemVer 2.0.0 versions, failing closed (`Err`) when either version is unparseable
/// (M14: never silently treat unparseable pairs as non-downgrades).
#[cfg(test)]
fn is_downgrade(target: &str, current: &str) -> Result<bool> {
    let t = SemVer::parse(target)
        .ok_or_else(|| anyhow::anyhow!("unparseable target SemVer version {target:?}"))?;
    let c = SemVer::parse(current)
        .ok_or_else(|| anyhow::anyhow!("unparseable current SemVer version {current:?}"))?;
    Ok(t < c)
}

/// Validate `owner/name` so it can never inject into a URL/shell.
fn validate_repo(repo: &str) -> Result<()> {
    let ok = repo.split('/').count() == 2
        && !repo.is_empty()
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/_.-".contains(c));
    if !ok {
        anyhow::bail!("invalid repo {repo:?} (expected owner/name)");
    }
    Ok(())
}

/// Validate a release tag strictly against the SemVer 2.0.0 parser so URL/shell safety and
/// downgrade ordering stay 100% aligned (accepts optional single `v`, `-prerelease`, `+build`).
fn validate_version(v: &str) -> Result<()> {
    if SemVer::parse(v).is_none() {
        anyhow::bail!(
            "invalid version {v:?} (expected SemVer 2.0.0: [v]MAJOR.MINOR.PATCH[-prerelease][+build])"
        );
    }
    Ok(())
}

/// Resolve the latest server release tag for `repo` via the GitHub REST API (supports private
/// repositories via `GITHUB_TOKEN`/`GH_TOKEN` and returns [`PrivateRepoAuthRequired`] on
/// HTTP `401`/`403`/`404`).
pub fn latest_version(repo: &str) -> Result<String> {
    validate_repo(repo)?;
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=100");
    let token = github_token_from_env();
    let (code, body_bytes) =
        curl_fetch_to_bytes(&url, "application/vnd.github+json", token.as_deref())
            .context("query latest release")?;
    classify_github_http_status(repo, code, &url, token.is_some())?;
    let body = String::from_utf8_lossy(&body_bytes);
    parse_latest_server_tag(&body).ok_or_else(|| {
        anyhow::anyhow!("could not resolve latest release for {repo} (pass --version)")
    })
}

pub fn status(config: &str, host: &dyn HostOps) -> Result<StatusReport> {
    let toml_str = std::fs::read_to_string(config).with_context(|| format!("read {config}"))?;
    let cfg: RealityServerConfig = toml::from_str(&toml_str).context("parse config")?;
    let report = StatusReport {
        active: host.service_active("leshiy"),
        listen: cfg.listen.clone(),
        dest: cfg.dest.clone(),
        quic: cfg.quic_listen.is_some(),
        connector: cfg.connector.is_some(),
    };
    println!("{}", render_status(&report));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::mock::MockHostOps;
    use std::collections::HashMap;

    const TEST_AEGIS_PUBKEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

    fn test_verification() -> VerificationMode {
        VerificationMode::MinisignPubkey(TEST_AEGIS_PUBKEY.to_string())
    }

    #[test]
    fn render_status_is_readable() {
        let s = render_status(&StatusReport {
            active: true,
            listen: "0.0.0.0:443".into(),
            dest: "www.microsoft.com:443".into(),
            quic: false,
            connector: true,
        });
        assert!(s.contains("service active: yes"));
        assert!(s.contains("connector:      yes"));
        assert!(s.contains("quic:           no"));
    }

    #[test]
    fn status_reads_config_and_queries_service() {
        let dir = std::env::temp_dir().join(format!("leshiy-st-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("server.toml");
        std::fs::write(
            &cfg,
            concat!(
                "listen = \"0.0.0.0:443\"\n",
                "dest = \"www.microsoft.com:443\"\n",
                "server_names = [\"www.microsoft.com\"]\n",
                "static_private_key_b64 = \"AAAA\"\n",
                "short_ids = []\n",
                "max_time_diff_secs = 120\n",
                "host = \"203.0.113.5:443\"\n",
            ),
        )
        .unwrap();
        let host = MockHostOps::new(true);
        let report = status(cfg.to_str().unwrap(), &host).unwrap();
        assert!(host.calls().contains(&"active:leshiy".to_string()));
        assert!(report.active);
        assert_eq!(report.listen, "0.0.0.0:443");
        assert_eq!(report.dest, "www.microsoft.com:443");
        assert!(!report.quic);
        assert!(!report.connector);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn uninstall_keeps_config_without_purge() {
        let host = MockHostOps::new(true);
        uninstall("/etc/leshiy/server.toml", false, &host).unwrap();
        let c = host.calls();
        assert!(c.iter().any(|s| s == "systemctl:disable --now leshiy"));
        assert!(c.contains(&"remove:/etc/systemd/system/leshiy.service".to_string()));
        assert!(c.contains(&"systemctl:daemon-reload".to_string()));
        assert!(c.contains(&"firewall_revoke".to_string()));
        assert!(c.contains(&"remove:/usr/local/bin/leshiy".to_string()));
        // Without --purge, the config dir is NOT removed.
        assert!(!c.iter().any(|s| s == "remove:/etc/leshiy"));
        let disable = c
            .iter()
            .position(|s| s == "systemctl:disable --now leshiy")
            .unwrap();
        let rm_unit = c
            .iter()
            .position(|s| s == "remove:/etc/systemd/system/leshiy.service")
            .unwrap();
        assert!(
            disable < rm_unit,
            "must disable service before deleting its unit file"
        );
    }

    #[test]
    fn uninstall_purge_removes_config_dir() {
        let host = MockHostOps::new(true);
        uninstall("/etc/leshiy/server.toml", true, &host).unwrap();
        assert!(host.calls().contains(&"remove:/etc/leshiy".to_string()));
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("leshiy-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn version_parts_orders_only_plain_three_part_tags() {
        assert_eq!(version_parts("v1.11.3"), Some((1, 11, 3)));
        assert_eq!(version_parts("1.11.3"), Some((1, 11, 3)));
        assert_eq!(version_parts("v1.11"), None);
        assert_eq!(version_parts("v1.11.3.4"), None);
        assert_eq!(version_parts("v1.11.3-rc1"), None);
        assert_eq!(version_parts("nightly"), None);
    }

    #[test]
    fn is_downgrade_fails_closed_on_unparseable_versions_and_aligns_validate_version() {
        assert!(is_downgrade("v1.0.0", "v1.11.3").unwrap());
        assert!(is_downgrade("v1.11.2", "v1.11.3").unwrap());
        assert!(!is_downgrade("v1.11.3", "v1.11.3").unwrap());
        assert!(!is_downgrade("v2.0.0", "v1.11.3").unwrap());
        // SemVer 2.0.0 prerelease ordering: prevents rollback from beta or stable to older tags
        // while allowing beta.1 -> beta.2 -> rc.1 -> stable upgrades.
        assert!(is_downgrade("v1.11.3-rc1", "v1.11.3").unwrap());
        assert!(is_downgrade("v0.0.1", "v2.0.0-beta.1").unwrap());
        assert!(is_downgrade("v2.0.0-beta.1", "v2.0.0").unwrap());
        assert!(!is_downgrade("v2.0.0", "v2.0.0-beta.1").unwrap());
        assert!(!is_downgrade("v2.0.0-beta.2", "v2.0.0-beta.1").unwrap());
        assert!(!is_downgrade("v2.0.0-beta.10", "v2.0.0-beta.2").unwrap());
        assert!(!is_downgrade("v2.0.0-rc.1", "v2.0.0-beta.9").unwrap());
        // Build metadata is valid SemVer and ignored for precedence.
        assert!(!is_downgrade("v2.0.0+build.123", "v2.0.0").unwrap());
        assert!(is_downgrade("v2.0.0-beta.1+sha.abc", "v2.0.0").unwrap());

        // M14 fail-closed: unorderable/non-SemVer pairs MUST return Err (never Ok(false)).
        assert!(is_downgrade("v1.0.0", "nightly").is_err());
        assert!(is_downgrade("nightly", "v2.0.0-beta.1").is_err());
        assert!(is_downgrade("v2.0.0", "").is_err());
        assert!(is_downgrade("", "v2.0.0").is_err());

        // check_version_transition fails closed on unparseable pairs without explicit override.
        assert!(check_version_transition("v2.0.0", "nightly", false, "--allow-downgrade").is_err());
        assert!(check_version_transition("v2.0.0", "", false, "--allow-downgrade").is_err());
        assert!(
            check_version_transition("nightly", "2.0.0-beta.1", false, "--allow-downgrade")
                .is_err()
        );
        // Explicit override allows migrating off an unknown/unparseable running build to a valid
        // SemVer target, while an unparseable target is always rejected.
        assert!(check_version_transition("v2.0.0", "unknown", true, "--allow-downgrade").is_ok());
        assert!(
            check_version_transition("nightly", "2.0.0-beta.1", true, "--allow-downgrade").is_err()
        );

        // validate_version is strictly aligned with SemVer::parse (accepts +build, rejects non-SemVer).
        for good in [
            "v2.0.0",
            "2.0.0-beta.1",
            "v2.0.0-rc.1+sha.0c2d7716",
            "v0.0.1+build.42",
        ] {
            assert!(validate_version(good).is_ok(), "should accept {good:?}");
        }
        for bad in [
            "",
            "nightly",
            "vv2.0.0",
            "v2.0",
            "v2.0.0.1",
            "v02.0.0",
            "v2.0.0-beta.01",
            "v2.0.0-",
            "v2.0.0+",
            "v2.0.0+a+b",
            "v2.0.0+bad/meta",
            "v2.0.0;rm",
        ] {
            assert!(validate_version(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn validate_self_path_rejects_a_replaced_binary() {
        let deleted = std::path::PathBuf::from("/usr/local/bin/leshiy (deleted)");
        assert!(validate_self_path(&deleted).is_err());
        assert!(validate_self_path(Path::new("leshiy")).is_err());
        assert!(validate_self_path(Path::new("/usr/local/bin/leshiy")).is_ok());
    }

    /// A rollback to an older, still-validly-signed release is a real attack: every build
    /// carries the same minisign key, so signature verification alone cannot prevent it.
    #[test]
    fn update_refuses_a_downgrade_unless_forced() {
        let dir = tmpdir("dg");
        let dest = dir.join("leshiy");
        let host = MockHostOps::new(true);
        let v = test_verification();
        let err =
            update_with_verification(DEFAULT_REPO, "v0.0.1", &dest, false, &v, &host).unwrap_err();
        assert!(format!("{err}").contains("older than the running"));
        assert!(
            host.calls().is_empty(),
            "must not fetch a refused downgrade"
        );

        update_with_verification(DEFAULT_REPO, "v0.0.1", &dest, true, &v, &host).unwrap();
        assert!(host.calls().iter().any(|c| c.starts_with("fetch:")));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `update` replaces the caller, so unlike `upgrade` it must never touch systemd.
    #[test]
    fn update_targets_the_given_path_and_leaves_systemd_alone() {
        let dir = tmpdir("up");
        let dest = dir.join("leshiy");
        let host = MockHostOps::new(true);
        let v = test_verification();
        update_with_verification(DEFAULT_REPO, "v99.0.0", &dest, false, &v, &host).unwrap();
        let c = host.calls();
        assert_eq!(c.len(), 1, "exactly one host call expected: {c:?}");
        assert!(c[0].ends_with(&format!(":{}", dest.display())), "{c:?}");
        assert!(
            !c.iter().any(|s| s.starts_with("systemctl:")),
            "update must not restart a service: {c:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn update_fails_with_guidance_when_the_directory_is_not_writable() {
        let dir = tmpdir("ro");
        let dest = dir.join("leshiy");
        let mut perms = std::fs::metadata(&dir).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&dir, perms).unwrap();

        let host = MockHostOps::new(true);
        let v = test_verification();
        let res = update_with_verification(DEFAULT_REPO, "v99.0.0", &dest, false, &v, &host);

        let mut perms = std::fs::metadata(&dir).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&dir, perms).unwrap();

        // Root ignores the mode bits, so only assert the contract when it actually applied.
        if let Err(e) = res {
            assert!(format!("{e}").contains("cannot replace"), "{e}");
            assert!(
                host.calls().is_empty(),
                "must not download before it can install"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn upgrade_fetches_then_restarts_in_order() {
        let host = MockHostOps::new(true);
        let v = test_verification();
        upgrade_with_verification(DEFAULT_REPO, "v99.0.0", false, &v, &host).unwrap();
        let c = host.calls();
        let fetch = c
            .iter()
            .position(|s| s.starts_with("fetch:nIzE-666/leshiy-aegis:v99.0.0:"))
            .unwrap();
        let restart = c
            .iter()
            .position(|s| s == "systemctl:restart leshiy")
            .unwrap();
        assert!(
            fetch < restart,
            "must fetch+verify before restarting: {c:?}"
        );
        assert!(c[fetch].ends_with(":/usr/local/bin/leshiy"));
    }

    #[test]
    fn upgrade_enforces_semver_downgrade_guard_with_explicit_rollback_opt_in() {
        let v = test_verification();

        // 1. Running 2.0.0-beta.1 -> older 1.x or 0.2.0 MUST be refused by default without
        //    fetching or restarting, and allowed ONLY with explicit allow_downgrade=true.
        for old_tag in ["v0.2.0", "v1.17.2"] {
            let host = MockHostOps::new(true);
            let err = upgrade_with_verification_from(
                DEFAULT_REPO,
                old_tag,
                "2.0.0-beta.1",
                false,
                &v,
                &host,
            )
            .unwrap_err();
            let msg = format!("{err}");
            assert!(msg.contains("older than the running"), "got: {msg}");
            assert!(msg.contains("--allow-downgrade"), "got: {msg}");
            assert!(
                host.calls().is_empty(),
                "must not fetch or restart on refused downgrade to {old_tag}: {:?}",
                host.calls()
            );

            upgrade_with_verification_from(DEFAULT_REPO, old_tag, "2.0.0-beta.1", true, &v, &host)
                .expect("explicit rollback with allow_downgrade=true must succeed");
            assert!(
                host.calls()
                    .iter()
                    .any(|s| s.starts_with(&format!("fetch:nIzE-666/leshiy-aegis:{old_tag}:"))),
                "explicit rollback must fetch target {old_tag}"
            );
            assert!(
                host.calls()
                    .contains(&"systemctl:restart leshiy".to_string())
            );
        }

        // 2. Running stable 2.0.0 -> prerelease 2.0.0-beta.1 is a downgrade and MUST be refused
        //    unless allow_downgrade=true.
        {
            let host = MockHostOps::new(true);
            let err = upgrade_with_verification_from(
                DEFAULT_REPO,
                "v2.0.0-beta.1",
                "2.0.0",
                false,
                &v,
                &host,
            )
            .unwrap_err();
            assert!(format!("{err}").contains("older than the running"));
            assert!(host.calls().is_empty());

            upgrade_with_verification_from(DEFAULT_REPO, "v2.0.0-beta.1", "2.0.0", true, &v, &host)
                .expect("explicit rollback from 2.0.0 to v2.0.0-beta.1 must succeed");
        }

        // 3. Running 2.0.0-beta.2 -> 2.0.0-beta.1 is a downgrade; refused without opt-in.
        {
            let host = MockHostOps::new(true);
            assert!(
                upgrade_with_verification_from(
                    DEFAULT_REPO,
                    "v2.0.0-beta.1",
                    "2.0.0-beta.2",
                    false,
                    &v,
                    &host
                )
                .is_err()
            );
            assert!(host.calls().is_empty());
        }

        // 4. Equal-version reinstall and forward upgrades succeed without allow_downgrade.
        for (current, target) in [
            ("2.0.0-beta.1", "v2.0.0-beta.1"),
            ("2.0.0", "v2.0.0"),
            ("2.0.0-beta.1", "v2.0.0-beta.2"),
            ("2.0.0-beta.1", "v2.0.0-rc.1"),
            ("2.0.0-beta.1", "v2.0.0"),
            ("2.0.0", "v2.0.1"),
        ] {
            let host = MockHostOps::new(true);
            upgrade_with_verification_from(DEFAULT_REPO, target, current, false, &v, &host)
                .unwrap_or_else(|e| {
                    panic!("transition {current} -> {target} should be allowed without --allow-downgrade: {e}")
                });
            assert!(
                host.calls()
                    .contains(&"systemctl:restart leshiy".to_string())
            );
        }

        // 5. upgrade_with_options against the compiled package version refuses downgrades early
        //    (before signature resolution or host operations).
        {
            let host = MockHostOps::new(true);
            let opts = ReleaseOptions::default();
            let err = upgrade_with_options(DEFAULT_REPO, "v0.0.1", &opts, &host).unwrap_err();
            assert!(format!("{err}").contains("older than the running"));
            assert!(host.calls().is_empty());
        }

        // 6. M14 fail-closed: unparseable running or target versions MUST be refused without
        //    calling HostOps unless allow_downgrade explicitly overrides an unknown running version.
        {
            let host = MockHostOps::new(true);
            let err = upgrade_with_verification_from(
                DEFAULT_REPO,
                "v2.0.0",
                "unknown-dev",
                false,
                &v,
                &host,
            )
            .unwrap_err();
            assert!(format!("{err}").contains("cannot verify SemVer order"));
            assert!(host.calls().is_empty());

            let bad_target = upgrade_with_verification_from(
                DEFAULT_REPO,
                "nightly",
                "2.0.0-beta.1",
                false,
                &v,
                &host,
            )
            .unwrap_err();
            assert!(format!("{bad_target}").contains("invalid version"));
            assert!(host.calls().is_empty());

            upgrade_with_verification_from(DEFAULT_REPO, "v2.0.0", "unknown-dev", true, &v, &host)
                .expect("explicit --allow-downgrade may override unparseable running version");
            assert!(
                host.calls()
                    .contains(&"systemctl:restart leshiy".to_string())
            );
        }
    }

    #[test]
    fn default_repo_is_decoupled_from_upstream_leshiy() {
        assert_eq!(DEFAULT_REPO, "nIzE-666/leshiy-aegis");
        assert_eq!(
            resolve_release_repo(DEFAULT_REPO, false),
            "nIzE-666/leshiy-aegis"
        );
        assert_eq!(resolve_release_repo("custom/fork", false), "custom/fork");
        assert_eq!(resolve_release_repo(DEFAULT_REPO, true), "bigunmd/leshiy");
    }

    #[test]
    fn aegis_signing_rejects_upstream_key_and_fails_closed_on_stable_without_pubkey() {
        let default_opts = ReleaseOptions::default();

        // 1. No pubkey on Stable AEGIS release -> fail closed with scripts/RELEASE.md instructions.
        let err = resolve_verification_mode(DEFAULT_REPO, "v2.0.0", &default_opts, None, None)
            .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("AEGIS_MINISIGN_PUBKEY"), "got: {msg}");
        assert!(msg.contains("scripts/RELEASE.md"), "got: {msg}");

        // 2. Upstream bigunmd/leshiy key MUST be rejected on AEGIS releases (even if passed explicitly).
        let upstream_err = resolve_verification_mode(
            DEFAULT_REPO,
            "v2.0.0",
            &default_opts,
            Some(UPSTREAM_LESHIY_MINISIGN_PUBKEY),
            None,
        )
        .unwrap_err();
        assert!(
            format!("{upstream_err}").contains("bigunmd/leshiy"),
            "must explicitly reject upstream key on AEGIS releases: {upstream_err}"
        );

        // Also rejected if baked in at compile time on AEGIS releases.
        assert!(
            resolve_verification_mode(
                DEFAULT_REPO,
                "v2.0.0",
                &default_opts,
                None,
                Some(UPSTREAM_LESHIY_MINISIGN_PUBKEY),
            )
            .is_err()
        );

        // 3. Dedicated AEGIS key works (both bare key and 2-line minisign.pub format, runtime wins).
        let two_line = format!("untrusted comment: aegis key\n{TEST_AEGIS_PUBKEY}\n");
        let mode =
            resolve_verification_mode(DEFAULT_REPO, "v2.0.0", &default_opts, Some(&two_line), None)
                .unwrap();
        assert_eq!(
            mode,
            VerificationMode::MinisignPubkey(TEST_AEGIS_PUBKEY.to_string())
        );

        let compiled_mode = resolve_verification_mode(
            DEFAULT_REPO,
            "v2.0.0",
            &default_opts,
            None,
            Some(TEST_AEGIS_PUBKEY),
        )
        .unwrap();
        assert_eq!(
            compiled_mode,
            VerificationMode::MinisignPubkey(TEST_AEGIS_PUBKEY.to_string())
        );

        // 4. --allow-unsigned-prerelease ONLY allowed for prerelease tags containing '-'.
        let pre_opts = ReleaseOptions {
            upstream_leshiy: false,
            allow_unsigned_prerelease: true,
            allow_downgrade: false,
        };
        assert_eq!(
            resolve_verification_mode(DEFAULT_REPO, "v2.0.0-rc.1", &pre_opts, None, None).unwrap(),
            VerificationMode::UnsignedPrerelease
        );
        let stable_pre_err =
            resolve_verification_mode(DEFAULT_REPO, "v2.0.0", &pre_opts, None, None).unwrap_err();
        assert!(
            format!("{stable_pre_err}")
                .contains("only permitted for prerelease tags containing '-'"),
            "stable release must refuse --allow-unsigned-prerelease: {stable_pre_err}"
        );

        // 5. Upstream key fallback ONLY when --upstream-leshiy is explicitly set on bigunmd/leshiy.
        let upstream_opts = ReleaseOptions {
            upstream_leshiy: true,
            allow_unsigned_prerelease: false,
            allow_downgrade: false,
        };
        assert_eq!(
            resolve_verification_mode(UPSTREAM_COMPAT_REPO, "v1.17.2", &upstream_opts, None, None)
                .unwrap(),
            VerificationMode::MinisignPubkey(UPSTREAM_LESHIY_MINISIGN_PUBKEY.to_string())
        );
    }

    #[test]
    fn github_private_repo_error_classification_and_strict_host_scoping() {
        // 401/403/404 classify as PrivateRepoAuthRequired with actionable hints.
        for code in [401u16, 403, 404] {
            let err = classify_github_http_status(DEFAULT_REPO, code, "release v2.0.0", false)
                .unwrap_err();
            let typed = err
                .downcast_ref::<PrivateRepoAuthRequired>()
                .expect("must downcast to PrivateRepoAuthRequired");
            assert_eq!(typed.status_code, code);
            assert!(!typed.token_was_set);
            let msg = format!("{err}");
            assert!(msg.contains("PrivateRepoAuthRequired"), "got: {msg}");
            assert!(msg.contains("GITHUB_TOKEN"), "got: {msg}");
            assert!(msg.contains("GH_TOKEN"), "got: {msg}");
        }

        // Token-present 404 still yields PrivateRepoAuthRequired with token_was_set = true.
        let err_with_tok =
            classify_github_http_status(DEFAULT_REPO, 404, "release v2.0.0", true).unwrap_err();
        let typed = err_with_tok
            .downcast_ref::<PrivateRepoAuthRequired>()
            .unwrap();
        assert!(typed.token_was_set);
        assert!(classify_github_http_status(DEFAULT_REPO, 200, "ok", false).is_ok());

        // GITHUB_TOKEN / GH_TOKEN lookup priority and sanitization.
        let m1 = HashMap::from([
            ("GITHUB_TOKEN", "ghp_primary"),
            ("GH_TOKEN", "ghp_fallback"),
        ]);
        assert_eq!(
            github_token_from(|k| m1.get(k).map(|v| v.to_string())).as_deref(),
            Some("ghp_primary")
        );
        let m2 = HashMap::from([("GH_TOKEN", "ghp_only_gh")]);
        assert_eq!(
            github_token_from(|k| m2.get(k).map(|v| v.to_string())).as_deref(),
            Some("ghp_only_gh")
        );
        let m_bad = HashMap::from([("GITHUB_TOKEN", "bad\ntoken")]);
        assert_eq!(
            github_token_from(|k| m_bad.get(k).map(|v| v.to_string())),
            None
        );

        // Strict GitHub host scoping: token ONLY sent to https://api.github.com/* and https://github.com/*.
        assert_eq!(
            scoped_github_auth_header(
                "https://api.github.com/repos/nIzE-666/leshiy-aegis/releases/latest",
                Some("ghp_secret")
            )
            .as_deref(),
            Some("Authorization: Bearer ghp_secret")
        );
        assert_eq!(
            scoped_github_auth_header(
                "https://github.com/nIzE-666/leshiy-aegis/releases/download/v2.0.0/SHA256SUMS",
                Some("ghp_secret")
            )
            .as_deref(),
            Some("Authorization: Bearer ghp_secret")
        );
        for untrusted in [
            "http://api.github.com/repos/nIzE-666/leshiy-aegis/releases",
            "https://github.com.evil.com/releases",
            "https://objects.githubusercontent.com/github-production-release-asset/123",
            "https://evil.example/https://github.com/foo/bar",
            "https://user@github.com/nIzE-666/leshiy-aegis",
            "https://api.github.com:8443/repos/nIzE-666/leshiy-aegis",
            "file:///tmp/release/SHA256SUMS",
        ] {
            assert_eq!(
                scoped_github_auth_header(untrusted, Some("ghp_secret")),
                None,
                "must NEVER send GitHub token to untrusted URL: {untrusted}"
            );
        }
    }

    #[test]
    fn parse_latest_server_tag_and_find_asset_api_url_handle_github_payloads() {
        let releases_json = r#"[
            {"tag_name": "android-v2.0.0", "draft": false, "prerelease": false},
            {"tag_name": "desktop-v2.0.0", "draft": false, "prerelease": false},
            {"tag_name": "v2.1.0-rc.1", "draft": false, "prerelease": true},
            {"tag_name": "v2.0.0", "draft": false, "prerelease": false}
        ]"#;
        assert_eq!(
            parse_latest_server_tag(releases_json).as_deref(),
            Some("v2.0.0")
        );

        let prerelease_only = r#"[
            {"tag_name": "v2.0.0-draft", "draft": true, "prerelease": true},
            {"tag_name": "v2.0.0-beta.1", "draft": false, "prerelease": true},
            {"tag_name": "v2.0.0-rc.1", "draft": false, "prerelease": false}
        ]"#;
        assert_eq!(
            parse_latest_server_tag(prerelease_only),
            None,
            "beta/rc prereleases must never leak into the default stable update channel"
        );

        let single_prerelease =
            r#"{"tag_name": "v2.0.0-beta.1", "draft": false, "prerelease": true}"#;
        assert_eq!(parse_latest_server_tag(single_prerelease), None);

        let release_detail = r#"{
            "tag_name": "v2.0.0",
            "assets": [
                {"name": "SHA256SUMS", "url": "https://api.github.com/repos/nIzE-666/leshiy-aegis/releases/assets/101"},
                {"name": "evil.bin", "url": "https://evil.example/assets/999"}
            ]
        }"#;
        assert_eq!(
            find_release_asset_api_url(release_detail, "SHA256SUMS").unwrap(),
            "https://api.github.com/repos/nIzE-666/leshiy-aegis/releases/assets/101"
        );
        assert!(
            find_release_asset_api_url(release_detail, "evil.bin").is_err(),
            "asset pointing outside GitHub API host must be rejected"
        );
    }
}
