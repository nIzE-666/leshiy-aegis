#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

const SHORT_SHA_LEN: usize = 8;

fn is_valid_hex_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn short_sha_prefix(sha: &str) -> String {
    let end = sha.len().min(SHORT_SHA_LEN);
    sha[..end].to_ascii_lowercase()
}

fn resolve_gitdir_path(base_dir: &Path, raw_gitdir: &str) -> PathBuf {
    let trimmed = raw_gitdir.trim();
    let candidate = PathBuf::from(trimmed);
    if candidate.is_absolute() && candidate.exists() {
        return candidate;
    }
    let joined = base_dir.join(trimmed);
    if joined.exists() {
        return joined;
    }
    // Translate Windows drive paths (`C:/...` or `C:\...`) when building inside WSL2 worktrees.
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
    {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = trimmed[3..].replace('\\', "/");
        let wsl_path = PathBuf::from(format!("/mnt/{drive}/{rest}"));
        if wsl_path.exists() {
            return wsl_path;
        }
    }
    joined
}

fn find_git_dir(start_dir: &Path) -> Option<PathBuf> {
    for ancestor in start_dir.ancestors() {
        let dot_git = ancestor.join(".git");
        if dot_git.is_dir() {
            return Some(dot_git);
        }
        if dot_git.is_file() {
            let content = std::fs::read_to_string(&dot_git).ok()?;
            let raw = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("gitdir:"))?;
            return Some(resolve_gitdir_path(ancestor, raw));
        }
    }
    None
}

fn read_packed_ref(git_dir: &Path, ref_name: &str) -> Option<(String, PathBuf)> {
    let packed_path = git_dir.join("packed-refs");
    let packed = std::fs::read_to_string(&packed_path).ok()?;
    for line in packed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let sha = parts.next()?;
        let name = parts.next()?;
        if name == ref_name && is_valid_hex_sha(sha) {
            return Some((sha.to_string(), packed_path));
        }
    }
    None
}

struct GitHeadInfo {
    short_sha: Option<String>,
    watch_paths: Vec<PathBuf>,
}

fn push_unique_path(paths: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !paths.iter().any(|p| p == &candidate) {
        paths.push(candidate);
    }
}

/// Pure-Rust `.git/HEAD` (+ `refs/...`, `commondir`, `packed-refs`) reader used as fallback when
/// `git` is unavailable (e.g., stripped containers or WSL2 toolchains without `git` on PATH) and
/// to register exact `cargo:rerun-if-changed` dependencies.
///
/// Always registers the target loose ref path (even when it does not exist yet because the branch
/// currently lives only in `packed-refs`) alongside `packed-refs` and `refs/heads`, so a
/// packed-ref -> loose-ref commit transition always triggers Cargo rebuild (N9).
fn read_git_head_info(start_dir: &Path) -> Option<GitHeadInfo> {
    let git_dir = find_git_dir(start_dir)?;
    let head_path = git_dir.join("HEAD");
    if !head_path.exists() {
        return None;
    }
    let mut watch_paths = vec![head_path.clone()];
    let head_raw = std::fs::read_to_string(&head_path).ok()?;
    let head = head_raw.trim();

    if is_valid_hex_sha(head) {
        return Some(GitHeadInfo {
            short_sha: Some(short_sha_prefix(head)),
            watch_paths,
        });
    }

    let Some(ref_name) = head.strip_prefix("ref:").map(str::trim) else {
        return Some(GitHeadInfo {
            short_sha: None,
            watch_paths,
        });
    };

    let direct_ref = git_dir.join(ref_name);
    let commondir_path = git_dir.join("commondir");
    let common_dir = std::fs::read_to_string(&commondir_path)
        .ok()
        .map(|c| resolve_gitdir_path(&git_dir, &c));

    // N9: Always emit rerun-if-changed for the loose ref path (even before it exists on disk!),
    // plus packed-refs and refs/heads so packed-ref -> loose-ref transitions never leave a stale SHA.
    if let Some(ref common) = common_dir {
        push_unique_path(&mut watch_paths, commondir_path);
        let common_ref = common.join(ref_name);
        push_unique_path(&mut watch_paths, common_ref.clone());
        push_unique_path(&mut watch_paths, common.join("packed-refs"));
        push_unique_path(&mut watch_paths, common.join("refs").join("heads"));
        if let Some(parent) = common_ref.parent()
            && parent.exists()
        {
            push_unique_path(&mut watch_paths, parent.to_path_buf());
        }
        if direct_ref.exists() {
            push_unique_path(&mut watch_paths, direct_ref.clone());
        }
    } else {
        push_unique_path(&mut watch_paths, direct_ref.clone());
        push_unique_path(&mut watch_paths, git_dir.join("packed-refs"));
        push_unique_path(&mut watch_paths, git_dir.join("refs").join("heads"));
        if let Some(parent) = direct_ref.parent()
            && parent.exists()
        {
            push_unique_path(&mut watch_paths, parent.to_path_buf());
        }
    }

    if let Ok(sha_raw) = std::fs::read_to_string(&direct_ref) {
        let sha = sha_raw.trim();
        if is_valid_hex_sha(sha) {
            return Some(GitHeadInfo {
                short_sha: Some(short_sha_prefix(sha)),
                watch_paths,
            });
        }
    }

    if let Some(ref common) = common_dir {
        let common_ref = common.join(ref_name);
        if let Ok(sha_raw) = std::fs::read_to_string(&common_ref) {
            let sha = sha_raw.trim();
            if is_valid_hex_sha(sha) {
                return Some(GitHeadInfo {
                    short_sha: Some(short_sha_prefix(sha)),
                    watch_paths,
                });
            }
        }
        if let Some((sha, packed_path)) = read_packed_ref(common, ref_name) {
            push_unique_path(&mut watch_paths, packed_path);
            return Some(GitHeadInfo {
                short_sha: Some(short_sha_prefix(&sha)),
                watch_paths,
            });
        }
    }

    if let Some((sha, packed_path)) = read_packed_ref(&git_dir, ref_name) {
        push_unique_path(&mut watch_paths, packed_path);
        return Some(GitHeadInfo {
            short_sha: Some(short_sha_prefix(&sha)),
            watch_paths,
        });
    }

    Some(GitHeadInfo {
        short_sha: None,
        watch_paths,
    })
}

fn git_short_sha(manifest_dir: &Path, git_head_info: Option<&GitHeadInfo>) -> String {
    if let Ok(val) = std::env::var("AEGIS_GIT_SHA") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(sha) = Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .current_dir(manifest_dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return sha;
    }
    if let Some(sha) = git_head_info.and_then(|info| info.short_sha.as_ref()) {
        return sha.clone();
    }
    if let Ok(val) = std::env::var("GITHUB_SHA") {
        let trimmed = val.trim();
        if trimmed.len() >= 7 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return short_sha_prefix(trimmed);
        }
    }
    "unknown".to_string()
}

fn build_date_utc() -> String {
    if let Ok(val) = std::env::var("AEGIS_BUILD_DATE") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
        let trimmed = epoch.trim();
        if !trimmed.is_empty()
            && let Some(formatted) = format_epoch_utc(trimmed)
        {
            return formatted;
        }
    }
    Command::new("date")
        .args(["-u", "+%Y-%m-%d"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn format_epoch_utc(epoch: &str) -> Option<String> {
    Command::new("date")
        .args(["-u", "-d", &format!("@{epoch}"), "+%Y-%m-%d"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn main() {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let git_head_info = read_git_head_info(&manifest_dir);

    println!("cargo:rustc-env=AEGIS_BUILD_SOURCE=Leshiy-AEGIS (nIzE-666/leshiy-aegis)");
    println!(
        "cargo:rustc-env=AEGIS_GIT_SHA={}",
        git_short_sha(&manifest_dir, git_head_info.as_ref())
    );
    println!("cargo:rustc-env=AEGIS_BUILD_DATE={}", build_date_utc());

    println!("cargo:rerun-if-env-changed=AEGIS_GIT_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_DATE");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=AEGIS_MINISIGN_PUBKEY");

    if let Some(info) = git_head_info {
        for path in info.watch_paths {
            // Emit unconditionally (even if the loose ref file or packed-refs does not exist yet)
            // so creating a loose ref after a packed-ref build always retriggers Cargo (N9).
            println!("cargo:rerun-if-changed={}", path.display());
        }
    } else {
        let git_head = Path::new("../../.git/HEAD");
        if git_head.exists() {
            println!("cargo:rerun-if-changed=../../.git/HEAD");
        }
    }
}
