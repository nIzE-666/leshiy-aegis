#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

fn git_short_sha() -> String {
    if let Ok(val) = std::env::var("AEGIS_GIT_SHA") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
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
    println!("cargo:rustc-env=AEGIS_BUILD_SOURCE=Leshiy-AEGIS (nIzE-666/leshiy-aegis)");
    println!("cargo:rustc-env=AEGIS_GIT_SHA={}", git_short_sha());
    println!("cargo:rustc-env=AEGIS_BUILD_DATE={}", build_date_utc());

    println!("cargo:rerun-if-env-changed=AEGIS_GIT_SHA");
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_DATE");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=AEGIS_MINISIGN_PUBKEY");

    let git_head = Path::new("../../.git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed=../../.git/HEAD");
    }
}
