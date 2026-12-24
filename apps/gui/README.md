# Leshiy AEGIS Desktop

Cross-platform desktop client for **Leshiy-AEGIS** (`productName: "Leshiy AEGIS"`, `identifier: "app.leshiy.aegis"`), built with Tauri v2 + React + TypeScript on top of `leshiy-client` and the privileged `leshiy-helper` sidecar.

## Develop & Test

Prerequisites: Node.js 22+, `pnpm` 9+, Rust (edition 2024; see [`rust-toolchain.toml`](../../rust-toolchain.toml)), and platform Tauri prerequisites (on Linux: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev`, `libappindicator3-dev`, `patchelf`).

```bash
# 1. Build the leshiy-helper sidecar from the repo root (required by tauri.conf.json externalBin)
cargo build -p leshiy-helper --release --locked
triple=$(rustc -vV | sed -n 's/^host: //p')
ext=""; [[ "$triple" == *windows* ]] && ext=".exe"
mkdir -p apps/gui/src-tauri/binaries
cp "target/release/leshiy-helper$ext" "apps/gui/src-tauri/binaries/leshiy-helper-$triple$ext"

# 2. Install frontend dependencies and build/type-check the UI
cd apps/gui
pnpm install --frozen-lockfile
pnpm build

# 3. Run Desktop Rust backend tests (src-tauri has its own Cargo.lock)
(cd src-tauri && cargo test --locked)

# 4. Launch in development mode
pnpm tauri dev
```

## Build Bundles

```bash
cd apps/gui
pnpm build
pnpm tauri build                    # release bundles for the host OS
pnpm tauri build --bundles deb,rpm  # Linux: .deb + .rpm
pnpm tauri build --no-bundle        # compile only, no installer
```

Bundles are written to `src-tauri/target/release/bundle/`:

- **Linux:** `.deb`, `.rpm`, and `.AppImage` (`.AppImage` requires `patchelf`; set `APPIMAGE_EXTRACT_AND_RUN=1` in headless/FUSE-less environments).
- **Windows:** `.msi` (WiX) and `.exe` (NSIS) — build on Windows with the official Authenticode-verified `wintun.dll` staged alongside the binary (see [`.github/workflows/desktop-ci.yml`](../../.github/workflows/desktop-ci.yml)).
- **macOS:** `.dmg` and `.app` — build on macOS.

## Architecture & Live Settings Application (`SettingsApplyStatus`)

The Rust shell (`src-tauri/`) embeds `leshiy-client` (`crates/leshiy-client`), manages encrypted split-profile storage, coordinates with the privileged `leshiy-helper` service for system TUN VPN mode (including 4-mode OS Kill Switch and live `server_ip` route sync), and exposes typed Tauri commands plus `tunnel:state`, `tunnel:stats`, `status-update`, and `settings:apply-status` events to the React frontend.

Settings changes are tracked explicitly via **`SettingsApplyStatus`** (`set_settings`, `get_settings_apply_status`, and the `settings:apply-status` event) using four `SettingApplyPolicy` levels:

- **`Immediate`:** UI preferences (`language`, `close_behavior`, `start_minimized`) take effect immediately with zero tunnel interruption.
- **`ReconnectRequired` (`can_apply_via_reconnect: true`):** VPN and routing settings (`mode`, `vpn_mtu`, `vpn_dns`, `ipv6_policy`, `suppress_aaaa`, `selector_mode`, `usage_profile`, `split_tunnel`, `rule_subscriptions`, `per_app`, plus `transport` and `kill_switch_mode` when running in **VPN mode**) apply with a **1-click VPN reconnect** (`reconnect` command) — no application restart required.
- **`ServiceRestartRequired`:** Changes affecting the privileged helper daemon (`helper_service`) prompt a helper service restart.
- **`AppRestartRequired`:** Local SOCKS5 proxy bind settings (`socks_port`, `socks_auth`, plus `transport`/`kill_switch_mode` while running in local **Proxy mode**) require restarting the desktop app.

Icons are generated from [`icon-src.svg`](icon-src.svg):

```bash
node scripts/render-icon.mjs   # SVG -> icon-src.png (1024) via sharp
pnpm tauri icon icon-src.png   # regenerate src-tauri/icons/*
```

## CI & Releases

- **[`.github/workflows/desktop-ci.yml`](../../.github/workflows/desktop-ci.yml):** Runs `pnpm build`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, stages `leshiy-helper` and verified `wintun.dll`, and builds Linux + Windows bundles on every push to `main`/`master`.
- **[`.github/workflows/desktop-release.yml`](../../.github/workflows/desktop-release.yml):** Builds per-OS bundles on `desktop-v*` tags and publishes a draft GitHub release (`make_latest: false`).
- **Supply-chain audit:** [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs `cargo-deny` against both the root workspace and `apps/gui/src-tauri/Cargo.toml`.

## Signing

Desktop bundles ship unsigned unless maintainer signing secrets are configured in GitHub Actions:

- **Updater signing (`TAURI_SIGNING_PRIVATE_KEY` / `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`):** Signs auto-update artifacts once the updater plugin is enabled (distinct from OS publisher code signing). Generate keys locally with `pnpm tauri signer generate -w ~/.tauri/leshiy-updater.key` and never commit private keys.
- **Windows Authenticode:** Requires an OV/EV code-signing certificate (`bundle.windows.certificateThumbprint`, `digestAlgorithm: "sha256"`, `timestampUrl`).
- **macOS Developer ID & Notarization:** Requires an Apple Developer account (`APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`).

License: **AGPL-3.0-only** — see [`LICENSE`](../../LICENSE).
