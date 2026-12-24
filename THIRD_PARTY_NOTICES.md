# Third-Party Notices and Attributions

**Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`) is distributed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**. See [`LICENSE`](LICENSE) for the full license text.

This document records upstream code lineage (including modification notices pursuant to AGPL-3.0 §5(a)), clean-room architectural and algorithmic attributions, vendored font notices, major third-party dependencies, bundled runtime binaries, and optional kernel components.

---

## 1. Upstream Codebase & AGPL-3.0 §5(a) Modification Notice

### `bigunmd/leshiy` (Direct Fork Lineage)
- **Repository:** <https://github.com/bigunmd/leshiy>
- **Author / Copyright:** Mikhail Bigun and contributors
- **License:** `AGPL-3.0-only`
- **Base version:** `v1.17.2` (commit `f2bc934`, dated `2026-11-10`)
- **Modification Notice (AGPL-3.0 §5(a)):** This repository is a modified derivative work forked from `bigunmd/leshiy` `v1.17.2` (`2026-11`) and substantially modified by **Leshiy-AEGIS contributors (`2026-12`)**, including the 4-tier adaptive transport ladder (L1–L4), `ConnectionManager` racing and soft UDP recovery, multi-server failover (`EndpointSelector`), negotiated mux half-close (`CAP_HALF_CLOSE`) and extended flow-control windows (`CAP_EXTENDED_WINDOW`), 4-mode Kill Switch, `SmallVps`/`Standard` resource profiles, encrypted split profile storage, `leshiy-tspu-lab` verification suite, and CLI/Desktop/Android telemetry and hardening updates.
- **Relationship:** Direct upstream fork base. Leshiy-AEGIS builds directly on `bigunmd/leshiy`'s pure-Rust architecture (`#![forbid(unsafe_code)]` across core crates), REALITY TLS 1.3 handshake and camouflage engine, HTTP/3-QUIC carrier, `Entry → Exit` cascade connector, cross-platform TUN engine, privileged helper daemon, desktop GUI, native Android client, and release pipeline. All modifications and additions in Leshiy-AEGIS remain licensed under `AGPL-3.0-only` in full compliance with the upstream license.

---

## 2. Architectural & Algorithmic Attributions (Clean-Room Design References)

The projects below were **not** vendored or copied verbatim into this repository. Their public specifications, state-machine patterns, or algorithms served solely as engineering inspiration or conceptual models for independent clean-room Rust implementations in Leshiy-AEGIS.

### `litvinovtd/qeli`
- **Repository:** <https://github.com/litvinovtd/qeli>
- **License:** `AGPL-3.0-only` (Rust core) / `MPL-2.0` (mobile client components)
- **Attribution & scope:** Clean-room architectural inspiration for deterministic session-lifecycle modeling (`SessionLifecycle`), bounded orphan-stream resource protection (`OrphanLimiter`), `ReapTicket`-based cleanup coordination, and concurrency/race regression test methodology.

### `tiredvpn/tiredvpn`
- **Repository:** <https://github.com/tiredvpn/tiredvpn>
- **License:** `AGPL-3.0-or-later`
- **Attribution & scope:** Clean-room algorithmic inspiration for adaptive endpoint selection (`EndpointSelector`) combining exponentially weighted moving averages (EWMA) of latency/error health, per-endpoint failure cooldown windows, and hysteresis thresholds to prevent rapid route flapping under degraded networks.

### `TrustTunnel/TrustTunnel` & `TrustTunnel/TrustTunnelClient`
- **Repositories:**
  - <https://github.com/TrustTunnel/TrustTunnel>
  - <https://github.com/TrustTunnel/TrustTunnelClient>
- **License:** `Apache-2.0`
- **Attribution & scope:** Clean-room algorithmic inspiration for staggered, bounded-concurrency transport fallback scheduling and structured server-side operational metrics/health tracking.

### `SagerNet/sing-box`
- **Repository:** <https://github.com/SagerNet/sing-box>
- **License:** `GPL-3.0-or-later`
- **Attribution & scope:** Conceptual reference for logical server-group failover semantics and separation of TCP vs. UDP health tracking so UDP blackouts do not poison TCP endpoint availability.

### `HyNetworks/hysteria`
- **Repository:** <https://github.com/HyNetworks/hysteria>
- **License:** `MIT`
- **Attribution & scope:** Conceptual reference for built-in throughput/speedtest diagnostic methodology and UDP port-hopping deployment practices (e.g., `nftables` range redirect to a single QUIC listener port).

---

## 3. Vendored & Bundled Fonts (`OFL-1.1`)

The following typefaces are vendored directly in the Android app (`apps/android/app/src/main/res/font/`) and/or bundled in the Desktop GUI via `@fontsource*` packages (`apps/gui/package.json`). Each is licensed under the **SIL Open Font License, Version 1.1 (`OFL-1.1`)** (<https://scripts.sil.org/OFL>). Original copyright notices are preserved verbatim below:

- **Bricolage Grotesque**
  - **Files / Packages:** `apps/android/app/src/main/res/font/bricolage_grotesque.ttf`, `@fontsource-variable/bricolage-grotesque`
  - **Copyright:** `Copyright 2022 The Bricolage Grotesque Project Authors (https://github.com/ateliertriay/bricolage)`
  - **License:** `OFL-1.1`
- **IBM Plex Mono**
  - **Files / Packages:** `apps/android/app/src/main/res/font/ibm_plex_mono.ttf`, `@fontsource/ibm-plex-mono`
  - **Copyright:** `Copyright 2017 IBM Corp. All rights reserved.`
  - **License:** `OFL-1.1`
- **Geist**
  - **Packages:** `@fontsource-variable/geist` (Desktop GUI)
  - **Copyright:** `Copyright 2024 The Geist Project Authors (https://github.com/vercel/geist-font)`
  - **License:** `OFL-1.1`

---

## 4. Major Direct Dependencies (Rust, Desktop GUI, and Android)

Complete transitive dependency trees are pinned in [`Cargo.lock`](Cargo.lock), [`apps/gui/src-tauri/Cargo.lock`](apps/gui/src-tauri/Cargo.lock), [`apps/gui/pnpm-lock.yaml`](apps/gui/pnpm-lock.yaml), and [`apps/android/app/build.gradle.kts`](apps/android/app/build.gradle.kts).

### Rust Workspace & Tauri Backend Crates

| Crate | Purpose | License (SPDX) |
| --- | --- | --- |
| `quinn` | QUIC transport implementation | `MIT OR Apache-2.0` |
| `h3`, `h3-quinn`, `h3-datagram` | HTTP/3 framing and RFC 9297/9298 datagrams | `MIT` |
| `rustls` | Pure-Rust TLS 1.3 implementation | `Apache-2.0 OR ISC OR MIT` |
| `aws-lc-rs` | Cryptographic backend for `rustls`/`quinn` | `ISC AND (Apache-2.0 OR ISC)` |
| `ring` | Cryptographic primitives (SSH provisioning) | `Apache-2.0 AND ISC` |
| `tokio` | Asynchronous runtime and networking I/O | `MIT` |
| `x25519-dalek`, `ed25519-dalek` | X25519 key agreement and Ed25519 signatures | `BSD-3-Clause` |
| `ml-kem` | Post-quantum ML-KEM key encapsulation | `Apache-2.0 OR MIT` |
| `snow` | Noise Protocol Framework implementation | `Apache-2.0 OR MIT` |
| `rusqlite` | SQLite bindings (bundled SQLite is Public Domain) | `MIT` |
| `russh` | Pure-Rust SSH client for remote provisioning | `Apache-2.0` |
| `tun` | Cross-platform TUN device abstraction | `WTFPL` |
| `ipstack` | User-space IP/TCP/UDP packet stack | `Apache-2.0` |
| `uniffi` | Rust-to-Kotlin FFI bindings for `leshiy-mobile` | `MPL-2.0` |
| `webpki-roots` | Mozilla CA root certificate bundle | `CDLA-Permissive-2.0` |
| `tauri` | Cross-platform desktop application framework (`apps/gui/src-tauri`) | `Apache-2.0 OR MIT` |

### Desktop Frontend (`apps/gui`)

| Package | Purpose | License (SPDX) |
| --- | --- | --- |
| `react`, `react-dom` | UI component framework | `MIT` |
| `vite` | Frontend build toolchain | `MIT` |
| `tailwindcss`, `@tailwindcss/vite` | Utility-first CSS framework | `MIT` |
| `@tauri-apps/api` & plugins | Tauri IPC and platform bindings | `Apache-2.0 OR MIT` |
| `@fontsource-variable/bricolage-grotesque`, `@fontsource-variable/geist`, `@fontsource/ibm-plex-mono` | Bundled UI & monospace fonts | `OFL-1.1` |

### Native Android Client (`apps/android`)

| Library | Purpose | License |
| --- | --- | --- |
| Jetpack Compose & AndroidX (`androidx.compose.*`, `androidx.camera.*`, `androidx.biometric`, etc.) | Native Android UI, camera preview, biometric prompt | `Apache-2.0` |
| Google ML Kit Barcode Scanning (`com.google.mlkit:barcode-scanning`) | Offline on-device QR code scanning | Android SDK License / Google APIs Terms of Service (proprietary redistributable AAR) |
| ZXing Core (`com.google.zxing:core`) | Offline QR code bitmap generation | `Apache-2.0` |
| JNA (`net.java.dev.jna:jna`) | Native library runtime required by UniFFI Kotlin bindings | `Apache-2.0 OR LGPL-2.1-or-later` |

---

## 5. Bundled Windows Runtime Driver

### Wintun (`wintun.dll`)
- **Version:** `0.14.1`
- **Publisher / Copyright:** WireGuard LLC (<https://www.wintun.net/>)
- **License:** `GPL-2.0-only`
- **Distribution & Verification:** Desktop Windows builds stage and distribute the official WireGuard LLC Authenticode-signed prebuilt `wintun.dll` (`amd64`) alongside the application and helper binaries. CI verifies both the Authenticode signature validity and the `WireGuard LLC` signer subject before bundling. `wintun.dll` is loaded dynamically at runtime via `LoadLibrary()` (not statically linked).

---

## 6. Optional Server-Side eBPF Program

### `scripts/server-hardening/aegis_wsize_desync.bpf.c`
- **License:** Dual-licensed **`GPL-2.0 OR BSD-3-Clause`** (SPDX identifier `GPL-2.0 OR BSD-3-Clause`; declares `SEC("license") = "Dual BSD/GPL"` for Linux kernel `sock_ops` BPF verifier compatibility).
- **Scope:** Optional standalone Linux cgroup v2 `sock_ops` program for server-side TCP receive-window clamping and auto-unclamping during TLS ClientHello handshakes. It is not compiled into or statically linked with the Rust binaries.

---

## 7. Supply-Chain Auditing & SBOM

- All Rust dependencies across both the root workspace (`Cargo.toml`) and the Tauri desktop app (`apps/gui/src-tauri/Cargo.toml`) are continuously checked against RustSec advisories, banned/yanked crates, license policies, and crates.io source rules via [`deny.toml`](deny.toml) (`cargo deny check advisories bans licenses sources`).
- A machine-readable dependency SBOM (`sbom-cargo-metadata.json`, generated via `cargo metadata --format-version 1 --locked`) is published as a CI artifact on every run of [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

If you believe an attribution or license notice is missing or inaccurate, please open an issue or pull request at <https://github.com/nIzE-666/leshiy-aegis>.
