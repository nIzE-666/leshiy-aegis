# Leshiy-AEGIS

[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)
[![Release: v2.0.0-beta.1](https://img.shields.io/badge/Release-v2.0.0--beta.1%20(Public%20Beta)-orange.svg)](https://github.com/nIzE-666/leshiy-aegis/releases)
[![Language: Pure Rust](https://img.shields.io/badge/Rust-edition%202024-black.svg)](Cargo.toml)

**Pure-Rust censorship-resilient VPN & proxy tunnel engineered for DPI/throttling survival and predictable throughput on constrained `1 vCPU / 2 GiB` VPS nodes.**

> **AGPL-3.0 §5(a) Attribution & Modification Notice:** Forked from [bigunmd/leshiy](https://github.com/bigunmd/leshiy) `v1.17.2` (© Mikhail Bigun, `AGPL-3.0-only`) and modified by Leshiy-AEGIS contributors (2026-12). Distributed under **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** — see [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
>
> **Русская документация:** Полное архитектурное и эксплуатационное руководство доступно в [`docs/AEGIS_ARCHITECTURE_RU.md`](docs/AEGIS_ARCHITECTURE_RU.md).

---

## Overview & Architecture

Modern ISP middleboxes and deep packet inspection (DPI) regimes combine multiple disruption tactics across networks and times of day: QUICv1 `Initial` parsing with 420-second 4-tuple bans, full mobile UDP blackouts, silent TCP freezes after ~16 KiB without `RST`/`FIN`, burst/JA4 penalties, drops on multi-segment post-quantum `ClientHello` packets, active TLS probing (`Aparecium`), and strict whitelist-only cellular policies.

**Leshiy-AEGIS** builds on the pure-Rust core of `bigunmd/leshiy` (`#![forbid(unsafe_code)]` across core protocol crates, encrypted in-tunnel capability negotiation in [`crates/leshiy-core/src/version.rs`](crates/leshiy-core/src/version.rs)) to provide resilient transport selection, low-memory VPS stability, and strict leak prevention:

```text
  Apps (Browser, Messengers, SSH, Calls) -> TUN (Safe MTU 1340 + Local DNS AAAA-Guard)
                                              |
       +--------------------------------------v--------------------------------------+
       |  ConnectionManager (600 ms stagger, 2 max concurrent, 8 s dial budget)      |
       |  EndpointSelector (multi-server failover) + Kill Switch (4 OS modes)        |
       |  Session Continuity (seq: u64, 512 KiB RetransmitRing) + VIP QoS            |
       +------+-----------------------+-----------------------+----------------------+
              v                       v                       v                      v
  +-----------------------+ +--------------------+ +--------------------+ +---------------------+
  |  Tier L1 (Primary)    | | Tier L2 (TCP/DPI)  | | Tier L3 (Exp.)     | | Tier L4 (Exp.)      |
  |  RFC 9369 QUICv2      | | REALITY TLS 1.3    | | <14 KiB Micro-     | | Emergency Multipath |
  |  + HKDF Port Hopping  | | + PQ/Classic Prof. | |   Session Pool     | |   DNS Tunnel        |
  |  + GF(2^8) RS-FEC     | | + Rootless Desync  | |   (rotates carriers| |   UDP/53 -> TCP/53  |
  |  + H3 Datagrams       | | + 1 MiB Ext. Win.  | |    below 16 KiB)   | |   + Ed25519 Fntn.   |
  +-----------------------+ +--------------------+ +--------------------+ +---------------------+
```

### Core Capabilities

- **4-Tier Adaptive Transport Ladder (`crates/leshiy-client/src/ladder.rs`):**
  - **L1 — QUICv2 + Port Hopping + RS-FEC (`leshiy-quic`):** RFC 9369 QUICv2 (`0x6b3343cf`), deterministic HKDF/HMAC-SHA256 UDP port hopping (`20000–40000`) with non-repeating emergency jumps, adaptive streaming `GF(2^8)` Reed-Solomon FEC (`K=2..8, P=0..2`), and HTTP/3 CONNECT-UDP datagrams (`h3 0.0.9`, `h3-quinn 0.0.12`, `h3-datagram 0.0.3`) tuned with `2 MiB` stream receive windows, `16 MiB` bounded connection receive windows, and best-effort `2 MiB` `SO_RCVBUF`.
  - **L2 — REALITY TLS 1.3 + Coherent Browser Profiles + Rootless Desync (`leshiy-tls`, `leshiy-reality`, `leshiy-core`):** Coherent post-quantum (`yandex`, `chrome_pq`, `firefox_pq`) and single-segment Classic (`chrome_classic`, `firefox_classic`, `< 600 B`) browser profiles with Anti-Flap Shield (`120 s` freeze cooldown), rootless userspace DPI desync (`tls_record_split`, `tcp_write_split`, `combined`), Aparecium active-probe hardening with Self-Steal Nginx, bidirectional Early Padding, `±35%` keepalive jitter, two-tier VIP QoS, ordered per-stream graceful `CLOSE` + negotiated `CAP_HALF_CLOSE` (`FIN`), `64 KiB` `WindowUpdate` threshold, and negotiated `1 MiB` `CAP_EXTENDED_WINDOW`.
  - **L3 — `<14 KiB` Micro-Session Pool (`Experimental`):** Layered on Session Continuity (`CAP_SESSION_RESUME`, `512 KiB` `RetransmitRing`, constant-time HMAC-SHA256 `Resume`/`ResumeAck`) to rotate TCP carriers below 16 KiB silent-freeze thresholds without breaking application streams.
  - **L4 — Emergency Multipath DNS Tunnel (`Experimental`, `leshiy-dns`):** Base32 `QNAME`/`TXT` tunnel with `ReplayWindow`, automatic escalation to `TCP/53` (RFC 7766) on `TC=1` or heavy UDP loss, and Ed25519-signed Fountain-Code server manifest bootstrapping.
- **Predictable `ConnectionManager` Staggered Racing & Telemetry:** Staggers candidate transport dials (`600 ms` delay, `2` max concurrent attempts, `8 s` total race budget), separates DNS resolution from UDP dial failures, distinguishes **soft `45 s` UDP uncertainty** (when QUIC merely loses a staggered race) from a **confirmed `10 min` UDP blackout** (`UDP_DEAD_TTL`), requires a verified first stream before clearing UDP blackout state, and tracks directional passive goodput (`>= 256 KiB` active transfers) with hysteresis.
- **Multi-Server `EndpointSelector` Failover:** Scores configured server profiles with cooldown decay and persistent history, switching cleanly across nodes and synchronizing live `server_ip` routes on failover or network roaming.
- **4-Mode OS-Enforced Kill Switch & Safe TUN Engine (`leshiy-tun`, `leshiy-helper`):** Supports `Off`, `Session`, `AlwaysOn`, and `Strict` modes via native firewalls (`nftables` on Linux, `pf` on macOS, WFP on Windows) with dynamic resolver enforcement, safe TUN MTU (`1340`), and local 0-RTT DNS `AAAA`-Guard on IPv4-only VPNs.
- **Encrypted Split-Profile Storage:** Persists profiles and split-tunnel rules encrypted across Desktop GUI, CLI client, and Android (`SplitStore` + 1-tap 43-RU-apps anti-ban preset with undo).
- **Constrained-VPS Resource Governance (`ResourceProfile`):** Ships with `SmallVps` (`small`, default for `1 vCPU / 2 GiB` VPS nodes — `4 MiB` per-session L2 buffer cap, `128 MiB` total buffer budget), `StandardVps` (`standard`), and `PerformanceVps` (`performance`) profiles, backed by **shared L1+L2 session and egress admission semaphores** across both QUIC and REALITY listeners (`RealityServerOptions` + QUIC server).
- **Entry-Node Isolation & Local TSPU Simulator:** `BlackholeEgress` software guard, atomic `Ingress ≠ Egress` `nftables` hardening (`table inet leshiy_aegis`), Self-Steal Nginx automation, optional Linux eBPF `SYN-ACK wsize` desync, and deterministic local simulator `leshiy-tspu-lab`.

---

## Feature Readiness Matrix

Leshiy-AEGIS strictly separates proven core functionality from lab-verified beta capabilities and experimental fallbacks. See **[`docs/FEATURE_READINESS.md`](docs/FEATURE_READINESS.md)** for full promotion criteria, trade-off analysis, and pending live field gates.

| Subsystem / Capability | Readiness Tier | Verification Summary |
| --- | --- | --- |
| Base REALITY TLS 1.3, HTTP/3-over-QUIC v1, `Entry → Exit` cascade, SQLite user store, base TUN + `leshiy-helper`, supply-chain & fail-closed signing pipeline | **Stable** | Inherited from `bigunmd/leshiy` `v1.17.2` + hardened workspace/GUI `cargo-deny`, ShellCheck, and CI gates |
| L1 QUICv2 + Port Hopping + `2 MiB`/`16 MiB` windows + `2 MiB` `SO_RCVBUF` + `h3 0.0.9`/`h3-datagram 0.0.3` + RS-FEC | **Beta (Lab-Verified)** | Automated E2E, `leshiy-tspu-lab`, and synthetic loopback `--release` benchmarks; pending real-WAN soak |
| L2 FIFO close, `CAP_HALF_CLOSE`, `64 KiB` WU threshold, negotiated `1 MiB` `CAP_EXTENDED_WINDOW`, PQ/Classic profiles, Rootless Desync, Aparecium hardening, Early Padding, VIP QoS | **Beta (Lab-Verified)** | 80/80 release loopback repeats (`0` lost/dup bytes) + 4-way mixed-version interop; pending live ISP field soak |
| `ConnectionManager` staggered racing, verified first-stream checks, directional passive goodput, `EndpointSelector`, 4-mode Kill Switch, encrypted split-profile store, `SmallVps`/`StandardVps` shared L1+L2 semaphores, `leshiy speedtest` v2 | **Beta (Lab-Verified)** | Full Rust/Kotlin/Tauri test suites & loopback simulations; pending 72 h / 7 d live device & WAN validation |
| Android 1-tap 43-RU-apps anti-ban preset & Doze-aware keepalive | **Integrated (Beta)** | Kotlin JVM unit tests + `android-ci` APK builds; pending 72 h multi-OEM field testing |
| L3 Session Continuity + `<14 KiB` Micro-Session Pool, L4 Multipath DNS Tunnel + Ed25519 Fountain Bootstrap, Linux eBPF `SYN-ACK wsize` desync | **Experimental** | Unit tests & `leshiy-tspu-lab` pass; significant throughput/kernel caveats — emergency fallback only |

---

## Installation & Quickstart

### 1. Build from Source (Recommended for Contributors & Auditors)

Requires Rust (edition 2024; see [`rust-toolchain.toml`](rust-toolchain.toml)):

```bash
git clone https://github.com/nIzE-666/leshiy-aegis.git
cd leshiy-aegis

# Build the server + CLI client binary
cargo build --release --locked -p leshiy

# Optional: build all workspace binaries (including leshiy-helper and leshiy-tspu-lab)
cargo build --release --locked

# Run interactive CLI client (rootless SOCKS5 proxy or system TUN VPN)
./target/release/leshiy connect -i
```

### 2. Beta Release Installers (`v2.0.0-beta.1`)

> **Important release-channel rule:** GitHub's `/releases/latest` pointer and GHCR's `:latest` tag are reserved exclusively for **signed Stable `v2.0.0+` releases** (`make_latest: false` on prereleases). To install the `v2.0.0-beta.1` public beta, always specify the explicit tag `v2.0.0-beta.1`.

Installers verify `SHA256SUMS` against this fork's `AEGIS_MINISIGN_PUBKEY` (and never silently trust upstream `bigunmd/leshiy` keys unless `--upstream-leshiy` is explicitly passed). Stable releases fail closed when unsigned; for an **unsigned** beta prerelease (when maintainer `MINISIGN_*` secrets are not yet configured on the tag), you must explicitly opt in with `--allow-unsigned-prerelease`:

```bash
# --- Option A: Signed beta release (when MINISIGN_PUBKEY is published for the tag) ---
export AEGIS_MINISIGN_PUBKEY="<RW... base64 public key from release minisign.pub>"

# Server install (Linux VPS, root):
curl -fsSL https://github.com/nIzE-666/leshiy-aegis/releases/download/v2.0.0-beta.1/install.sh -o install.sh
sudo -E sh install.sh --version v2.0.0-beta.1

# CLI client install (Linux/macOS, non-root -> ~/.local/bin/leshiy):
curl -fsSL https://github.com/nIzE-666/leshiy-aegis/releases/download/v2.0.0-beta.1/install-client.sh -o install-client.sh
sh install-client.sh --version v2.0.0-beta.1

# --- Option B: Unsigned beta prerelease testing (explicit opt-in; refused on Stable v2.0.0+) ---
sudo sh install.sh --version v2.0.0-beta.1 --allow-unsigned-prerelease
sh install-client.sh --version v2.0.0-beta.1 --allow-unsigned-prerelease
```

See [`scripts/RELEASE.md`](scripts/RELEASE.md) for signing key generation, private-repo `GITHUB_TOKEN` usage, and offline verification.

### 3. Docker Image (Explicit Beta Tag)

```bash
docker pull ghcr.io/nize-666/leshiy-aegis:v2.0.0-beta.1
```

### 4. Server Quickstart & `Entry → Exit` Chain Overview

Examples below use documentation-only RFC 5737 IPs (`203.0.113.10` for Exit, `198.51.100.10` for Entry) and RFC 2606 domain (`example.com`).

1. **Initialize the Exit VPS** (prints the Exit connector `leshiy://...` URI and defaults to `SmallVps` resource bounds):
   ```bash
   sudo leshiy quickstart \
     --role exit \
     --host 203.0.113.10 \
     --dest www.microsoft.com:443 \
     --quic-listen 0.0.0.0:443

   # Preview and apply Exit firewall hardening (only permits Entry IP on QUIC/REALITY)
   cd scripts/server-hardening
   ./aegis-server-harden.sh --role exit --entry-ip 198.51.100.10 --quic-port 443 --dry-run
   sudo ./aegis-server-harden.sh --role exit --entry-ip 198.51.100.10 --quic-port 443
   ```

2. **Initialize & Harden the Entry VPS (`Ingress ≠ Egress`):**
   - Point 4 subdomains (`cdn`, `static`, `api`, `assets` on your own domain, e.g. `example.com`) to `198.51.100.10` and provision local Self-Steal Nginx (`./setup-self-steal.sh`).
   - Run `leshiy quickstart --role entry --host 198.51.100.10 --dest 127.0.0.1:8443 --exit-uri "leshiy://<EXIT_CONNECTOR_URI>" --quic-listen 0.0.0.0:443` (automatically enables `strict_entry = true` / `BlackholeEgress`).
   - Apply `nftables` `Ingress ≠ Egress` + Port Hopping (`20000-40000 → :443`) using `table inet leshiy_aegis`:
     ```bash
     cd scripts/server-hardening
     ./aegis-server-harden.sh --role entry --exit-ip 203.0.113.10 --quic-port 443 --hop-range 20000-40000 --allow-ntp --dry-run
     sudo ./aegis-server-harden.sh --role entry --exit-ip 203.0.113.10 --quic-port 443 --hop-range 20000-40000 --allow-ntp
     ```
   - Full deployment, `certbot`, eBPF `SYN-ACK wsize` desync, and rollback instructions are in **[`scripts/server-hardening/README.md`](scripts/server-hardening/README.md)**.

### 5. Desktop GUI, Android Client & Local TSPU Simulator

- **Desktop GUI (Windows / Linux / macOS — Tauri v2 + React):** See [`apps/gui/README.md`](apps/gui/README.md) or download CI bundles from **GitHub Actions → `desktop-ci`** (`leshiy-aegis-desktop-windows`, `leshiy-aegis-desktop-linux`).
- **Android Native Client (`dev.leshiy.aegis` — Kotlin + Jetpack Compose + UniFFI):** See [`apps/android/README.md`](apps/android/README.md) or download debug APKs from **GitHub Actions → `android-ci`** (`leshiy-aegis-android-debug-apk`). After importing a profile, use **Split Tunneling → Apps → Exclude Russian banks & services (Anti-ban)** to bypass 43 local banking/government/carrier packages in 1 tap.
- **Local Deterministic TSPU Simulator (`leshiy-tspu-lab`):**
  ```bash
  # Run all 8 local loopback scenarios (7 TSPU-2026 models + Aparecium active probe)
  cargo run --release --locked -p leshiy-tspu-lab -- selftest
  ```

---

## Verified Test & Controlled Lab Results

### Automated CI & Supply-Chain Verification

- **Workspace Rust Suite (`.github/workflows/ci.yml`):** `cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --all --locked` across **Linux (`ubuntu-latest`)** and **macOS (`macos-latest`)**, plus Cargo metadata SBOM generation and manual/release-tag `phase10-release-long-matrix`.
- **Desktop GUI (`.github/workflows/desktop-ci.yml`):** Frontend `pnpm build`, Desktop Tauri Rust unit tests (`cargo test --locked` in `apps/gui/src-tauri`) + CI `fmt`/`clippy` gates, `leshiy-helper` sidecar builds, Authenticode-verified `wintun.dll` staging, and Linux (`.deb`/`.rpm`/`.AppImage`) + Windows (`.exe`/`.msi`) bundle builds.
- **Android (`.github/workflows/android-ci.yml`):** Multi-ABI native JNI cross-compilation (`arm64-v8a`, `armeabi-v7a`, `x86_64`), Kotlin UniFFI binding generation, JVM unit tests (`./gradlew testDebugUnitTest`), and APK assembly (`assembleDebug`).
- **Shell & Supply-Chain Gates:** `bash -n`, **ShellCheck (`-S warning`)**, release-pointer unit tests, hardening `--dry-run` checks, and **`cargo-deny`** (`advisories`, `bans`, `licenses`, `sources`) covering **both** `./Cargo.toml` and `./apps/gui/src-tauri/Cargo.toml` lockfiles.

### Controlled Linux Loopback `--release` Lab Benchmarks

> **Important scope caveat:** All numbers below were measured in an **isolated Linux x86_64 loopback `--release` lab with emulated RTT (`PipelinedTcpProxy` / `PipelinedUdpProxy` on `127.0.0.1`) — NOT over a live residential ISP WAN**. Full anonymized machine-readable results and `not_run_in_sandbox` items are recorded in **[`docs/benchmarks/aegis-lab-results-synthetic.json`](docs/benchmarks/aegis-lab-results-synthetic.json)**.

| Lab Experiment (Linux Loopback `--release`) | Baseline | After Leshiy-AEGIS Hardening | Notes |
| --- | --- | --- | --- |
| **L2 Tail-Loss Fix** (`phase02`, `phase10`) | `131,072` B lost (`9` DATA frames overtaken by VIP `CLOSE`) | **`0` B lost** (`0` overtaken frames); **80/80** consecutive `4 MiB` / `12 MiB` GET & POST repeats @ `200 ms` RTT with **`0` lost / `0` dup bytes** | Graceful `CLOSE` routed via ordered per-stream FIFO + negotiated `CAP_HALF_CLOSE` |
| **L2 Throughput @ `200 ms` Emulated RTT** (`phase05`, `phase06`, `phase10`) | `5.88 Mbps` (`256 KiB` window / `128 KiB` WU threshold) | **`9.12 Mbps`** (`64 KiB` threshold, **`+55.1%`**) → **`32.50 Mbps`** (`1 MiB` negotiated `CAP_EXTENDED_WINDOW`, **`+255.9%`**; **`37.49–37.71 Mbps`** on `12 MiB` GET/POST; **`65.11 Mbps`** on 2 streams + VIP probe) | `SmallVps` session inbound buffer strictly capped at **`4 MiB`** (`2 MiB` window rejected to protect small VPS RAM) |
| **L1 QUIC Tuning @ `210 ms` Emulated RTT** (`phase07`, `phase08`) | `23.01 Mbps` DL / `22.93 Mbps` UL (1-stream), `307.9 ms` 4-stream max probe, `13` `RcvbufErrors` on direct 5-run burst | **`26.83 Mbps` DL (`+16.6%`)** / **`26.49 Mbps` UL (`+15.5%`)**, lower 4-stream probe latency (**`298.1 ms`** vs `307.9 ms`), **`RcvbufErrors` eliminated (`13 → 0`)** | Adopted `2 MiB` stream window + `16 MiB` bounded conn window + best-effort `2 MiB` `SO_RCVBUF` (`4 MiB` stream window rejected after `406.7 ms` probe spike) |
| **4-Way Mixed-Version Interop & Bounded Stability** (`phase10`) | — | **`old/old`, `old/new`, `new/old`, `new/new` PASS** on both L2 MUX and QUIC (`0` corrupted bytes); 20-cycle stability loop: `+4 KiB` VmRSS, `0` FD leaks, `92/92` streams closed | Bounded 20-cycle loop only — **not** a substitute for a 30–60 min or 7-day real-clock soak |

Reproduce the release 20x repeat suite locally:

```bash
cargo test --release --locked -p leshiy-tspu-lab --test phase10_regression_matrix \
  phase10_release_20x_l2_200ms_and_64mib_and_stability_soak -- --ignored --nocapture
```

---

## Known Limitations (Beta)

- **Live field & soak validation still pending:** `v2.0.0-beta.1` is a public beta. Multi-day real-world residential ISP WAN soak (`72 h` / `7 d`), **Windows 11 live Wintun/WFP sleep-wake and leak validation**, and production Entry/Exit VPS rollout tests have **not** yet completed (tracked explicitly under `not_run_in_sandbox` in [`docs/benchmarks/aegis-lab-results-synthetic.json`](docs/benchmarks/aegis-lab-results-synthetic.json) and §5 of [`docs/FEATURE_READINESS.md`](docs/FEATURE_READINESS.md)).
- **No independent third-party security audit:** While core crates enforce `#![forbid(unsafe_code)]` and build on upstream `bigunmd/leshiy`, Leshiy-AEGIS extensions have **not** undergone an independent cryptographic or security audit. Evaluate your threat model carefully before relying on it in high-risk environments.
- **No iOS client:** An iOS (`NetworkExtension`) client is not currently implemented.
- **Recommended daily transport (until live Auto-mode validation passes):** Prefer explicit **QUIC (L1)** where UDP is open, with **REALITY (L2)** as manual/explicit fallback, until live 10/10 Ethernet Auto-mode verification completes on real networks.
- **Maintainer-supplied release signing:** Signing secrets (`MINISIGN_*`, Windows Authenticode certificates, Android release keystore) are never committed to git. Unsigned beta prereleases require explicit opt-in (`--allow-unsigned-prerelease` on CLI installers); Stable `v2.0.0+` releases fail closed if unsigned.

---

## Governance, Security & License

- **License:** [`LICENSE`](LICENSE) (`GNU AGPL-3.0-only`) — if you modify server components and offer them over a network, AGPL-3.0 §13 requires making your corresponding source code available.
- **Third-Party Notices & Attributions:** [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- **Security Policy & Vulnerability Reporting:** [`SECURITY.md`](SECURITY.md)
- **Contributing Guidelines:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **Changelog:** [`CHANGELOG.md`](CHANGELOG.md)
- **Feature Readiness & Promotion Gates:** [`docs/FEATURE_READINESS.md`](docs/FEATURE_READINESS.md)
- **Russian Architecture & Operations Manual:** [`docs/AEGIS_ARCHITECTURE_RU.md`](docs/AEGIS_ARCHITECTURE_RU.md)
- **Release & Signing Runbook:** [`scripts/RELEASE.md`](scripts/RELEASE.md)
