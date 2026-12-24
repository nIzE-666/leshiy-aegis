# Leshiy-AEGIS Feature Readiness Matrix (`v2.0.0-beta.1`)

> **Purpose:** Provide an honest, auditable, evidence-based view of what in **Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`, release **`v2.0.0-beta.1`**) is **`Stable`** vs. **`Beta (Lab-Verified)`** (`Tested` / `Integrated`) vs. **`Experimental`** vs. **`Pending Live Verification`**. Passing CI suites and controlled Linux loopback `--release` lab benchmarks is **not** equivalent to multi-day field survival on live residential ISPs, Windows 11 desktop hosts, or production VPS deployments.

---

## 1. Readiness Status Definitions

Every feature is assigned an explicit readiness tier. A component may only advance when the promotion gate for the next level is demonstrably satisfied.

| Status | Meaning | Required Evidence |
| --- | --- | --- |
| **`Experimental`** | Early-stage or high-trade-off mechanism. Wire format, parameters, or performance characteristics may still change; **not** recommended as a blind default without understanding trade-offs. | Prototype/implementation exists; may pass unit/lab tests, but has material performance, stability, or operational caveats. |
| **`Implemented`** | Core logic exists in the repository with unit tests, but is not yet wired across all user-facing runtime paths or lacks full end-to-end integration tests. | Compiles cleanly under `cargo clippy --locked -- -D warnings` with unit tests. |
| **`Integrated`** | Wired into client/server/app runtime paths (CLI, daemon, GUI, or Android) and selectable via config or automatic policy. | End-to-end build/packaging succeeds and feature is reachable in the shipped runtime. |
| **`Beta (Lab-Verified)`** (`Tested`) | Verified by automated integration/E2E tests, deterministic loopback censorship simulations (`leshiy-tspu-lab`), and/or controlled Linux loopback `--release` benchmarks (`phase10_regression_matrix`), **without** completed real-world WAN / multi-day field verification yet. | Passing automated E2E / simulator / controlled loopback `--release` verification in CI and [`docs/benchmarks/aegis-lab-results-synthetic.json`](benchmarks/aegis-lab-results-synthetic.json). |
| **`Field Tested`** | Verified on real-world production networks (including residential broadband, mobile LTE/5G operators, and real Windows/Linux/macOS/Android devices) with documented measurements and failure analysis, including 72 h / 7 d soak runs. | Reproducible field test logs across real ISPs/carriers + real VPS deployments + real client hardware. |
| **`Stable`** | Mature core with strong automated coverage, safe defaults, clean operational rollback, and proven day-to-day reliability. | Upstream/fork production track record + zero known critical lifecycle/security gaps + passed 72 h / 7 d real-device soak gates. |

---

## 2. Executive Separation (`v2.0.0-beta.1`)

### Safe Daily Baseline (`Stable`)
- Base **REALITY TLS 1.3** tunnel & borrowed-site camouflage (`leshiy-tls`, `leshiy-reality`, inherited from `bigunmd/leshiy` `v1.17.2`)
- Base **HTTP/3-over-QUIC v1** transport & CONNECT-UDP datagrams (`leshiy-quic`)
- **`Entry → Exit` cascade connector**, SQLite multi-user management, and `leshiy` CLI/systemd lifecycle (`leshiy`, `leshiy-reality`, `leshiy-quic`)
- Base **cross-platform TUN VPN engine** & privileged `leshiy-helper` IPC (`leshiy-tun`, `leshiy-helper`)
- **Hardened supply-chain & fail-closed signing pipeline:** workspace (`./Cargo.toml`) + Desktop GUI (`./apps/gui/src-tauri/Cargo.toml`) `cargo-deny` audits (`advisories`, `bans`, `licenses`, `sources`) with review-dated `deny.toml` exceptions, fail-closed Stable `minisign` signing in `release.yml`, fork-owned `AEGIS_MINISIGN_PUBKEY` (never silently trusting upstream `bigunmd/leshiy` keys), private-repo `GITHUB_TOKEN` installer support, ShellCheck, and `check-latest-pointer.sh`

### `Beta (Lab-Verified)` — Phases 01–10 & Round-2/3 Hardening (Pending Live WAN / Hardware Verification)
- **L2 MUX Correctness, Flow Control & Throughput (Phases 02, 05, 06, 10 + Round-3 Hardening):**
  - Lab- and unit-verified per-stream frame ordering (`OPEN` preceding first `DATA`/`FIN`/`CLOSE` under concurrent opens, and FIFO graceful `CLOSE` behind queued `DATA` on the same stream, resolving the `131,072` B loopback tail-loss race) + negotiated independent write half-close **`CAP_HALF_CLOSE`** (`1 << 9`, `FrameType::Fin`) with cancel-safe `Stream::reset`, bounded `pending_closes` overload handling, and synchronous `StreamDropGuard` reclamation
  - Tuned **`64 KiB` `WindowUpdate` threshold** (`WINDOW_THRESHOLD`, `+55.1%` over `128 KiB` in 200 ms loopback A/B/B/A)
  - Negotiated **`1 MiB` `CAP_EXTENDED_WINDOW`** (`1 << 10`, `EXTENDED_INIT_WINDOW`, `+255.9%` over `256 KiB` baseline at 200 ms loopback RTT; `37.49–37.71 Mbps` on `12 MiB` GET/POST; `65.11 Mbps` on 2 streams + VIP probe) with **`SmallVps` `4 MiB` per-session L2 inbound buffer cap** and automatic legacy `256 KiB` fallback
- **L1 QUIC Transport & Datagram Hardening (Phases 07, 08 + P0.0):**
  - Upgraded **`h3 0.0.9` / `h3-quinn 0.0.12` / `h3-datagram 0.0.3`** across workspace & GUI lockfiles (fixing `h3-datagram 0.0.2` quarter-stream-id encoding), registering UDP datagrams before `200 OK`, and bounding first-FIN half-close shutdowns
  - Adopted **`2 MiB` stream receive window + `16 MiB` bounded connection receive window + best-effort `2 MiB` `SO_RCVBUF`** (`+16.6%` DL / `+15.5%` UL single-stream @ `210 ms` loopback RTT, lower 4-stream max probe `298.1` vs `307.9 ms`, `RcvbufErrors` eliminated `13 → 0` on loopback bursts; `4 MiB` stream window rejected after `406.7 ms` probe spike)
  - QUICv2 (RFC 9369) + HMAC Port Hopping (`20000–40000`) + Streaming `GF(2^8)` RS-FEC + Happy Eyeballs v2 dual-stack racer
- **Constrained-VPS Admission Governance (`ResourceProfile`):**
  - `ResourceProfile` (`SmallVps` default for `1 vCPU / 2 GiB` VPS, `StandardVps`, `PerformanceVps`) wired with **shared L1+L2 session and egress admission semaphores** (e.g., 128 shared sessions and 256 shared egress slots on `SmallVps`) plus L2's `4 MiB` per-session inbound mux buffer cap. These semaphores bound concurrent session/egress counts across combined QUIC + REALITY load; actual worst-case host RSS headroom across all runtime/QUIC/socket buffers on a 2 GiB VPS is **not** yet proven and requires live multi-day VPS soak measurement
- **Predictable Auto Mode, Telemetry & Diagnostics (Phases 09–10 + Round-2/3 Hardening):**
  - `ConnectionManager` staggered racing (`600 ms` stagger, `2` max concurrent, `8 s` budget), DNS-vs-UDP timeout separation, **soft `45 s` UDP uncertainty** (`UDP_UNCERTAIN_TTL`) vs **confirmed `10 min` UDP blackout** (`UDP_DEAD_TTL`), end-to-end stream verification & `dial_generation` / `network_epoch` guards, and **directional passive goodput** (`>= 256 KiB` active transfers, per-stream vote deduplication, aborted-sample rollback, hysteresis). Verified only in unit/loopback E2E tests — explicit L1 QUIC (with manual L2 REALITY fallback) remains recommended for daily use until live real-WAN Auto-mode and 72 h roaming soak gates pass
  - Enriched telemetry carrying exact active transport tier, `dial_generation`, configured/verified backup state across CLI, helper, GUI, and Android
  - **`leshiy speedtest` v2:** strict upload attestation, echo payload integrity checks, concurrent POST header timeout handling, unified JSON v2 report schema, cancel-safe `PumpTaskGuard`, and bounded teardown
  - **`phase10_regression_matrix` & Synthetic Lab Baseline:** fast matrix tests + **120/120** release `200 ms` L2 repeats in CI (`20/20` each across `4 MiB` GET/POST, `8 MiB` POST, `12 MiB` GET/POST, `16 MiB` GET, `0` lost/dup bytes; expanding the initial `80/80` 4-scenario baseline archived in [`docs/benchmarks/aegis-lab-results-synthetic.json`](benchmarks/aegis-lab-results-synthetic.json)), unified strict JSON schema validation & incremental partial crash persistence, 4-way mixed-version cross-binary interop with full provenance manifest (strict `0`-loss verified on new-server pairs `old/new` and `new/new`; pre-fix old servers retain known `Connection: close` tail truncation), `16`/`32`/`64 MiB` bidi transfers, and bounded 20-cycle stability loop
- **Additional Lab-Verified AEGIS Subsystems:**
  - L2 coherent PQ/Classic TLS profiles (`yandex`, `chrome_*`, `firefox_*`), Anti-Flap Shield (`120 s`), Rootless Userspace Desync, Aparecium active-probe hardening + Self-Steal Nginx, Early Padding, Keepalive Jitter (`±35%`), VIP QoS
  - `EndpointSelector` (health scoring, cooldown decay, persistent history, multi-endpoint failover) + live `server_ip` route sync (`RoutePlan::update_server_ip`)
  - OS-enforced 4-mode `KillSwitchMode` (`Off` / `Session` / `AlwaysOn` / `Strict`) via `nftables` (Linux), `pf` (macOS), WFP (Windows) + dynamic DNS resolver enforcement + safe TUN MTU (`1340`) + local DNS `AAAA`-Guard
  - Encrypted split-profile store (Desktop GUI, CLI client, Android) + Desktop 1-click VPN reconnect apply tracking (`SettingsApplyStatus`)
  - Live server metrics (`MetricsCollector` / `leshiy metrics`), `leshiy doctor`, continuous runtime `Supervisor`, Entry `BlackholeEgress` + `aegis-server-harden.sh` (`table inet leshiy_aegis`)
  - Android 1-tap 43-RU-apps anti-ban preset (with undo) + Doze-aware keepalive (`Integrated`)

### Explicitly `Experimental` (Understand Trade-Offs Before Relying on Them)
- **L3:** Session Continuity (`CAP_SESSION_RESUME`, `512 KiB` `RetransmitRing`, HMAC `Resume`/`ResumeAck`)
- **L3:** `<14 KiB` **Micro-Session Pool** (`CAP_MICRO_POOL`) — **significant throughput/RTT trade-off** (see §5)
- **L4:** **Multipath DNS Tunnel** (`UDP/53` → `TCP/53` RFC 7766) + **Ed25519 Fountain-Code Bootstrap** (`leshiy-dns`) — emergency low-bandwidth survival only
- **Kernel Desync:** **eBPF `SYN-ACK wsize` desync** (`scripts/server-hardening/aegis_wsize_desync.bpf.c`) — Linux 5.10+ / cgroup v2 kernel-specific

### `Pending Live Verification` (Explicitly Not Executed in Sandbox)
The following six items are recorded verbatim under `not_run_in_sandbox` in [`docs/benchmarks/aegis-lab-results-synthetic.json`](benchmarks/aegis-lab-results-synthetic.json) and block promotion of beta features to **`Field Tested`** / **`Stable`**:
1. `windows_11_live_tun_and_gui` (`win11-client-tun`) — Windows 11 live Wintun driver, WFP firewall, sleep/wake recovery, and signed/unsigned desktop bundle verification on real Windows hardware.
2. `live_residential_isp_wan` (`isp-a-wan`) — Live residential broadband / mobile ISP WAN testing (including real Auto-mode 10/10 Ethernet verification and real carrier shaping).
3. `production_vps_nodes` (`vps-eu-primary / vps-eu-secondary`) — Production Entry/Exit VPS deployment, `SmallVps` soak under real load, and live rollback verification.
4. `unprivileged_icmp_ping_sockets` (`kernel-icmp-ping`) — Unprivileged ICMP echo tests (auto-skipped on sandbox hosts with empty `net.ipv4.ping_group_range`; enabled in GitHub Actions `ci.yml`).
5. `privileged_root_tun_helper_smoke` (`linux-root-tun-smoke`) — `leshiy-helper` `root_smoke` test requiring `CAP_NET_ADMIN` / root network namespaces.
6. `real_clock_30_to_60_min_soak` (`long-soak-30-60m`) — Full 30–60 min real-clock soak (plus 72 h / 7 d field soak gates) with mixed traffic and sleep/wake cycles (sandbox only ran the bounded 20-cycle stability loop).

---

## 3. Detailed Feature Readiness Matrix

| Feature / Subsystem | Crate / Path | Status | Current Verification | Known Caveats & Remaining Gates |
| --- | --- | --- | --- | --- |
| REALITY TLS 1.3 handshake, AEAD framing & camouflage passthrough | `crates/leshiy-tls`, `crates/leshiy-reality` | **`Stable`** | Inherited from `bigunmd/leshiy` `v1.17.2`; full unit + E2E (`reality_e2e`, `passthrough`, `handshake_pair`) | No independent third-party cryptographic audit. |
| HTTP/3 over QUIC (v1) + RFC 9298 CONNECT-UDP datagrams | `crates/leshiy-quic` | **`Stable`** | `quic_e2e`, `connector_e2e` | QUICv1 on fixed UDP/443 is actively targeted by DPI; use L1 QUICv2 + Port Hopping where needed. |
| `Entry → Exit` cascade connector & SQLite user store | `crates/leshiy-reality`, `crates/leshiy-quic`, `crates/leshiy` | **`Stable`** | `connector_e2e`, `user_enforcement`, `quickstart` | Requires two VPS nodes for strict `Ingress ≠ Egress` isolation. |
| Cross-platform TUN VPN engine & `leshiy-helper` privilege separation | `crates/leshiy-tun`, `crates/leshiy-helper` | **`Stable`** (Linux/macOS base); **`Pending Live Verification`** (Windows 11 Wintun/`ipstack`) | `duplex_dispatch`, workspace CI (Linux + macOS); `wintun.dll` staged in `desktop-ci` | `linux-root-tun-smoke` (`CAP_NET_ADMIN`) & real Windows 11 Wintun/`ipstack 1.0.0` half-close/delayed-reply, sleep/wake, and WFP cleanup validation pending (`win11-client-tun`). |
| Supply-chain CI & fail-closed signing (`cargo-deny` advisories/bans/licenses/sources on workspace + GUI, `--locked`, SBOM, ShellCheck, `AEGIS_MINISIGN_PUBKEY`, release tag/manifest & Phase 10 matrix gates) | `.github/workflows/`, `deny.toml`, `scripts/` | **`Stable`** | Automated in `ci.yml`, `release.yml`, `desktop-release.yml`, `android-release.yml`, `verify-release-pointer.yml`, `check_latest_pointer_test.sh` | Stable releases (`v2.0.0`) fail closed without maintainer `MINISIGN_SECRET_KEY` + `MINISIGN_PUBKEY` (and Android keystore for `android-v2.0.0`; see [`scripts/RELEASE.md`](../scripts/RELEASE.md)). Pin third-party Actions `@vN` tags to commit SHAs before Stable. |
| **L2 MUX Stream Ordering, FIFO Graceful Close, `CAP_HALF_CLOSE`, `64 KiB` WU Threshold & Negotiated `1 MiB` `CAP_EXTENDED_WINDOW`** | `crates/leshiy-core/src/mux.rs`, `version.rs`, `crates/leshiy-tspu-lab/tests/phase10_regression_matrix.rs` | **`Beta (Lab-Verified)`** | Unit tests for concurrent `OPEN`-first ordering & `pending_closes` overload, `phase02` (`131,072 → 0` B lost), `phase05` (`5.88 → 9.12 Mbps`, `+55.1%`), `phase06` (`32.50 Mbps`, `+255.9%`; `65.11 Mbps` 2-stream), `phase10` **120/120** `200 ms` CI repeats (`0` lost/dup), 4-way mixed-version interop (strict `0` loss on new servers) | Controlled Linux loopback `--release` lab and unit tests only; pre-fix legacy servers retain known `Connection: close` tail truncation; requires live residential WAN (`isp-a-wan`) and `production_vps_nodes` verification. |
| **L1 QUIC `2 MiB`/`16 MiB` Windows, `2 MiB` `SO_RCVBUF` & `h3 0.0.9`/`h3-datagram 0.0.3` Upgrade** | `crates/leshiy-quic/src/endpoint.rs`, `server.rs`, `Cargo.toml`, `apps/gui/src-tauri/Cargo.toml` | **`Beta (Lab-Verified)`** | `phase07` SNMP audit, `phase08` A/B/B/A @ `210 ms` (`+16.6%` DL / `+15.5%` UL, `298.1` vs `307.9 ms` 4-stream probe, `RcvbufErrors` `13 → 0`), P0.0 datagram QSID & DNS-burst E2E, 4-way mixed-version interop | Pending live WAN throughput gate (`isp-a-wan`) and multi-platform socket buffer verification (Windows/macOS/Android). |
| **Shared L1+L2 Session & Egress Admission Semaphores + `ResourceProfile`** (`SmallVps` / `StandardVps` / `PerformanceVps`) | `crates/leshiy-core/src/resource_profile.rs`, `crates/leshiy/src/server.rs`, `crates/leshiy-reality/src/server.rs`, `crates/leshiy-quic/src/server.rs` | **`Beta (Lab-Verified)`** | Unit/integration tests enforcing shared L1+L2 concurrency counts (`SmallVps`: 128 sessions / 256 egress) and `4 MiB` per-session L2 mux inbound buffer ceiling | Semaphores bound concurrent object counts rather than proving an absolute full-load host RSS ceiling; requires 7-day `production_vps_nodes` soak on a `1 vCPU / 2 GiB` VPS under combined L1+L2 traffic. |
| **Predictable Auto Mode (`ConnectionManager` staggered racing, verified stream checks, directional passive goodput, telemetry)** | `crates/leshiy-client/src/connection_manager.rs`, `ladder.rs`, `transport.rs`, `apps/gui/src-tauri/src/telemetry.rs` | **`Beta (Lab-Verified)`** | Unit + loopback E2E (`reliability_and_roaming_e2e`, `reality_adapter_e2e`) covering `600 ms` stagger, `45 s` soft uncertainty vs `10 min` blackout, epoch/generation guards, directional goodput | Lab/unit verified only — recommended daily transport remains explicit QUIC (L1) with L2 REALITY fallback until live 10/10 Ethernet Auto-mode validation & 72 h real-network roaming soak pass. |
| **`leshiy speedtest` v2, `leshiy doctor`, Live Server Metrics & `Supervisor`** | `crates/leshiy/src/speedtest.rs`, `doctor.rs`, `metrics.rs`, `crates/leshiy-client/src/supervisor.rs` | **`Beta (Lab-Verified)`** | Speedtest v2 upload attestation, concurrent POST, JSON v2 schema & cancel-safe teardown tests; `supervisor_lifecycle` & telemetry unit tests | Needs 7-day production VPS soak (`production_vps_nodes`) and live WAN validation (`isp-a-wan`). |
| **`EndpointSelector` Multi-Server Failover & Live `server_ip` Route Sync** | `crates/leshiy-client/src/health/`, `reconnect.rs`, `crates/leshiy-tun/src/route_plan.rs` | **`Beta (Lab-Verified)`** | Unit tests (scoring, cooldown decay, persistence) + `reliability_and_roaming_e2e` + `route_plan` diff tests | Cooldown thresholds and live mid-session failover need 72 h / 7 d field calibration on real multi-VPS deployments. |
| **4-Mode OS Kill Switch (`Off`/`Session`/`AlwaysOn`/`Strict`) & Safe TUN MTU (`1340`) + DNS `AAAA`-Guard** | `crates/leshiy-tun/src/sys/`, `dns_guard.rs`, `engine.rs`, `crates/leshiy-helper/src/runner.rs` | **`Beta (Lab-Verified)`** | `route_plan` policy tests, `dns_guard` unit tests, `duplex_dispatch` | Requires real-host packet-capture leak audits (`tcpdump`/Wireshark) during tunnel drops, sleep/wake, captive portals, and Windows 11 WFP (`win11-client-tun`). |
| **Encrypted Split-Profile Store & Desktop 1-Click Reconnect Apply Tracking (`SettingsApplyStatus`)** | `crates/leshiy-client/src/profile.rs`, `apps/gui/src-tauri/src/settings.rs`, `apps/android/.../SplitStore.kt` | **`Beta (Lab-Verified)`** | Rust (`profile`, `settings`) & Android (`SplitRouteHardeningTest`) unit tests; GUI `desktop-ci` builds | Keystore/keychain edge cases, OS upgrades, and profile migration rollback need multi-device field validation. |
| **L1:** QUICv2 (RFC 9369, `0x6b3343cf`) + HKDF/HMAC Port Hopping (`20000–40000`) + Streaming `GF(2^8)` RS-FEC | `crates/leshiy-quic/src/quicv2.rs`, `hopping.rs`, `fec.rs` | **`Beta (Lab-Verified)`** | Unit tests (1–2 erasure recovery, bypass `P=0`) + `leshiy-tspu-lab` `quicv1-block` | Requires `nftables` range redirect on Entry VPS; carrier NAT traversal, 420 s ban recovery, and mobile RS-FEC battery/CPU overhead need live field testing. |
| **L2:** Coherent PQ/Classic TLS Profiles + Anti-Flap Shield + Rootless Desync + Aparecium/Self-Steal + Early Padding + Keepalive Jitter + VIP QoS | `crates/leshiy-tls/src/fingerprint.rs`, `desync.rs`, `crates/leshiy-core/src/shaping.rs`, `scripts/server-hardening/setup-self-steal.sh` | **`Beta (Lab-Verified)`** | `leshiy-tls` `acceptance.rs`, `aegis_reality_e2e`, `leshiy-tspu-lab` (`pq-2seg-drop`, `siberian-burst`, `sni-unfrag-rst`, `aparecium-probe`), ShellCheck + `--dry-run` | Browser JA4 profiles evolve over time; real ISP TCP reassembly and ML-classifier resistance are not field-proven. |
| **Entry Isolation:** `BlackholeEgress` + `aegis-server-harden.sh` (`table inet leshiy_aegis`) | `crates/leshiy-reality/src/egress.rs`, `scripts/server-hardening/aegis-server-harden.sh` | **`Beta (Lab-Verified)`** | `BlackholeEgress` tests; `bash -n`, ShellCheck, `--dry-run`, auto SSH detection & rollback dry-run | Always run `--dry-run` on target VPS kernel (stripped containers may lack `nft_redir`/`nft_log`). |
| **Local TSPU-2026 & Regression Lab (`leshiy-tspu-lab`)** | `crates/leshiy-tspu-lab` | **`Beta (Lab-Verified)`** | 8 TSPU scenarios + `phase10_regression_matrix` (`5/5` fast, **80/80** release repeats, bounded 20-cycle stability loop) | Deterministic software/loopback model only — cannot guarantee parity with undocumented proprietary DPI hardware updates. |
| **Android 1-Tap 43-RU-Apps Anti-Ban Preset & Doze-Aware Keepalive** | `apps/android/` | **`Integrated`** | Kotlin JVM unit tests (`RuPresetAppsTest`, `AppsPresetUndoTest`, `SplitRouteHardeningTest`) + `android-ci` APK builds | Package names evolve over time; needs 72 h real-device validation across Android OEM battery managers (Xiaomi/Samsung/Honor). |
| **L3:** Session Continuity (`CAP_SESSION_RESUME`, `512 KiB` `RetransmitRing`, HMAC `Resume`) | `crates/leshiy-core/src/continuity.rs`, `session_lifecycle.rs`, `crates/leshiy-reality/src/session_registry.rs` | **`Experimental`** | Unit tests + `aegis_reality_e2e` + `leshiy-tspu-lab` `tcp-16kb-freeze` | Active lifecycle/eviction hardening tested in lab; memory & session churn behavior requires 7-day production soak. |
| **L3:** `<14 KiB` **Micro-Session Pool** (`CAP_MICRO_POOL`) | `crates/leshiy-reality/src/micro_pool.rs` | **`Experimental`** | `aegis_reality_e2e` + `leshiy-tspu-lab` `tcp-16kb-freeze` | **Major throughput/latency trade-off** (see §5). Strictly for surviving 16 KiB silent freezes, not bulk transfers. |
| **L4:** Multipath DNS Tunnel (`UDP/53` → `TCP/53` RFC 7766) + Ed25519 Fountain-Code Bootstrap | `crates/leshiy-dns` | **`Experimental`** | `leshiy-dns` unit tests (`auth.rs`, `fountain.rs`) + `leshiy-tspu-lab` `mobile-whitelist-dns` (50% loss + `TC=1`) | Very low throughput emergency channel; requires authoritative NS delegation and field testing against ISP resolver caching/rate limits. |
| **Kernel eBPF `SYN-ACK wsize` Desync** | `scripts/server-hardening/aegis_wsize_desync.bpf.c`, `Makefile` | **`Experimental`** | Buildable with `clang` + `make verify` on Linux 5.10+ | Requires root, cgroup v2 (`/sys/fs/cgroup`), kernel BPF `sock_ops` support, and live testing with real client stacks. |

---

## 4. Controlled Lab Results Reference (`aegis-lab-results-synthetic.json`)

All synthetic loopback `--release` measurements from Phases 02–10 are archived in **[`docs/benchmarks/aegis-lab-results-synthetic.json`](benchmarks/aegis-lab-results-synthetic.json)** (`schema_version: "2.0-synthetic-lab"`, `source: "linux_loopback_release_lab"`):

- **L2 Tail-Loss Elimination (`phase02`, `phase10`):** `131,072` B lost (`9` DATA frames overtaken by VIP `CLOSE`) → **`0` B lost** (`0` overtaken frames) in loopback lab tests. The archived `aegis-lab-results-synthetic.json` baseline recorded **80/80** (`20/20` each for `4 MiB` and `12 MiB` GET/POST @ `200 ms`), and the expanded Phase 10 CI release matrix validates **120/120** (`20/20` each across `4 MiB` GET/POST, `8 MiB` POST, `12 MiB` GET/POST, `16 MiB` GET) with **`0` lost bytes** and **`0` duplicated bytes**.
- **L2 Window & Threshold Scaling @ `200 ms` Emulated RTT (`phase05`, `phase06`, `phase10`):**
  - `256 KiB` window / `128 KiB` threshold baseline: `5.88 Mbps` median (`2 MiB` uniform)
  - `256 KiB` window / `64 KiB` threshold (adopted): `9.122 Mbps` (`+55.1%`; `32 KiB` rejected — extra control frames, zero gain)
  - `1 MiB` negotiated `CAP_EXTENDED_WINDOW` / `64 KiB` threshold (adopted): **`32.495 Mbps`** on `4 MiB` (`+255.9%` vs `256 KiB`/`64 KiB` baseline; `32.593–32.679 Mbps` on `4 MiB` 20x repeats; **`37.486–37.708 Mbps`** on `12 MiB` 20x repeats; **`65.108 Mbps`** on 2 concurrent streams + VIP probe) while keeping per-session L2 inbound mux buffers within the **`SmallVps` `4 MiB` per-session cap** (`2 MiB` window rejected for small-VPS memory budget; total multi-session host RSS headroom still requires live VPS soak).
- **L1 QUIC Window & UDP Socket Tuning @ `210 ms` Emulated RTT (`phase07`, `phase08`):**
  - Adopted `2 MiB` stream receive window + `16 MiB` bounded connection receive window + best-effort `2 MiB` `SO_RCVBUF` (`udp_send_buffer_size_bytes: null`): **`26.83 Mbps` DL (`+16.6%`)** / **`26.49 Mbps` UL (`+15.5%`)** single-stream, **`48.32 Mbps` (`+6.5%`)** 4-stream with lower max probe latency (**`298.1 ms`** vs `307.9 ms` baseline; `4 MiB` rejected after `406.7 ms` probe spike), and **`RcvbufErrors` `13 → 0`** on direct 5-run loopback bursts.
- **4-Way Interop, Long Bidi Transfers & Bounded Stability (`phase10`):**
  - Mixed-version interop (`old/old`, `old/new`, `new/old`, `new/new`) passed on L2 MUX and QUIC with `0` corrupted bytes; in real cross-binary `Connection: close` runs, strict `0`-loss is enforced on new-server pairs (`old/new`, `new/new`) while pre-fix legacy servers (`1632a9c0`) retain their known pre-Phase-02 tail truncation (`old/old`, `new/old`) and are classified separately in the provenance manifest.
  - Bidirectional `16 MiB + 137 B`, `32 MiB + 251 B`, and `64 MiB + 509 B` transfers passed with `0` corrupted bytes (`1410.44–1458.87 Mbps` aggregate on loopback).
  - Bounded 20-cycle burst/pause loop: `VmRSS` `10,192 → 10,196 KiB` (`+4 KiB`), FDs `18 → 18` (`0` leaks), `92/92` streams closed cleanly (explicitly **not** a 30–60 min real-clock soak).

---

## 5. Honest Trade-Off Analysis: `<14 KiB` Micro-Session Pool (L3)

The `<14 KiB` Micro-Session Pool (`CAP_MICRO_POOL`) targets a single, extreme censorship condition: middleboxes (`L4-25` / `L4-8`) that silently blackhole any TCP flow after roughly 16 KiB without sending `RST` or `FIN`.

Operators and users **must** understand its fundamental engineering trade-offs:

1. **Severe throughput reduction vs. L1/L2:** Every `<14 KiB` of application payload requires establishing a fresh TCP + REALITY TLS 1.3 carrier (`MICRO_POOL_MAX_DATA_CHUNK = 2048` B) and performing an authenticated `Resume`/`ResumeAck` swap. Even with pipelining/warming, paying full TCP + TLS handshake overhead every ~12–14 KiB caps sustained throughput to a small fraction of a normal L1/L2 stream. It is suitable for text messaging, SSH, web browsing, and API traffic — **not** 4K video streaming or multi-gigabyte downloads.
2. **Higher handshake CPU & connection churn:** Both client (mobile battery/CPU) and Entry VPS (`accept()` rate, X25519/ML-KEM key exchange, `SessionRegistry` lookups) perform substantially more cryptographic work per megabyte transferred.
3. **Interaction with anti-burst middleboxes ("Siberian wave"):** Rapidly opening fresh TLS connections risks tripping burst detectors (`> 3` `ClientHello` / `400 ms`). Leshiy-AEGIS mitigates this with `DEFAULT_MIN_HELLO_SPACING = 450 ms`, `DEFAULT_MAX_CONCURRENT_DIALS = 2`, and `sni_pool` rotation, which intentionally caps maximum rotation speed and further bounds peak L3 throughput.
4. **Status remains `Experimental`:** Until soak-tested on live cellular networks under active 16 KiB freeze enforcement, L3 should be treated as an automatic last-resort TCP survival fallback — **not** forced as a permanent default when L1 or L2 works normally.

---

## 6. Field-Testing Requirements (Promotion Gates to `Field Tested` and `Stable`)

No `Beta (Lab-Verified)`, `Integrated`, or `Experimental` AEGIS feature may be promoted to **`Field Tested`** or **`Stable`** until all six `not_run_in_sandbox` gaps are closed and verified with reproducible logs covering the five gates below:

1. **Real ISP Broadband & Mobile Networks (`live_residential_isp_wan`):**
   - At least 3 major mobile operators on LTE/5G (including IPv4-only and NAT64/464XLAT APNs) and at least 2 residential broadband ISPs.
   - Live 10/10 Ethernet Auto-mode verification confirming L1 QUIC preference without spurious failover, plus real-WAN L1/L2 throughput and latency measurements.
2. **Live Entry → Exit VPS Deployment (`production_vps_nodes`):**
   - Real operator-owned domain (4+ subdomains) with Self-Steal Nginx (`setup-self-steal.sh`), `aegis-server-harden.sh --role entry` (`table inet leshiy_aegis`), and external `leshiy-tspu-lab probe` verification.
   - Confirmed zero direct egress leakage (`[AEGIS-EGRESS-BLOCK]`) and clean `--uninstall` / `--rollback` recovery without disrupting SSH or unrelated firewall tables.
3. **Real-Device 72-Hour Continuous Roaming & Leak-Audit Gate (`windows_11_live_tun_and_gui`, `privileged_root_tun_helper_smoke`):**
   - Continuous **72-hour** client run across Linux (including `leshiy-helper` `root_smoke`), macOS, **Windows 11 (live Wintun + WFP + sleep/wake)**, and real Android phones (Wi-Fi ↔ LTE/5G handovers, Doze wake-ups, captive portals, and forced `EndpointSelector` failover).
   - Zero cleartext IP/DNS leaks verified via external packet capture under `KillSwitchMode::Strict` during abrupt tunnel drop, mid-session `server_ip` route sync, and dynamic resolver changes.
   - Clean encrypted split-profile persistence and recovery across app restarts and OS sleep cycles.
4. **Real-Clock 30–60 Min Bench Soak & 7-Day Production Soak Gate (`real_clock_30_to_60_min_soak`, required for `Stable`):**
   - Initial **30–60 minute** real-clock mixed-traffic bench soak with sleep/wake transitions, followed by a continuous **7-day** multi-user Entry → Exit soak on a `1 vCPU / 2 GiB` (`SmallVps`) VPS monitored via `leshiy metrics`, `leshiy doctor`, and `Supervisor` telemetry.
   - Bounded RSS memory growth, bounded file-descriptor count (`LimitNOFILE`), shared L1+L2 semaphore fairness, clean orphan-session eviction in `SessionRegistry`, zero stuck reconnect loops, and documented setup latency, throughput, p95 latency, RS-FEC recovery, and mobile battery drain.
5. **Auditable Documentation & Signed Release Update:**
   - Every status promotion in this matrix must reference the test date, signed release tag (e.g., `v2.0.0-rc.1` / `v2.0.0`), anonymized network/device summary (redacting real IPs/domains), and any newly discovered caveats.
