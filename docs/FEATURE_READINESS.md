# Leshiy-AEGIS Feature Readiness Matrix

> **Purpose:** Provide an honest, auditable, evidence-based view of what in **Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`) is **Stable** vs. **Tested** vs. **Experimental**. Lab simulation and automated CI tests passing are **not** equivalent to multi-day field survival on real Russian ISP and mobile networks.

---

## 1. Readiness Status Definitions

Every feature is assigned exactly one of six progressive readiness levels. A component may only advance when the promotion gate for the next level is demonstrably satisfied.

| Status | Meaning | Required Evidence |
| --- | --- | --- |
| **`Experimental`** | Early-stage or high-trade-off mechanism. Wire format, parameters, or performance characteristics may still change; **not** recommended as a blind default without understanding trade-offs. | Prototype/implementation exists; may pass unit/lab tests, but has material performance, stability, or operational caveats. |
| **`Implemented`** | Core logic exists in the repository with unit tests, but is not yet wired across all user-facing runtime paths or lacks full end-to-end integration tests. | Compiles cleanly under `cargo clippy --locked -- -D warnings` with unit tests. |
| **`Integrated`** | Wired into client/server/app runtime paths (CLI, daemon, GUI, or Android) and selectable via config or automatic policy. | End-to-end build/packaging succeeds and feature is reachable in the shipped runtime. |
| **`Tested`** | Verified by automated integration/E2E tests and/or deterministic loopback censorship simulations (`leshiy-tspu-lab`) in CI (`cargo test --all --locked`), **without** systematic live RU ISP/mobile field verification yet. | Passing automated E2E / simulator / dry-run verification in CI. |
| **`Field Tested`** | Verified on real-world production networks (including Russian residential broadband and/or mobile LTE/5G operators) with documented measurements and failure analysis, including 72 h / 7 d soak runs. | Reproducible field test logs across real ISPs/carriers + real VPS deployments. |
| **`Stable`** | Mature core with strong automated coverage, safe defaults, clean operational rollback, and proven day-to-day reliability. | Upstream/fork production track record + zero known critical lifecycle/security gaps + passed 72 h / 7 d real-device soak gates. |

---

## 2. Executive Separation: `Stable` vs. `Tested` vs. `Experimental`

### Safe Daily Baseline (`Stable`)
- Base **REALITY TLS 1.3** tunnel & borrowed-site camouflage (`leshiy-tls`, `leshiy-reality`, inherited from `bigunmd/leshiy` v1.17.2)
- Base **HTTP/3-over-QUIC v1** transport & CONNECT-UDP datagrams (`leshiy-quic`)
- **`Entry → Exit` cascade connector**, SQLite multi-user management, and `leshiy` CLI/systemd lifecycle (`leshiy`, `leshiy-reality`, `leshiy-quic`)
- Base **cross-platform TUN VPN engine** & privileged `leshiy-helper` IPC (`leshiy-tun`, `leshiy-helper`)
- **Hardened supply-chain & signed release pipeline:** workspace + Desktop GUI (`apps/gui/src-tauri`) `cargo-deny` audits with review-dated `deny.toml` exceptions, fail-closed Stable `minisign` signing in `release.yml`, fork-owned `AEGIS_MINISIGN_PUBKEY` (eliminating upstream `bigunmd` trust), private-repo `GITHUB_TOKEN` installer support, and `check-latest-pointer.sh`

### Lab-Verified AEGIS Hardening & Wave 3/4 Runtime Integrations (`Tested` / `Integrated` — Pending 72 h / 7 d Real-Device Field Soak)
- **L1:** QUICv2 (RFC 9369) + HMAC Port Hopping (`20000–40000`) + Streaming `GF(2^8)` RS-FEC + Happy Eyeballs v2 dual-stack racer
- **L2:** Coherent PQ/Classic TLS profiles (`yandex`, `chrome_*`, `firefox_*`), Anti-Flap Shield, Rootless Userspace Desync, Aparecium active-probe hardening + Self-Steal Nginx, Early Padding, Keepalive Jitter, VIP QoS
- **Adaptive Ladder & Runtime Orchestration (Wave 3/4):**
  - `ConnectionManager` wired into `RealTransport` (structured failure classification + automatic carrier/tier orchestration)
  - `EndpointSelector` (health scoring, cooldowns, persistent history, multi-endpoint failover) wired into `ReconnectingTunnel`
  - 4-tier `AegisTier` fallback ladder & `NetworkProfileCache`
- **Strict Kill Switch & Live Routing (Wave 3/4):**
  - OS-enforced `KillSwitchMode` (`Off` / `Session` / `AlwaysOn` / `Strict`) with native firewall rules (`nftables` Linux, `pf` macOS, WFP Windows) + dynamic DNS resolver enforcement
  - Live `server_ip` route synchronization (`RoutePlan::update_server_ip`) on roaming / multi-endpoint failover
  - TUN safe MTU (`1340`) + local DNS `AAAA`-Guard
- **Client Persistence, Observability & Supervision (Wave 3/4):**
  - Encrypted split-profile store (Desktop GUI, CLI client, Android)
  - Live server metrics (`MetricsCollector` / `leshiy metrics`), `leshiy doctor`, `leshiy speedtest`, desktop telemetry, and continuous runtime supervision (`Supervisor`)
  - Android 1-tap 43-RU-apps anti-ban preset (with undo) + Doze-aware keepalive (`Integrated`)
- **Entry Hardening:** `BlackholeEgress` + `aegis-server-harden.sh` (`nftables` `Ingress ≠ Egress`, auto SSH port detection, pre-apply backup, `ERR` rollback)
- **Simulator:** Local deterministic TSPU-2026 & roaming/reliability simulator (`leshiy-tspu-lab`, 8 censorship scenarios + roaming/failover suite)

### Explicitly `Experimental` (Understand Trade-Offs Before Relying on Them)
- **L3:** Session Continuity (`CAP_SESSION_RESUME`, 512 KiB `RetransmitRing`, HMAC `Resume`/`ResumeAck`)
- **L3:** `<14 KiB` **Micro-Session Pool** (`CAP_MICRO_POOL`) — **significant throughput/RTT trade-off** (see §4)
- **L4:** **Multipath DNS Tunnel** (`UDP/53` → `TCP/53` RFC 7766) + **Ed25519 Fountain-Code Bootstrap** (`leshiy-dns`) — emergency low-bandwidth survival only
- **Kernel Desync:** **eBPF `SYN-ACK wsize` desync** (`scripts/server-hardening/aegis_wsize_desync.bpf.c`) — Linux 5.10+ / cgroup v2 kernel-specific

---

## 3. Detailed Feature Readiness Matrix

| Feature / Subsystem | Crate / Path | Status | Current Verification | Known Caveats & Remaining Gates |
| --- | --- | --- | --- | --- |
| REALITY TLS 1.3 handshake, AEAD framing & camouflage passthrough | `crates/leshiy-tls`, `crates/leshiy-reality` | **`Stable`** | Inherited from `bigunmd/leshiy` v1.17.2; full unit + E2E (`reality_e2e`, `passthrough`, `handshake_pair`) | No independent third-party cryptographic audit. |
| HTTP/3 over QUIC (v1) + RFC 9298 CONNECT-UDP datagrams | `crates/leshiy-quic` | **`Stable`** | `quic_e2e`, `connector_e2e` | QUICv1 on fixed UDP/443 is actively targeted by 2026 RU TSPU; use L1 QUICv2 + Port Hopping where needed. |
| `Entry → Exit` cascade connector & SQLite user store | `crates/leshiy-reality`, `crates/leshiy-quic`, `crates/leshiy` | **`Stable`** | `connector_e2e`, `user_enforcement`, `quickstart` | Requires two VPS nodes for strict `Ingress ≠ Egress` isolation. |
| Cross-platform TUN VPN engine & `leshiy-helper` privilege separation | `crates/leshiy-tun`, `crates/leshiy-helper` | **`Stable`** | `duplex_dispatch`, `root_smoke`, workspace CI (Linux + macOS) | Windows Wintun runtime verified in `desktop-ci`; Linux/macOS root flows require privileges. |
| Supply-chain CI & fail-closed signing (`cargo-deny` workspace + Desktop GUI, `--locked`, SBOM, ShellCheck, `AEGIS_MINISIGN_PUBKEY`, private-repo `GITHUB_TOKEN`) | `.github/workflows/`, `deny.toml`, `scripts/` | **`Stable`** | Automated in `ci.yml` (root + `apps/gui/src-tauri`), `release.yml`, `verify-release-pointer.yml`, `check_latest_pointer_test.sh`, `smoke_install.sh` | Fork Stable releases (`v2.0.0`) require maintainer `MINISIGN_SECRET_KEY` + `MINISIGN_PUBKEY` secrets (fail-closed; see `scripts/RELEASE.md`). Third-party action `@vN` tags should be pinned to commit SHAs before broad production rollout. |
| **`ConnectionManager` wired into `RealTransport` & Happy Eyeballs v2** | `crates/leshiy-client/src/connection_manager.rs`, `transport.rs`, `failure.rs`, `crates/leshiy-quic/src/happy_eyeballs.rs` | **`Tested`** | Unit tests + `reliability_and_roaming_e2e` + `reality_adapter_e2e` | Wired into live transport dial path; requires 72 h real-device Wi-Fi ↔ LTE/5G roaming soak to verify failure classification under real carrier packet loss & NAT rebinding. |
| **`EndpointSelector` wired into `ReconnectingTunnel`** (health scoring, cooldowns & failover) | `crates/leshiy-client/src/health/`, `reconnect.rs` | **`Tested`** | Unit tests (scoring, cooldown decay, persistence) + `reliability_and_roaming_e2e` | Multi-VPS endpoint switching and cooldown thresholds require 72 h / 7 d field calibration against real ISP brownouts and gray-blocking. |
| **Strict Kill Switch (OS firewall: `nftables` / `pf` / WFP + dynamic resolver enforcement) & Live `server_ip` Route Sync** | `crates/leshiy-tun/src/route_plan.rs`, `crates/leshiy-tun/src/sys/`, `crates/leshiy-helper/src/runner.rs` | **`Tested`** | `route_plan` policy/diff tests, `duplex_dispatch`, `root_smoke` | Must pass real-host packet-capture leak audits (`tcpdump` / Wireshark) during abrupt tunnel drop, sleep/wake, captive portals, and mid-session `server_ip` failover on Linux, macOS, and Windows before `Stable`. |
| **Encrypted Split-Profile Store** (Desktop GUI, CLI client & Android) | `crates/leshiy-client/src/profile.rs`, `apps/gui/src-tauri/src/settings.rs`, `apps/android/.../SplitStore.kt` | **`Tested`** | Unit tests across Rust (`profile`, `settings`) & Android (`SplitRouteHardeningTest`) | Keystore/keychain edge cases, OS upgrades, and profile migration rollback need multi-device field validation before `Stable`. |
| **Live Server Metrics, `doctor` / `speedtest` Diagnostics & Continuous Runtime Supervision** | `crates/leshiy/src/metrics.rs`, `server.rs`, `doctor.rs`, `speedtest.rs`, `crates/leshiy-client/src/supervisor.rs`, `apps/gui/src-tauri/src/telemetry.rs` | **`Tested`** | `supervisor_lifecycle`, CLI smoke & telemetry unit tests | 7-day production VPS soak required to validate memory/FD ceilings, session registry reaping, and metric overhead under real concurrent users. |
| **L1:** QUICv2 (RFC 9369, `0x6b3343cf`) + HKDF/HMAC Port Hopping (`20000–40000`) | `crates/leshiy-quic/src/quicv2.rs`, `hopping.rs` | **`Tested`** | Unit tests + `leshiy-tspu-lab` `quicv1-block` | Requires `nftables` range redirect on Entry VPS; real-carrier NAT traversal and 420 s 4-tuple ban recovery need live RU field testing. |
| **L1:** Streaming Adaptive `GF(2^8)` Reed-Solomon FEC (`K=2..8, P=0..2`) | `crates/leshiy-quic/src/fec.rs` | **`Tested`** | Unit tests (1–2 erasure recovery, bypass mode `P=0`) | Parity overhead (`12.5%–50%` when active) and mobile CPU/battery impact under bursty LTE loss need real-network profiling. |
| **L2:** Coherent PQ (`yandex`, `chrome_pq`, `firefox_pq`) & Classic (`chrome_classic`, `firefox_classic`) TLS profiles + Anti-Flap Shield | `crates/leshiy-tls/src/fingerprint.rs`, `crates/leshiy-client/src/ladder.rs` | **`Tested`** | `leshiy-tls` `acceptance.rs` + `leshiy-tspu-lab` `pq-2seg-drop` & `siberian-burst` | Browser TLS fingerprints evolve with browser releases; TSPU JA4 rules can shift without notice. |
| **L2:** Rootless Userspace DPI Desync (`tls_record_split`, `tcp_write_split`, `combined`) | `crates/leshiy-tls/src/desync.rs` | **`Tested`** | Unit tests + `leshiy-tspu-lab` `sni-unfrag-rst` | `tcp_write_split` adds ~10 ms dial latency; real-world DPI TCP-reassembly behavior varies per ISP/region. |
| **L2:** Aparecium active-probe hardening + Self-Steal Nginx (`setup-self-steal.sh`) | `crates/leshiy-reality`, `scripts/server-hardening/setup-self-steal.sh` | **`Tested`** | `leshiy-tspu-lab` `aparecium-probe`, `probe` CLI, `shellcheck` + `--dry-run` | Requires operator-owned domain (4+ subdomains) and live Let's Encrypt cert provisioning on Entry VPS. |
| **L2:** Bidirectional Early Padding + Keepalive Jitter (`±35%`) + VIP QoS (`CAP_QOS_VIP`) | `crates/leshiy-core/src/shaping.rs`, `mux.rs` | **`Tested`** | `leshiy-core` unit tests + `aegis_reality_e2e` | Modest initial handshake bandwidth overhead (12 frames × 64..768 B); resistance against real ISP ML classifiers is not field-proven. |
| **Adaptive 4-Tier Ladder & `NetworkProfileCache`** (`L1 → L2 → L3 → L4`) | `crates/leshiy-client/src/ladder.rs` | **`Tested`** | `aegis_ladder_e2e`, `full_aegis_ladder_e2e` | Cache TTLs (`10m` UDP dead, `2h` 16 KiB cut, `120s` freeze cooldown) and freeze corridor (`10–32 KiB` / `4s` stall) need empirical calibration on live RU networks. |
| **Entry Isolation:** `BlackholeEgress` + `aegis-server-harden.sh` (`Ingress ≠ Egress`) | `crates/leshiy-reality/src/egress.rs`, `scripts/server-hardening/aegis-server-harden.sh` | **`Tested`** | `BlackholeEgress` tests; `aegis-server-harden.sh` verified via `bash -n`, `shellcheck`, `--dry-run`, `unshare -Urn nft -c -f`, auto SSH detection & rollback dry-run | Must be validated with `--dry-run` on target VPS kernel (especially stripped containers lacking `nft_redir`/`nft_log`). |
| **TUN Safe MTU (`1340`) & Local DNS `AAAA`-Guard** | `crates/leshiy-tun/src/dns_guard.rs`, `engine.rs` | **`Tested`** | `leshiy-tun` unit tests | Needs live validation on IPv6-only / NAT64 / 464XLAT Russian cellular networks. |
| **Android 1-Tap 43-RU-Apps Anti-Ban Preset & Doze-Aware Keepalive** | `apps/android/` | **`Integrated`** | Built & Kotlin unit-tested in `android-ci` (`RuPresetAppsTest`, `AppsPresetUndoTest`, `SplitRouteHardeningTest`) | App package names change over time; requires 72 h real-device validation across Android OEM battery managers (Xiaomi/Samsung/Honor) and RU banking apps. |
| **Local TSPU-2026 & Roaming Simulator (`leshiy-tspu-lab`)** | `crates/leshiy-tspu-lab` | **`Tested`** | All 8 TSPU scenarios + `reliability_and_roaming_e2e` run on loopback | Deterministic software model only — cannot guarantee parity with undocumented proprietary TSPU hardware updates. |
| **L3:** Session Continuity (`CAP_SESSION_RESUME`, 512 KiB `RetransmitRing`, HMAC `Resume`) | `crates/leshiy-core/src/continuity.rs`, `crates/leshiy-core/src/session_lifecycle.rs`, `crates/leshiy-reality/src/session_registry.rs` | **`Experimental`** | Unit tests + `aegis_reality_e2e` + `leshiy-tspu-lab` `tcp-16kb-freeze` | Active lifecycle/eviction hardening verified in unit/lab tests; memory & session eviction under heavy real-world churn require 7-day soak testing. |
| **L3:** `<14 KiB` **Micro-Session Pool** (`CAP_MICRO_POOL`) | `crates/leshiy-reality/src/micro_pool.rs` | **`Experimental`** | `aegis_reality_e2e` + `leshiy-tspu-lab` `tcp-16kb-freeze` | **Major throughput/latency trade-off** (see §4). Intended strictly for surviving 16 KiB silent freezes, not bulk high-throughput traffic. |
| **L4:** Multipath DNS Tunnel (`UDP/53` → `TCP/53` RFC 7766) + Ed25519 Fountain-Code Bootstrap | `crates/leshiy-dns` | **`Experimental`** | `leshiy-dns` unit tests (including `auth.rs`) + `leshiy-tspu-lab` `mobile-whitelist-dns` (50% loss + `TC=1`) | Very low throughput emergency channel; requires authoritative NS delegation and field validation against ISP recursive resolver rate limits/caching. |
| **Kernel eBPF `SYN-ACK wsize` Desync** | `scripts/server-hardening/aegis_wsize_desync.bpf.c`, `Makefile` | **`Experimental`** | C/eBPF buildable with `clang` + `make verify` on Linux 5.10+ | Requires root, cgroup v2 (`/sys/fs/cgroup`), kernel BPF `sock_ops` support, and live testing with unmodified iOS/Android/Windows clients. |

---

## 4. Honest Trade-Off Analysis: `<14 KiB` Micro-Session Pool (L3)

The `<14 KiB` Micro-Session Pool (`CAP_MICRO_POOL`) is designed for a single, extreme censorship condition: TSPU middleboxes (`L4-25` / `L4-8`) that silently blackhole any TCP flow after roughly 16 KiB without sending `RST` or `FIN`.

Operators and users **must** understand its fundamental engineering trade-offs:

1. **Severe throughput reduction vs. L1/L2:** Every `<14 KiB` of application payload requires establishing a fresh TCP + REALITY TLS 1.3 carrier (`MICRO_POOL_MAX_DATA_CHUNK = 2048` B) and performing an authenticated `Resume`/`ResumeAck` swap. Even with pipelining/warming, paying full TCP + TLS handshake overhead every ~12–14 KiB caps sustained throughput to a small fraction of a normal L1/L2 stream. It is suitable for text messaging, SSH, web browsing, and API traffic — **not** 4K video streaming or multi-gigabyte file downloads.
2. **Higher handshake CPU & connection churn:** Both client (mobile battery/CPU) and Entry VPS (`accept()` rate, X25519/ML-KEM key exchange, `SessionRegistry` lookups) do substantially more cryptographic work per megabyte transferred.
3. **Interaction with anti-burst middleboxes ("Siberian wave"):** Rapidly opening fresh TLS connections risks tripping burst detectors (`> 3` `ClientHello` / 400 ms). Leshiy-AEGIS mitigates this with `DEFAULT_MIN_HELLO_SPACING = 450 ms`, `DEFAULT_MAX_CONCURRENT_DIALS = 2`, and `sni_pool` rotation, which intentionally caps maximum rotation speed (and therefore further bounds peak L3 throughput).
4. **Status remains `Experimental`:** Until soak-tested on live Russian LTE/5G networks under active 16 KiB freeze enforcement, L3 should be treated as an automatic last-resort TCP survival fallback — **not** forced as a permanent default when L1 or L2 works normally.

---

## 5. Field-Testing Requirements (Promotion Gates to `Field Tested` and `Stable`)

No `Tested`, `Integrated`, or `Experimental` AEGIS feature (including Wave 3/4 runtime integrations) may be promoted to **`Field Tested`** or **`Stable`** until verified with reproducible logs on real devices and production networks covering all five gates below:

1. **Real Russian mobile & residential networks:**
   - At least 3 major RU mobile operators (e.g., MTS, MegaFon, Beeline, T2/Tele2) on LTE/5G, including IPv4-only and NAT64/464XLAT APNs.
   - At least 2 RU residential broadband ISPs (e.g., Rostelecom, Dom.ru, MTS Home, MGTS).
2. **Live Entry → Exit VPS deployment:**
   - Real operator-owned domain (4+ subdomains) with Self-Steal Nginx (`setup-self-steal.sh`), `aegis-server-harden.sh --role entry`, and external `leshiy-tspu-lab probe` verification.
   - Confirmed zero direct egress leakage (`[AEGIS-EGRESS-BLOCK]`) and clean `--uninstall` / `--rollback` recovery without disrupting SSH or unrelated firewall tables.
3. **Real-Device 72-Hour Continuous Roaming & Leak-Audit Gate (Desktop + Android):**
   - Continuous **72-hour** client run across Linux, macOS, Windows (Wintun + WFP), and real Android phones (covering Wi-Fi ↔ LTE/5G handovers, sleep/wake, Android Doze wake-ups, captive portals, and forced `EndpointSelector` failover).
   - Zero cleartext IP/DNS leaks verified via external packet capture under `KillSwitchMode::Strict` during sudden server kill, mid-session `server_ip` route sync, and dynamic resolver changes.
   - Clean encrypted split-profile persistence and recovery across app restarts and OS sleep cycles.
4. **7-Day Production Server & Client Reliability Soak Gate (Required for `Stable`):**
   - Continuous **7-day** multi-user Entry → Exit soak test monitored via live `leshiy metrics`, `leshiy doctor`, and continuous `Supervisor` telemetry.
   - Bounded RSS memory growth, bounded file-descriptor count (`LimitNOFILE`), clean orphan-session eviction in `SessionRegistry`, zero stuck reconnect loops, and absence of secondary `/32` IP or JA4 throttling penalties.
   - Documented connection setup time, sustained throughput, p95 latency, RS-FEC packet-loss recovery, and mobile battery drain.
5. **Auditable Documentation Update:**
   - Every status promotion in this matrix must reference the test date, signed release tag (e.g. `v2.0.0-rc.1` / `v2.0.0`), network/device summary (redacting sensitive IPs/domains), and any newly discovered caveats.
