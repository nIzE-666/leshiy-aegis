# Changelog

All notable changes to **Leshiy-AEGIS** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.0.0-beta.1] - Unreleased

Planned first public beta of **Leshiy-AEGIS**, forked from upstream [`bigunmd/leshiy`](https://github.com/bigunmd/leshiy) `v1.17.2` (`f2bc934`) under `AGPL-3.0-only`.

### Added

- **4-Tier Adaptive Transport Ladder (L1–L4):**
  - **L1:** QUICv2 / HTTP/3 carrier with optional UDP port hopping.
  - **L2:** REALITY TLS 1.3 transport with browser TLS/ClientHello fingerprint profiles and rootless TCP ClientHello desync.
  - **L3:** `<14 KiB` Micro-Session Pool designed for networks enforcing aggressive per-connection byte-volume cutoffs.
  - **L4:** Emergency DNS tunnel fallback for severely restricted networks.
- **Connection Orchestration (`ConnectionManager`):**
  - Staggered, bounded-concurrency transport racing across candidate tiers.
  - Structured per-candidate `CandidateStatus` telemetry and verified first-stream tier confirmation.
  - Soft 45-second `udp_uncertain` re-probe state so transient UDP blackouts or packet loss do not permanently blacklist L1 QUIC.
- **Multi-Server Failover (`EndpointSelector`):**
  - TiredVPN-inspired adaptive endpoint selector combining EWMA latency/error health scoring, cooldown windows, and anti-flap hysteresis.
  - Separated directional passive goodput history (download vs. upload) with per-stream vote deduplication and atomic network-epoch guards.
- **4-Mode Kill Switch:**
  - `Off`, `Session`, `AlwaysOn`, and `Strict` Kill Switch modes across CLI and Desktop (`leshiy-helper`) to block cleartext traffic leaks on drop or reconnect, complemented by Android VPN lockdown integration.
- **Encrypted Split Profile Storage:**
  - Separates encrypted secret material (keys, credentials, tokens) at rest from non-sensitive display metadata.
- **Server Resource Profiles & Shared Admission Control:**
  - Added `ResourceProfile::SmallVps` (default, tuned for `1–2 GiB` VPS nodes with shared concurrency limits of 128 sessions / 256 egress slots, a `4 MiB` per-session accounted post-open L2 mux inbound buffer cap, and separate bounded pre-open early-data reservation budgets of `256 KiB`/64 chunks per stream, `1 MiB`/256 per session, and `4 MiB`/1,024 global), `ResourceProfile::StandardVps`, and `ResourceProfile::PerformanceVps`.
  - Wired shared L1+L2 session and egress admission semaphores across server listeners to bound total concurrent admission counts (worst-case host RSS headroom under full mixed load remains pending live VPS soak).
- **Verification & Diagnostics (`leshiy-tspu-lab` & `leshiy speedtest` v2):**
  - Added `leshiy-tspu-lab` deterministic DPI/censor simulation crate with `selftest` and a Phase 10 release regression matrix.
  - Upgraded `leshiy speedtest` to v2 with concurrent bidirectional throughput measurement, early-2xx POST handling, and cancel-safe teardown.
- **QUIC Telemetry & Client Observability:**
  - Added QUIC `ConnectionStats` telemetry, UDP socket-buffer / drop auditing, and Linux `/proc/net/snmp` `RcvbufErrors`/`SndbufErrors` exposition in the loopback-only Prometheus `/metrics` endpoint.
  - Surfaced active transport tier, candidate status, failover state, and directional throughput telemetry across Desktop GUI, native Android app, and CLI.

### Fixed

- Updated `etherparse` to `0.19.2` in the workspace and Tauri lockfiles for RUSTSEC-2026-0720 and RUSTSEC-2026-0721.
- Assigned disjoint monotonic numeric WiX 4th-component ranges (`alpha.N` → `N`, `beta.N` → `1000+N`, `rc.N` → `2000+N`, stable → `3000`; `2.0.0.1001` for `2.0.0-beta.1`) so Windows MSI bundles retain the beta marketing version without channel collisions.
- **Stable vs. Beta Update Channel Isolation:** Removed prerelease fallback from `parse_latest_server_tag` in `leshiy` CLI, `scripts/install.sh`, `scripts/install-client.sh`, and `scripts/leshiyctl` so beta/rc prereleases never leak into the default stable update channel when no stable `vX.Y.Z` release is published yet.
- **GitHub Actions Node.js 24 & CI Warnings:** Quoted `components: "rustfmt, clippy"` in `ci.yml` and `desktop-ci.yml`, upgraded all workflows to Node.js 24-compatible Actions (`checkout@v7`, `upload-artifact@v7`, `download-artifact@v8`, `setup-node@v7`, `setup-java@v6`, `pnpm/action-setup@v6`, `gradle/actions/setup-gradle@v6`, `action-gh-release@v3`, `docker/*@v4/@v7`, `tauri-action@v1`, `cosign-installer@v4.1.4`), removed the invalid `build-root-directory` input from `setup-gradle`, aligned Android NDK environment variables, and removed an unused `sha2` dependency warning in `leshiy-provision`.
- **Desktop Frontend Dependency Audit (`0` Vulnerabilities):** Removed the unused `shadcn` CLI dependency from `apps/gui/package.json` and updated `i18next`, `vite`, and transitive frontend packages via `pnpm@9` lockfile refresh, reducing `pnpm audit` advisories from 90 (3 critical) to 0.
- **P0 L2 MUX Frame Ordering, Tail-Loss, Capacity & Peer-Verification Hardening:** Prevented VIP control frames (`CLOSE`) from overtaking queued `DATA` frames on the same mux stream (`131,072` B → `0` B lost in loopback regression tests), closed concurrent `OPEN`-before-`DATA`/`FIN`/`CLOSE` ordering (`N3`), closed `pending_closes` dynamic reserve capacity / synchronous overflow closure / in-flight guard / 5 s non-saturated watchdog (`N1`) plus direct-CLOSE watchdog coverage (`R4-02`), bounded pre-open early-data reservations (`R4-03`) and queued-FIN/reset relay deadlines (`R4-01`), closed peer-confirmed backup verification with a 2 h TTL (`N6` — single UL no longer confirms a backup), and closed `build.rs` packed-ref → loose-ref rebuild triggers (`N9`). Verified in unit and loopback tests; live multi-day WAN/VPS soak and native Windows 11 Wintun testing remain pending.
- **P0 Negotiated Half-Close (`CAP_HALF_CLOSE` / `FIN`) & EOF/Error/Revocation Propagation:** Implemented capability-negotiated independent write half-close (`FrameType::Fin`) while preserving full wire compatibility with legacy peers, and fixed relay EOF, graceful-close error, and user-revocation propagation.
- **HTTP/3 Datagram Quarter-Stream-ID Encoding:** Upgraded to `h3 0.0.9`, `h3-quinn 0.0.12`, and `h3-datagram 0.0.3` to fix `h3-datagram 0.0.2` discarding the encoded quarter-stream-id buffer on UDP-over-QUIC datagrams.
- **Windows Firewall & Failover Routing:** Fixed Windows Firewall rule restoration, `Strict` Kill Switch enforcement, and pre-dial failover endpoint route handling (live Windows 11 Wintun/`ipstack` half-close & sleep/wake validation remains pending real hardware testing).
- **Android Updater SemVer & Canonical `versionCode` Collision Guard:** Fixed prerelease SemVer ordering (so `2.0.0-beta.1` compares properly against stable `2.0.0` and subsequent betas), replaced silent upper clamping in Gradle `versionCode` generation with explicit build-time range checks, and enforced strictly canonical lowercase dot-separated prerelease tags (`alpha.<N>`, `beta.<N>`, `rc.<N>`, rejecting `beta1`/`BETA.1`) across `build.gradle.kts` and `android-release.yml` (signed in-place APK upgrade/rollback verification on real devices remains pending).
- **Fail-Closed Downgrade Protection, Build Provenance & Unified Release Gates:** Made SemVer 2.0.0 downgrade protection fail-closed on unparseable/unknown versions in `leshiy` (`lifecycle.rs`, aligning `validate_version` with `SemVer::parse`) and `scripts/leshiyctl` (never bypassing target SemVer syntax with `--allow-downgrade`, comparing numeric SemVer identifiers via exact digit-string ordering instead of float64, verifying running container `--version` or installed container/image OCI labels instead of trusting stale `install.json` alone, and persisting `install.json` only after confirming container startup); fixed `crates/leshiy/build.rs` packed-ref → loose-ref rebuild triggers (`N9`); hardened Phase 10 JSON and log validation across Rust (`phase10_regression_matrix.rs`) and CI/release workflows (`ci.yml`, `release.yml`, `desktop-release.yml`, `android-release.yml`) with duration/speed and mandatory `transfer_duration_ms` checks, sequential probe pacing (`400 ms` conservative margin below the `500 ms` probe sleep), `u64` integer bounds and probe-count sanity limits, explicit `platform`-aware RSS/FD rules, exact `92/92` stability accounting, 120-line log completeness and log-vs-JSON cross-checking, and atomic summary and cross-binary manifest writes; and gated all three release workflows on tag-vs-manifest verification (including disjoint monotonic WiX 4th-component ranges), full green `ci.yml` + verified Phase 10 long-matrix artifacts for `github.sha`, pre-push Docker `--version`/commit-SHA/OCI-label verification gated on CLI build jobs, pre-upload Desktop MSI + NSIS + DEB + macOS version verification (publishing drafts only after every platform check passes), and unsigned Android APK segregation.
- **CI Security & Release Artifact Hygiene:** Tightened workflow secret scoping, shortened Android debug CI artifact retention to 14 days, and eliminated unnecessary Linux desktop bundle artifact bloat.
- **Privacy & Repository Hygiene:** Replaced real/public IP literals in test fixtures with RFC 5737 documentation addresses and removed personal maintainer email from [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

### Performance

> All figures below were measured in the **Linux loopback `--release` lab (`leshiy-tspu-lab`)** under deterministic simulated RTT/loss conditions. They are **not** real-WAN throughput claims.

- **L2 REALITY Mux Throughput & Flow Control:**
  - Lowered the L2 `WindowUpdate` refill threshold from `128 KiB` to `64 KiB`, delivering **+55.1%** throughput at `200 ms` simulated RTT.
  - Added negotiated `1 MiB` per-stream receive windows (`CAP_EXTENDED_WINDOW`), sustaining **32.665–38.780 Mbps** single-stream throughput across **120/120** repeated CI loopback runs (`4–16 MiB` GET/POST; expanding the initial `80/80` archived baseline) at `200 ms` simulated RTT with **0 lost or duplicate bytes**, while remaining within the `SmallVps` `4 MiB` per-session accounted post-open L2 inbound buffer cap (with pre-open early stream data bounded separately by per-stream/session/global reservation budgets).
- **L1 QUIC Transport Buffer Tuning:**
  - In the archived Phase 08 loopback experiment (`2 MiB` stream receive window, `16 MiB` connection receive window cap, best-effort `2 MiB` `SO_RCVBUF`, and `SO_SNDBUF = None`), loopback lab throughput improved by **+16.6% download / +15.5% upload** and Linux loopback UDP `RcvbufErrors` dropped from **13 → 0** (strictly a loopback receive-buffer result — not evidence of VPS `SndbufErrors` reduction). Current `aegis_default` code additionally requests a best-effort **`2 MiB` `SO_SNDBUF`** on both client and server, whose real-WAN/VPS effect remains pending live field A/B verification.

### Known Limitations (Beta)

- **Real-WAN, Live Windows 11 Wintun/`ipstack`, & Production `SmallVps` Soak Pending:** Short WSL2 Linux TUN live tests are distinct from native Windows Wintun; multi-region real-WAN testing (including Auto-mode validation), the upcoming live Windows 11 native Wintun/`ipstack 1.0.0` half-close/delayed-reply & sleep/wake pilot, and multi-day `1 vCPU / 2 GiB` VPS RSS soak testing have not yet been completed.
- **No iOS Client:** A native iOS application is not yet implemented.
- **No Independent Security Audit:** Leshiy-AEGIS extensions have not undergone an independent third-party security audit (see [`SECURITY.md`](SECURITY.md)).
- **Unsigned Prerelease Artifacts:** Beta and CI build artifacts are unsigned unless maintainer signing secrets (`minisign`, Windows code-signing certificate, Android release keystore) are configured in the release environment.

### Upstream Attribution

- Forked from [`bigunmd/leshiy`](https://github.com/bigunmd/leshiy) **`v1.17.2`** (commit `f2bc934`, `2026-11-10`) by Mikhail Bigun and contributors, licensed under **`AGPL-3.0-only`**. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for full upstream lineage, AGPL-3.0 §5(a) modification notices, and third-party attributions.
