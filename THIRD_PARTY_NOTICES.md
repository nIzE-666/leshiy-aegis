# Third-Party Notices and Attributions

**Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`) is distributed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**. See [`LICENSE`](LICENSE) for the full license text.

This document records upstream code lineage, architectural and algorithmic attributions, conceptual references, and license notices for third-party projects that informed Leshiy-AEGIS.

---

## 1. Upstream Codebase (Direct Fork Lineage)

### `bigunmd/leshiy`
- **Repository:** <https://github.com/bigunmd/leshiy>
- **Author / Copyright:** Mikhail Bigun and contributors
- **License:** `AGPL-3.0-only`
- **Base version:** `v1.17.2`
- **Relationship:** Direct upstream fork base. Leshiy-AEGIS builds directly on `bigunmd/leshiy`'s pure-Rust architecture (`#![forbid(unsafe_code)]` in core crates), REALITY TLS 1.3 handshake and camouflage engine, HTTP/3-QUIC carrier, `Entry → Exit` cascade connector, cross-platform TUN engine, privileged helper daemon, desktop GUI, native Android client, and signed release pipeline. All modifications and additions in Leshiy-AEGIS remain licensed under `AGPL-3.0-only` in full compliance with the upstream license.

---

## 2. Architectural & Algorithmic Attributions (Clean-Room Rust Reimplementations / Design References)

The projects below were **not** vendored or copied verbatim into this repository. Instead, their public designs, state-machine patterns, or algorithms served as engineering inspiration or conceptual models for independent pure-Rust implementations in Leshiy-AEGIS.

### `litvinovtd/qeli`
- **Repository:** <https://github.com/litvinovtd/qeli>
- **License:** `AGPL-3.0-only` (Rust core) / `MPL-2.0` (mobile client components)
- **Attribution & scope:** Architectural inspiration for deterministic session-lifecycle modeling (`SessionLifecycle`), bounded orphan-stream resource protection (`OrphanLimiter`), `ReapTicket`-based cleanup coordination, and concurrency/race regression test methodology.

### `tiredvpn/tiredvpn`
- **Repository:** <https://github.com/tiredvpn/tiredvpn>
- **License:** `AGPL-3.0-or-later`
- **Attribution & scope:** Algorithmic model for adaptive endpoint selection (`EndpointSelector`) combining exponentially weighted moving averages (EWMA) of latency/error health, per-endpoint failure cooldown windows, and hysteresis thresholds to prevent rapid route flapping under degraded networks, reimplemented in Rust.

### `TrustTunnel/TrustTunnel` & `TrustTunnel/TrustTunnelClient`
- **Repositories:**
  - <https://github.com/TrustTunnel/TrustTunnel>
  - <https://github.com/TrustTunnel/TrustTunnelClient>
- **License:** `Apache-2.0`
- **Attribution & scope:** Algorithmic model for staggered, bounded-concurrency transport fallback scheduling and structured server-side operational metrics/health tracking, reimplemented in Rust.

### `SagerNet/sing-box`
- **Repository:** <https://github.com/SagerNet/sing-box>
- **License:** `GPL-3.0-or-later`
- **Attribution & scope:** Conceptual reference for logical server-group failover semantics and separation of TCP vs. UDP health tracking so UDP blackouts do not poison TCP endpoint availability.

### `HyNetworks/hysteria`
- **Repository:** <https://github.com/HyNetworks/hysteria>
- **License:** `MIT`
- **Attribution & scope:** Conceptual reference for built-in throughput/speedtest diagnostic methodology and UDP port-hopping deployment practices (e.g., `nftables` range redirect to a single QUIC listener port).

---

## 3. Cargo & Platform Dependencies

All Rust crate dependencies are pinned in [`Cargo.lock`](Cargo.lock) and continuously audited against RustSec advisories and source-origin policies via [`deny.toml`](deny.toml) (`cargo deny check advisories bans sources`).

- A machine-readable dependency SBOM (`sbom-cargo-metadata.json`, generated via `cargo metadata --format-version 1 --locked`) is published as a CI build artifact on every run of [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- Desktop Windows builds optionally bundle the official WireGuard LLC-signed `wintun.dll` (Wintun driver, `GPL-2.0-only` / prebuilt signed binary verified by Authenticode signature in CI).

If you believe an attribution or license notice is missing or inaccurate, please open an issue or pull request at <https://github.com/nIzE-666/leshiy-aegis>.
