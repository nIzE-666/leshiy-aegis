# Security Policy

**Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`, forked from [`bigunmd/leshiy`](https://github.com/bigunmd/leshiy) `v1.17.2`) is a censorship-circumvention tunnel designed for adversarial network environments. Security, cryptographic integrity, and user privacy are foundational priorities.

> **Beta & Audit Status:** Leshiy-AEGIS is currently in **public beta (`2.0.0-beta.x`)**.
> Upstream `bigunmd/leshiy` conducted an internal adversarial review (July 2026) of the
> five inherited core crates (`leshiy-core`, `leshiy-reality`, `leshiy-tls`, `leshiy-quic`,
> `leshiy-tun`) in the `v1.17.2` base. **Leshiy-AEGIS extensions and modifications have
> not yet undergone an independent third-party security audit.** If your threat model
> involves life-safety or extreme legal risk, evaluate this beta status accordingly and
> consider pairing or replacing it with independently audited, battle-tested tools.

---

## Supported Versions

Security fixes are delivered on the active release line. Older releases are not backported.

| Version | Supported | Notes |
| --- | --- | --- |
| `2.0.0-beta.x` | :white_check_mark: Yes | Current Leshiy-AEGIS public beta |
| `2.0.x` | :white_check_mark: Upcoming | Upcoming stable release line |
| `< 2.0` / upstream `1.x` | :x: No | Not maintained here; report upstream-specific vulnerabilities to [`bigunmd/leshiy`](https://github.com/bigunmd/leshiy/security) |

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue, pull request, or discussion for security vulnerabilities.** Publicly disclosing an unpatched flaw can expose active users and servers.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

1. Open a private advisory directly at:
   **<https://github.com/nIzE-666/leshiy-aegis/security/advisories/new>**
2. Include as much actionable detail as possible:
   - Affected component (server, CLI client, `leshiy-helper`, desktop GUI, Android app, L1 QUICv2, L2 REALITY, L3 micro-sessions, L4 DNS, Kill Switch, key/profile storage, or release verification).
   - Exact version (`leshiy --version` or app version), commit SHA if built from source, and operating system/architecture.
   - Impact assessment, threat scenario, and minimal reproduction steps or proof of concept.

If you are unable to use GitHub Private Vulnerability Reporting, open a public issue containing **only** the text *"Requesting a private channel to report a security issue"* — with **no technical details** — so maintainers can establish a confidential channel.

### Response Expectations

- **Acknowledgement:** We aim to acknowledge new reports within **7 days**.
- **Triage & Coordination:** We will work with you to validate the issue, assess severity, develop a fix with regression tests, and agree on a coordinated disclosure timeline.
- **Credit:** With your consent, we will credit you in the security advisory and release notes once a fix is published.

---

## Threat Model & Cryptographic Architecture

Leshiy-AEGIS is designed to resist passive DPI inspection, active server probing, transport throttling/blocking, and opportunistic traffic leaks on untrusted access networks:

- **L2 REALITY TLS 1.3 + Noise + Post-Quantum Hybrid ML-KEM:** Unauthenticated clients and active probes are transparently spliced to a real camouflage TLS 1.3 destination. Authenticated peers establish an end-to-end encrypted tunnel combining Noise protocol framing with hybrid classical (`x25519-dalek`) and post-quantum (`ml-kem`) key agreement.
- **L1 QUICv2 / HTTP/3 with Strict SHA-256 Certificate Pinning:** QUIC clients authenticate servers strictly against the SHA-256 fingerprint of the pinned server certificate distributed out-of-band in the connection profile. Tunnel authentication **never** falls back to system or public WebPKI certificate authorities.
- **Fail-Closed Release Verification (`minisign`):** Stable release binaries and update manifests enforce fail-closed Ed25519 `minisign` signature verification. Prerelease and CI builds without maintainer signing keys are explicitly marked unsigned.
- **Encrypted Split Profile Storage:** Sensitive private keys, tokens, and session credentials are stored encrypted at rest, separated from non-sensitive display metadata.
- **Fail-Closed Kill Switch (`Strict` / `AlwaysOn`):** Desktop/CLI (`leshiy-helper`) supports `Off`, `Session`, `AlwaysOn`, and `Strict` Kill Switch modes using OS firewall/routing controls to prevent cleartext IP/DNS leaks during drops or failover, alongside Android `VpnService` lockdown support.

---

## Engineering Security Controls

- **Memory-Safety Boundary (`#![forbid(unsafe_code)]`):** **`10/12`** workspace crates enforce `#![forbid(unsafe_code)]` unconditionally (`leshiy-core`, `leshiy-tls`, `leshiy-reality`, `leshiy-quic`, `leshiy-dns`, `leshiy-client`, `leshiy-tun`, `leshiy-provision`, `leshiy-mobile`, `leshiy-tspu-lab`).
  - `leshiy-helper` enforces `#![cfg_attr(not(windows), forbid(unsafe_code))]`; its only production `unsafe` code is the audited Windows named-pipe security-descriptor FFI (`crates/leshiy-helper/src/transport/windows.rs`, ADR-0029).
  - In `leshiy` (CLI binary), the only `unsafe` blocks are test-only `std::env::set_var` / `remove_var` calls in `crates/leshiy/src/sdnotify.rs` (required under Rust 2024 edition).
- **Supply-Chain & License Gate (`cargo-deny`):** Every CI run and weekly scheduled audit checks both the root workspace (`Cargo.toml`) and the excluded Tauri desktop app (`apps/gui/src-tauri/Cargo.toml`) lockfiles against RustSec advisories, yanked/banned crates, license compliance, and crates.io-only source rules (`deny.toml`).
- **Deterministic Regression Suite & SBOM:** CI enforces `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, full workspace tests (`--locked`), shell linting, and publishes a Cargo metadata SBOM (`sbom-cargo-metadata.json`).
- **Audit Scope Honesty:** Upstream `bigunmd/leshiy`'s July 2026 internal review covered only the inherited `v1.17.2` core crates (`leshiy-core`, `leshiy-reality`, `leshiy-tls`, `leshiy-quic`, `leshiy-tun`). Application crates, GUI/Android clients, and all Leshiy-AEGIS `2.0.0-beta.x` additions have not been independently audited.

---

## Scope

### In Scope

- Cryptographic design or implementation flaws (REALITY auth, Noise, ML-KEM hybrid handshake, key zeroization, nonce reuse, weak randomness).
- Authentication, authorization, user-revocation, or certificate-pinning bypasses.
- Release signature (`minisign`) or updater verification bypasses.
- Active-probing or TLS/QUIC fingerprinting side-channels that reliably distinguish a Leshiy-AEGIS server from its camouflage target.
- Kill Switch (`Session` / `AlwaysOn` / `Strict`), route-table, or DNS leak bugs that transmit plaintext traffic outside the tunnel.
- Local privilege escalation or IPC authentication bypasses in `leshiy-helper` (Unix `SO_PEERCRED` sockets, Windows named-pipe ACLs).
- Pre-authentication denial-of-service, memory exhaustion, parser panics, or unbounded resource leaks in server or client crates.
- Cleartext leakage of private keys, profile secrets, or session tokens to disk, logs, or crash output.

### Out of Scope

- Threats assuming an already compromised client or server OS (e.g., malicious software running with root/Administrator privileges on the same host).
- Volumetric network-layer denial-of-service (e.g., saturating link bandwidth) without a protocol-level amplification or pre-auth resource-exhaustion bug.
- Social engineering, phishing, or credential theft outside the software itself.
- Upstream vulnerabilities in third-party dependencies or OS kernels with no demonstrated exploitable path in Leshiy-AEGIS.
- General heuristic DPI-evasion improvements or ISP-specific blocking reports that do not involve a cryptographic, protocol-oracle, or leak bug (please report those via standard GitHub Issues).

Thank you for helping keep Leshiy-AEGIS and its users safe.
