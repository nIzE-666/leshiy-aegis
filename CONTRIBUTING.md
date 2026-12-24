# Contributing to Leshiy-AEGIS

Thank you for your interest in contributing to **Leshiy-AEGIS** (`nIzE-666/leshiy-aegis`)! This guide explains how to set up your environment, run the exact CI verification checks, follow our engineering invariants, and submit pull requests.

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

> **Security vulnerabilities do not belong in public issues or pull requests.**
> Please follow the [Security Policy](SECURITY.md) and report security issues privately via
> <https://github.com/nIzE-666/leshiy-aegis/security/advisories/new>.

---

## Ways to Contribute

- **Bug reports, feature proposals, and questions:** Open an issue using the [issue templates](.github/ISSUE_TEMPLATE). Please search existing issues first to avoid duplicates.
- **Code, tests, and documentation:** Branch from **`main`** and open a pull request. For architectural or protocol-level changes, open an issue first to align on design and threat-model impact.

---

## Prerequisites

- **Rust (stable):** Pinned via [`rust-toolchain.toml`](rust-toolchain.toml) (`stable`, with `rustfmt` and `clippy`). With `rustup` installed, the toolchain and components are selected automatically.
- **`cargo-deny`:** Required for local supply-chain and license checks (`cargo install cargo-deny --locked`).
- **Desktop GUI (`apps/gui`):**
  - **Node.js 22** and **pnpm 9**
  - On Linux, Tauri system libraries: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev`, `libappindicator3-dev`, `patchelf`.
- **Android Client (`apps/android`):**
  - **JDK 17** (e.g., Eclipse Temurin 17)
  - **Android SDK & NDK** (`ANDROID_HOME`, `ANDROID_NDK_HOME`)
  - **`cargo-ndk`** (`cargo install cargo-ndk --locked`) and Android Rust targets (`aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`).
- **Shell Scripts (`scripts/`):**
  - **ShellCheck** (`shellcheck`) and `bash`.

---

## Local Verification (Exact CI Gates)

Before opening a pull request, run the checks below matching [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and component workflows. All applicable checks must pass with zero warnings.

### 1. Rust Workspace & Lab Self-Test

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all --locked
cargo deny --manifest-path ./Cargo.toml --config ./deny.toml check advisories bans licenses sources
cargo deny --manifest-path ./apps/gui/src-tauri/Cargo.toml --config ./deny.toml check advisories bans licenses sources
cargo run --locked -p leshiy-tspu-lab -- selftest
```

*(Tip: run `cargo fmt --all` without `--check` to auto-format before committing. On Linux, unprivileged ICMP tests require `sudo sysctl -w 'net.ipv4.ping_group_range=0 2147483647'` if you want them to run rather than skip.)*

### 2. Desktop GUI (`apps/gui`)

Run when modifying `apps/gui/**` or shared client/helper crates:

```sh
# Frontend build (inside apps/gui)
(cd apps/gui && pnpm install --frozen-lockfile && pnpm build)

# Tauri Rust tests & lints (note: build leshiy-helper sidecar first if running full `tauri build`)
cargo test --manifest-path apps/gui/src-tauri/Cargo.toml --locked
cargo clippy --manifest-path apps/gui/src-tauri/Cargo.toml --all-targets --locked -- -D warnings
```

### 3. Shell Scripts (`scripts/`)

Run when modifying any script under `scripts/`:

```sh
sh scripts/test/check_latest_pointer_test.sh
for f in scripts/*.sh scripts/server-hardening/*.sh scripts/test/*.sh scripts/leshiyctl; do
  bash -n "$f"
  shellcheck -S warning "$f"
done
```

### 4. Android Client (`apps/android`, when touching `apps/android/**` or `crates/leshiy-mobile/**`)

```sh
./scripts/build-android-jni.sh
(cd apps/android && ./gradlew --no-daemon testDebugUnitTest assembleDebug)
```

---

## Coding Invariants

Every change must preserve the following repository-wide invariants:

1. **`#![forbid(unsafe_code)]`:** Core, protocol, transport, client, mobile, provisioning, and lab crates (`leshiy-core`, `leshiy-tls`, `leshiy-reality`, `leshiy-quic`, `leshiy-dns`, `leshiy-client`, `leshiy-tun`, `leshiy-provision`, `leshiy-mobile`, `leshiy-tspu-lab`) forbid `unsafe` unconditionally, and `leshiy-helper` forbids `unsafe` on all non-Windows targets. Do not introduce `unsafe` code without an explicit ADR and maintainer approval.
2. **Reproducible `--locked` Builds:** Always pass `--locked` when running Cargo checks and tests. If you change dependencies, update the corresponding lockfile (`Cargo.lock`, `apps/gui/src-tauri/Cargo.lock`, or `apps/gui/pnpm-lock.yaml`) in the same PR and verify `cargo-deny`.
3. **Wire Compatibility with Older Peers:** Never break the on-the-wire protocol for legacy clients or servers. Gate new mux or transport capabilities behind explicit negotiated capability bits (e.g., `CAP_HALF_CLOSE`, `CAP_EXTENDED_WINDOW`) and include downgrade/compatibility regression tests.
4. **Zero Secrets, PII, or Real IPs in Tests & Fixtures:** Never commit private keys, real tokens, personal emails, or real third-party IP addresses/hostnames. Use exclusively **RFC 5737** documentation IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), **RFC 3849** (`2001:db8::/32`), and **RFC 2606** reserved domains (`example.com`, `example.invalid`, `*.test`).
5. **No Unverified Performance or Security Claims:** Never add fabricated user counts, unverified WAN throughput numbers, or unsupported security-audit claims to docs, comments, or release notes. Any benchmark figure must record the exact environment (e.g., Linux loopback `--release` lab), parameters, and reproducible command.

---

## Commit Messages

We follow [Conventional Commits](https://www.conventionalcommits.org/) with a scope and imperative subject line:

```text
feat(client): add soft 45s udp_uncertain re-probe timer
fix(reality): prevent CLOSE frame from overtaking queued DATA
refactor(quic): separate directional passive goodput history
test(lab): verify half-close EOF propagation across mux tiers
docs(security): document threat model and unsafe crate boundary
chore(deps): upgrade h3-datagram to 0.0.3
ci: scope release signing secrets to tag workflows
```

Common types: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `chore`, `ci`.

Please keep commit authorship accurate and avoid extraneous `Co-Authored-By` trailers.

---

## Pull Request Checklist

1. Branch from **`main`** (default branch) and keep changes focused and reviewable.
2. Verify all applicable CI checks listed above pass locally.
3. Fill out the [pull request template](.github/PULL_REQUEST_TEMPLATE.md), including any threat-model, DPI-observability, or Kill Switch impact.
4. Confirm coding invariants: `#![forbid(unsafe_code)]` preserved, `--locked` lockfiles clean, wire compatibility guarded, and only RFC 5737 / RFC 2606 addresses used in tests.
5. Link the issue addressed by the PR (e.g., `Closes #123`).

---

## Licensing of Contributions

**Leshiy-AEGIS** is licensed under **`AGPL-3.0-only`** (inbound = outbound). Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this repository shall be licensed under **`AGPL-3.0-only`**, without any additional terms or conditions, in accordance with Section 5 of the GNU Affero General Public License v3.0. See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for full details.
