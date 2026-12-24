# Release runbook (Leshiy-AEGIS)

The release pipeline (`.github/workflows/release.yml`) builds static musl Linux binaries,
macOS universal targets, signed `SHA256SUMS`, installer assets, and a multi-arch GHCR image
whenever a `v*` tag is pushed to `nIzE-666/leshiy-aegis`.

## Signing policy (fail-closed)

- **Zero trust in upstream `bigunmd/leshiy` keys:** `scripts/install.sh`,
  `scripts/install-client.sh`, `leshiy upgrade`/`update` (`crates/leshiy/src/lifecycle.rs`),
  and the Android in-app updater (`crates/leshiy-mobile/src/release_sig.rs`) ship in git with
  no embedded signing key (`AEGIS_MINISIGN_PUBKEY` empty/unset) and **fail closed** by
  default — they explicitly reject upstream `bigunmd/leshiy`'s signing key for AEGIS
  artifacts (upstream's key is used only by the CLI/installers when `--upstream-leshiy` is
  explicitly passed for upstream compatibility testing).
- **Stable releases are fail-closed:**
  - `.github/workflows/release.yml` (`vX.Y.Z`, no hyphen) and
    `.github/workflows/android-release.yml` (`android-vX.Y.Z`, without `-alpha`/`-beta`/`-rc`/
    `-nightly`) **fail the release job** if `MINISIGN_SECRET_KEY` or `MINISIGN_PUBKEY` is
    missing, or if `MINISIGN_PUBKEY` matches upstream `bigunmd/leshiy`'s key.
- **Prereleases (`v*-alpha*`, `v*-beta*`, `v*-rc*`, `v*-nightly*`, and `android-v*-*`):**
  signed automatically when secrets are configured; if secrets are absent, CI publishes an
  unsigned GitHub Prerelease (marked `prerelease: true`, `make_latest: false`, without
  overwriting `:latest` on GHCR). CLI installers only accept unsigned prereleases when
  `--allow-unsigned-prerelease` is passed, and Android builds without `AEGIS_MINISIGN_PUBKEY`
  fail closed (`isReleaseSigningConfigured() == false`).
- **Automatic public-key injection:** whenever `MINISIGN_SECRET_KEY` and `MINISIGN_PUBKEY`
  are set, `release.yml` signs `SHA256SUMS`, self-verifies the signature against
  `MINISIGN_PUBKEY`, publishes your `minisign.pub` release asset, and stamps
  `AEGIS_MINISIGN_PUBKEY` into the released `install.sh` and `install-client.sh` assets;
  `android-release.yml` passes `AEGIS_MINISIGN_PUBKEY` (from `MINISIGN_PUBKEY`) into the
  native bridge build (`./scripts/build-android-jni.sh` / `cargo ndk`) and self-verifies
  `dist/SHA256SUMS.minisig` against `MINISIGN_PUBKEY`.

---

## Preparing the first signed beta

Use the [draft release notes](../docs/releases/v2.0.0-beta.1.md) for the three release pages. Run the full CI matrix, including the manual long regression suite, on the exact intended commit before tagging. The server tag can publish immediately, including a container image. Desktop and Android release jobs create drafts. Review each package before making a draft public.

### Step 1 — Create and verify a dedicated key

Install [Minisign](https://jedisct1.github.io/minisign/) on a trusted machine. Use an encrypted key in a private directory outside the repository. If a signing identity already exists, use the existing key instead of generating another one.

```sh
set -eu
umask 077
keys="$HOME/.config/leshiy-aegis"
mkdir -p "$keys"
chmod 700 "$keys"
test ! -e "$keys/minisign.key" && test ! -e "$keys/minisign.pub" || exit 1
minisign -G -p "$keys/minisign.pub" -s "$keys/minisign.key"
printf '%s\n' 'AEGIS release key check' > "$keys/check.txt"
minisign -Sm "$keys/check.txt" -s "$keys/minisign.key"
minisign -Vm "$keys/check.txt" -p "$keys/minisign.pub"
export AEGIS_MINISIGN_PUBKEY="$(tail -n 1 "$keys/minisign.pub")"
```

Back up the encrypted key and its passphrase separately. Verify recovery before retiring any key. Share only the public key through a trusted channel independent of the download. Keep private keys, passwords and keystores out of Git, logs, screenshots and chat.

### Step 2 — Configure the repository

Under **Settings → Secrets and variables → Actions**, add the following repository secrets. Use the existing signing identity for updates.

| Name | Value |
|---|---|
| `MINISIGN_SECRET_KEY` | Complete encrypted `minisign.key` file, with line breaks |
| `MINISIGN_PASSWORD` | Password used when creating the key |
| `MINISIGN_PUBKEY` | Second line of `minisign.pub`, beginning with `RW` |

The workflows embed the public key in installers and supported clients. For a local build, export `AEGIS_MINISIGN_PUBKEY` before compiling the CLI or Android bridge. For an existing installation, confirm that it trusts the new release key before relying on automatic updates.

**Android.** Set `ANDROID_KEYSTORE_B64` to the base64 encoding of the release keystore. Set `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` separately. Verify each signed APK with `apksigner verify --verbose --print-certs` and compare the certificate digest to your expected signing identity. Minisign authenticates the checksums separately.

**Windows.** The current workflow imports an exportable PFX from `WINDOWS_CERTIFICATE` (base64) and `WINDOWS_CERTIFICATE_PASSWORD`. See [Windows signing](../apps/gui/WINDOWS-SIGNING.md) for supported setups. Verify the expected publisher with `signtool verify /pa /v` on the MSI and NSIS installers. Keep the numeric `bundle.windows.wix.version` in sync with the intended package when changing the application version. Windows Installer compares only the first three fields for upgrade ordering. Test upgrades separately from a clean install.

**Before publishing.** Confirm the release commit, signature verification, upgrade and rollback on test devices. Update the changelog date and release status in the README when the assets are available. Never publish debug packages as release builds.

### Step 3 — Cut `v2.0.0-rc.1` (prerelease) and `v2.0.0` (Stable) signed releases

1. **Cut a release candidate first (`v2.0.0-rc.1`):**

```sh
git tag v2.0.0-rc.1
git push origin v2.0.0-rc.1
```

This triggers `.github/workflows/release.yml`, publishes a signed GitHub Prerelease
(preserving any existing `/releases/latest` pointer and GHCR `:latest` tag), and pushes
`ghcr.io/nize-666/leshiy-aegis:v2.0.0-rc.1`.

2. **Verify the RC release locally before promoting to Stable:**

```sh
# Download SHA256SUMS + SHA256SUMS.minisig from the release (add Authorization header if repo is private)
minisign -Vm SHA256SUMS -P "$AEGIS_MINISIGN_PUBKEY"
# Expected: "Signature and comment signature verified"
```

Confirm that the released `install.sh` and `install-client.sh` contain your stamped
`AEGIS_MINISIGN_PUBKEY`, and smoke-test on a staging VPS/client.

3. **Cut the Stable release (`v2.0.0`):**

```sh
git tag v2.0.0
git push origin v2.0.0
```

Because `v2.0.0` has no prerelease hyphen, `release.yml` enforces fail-closed signing,
promotes GitHub's `/releases/latest` pointer (`make_latest: true`), and pushes both
`ghcr.io/nize-666/leshiy-aegis:v2.0.0` and `ghcr.io/nize-666/leshiy-aegis:latest`.

---

## Installing from a Private Repository (`GITHUB_TOKEN` / `GH_TOKEN`)

While `nIzE-666/leshiy-aegis` is **private**, unauthenticated requests to GitHub Releases
return HTTP `404` (or `401`/`403`), and `github.com/.../releases/download/...` does not
accept Bearer PATs directly. Both `scripts/install.sh` and `scripts/install-client.sh`
automatically detect `GITHUB_TOKEN` (or `GH_TOKEN`) and download release assets via the
authenticated GitHub REST API (`Accept: application/octet-stream`):

1. Create a fine-grained GitHub PAT with **Contents: Read-only** access to
   `nIzE-666/leshiy-aegis`.
2. Export the token before running the installer:

```sh
export GITHUB_TOKEN="github_pat_..."

# Client install (non-root, Linux/macOS):
sh scripts/install-client.sh --version v2.0.0-rc.1

# Server install (root — pass -E or inline GITHUB_TOKEN so sudo preserves it):
sudo -E sh scripts/install.sh --version v2.0.0-rc.1
```

**Security guarantees:**
- `Authorization: Bearer` is sent **only** to `https://api.github.com/*` and
  `https://github.com/*`, never to `LESHIY_BASE_URL` mirrors or third-party hosts, and
  `--location-trusted` is never used (so `curl` strips `Authorization` before following
  redirects to `objects.githubusercontent.com`).
- If `GITHUB_TOKEN` is unset on a private repo, both installers fail with an explicit
  HTTP `401`/`403`/`404` message explaining how to export `GITHUB_TOKEN`, make the repo
  public, or install offline from a local directory via `LESHIY_BASE_URL=file:///path/to/dir`.
- For **local/dev unsigned prerelease testing only** (when running unstamped scripts from
  git against an unsigned prerelease tag such as `v2.0.0-rc.1`), pass
  `--allow-unsigned-prerelease`. Stable tags (`v2.0.0`) always refuse unsigned installs.
- For Docker mode (`install.sh --docker`) on a private GHCR package, authenticate Docker
  first (`echo "$GITHUB_TOKEN" | docker login ghcr.io -u <github-user> --password-stdin`).

---

## Notes & operational risks

- **musl cross-compile:** `cargo-zigbuild` builds `aws-lc-rs` + bundled SQLite for
  `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (with `nasm` and `cmake`
  installed in the runner).
- **GHCR lowercase casing:** GHCR requires strictly lowercase image paths. Both
  `.github/workflows/release.yml` and `scripts/install.sh` normalize
  `nIzE-666/leshiy-aegis` to `ghcr.io/nize-666/leshiy-aegis`.
- **Root of trust:** Your `minisign` secret key is the root of trust for native installers,
  `leshiy upgrade`, and Android in-app updates. Rotating it requires updating the
  `MINISIGN_SECRET_KEY` and `MINISIGN_PUBKEY` GitHub Actions secrets (and exporting the new
  `AEGIS_MINISIGN_PUBKEY` for any local signed builds) before cutting signed releases.
- **Pin third-party GitHub Actions to commit SHAs before production Stable:** The `release`
  job accesses `MINISIGN_SECRET_KEY`, so every action it invokes is in the signing blast
  radius. Before promoting `v2.0.0` to broad production use, pin mutable `@vN` tags
  (`actions/checkout@v7`, `actions/download-artifact@v8`, `softprops/action-gh-release@v3`,
  `docker/*@v4`/`@v7`, `sigstore/cosign-installer@v4.1.4`) to immutable full commit SHAs.
