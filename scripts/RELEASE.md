# Release runbook (Leshiy-AEGIS)

The release pipeline (`.github/workflows/release.yml`) builds static musl Linux binaries,
macOS universal targets, signed `SHA256SUMS`, installer assets, and a multi-arch GHCR image
whenever a `v*` tag is pushed to `nIzE-666/leshiy-aegis`.

## Signing policy (fail-closed)

- **Zero trust in upstream `bigunmd/leshiy` keys:** `scripts/install.sh` and
  `scripts/install-client.sh` ship in git with `AEGIS_MINISIGN_PUBKEY=""` (empty) and
  **fail closed** by default — they never trust upstream `bigunmd/leshiy`'s signing key for
  AEGIS binaries (upstream's key is used only when `--upstream-leshiy` is explicitly passed
  for upstream compatibility testing).
- **Stable releases (`vX.Y.Z`, no hyphen) are fail-closed:** `.github/workflows/release.yml`
  **fails the release job** if `MINISIGN_SECRET_KEY` or `MINISIGN_PUBKEY` is missing, or if
  `MINISIGN_PUBKEY` matches upstream `bigunmd/leshiy`'s key.
- **Prereleases (`v*-alpha*`, `v*-beta*`, `v*-rc*`, `v*-nightly*`):** signed automatically
  when secrets are configured; if secrets are absent, CI publishes an unsigned GitHub
  Prerelease (marked `prerelease: true`, `make_latest: false`, without overwriting `:latest`
  on GHCR) that installers will only accept when `--allow-unsigned-prerelease` is passed.
- **Automatic installer stamping:** whenever `MINISIGN_SECRET_KEY` and `MINISIGN_PUBKEY`
  are set, `release.yml` signs `SHA256SUMS`, self-verifies the signature against
  `MINISIGN_PUBKEY`, publishes your `minisign.pub`, and embeds `AEGIS_MINISIGN_PUBKEY` into
  the released `install.sh` and `install-client.sh` assets.

---

## 3-Step Guide: Personal AEGIS Keypair & Signed `v2.0.0-rc.1` / `v2.0.0` Releases

### Step 1 — Generate your personal AEGIS `minisign` keypair

Install `minisign` locally (`sudo apt install minisign` or `brew install minisign`) and
generate a dedicated signing identity for `nIzE-666/leshiy-aegis`:

```sh
# Generates a personal AEGIS keypair. Keep the secret key OUT of git!
minisign -G -p scripts/minisign.pub -s /tmp/aegis-minisign.key

# Inspect your new public key (the second line starting with "RW..." is your AEGIS_MINISIGN_PUBKEY):
cat scripts/minisign.pub
tail -n 1 scripts/minisign.pub
```

Commit the updated `scripts/minisign.pub` (never `/tmp/aegis-minisign.key`!). Both
`leshiy upgrade` (`crates/leshiy/src/host.rs`) and the Android in-app updater
(`crates/leshiy-mobile/src/release_sig.rs`) embed `scripts/minisign.pub` at compile time
via `include_str!`, so committing it ensures CLI and Android self-updaters trust your fork
key. (For existing Android installs, ship an app build embedding the new key before cutting
an APK release signed by it.)

### Step 2 — Add GitHub Actions Secrets (one-time)

In `nIzE-666/leshiy-aegis`: **Settings → Secrets and variables → Actions → New repository secret**, add:

| Secret | Value |
| --- | --- |
| `MINISIGN_SECRET_KEY` | Full contents of `/tmp/aegis-minisign.key` |
| `MINISIGN_PASSWORD` | Passphrase chosen during `minisign -G` |
| `MINISIGN_PUBKEY` | The `RW...` base64 line from `tail -n 1 scripts/minisign.pub` (full 2-line file is also accepted; both `release.yml` and `android-release.yml` read `MINISIGN_PUBKEY`) |

Back up `/tmp/aegis-minisign.key` offline in your password manager if desired, then securely
erase the local copy:

```sh
shred -u /tmp/aegis-minisign.key 2>/dev/null || rm -f /tmp/aegis-minisign.key
```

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
minisign -Vm SHA256SUMS -p scripts/minisign.pub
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
  `leshiy upgrade`, and Android in-app updates. Rotating it requires updating
  `MINISIGN_SECRET_KEY`/`MINISIGN_PUBKEY` secrets and committing the new
  `scripts/minisign.pub`.
- **Pin third-party GitHub Actions to commit SHAs before production Stable:** The `release`
  job accesses `MINISIGN_SECRET_KEY`, so every action it invokes is in the signing blast
  radius. Before promoting `v2.0.0` to broad production use, pin mutable `@vN` tags
  (`actions/checkout@v4`, `actions/download-artifact@v4`, `softprops/action-gh-release@v2`,
  `docker/*@v3`/`@v6`, `sigstore/cosign-installer@v3`) to immutable full commit SHAs.
