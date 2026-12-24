#!/bin/sh
# Unit test for check-latest-pointer.sh's pure invariant (no network): GitHub's shared
# "latest" pointer must sit on the server/CLI train (vX.Y.Z) — the only release carrying
# install.sh/install-client.sh/leshiyctl. A desktop-v*/android-v* tag winning "latest"
# makes the README's releases/latest/download/install.sh URLs 404, so assert_server_train
# must reject those.
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"

# Source the real script with main() guarded off so we test the actual function.
export LESHIY_SOURCED=1
. "$here/check-latest-pointer.sh"

fails=0
ok()   { echo "ok   - $1"; }
bad()  { echo "FAIL - $1"; fails=$((fails + 1)); }

# Stable tags on the server/CLI train (vX.Y.Z) must pass.
for tag in v1.3.0 v0.1.0 v2.0.0 v10.20.30; do
  if ( assert_server_train "$tag" ) >/dev/null 2>&1; then ok "accepts $tag"
  else bad "rejected server-train tag $tag"; fi
done

# Prerelease tags, desktop/android tags, malformed versions, and empty/garbage must be rejected.
for tag in \
  v2.0.0-beta.1 \
  v2.0.0-rc.1 \
  v2.0.0-alpha.1 \
  v2.0.0+build.1 \
  v2 \
  v2.0 \
  v2.0.0.1 \
  v2..0 \
  v2.0.0. \
  desktop-v1.3.0 \
  desktop-v2.0.0 \
  android-v1.3.0 \
  android-v2.0.0 \
  untagged-b5ece23ec16d767dd471 \
  "" \
  notav1
do
  if ( assert_server_train "$tag" ) >/dev/null 2>&1; then bad "wrongly accepted '$tag'"
  else ok "rejects '$tag'"; fi
done

# Verify installer/ctl stable-channel JSON parsers never leak prereleases/betas when no stable exists.
for script in install.sh install-client.sh leshiyctl; do
  parser_fn="$(awk '/^parse_latest_server_tag\(\)/,/^\}/' "$here/$script")"
  beta_only='[{"tag_name":"v2.0.0-beta.1","draft":false,"prerelease":true},{"tag_name":"v2.0.0-rc.1","draft":false,"prerelease":false},{"tag_name":"desktop-v2.0.0","draft":false,"prerelease":false}]'
  got_beta="$(sh -c "$parser_fn; printf '%s' \"\$1\" | parse_latest_server_tag" _ "$beta_only")"
  if [ -z "$got_beta" ]; then ok "$script rejects prerelease-only feed on stable channel"
  else bad "$script leaked '$got_beta' into stable channel"; fi

  mixed='[{"tag_name":"v2.1.0-beta.1","draft":false,"prerelease":true},{"tag_name":"android-v2.0.0","draft":false,"prerelease":false},{"tag_name":"v2.0.0","draft":false,"prerelease":false}]'
  got_stable="$(sh -c "$parser_fn; printf '%s' \"\$1\" | parse_latest_server_tag" _ "$mixed")"
  if [ "$got_stable" = "v2.0.0" ]; then ok "$script selects stable v2.0.0 over beta"
  else bad "$script picked '$got_stable' instead of v2.0.0"; fi
done

if [ "$fails" -ne 0 ]; then
  echo "FAILED: $fails case(s)"; exit 1
fi
echo "PASS"
