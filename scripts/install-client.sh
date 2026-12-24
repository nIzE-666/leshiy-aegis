#!/bin/sh
# Leshiy CLIENT installer — downloads + verifies the signed binary into ~/.local/bin (no root)
# and prints how to start the local SOCKS5 proxy. POSIX sh.
set -eu

REPO="${LESHIY_REPO:-nIzE-666/leshiy-aegis}"     # override with LESHIY_REPO or --upstream-leshiy
BINDIR="${LESHIY_BINDIR:-$HOME/.local/bin}"
# Fork's own minisign public key (bare base64 key line). Empty by default in git;
# .github/workflows/release.yml embeds the fork's MINISIGN_PUBKEY into released assets,
# or callers can export AEGIS_MINISIGN_PUBKEY=<base64-key>.
# NEVER trusts upstream bigunmd/leshiy's signing key for AEGIS binaries.
AEGIS_MINISIGN_PUBKEY="${AEGIS_MINISIGN_PUBKEY:-}"

URI=""; SOCKS="127.0.0.1:1080"; VERSION="latest"
ALLOW_UNSIGNED_PRERELEASE=0; UPSTREAM_LESHIY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --uri) URI="$2"; shift ;;
    --socks) SOCKS="$2"; shift ;;
    --version) VERSION="$2"; shift ;;
    # Dev/local prerelease testing ONLY — refused for stable tags (vX.Y.Z without '-').
    --allow-unsigned-prerelease) ALLOW_UNSIGNED_PRERELEASE=1 ;;
    # Explicit opt-in for upstream compatibility testing only — never falls back silently.
    --upstream-leshiy)
      REPO="bigunmd/leshiy"
      UPSTREAM_LESHIY=1
      ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

die() { echo "error: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

gh_token() {
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    printf '%s' "$GITHUB_TOKEN"
  elif [ -n "${GH_TOKEN:-}" ]; then
    printf '%s' "$GH_TOKEN"
  fi
}

# Only send Authorization: Bearer to GitHub's own release/API origins — never to mirrors,
# local test servers, or third-party hosts. (curl also drops Authorization on cross-host
# redirects such as api.github.com -> objects.githubusercontent.com unless --location-trusted
# is passed, which we never pass.)
is_github_endpoint() {
  case "$1" in
    https://api.github.com/*|https://github.com/*) return 0 ;;
    *) return 1 ;;
  esac
}

die_private_repo_hint() {  # $1 = HTTP status code, $2 = URL or resource description
  _dp_code="$1"; _dp_ctx="$2"
  _dp_tok="$(gh_token)"
  if [ -z "$_dp_tok" ]; then
    die "GitHub returned HTTP $_dp_code for $_dp_ctx.
$REPO may be a private repository. Export a GitHub PAT (with 'Contents: Read') and retry:
    export GITHUB_TOKEN=<pat>
    sh install-client.sh ...
(GH_TOKEN is also accepted.)
Alternatively, make the repository public or install from a local release directory:
    LESHIY_BASE_URL=file:///path/to/release-dir sh install-client.sh --version vX.Y.Z"
  else
    die "GitHub returned HTTP $_dp_code for $_dp_ctx even with GITHUB_TOKEN/GH_TOKEN set.
Verify that the token is valid, has 'Contents: Read' permission on $REPO, and that the release/asset exists."
  fi
}

resolve_minisign_pubkey() {
  if [ "$UPSTREAM_LESHIY" -eq 1 ] && [ "$REPO" = "bigunmd/leshiy" ]; then
    # Explicit --upstream-leshiy compatibility mode ONLY: trust upstream's key unless overridden.
    if [ -n "$AEGIS_MINISIGN_PUBKEY" ]; then
      printf '%s' "$AEGIS_MINISIGN_PUBKEY"
    else
      printf '%s' "RWTdtVTZBm+928JVtALfb1pBJf013uPjatAh3WwNV20EqaEoQmulZgXU"
    fi
    return 0
  fi
  printf '%s' "$AEGIS_MINISIGN_PUBKEY"
}

is_unsigned_prerelease_allowed() {  # $1 = resolved version tag
  case "$1" in
    *-*) return 0 ;;
  esac
  case "${LESHIY_BASE_URL:-}" in
    http://127.0.0.1*|http://localhost*|file://*) return 0 ;;
  esac
  return 1
}

detect_target() {
  case "$(uname -s)" in
    Linux) os="unknown-linux-musl" ;;
    Darwin) os="apple-darwin" ;;
    *) die "unsupported OS $(uname -s); build from source: cargo build --release" ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) echo "x86_64-$os" ;;
    aarch64|arm64) echo "aarch64-$os" ;;
    *) die "unsupported arch $(uname -m); build from source: cargo build --release" ;;
  esac
}

sha256_check() {
  if have sha256sum; then sha256sum -c -; else shasum -a 256 -c -; fi
}

# Parse the newest server-train release tag from a GitHub /releases JSON array.
# Always skips draft releases and non-server trains (desktop-v*, android-v*); prefers the
# newest non-draft, non-prerelease stable vX.Y.Z release, falling back to the newest
# non-draft server prerelease only if no stable vX.Y.Z release exists yet.
parse_latest_server_tag() {
  awk '
    BEGIN {
      started = 0
      root_arr = 0
      obj_depth = 0
      arr_depth = 0
      expect = ""
      cur_key = ""
      tag = ""
      draft = ""
      pre = ""
      fallback = ""
      found = 0
    }
    {
      s = $0
      while (length(s) > 0) {
        if (match(s, /^[[:space:]]+/)) {
          s = substr(s, RLENGTH + 1)
          if (length(s) == 0) break
        }
        c = substr(s, 1, 1)
        if (!started) {
          started = 1
          if (c == "[") root_arr = 1
        }
        if (c == "\"") {
          s = substr(s, 2)
          capture = (obj_depth == 1 && arr_depth == root_arr && (expect == "key" || (expect == "val" && cur_key == "tag_name")))
          str = ""
          closed = 0
          while (match(s, /[\\"]/)) {
            if (capture) str = str substr(s, 1, RSTART - 1)
            ch = substr(s, RSTART, 1)
            if (ch == "\"") {
              s = substr(s, RSTART + 1)
              closed = 1
              break
            }
            if (capture) str = str substr(s, RSTART, 2)
            s = substr(s, RSTART + 2)
          }
          if (!closed) s = ""
          if (obj_depth == 1 && arr_depth == root_arr) {
            if (expect == "key") {
              cur_key = str
              expect = "colon"
            } else if (expect == "val") {
              if (cur_key == "tag_name") tag = str
              expect = "comma"
            }
          }
        } else if (c == "{") {
          s = substr(s, 2)
          obj_depth++
          if (obj_depth == 1 && arr_depth == root_arr) {
            tag = ""
            draft = ""
            pre = ""
            cur_key = ""
            expect = "key"
          } else if (obj_depth == 2 && arr_depth == root_arr && expect == "val") {
            expect = "comma"
          }
        } else if (c == "}") {
          s = substr(s, 2)
          if (obj_depth == 1 && arr_depth == root_arr) {
            if (draft != "true" && tag ~ /^v[0-9]/) {
              if (pre != "true" && tag ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) {
                print tag
                found = 1
                exit 0
              }
              if (fallback == "") fallback = tag
            }
            tag = ""
            draft = ""
            pre = ""
            cur_key = ""
            expect = ""
          }
          if (obj_depth > 0) obj_depth--
        } else if (c == "[") {
          s = substr(s, 2)
          if (obj_depth == 1 && arr_depth == root_arr && expect == "val") {
            expect = "comma"
          }
          arr_depth++
        } else if (c == "]") {
          s = substr(s, 2)
          if (arr_depth > 0) arr_depth--
        } else if (c == ":") {
          s = substr(s, 2)
          if (obj_depth == 1 && arr_depth == root_arr && expect == "colon") {
            expect = "val"
          }
        } else if (c == ",") {
          s = substr(s, 2)
          if (obj_depth == 1 && arr_depth == root_arr) {
            cur_key = ""
            expect = "key"
          }
        } else {
          if (match(s, /^[A-Za-z0-9_.+-]+/)) {
            lit = substr(s, 1, RLENGTH)
            s = substr(s, RLENGTH + 1)
          } else {
            lit = c
            s = substr(s, 2)
          }
          if (obj_depth == 1 && arr_depth == root_arr && expect == "val") {
            if (cur_key == "draft") draft = lit
            else if (cur_key == "prerelease") pre = lit
            expect = "comma"
          }
        }
      }
    }
    END {
      if (!found && fallback != "") print fallback
    }
  '
}

resolve_version() {
  if [ "$VERSION" = "latest" ]; then
    # The repo ships three release trains that all share GitHub's single "latest" pointer:
    # the server/CLI train (vX.Y.Z, the only one carrying the CLI binaries + these scripts),
    # plus desktop-v* and android-v*. /releases/latest can therefore resolve to a desktop or
    # android tag that has none of our assets. List releases (newest first), skip drafts and
    # non-server trains, and prefer the newest non-prerelease vX.Y.Z server tag.
    _rv_url="https://api.github.com/repos/$REPO/releases?per_page=100"
    _rv_tok="$(gh_token)"
    _rv_tmp="$(mktemp)"
    if [ -n "$_rv_tok" ]; then
      _rv_code="$(curl -sS -L -H "Authorization: Bearer $_rv_tok" \
        -H "Accept: application/vnd.github+json" \
        -w '%{http_code}' -o "$_rv_tmp" "$_rv_url")" || { rm -f "$_rv_tmp"; die "network error querying $_rv_url"; }
    else
      _rv_code="$(curl -sS -L -H "Accept: application/vnd.github+json" \
        -w '%{http_code}' -o "$_rv_tmp" "$_rv_url")" || { rm -f "$_rv_tmp"; die "network error querying $_rv_url"; }
    fi
    case "$_rv_code" in
      200) ;;
      401|403|404) rm -f "$_rv_tmp"; die_private_repo_hint "$_rv_code" "$_rv_url" ;;
      *) rm -f "$_rv_tmp"; die "GitHub API returned HTTP $_rv_code for $_rv_url" ;;
    esac
    _rv_v="$(parse_latest_server_tag < "$_rv_tmp" || true)"
    rm -f "$_rv_tmp"
    [ -n "$_rv_v" ] || die "could not resolve a server release (vX.Y.Z) for $REPO (try --version vX.Y.Z)"
    echo "$_rv_v"
  else
    echo "$VERSION"
  fi
}

fetch_release_json() {  # $1 = version tag, $2 = destination JSON path
  _fr_ver="$1"; _fr_out="$2"
  _fr_url="https://api.github.com/repos/$REPO/releases/tags/$_fr_ver"
  _fr_tok="$(gh_token)"
  if [ -n "$_fr_tok" ]; then
    _fr_code="$(curl -sS -L -H "Authorization: Bearer $_fr_tok" \
      -H "Accept: application/vnd.github+json" \
      -w '%{http_code}' -o "$_fr_out" "$_fr_url")" || die "network error querying $_fr_url"
  else
    _fr_code="$(curl -sS -L -H "Accept: application/vnd.github+json" \
      -w '%{http_code}' -o "$_fr_out" "$_fr_url")" || die "network error querying $_fr_url"
  fi
  case "$_fr_code" in
    200) return 0 ;;
    401|403|404) die_private_repo_hint "$_fr_code" "release $_fr_ver on $REPO" ;;
    *) die "GitHub API returned HTTP $_fr_code for $_fr_url" ;;
  esac
}

find_asset_api_url() {  # $1 = release JSON path, $2 = asset filename
  tr ',' '\n' < "$1" | awk -v want="$2" '
    /"url"[[:space:]]*:[[:space:]]*"https:\/\/api\.github\.com\/repos\/[^"]+\/releases\/assets\/[0-9]+"/ {
      u = $0
      sub(/^.*"url"[[:space:]]*:[[:space:]]*"/, "", u)
      sub(/".*$/, "", u)
      asset_url = u
      next
    }
    asset_url != "" && /"name"[[:space:]]*:[[:space:]]*"/ {
      n = $0
      sub(/^.*"name"[[:space:]]*:[[:space:]]*"/, "", n)
      sub(/".*$/, "", n)
      if (n == want) {
        print asset_url
        exit 0
      }
      asset_url = ""
    }
  '
}

download_release_asset() {  # $1 = version tag, $2 = asset filename, $3 = dest path, $4 = optional release JSON
  _dra_ver="$1"; _dra_asset="$2"; _dra_out="$3"; _dra_json="${4:-}"
  _dra_tok="$(gh_token)"

  if [ -n "${LESHIY_BASE_URL:-}" ]; then
    _dra_url="${LESHIY_BASE_URL%/}/$_dra_asset"
    case "$_dra_url" in
      file://*)
        curl -fsSL "$_dra_url" -o "$_dra_out" || die "failed to read local release asset $_dra_url"
        return 0
        ;;
    esac
    if [ -n "$_dra_tok" ] && is_github_endpoint "$_dra_url"; then
      _dra_code="$(curl -sS -L -H "Authorization: Bearer $_dra_tok" \
        -w '%{http_code}' -o "$_dra_out" "$_dra_url")" || die "network error downloading $_dra_url"
    else
      _dra_code="$(curl -sS -L -w '%{http_code}' -o "$_dra_out" "$_dra_url")" || die "network error downloading $_dra_url"
    fi
    case "$_dra_code" in
      200) return 0 ;;
      401|403|404)
        if is_github_endpoint "$_dra_url"; then
          die_private_repo_hint "$_dra_code" "$_dra_url"
        fi
        die "failed to download $_dra_url (HTTP $_dra_code)"
        ;;
      *) die "failed to download $_dra_url (HTTP $_dra_code)" ;;
    esac
  fi

  if [ -n "$_dra_tok" ]; then
    # Private (or authenticated) GitHub release downloads MUST fetch the asset via the
    # REST API asset URL with `Accept: application/octet-stream`; github.com/releases/download
    # returns 404 for Bearer PATs on private repositories.
    if [ -z "$_dra_json" ] || [ ! -s "$_dra_json" ]; then
      die "internal error: release JSON cache path missing for authenticated download"
    fi
    _dra_api_url="$(find_asset_api_url "$_dra_json" "$_dra_asset")"
    [ -n "$_dra_api_url" ] || die "asset '$_dra_asset' not found in release $_dra_ver of $REPO"
    is_github_endpoint "$_dra_api_url" || die "refusing to send GitHub token to unexpected host: $_dra_api_url"
    _dra_code="$(curl -sS -L -H "Authorization: Bearer $_dra_tok" \
      -H "Accept: application/octet-stream" \
      -w '%{http_code}' -o "$_dra_out" "$_dra_api_url")" || die "network error downloading $_dra_asset from GitHub API"
    case "$_dra_code" in
      200) return 0 ;;
      401|403|404) die_private_repo_hint "$_dra_code" "$_dra_asset ($_dra_ver)" ;;
      *) die "failed to download $_dra_asset (HTTP $_dra_code)" ;;
    esac
  fi

  _dra_url="https://github.com/$REPO/releases/download/$_dra_ver/$_dra_asset"
  _dra_code="$(curl -sS -L -w '%{http_code}' -o "$_dra_out" "$_dra_url")" || die "network error downloading $_dra_url"
  case "$_dra_code" in
    200) return 0 ;;
    401|403|404) die_private_repo_hint "$_dra_code" "$_dra_url" ;;
    *) die "failed to download $_dra_url (HTTP $_dra_code)" ;;
  esac
}

install_client() {
  have curl || die "curl is required"
  pubkey="$(resolve_minisign_pubkey)"
  if [ -z "$pubkey" ] && [ "$ALLOW_UNSIGNED_PRERELEASE" -ne 1 ]; then
    die "refusing unsigned install: AEGIS_MINISIGN_PUBKEY is not configured.
Leshiy-AEGIS never trusts upstream bigunmd/leshiy's signing key for AEGIS binaries.
Options:
  1. Use install-client.sh downloaded from a signed $REPO release (which embeds the fork key), OR
  2. Export AEGIS_MINISIGN_PUBKEY='<base64-pubkey>' (see scripts/RELEASE.md), OR
  3. For local/dev prerelease testing ONLY, pass --allow-unsigned-prerelease with a prerelease tag (e.g. --version v2.0.0-rc.1), OR
  4. For upstream compatibility testing ONLY, pass --upstream-leshiy."
  fi
  if [ -n "$pubkey" ]; then
    have minisign || die "minisign is required to verify the download. Install it first:
    Debian/Ubuntu:  sudo apt install minisign
    Fedora:         sudo dnf install minisign
    Arch:           sudo pacman -S minisign
    Alpine:         sudo apk add minisign
    macOS:          brew install minisign
  then re-run this installer."
  fi
  target="$(detect_target)"
  ver="$(resolve_version)"
  if [ -z "$pubkey" ]; then
    if ! is_unsigned_prerelease_allowed "$ver"; then
      die "--allow-unsigned-prerelease is only permitted for prerelease tags containing '-' (e.g. v2.0.0-rc.1) or local LESHIY_BASE_URL testing; stable release '$ver' requires a verified AEGIS_MINISIGN_PUBKEY."
    fi
    echo "WARNING: --allow-unsigned-prerelease active for $ver — skipping minisign signature verification (SHA256 checksum still enforced)." >&2
  fi
  tarball="leshiy-$ver-$target.tar.gz"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  rel_json=""
  if [ -z "${LESHIY_BASE_URL:-}" ] && [ -n "$(gh_token)" ]; then
    rel_json="$tmp/release.json"
    fetch_release_json "$ver" "$rel_json"
  fi
  echo "downloading leshiy $ver ($target)..."
  download_release_asset "$ver" "$tarball" "$tmp/$tarball" "$rel_json"
  download_release_asset "$ver" "SHA256SUMS" "$tmp/SHA256SUMS" "$rel_json"
  if [ -n "$pubkey" ]; then
    download_release_asset "$ver" "SHA256SUMS.minisig" "$tmp/SHA256SUMS.minisig" "$rel_json"
    # Pass the pubkey via -P (bare key line), then verify the artifact's checksum.
    minisign -Vm "$tmp/SHA256SUMS" -P "$pubkey" -x "$tmp/SHA256SUMS.minisig" \
      || die "signature verification FAILED — aborting"
  fi
  csum_line="$(awk -v f="$tarball" '$2 == f || $2 == ("*" f)' "$tmp/SHA256SUMS")"
  [ -n "$csum_line" ] || die "SHA256SUMS has no entry for $tarball — aborting"
  ( cd "$tmp" && printf '%s\n' "$csum_line" | sha256_check ) \
    || die "checksum mismatch — aborting"
  tar -C "$tmp" -xzf "$tmp/$tarball"
  mkdir -p "$BINDIR"
  install -m755 "$tmp/leshiy" "$BINDIR/leshiy"
  rm -rf "$tmp"
  trap - EXIT
  echo "installed $BINDIR/leshiy"
}

main() {
  install_client
  # Use a bare `leshiy` in the printed command only if BINDIR is on PATH.
  case ":${PATH}:" in
    *":$BINDIR:"*) cmd="leshiy" ;;
    *) cmd="$BINDIR/leshiy"
       echo "note: $BINDIR is not on your PATH — add it to PATH, or use the full path below." ;;
  esac
  echo ""
  echo "Start the local SOCKS5 proxy with your server's leshiy:// URI:"
  if [ -n "$URI" ]; then
    echo "    $cmd connect '$URI' --socks $SOCKS"
  else
    echo "    $cmd connect 'leshiy://...' --socks $SOCKS"
  fi
  echo ""
  echo "Then point any app at SOCKS5 $SOCKS, e.g.:"
  echo "    curl --socks5-hostname $SOCKS https://example.com"
}

# Run main unless sourced for testing (the smoke test sources this to exercise install_client).
[ "${LESHIY_SOURCED:-}" = 1 ] || main
