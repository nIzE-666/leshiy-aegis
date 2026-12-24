#!/bin/sh
# Leshiy installer — downloads + verifies a signed release, then hands off to
# `leshiy quickstart` and wires up systemd + firewall. POSIX sh.
set -eu

REPO="${LESHIY_REPO:-nIzE-666/leshiy-aegis}"    # override with LESHIY_REPO or --upstream-leshiy
BINDIR="${LESHIY_BINDIR:-/usr/local/bin}"
CFGDIR="/etc/leshiy"
# Fork's own minisign public key (bare base64 key line). Empty by default in git;
# .github/workflows/release.yml embeds the fork's MINISIGN_PUBKEY into released assets,
# or callers can export AEGIS_MINISIGN_PUBKEY=<base64-key>.
# NEVER trusts upstream bigunmd/leshiy's signing key for AEGIS binaries.
AEGIS_MINISIGN_PUBKEY="${AEGIS_MINISIGN_PUBKEY:-}"

DOCKER=0; ASSUME_YES=0; HOST=""; DEST=""; QUIC=0; VERSION="latest"
ROLE="single"; EXIT_URI=""; QUIC_SNI=""; PORT=443; QUIC_PORT=""
ALLOW_UNSIGNED_PRERELEASE=0; UPSTREAM_LESHIY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --docker) DOCKER=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --host) HOST="$2"; shift ;;
    --dest) DEST="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --quic)
      QUIC=1
      # Optional port arg: bare `--quic` enables QUIC on the REALITY port; `--quic 10560`
      # picks the UDP port. Anything starting with `-` is the next flag, not our value.
      case "${2:-}" in
        ''|-*) ;;
        *) QUIC_PORT="$2"; shift ;;
      esac
      ;;
    --quic-port) QUIC_PORT="$2"; shift ;;
    --quic-sni) QUIC_SNI="$2"; shift ;;
    --version) VERSION="$2"; shift ;;
    --role) ROLE="$2"; shift ;;
    --exit-uri) EXIT_URI="$2"; shift ;;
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
# Default the QUIC UDP port to the REALITY/TCP port once both are finalized.
[ -n "$QUIC_PORT" ] || QUIC_PORT="$PORT"

die() { echo "error: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"; }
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
    sudo -E sh install.sh ...
(GH_TOKEN is also accepted; note 'sudo' drops env vars unless you pass -E or GITHUB_TOKEN=\"\$GITHUB_TOKEN\".)
Alternatively, make the repository public or install from a local release directory:
    LESHIY_BASE_URL=file:///path/to/release-dir sudo -E sh install.sh --version vX.Y.Z"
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
  case "$(uname -m)" in
    x86_64|amd64) echo "x86_64-unknown-linux-musl" ;;
    aarch64|arm64) echo "aarch64-unknown-linux-musl" ;;
    *) die "unsupported arch $(uname -m); build from source: cargo build --release" ;;
  esac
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
    # the server/CLI train (vX.Y.Z, the only one carrying the Linux binary + these scripts),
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

# Download a release asset ($2) for tag ($1) into ($3), using optional cached release JSON ($4).
# Returns 0 on success; if $5 = "optional", returns 1 instead of dying when asset is missing.
download_release_asset() {
  _dra_ver="$1"; _dra_asset="$2"; _dra_out="$3"; _dra_json="${4:-}"; _dra_opt="${5:-required}"
  _dra_tok="$(gh_token)"

  if [ -n "${LESHIY_BASE_URL:-}" ]; then
    _dra_url="${LESHIY_BASE_URL%/}/$_dra_asset"
    case "$_dra_url" in
      file://*)
        if curl -fsSL "$_dra_url" -o "$_dra_out"; then
          return 0
        fi
        [ "$_dra_opt" = "optional" ] && return 1
        die "failed to read local release asset $_dra_url"
        ;;
    esac
    if [ -n "$_dra_tok" ] && is_github_endpoint "$_dra_url"; then
      _dra_code="$(curl -sS -L -H "Authorization: Bearer $_dra_tok" \
        -w '%{http_code}' -o "$_dra_out" "$_dra_url")" || {
          [ "$_dra_opt" = "optional" ] && return 1
          die "network error downloading $_dra_url"
        }
    else
      _dra_code="$(curl -sS -L -w '%{http_code}' -o "$_dra_out" "$_dra_url")" || {
        [ "$_dra_opt" = "optional" ] && return 1
        die "network error downloading $_dra_url"
      }
    fi
    case "$_dra_code" in
      200) return 0 ;;
      401|403|404)
        [ "$_dra_opt" = "optional" ] && return 1
        if is_github_endpoint "$_dra_url"; then
          die_private_repo_hint "$_dra_code" "$_dra_url"
        fi
        die "failed to download $_dra_url (HTTP $_dra_code)"
        ;;
      *)
        [ "$_dra_opt" = "optional" ] && return 1
        die "failed to download $_dra_url (HTTP $_dra_code)"
        ;;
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
    if [ -z "$_dra_api_url" ]; then
      [ "$_dra_opt" = "optional" ] && return 1
      die "asset '$_dra_asset' not found in release $_dra_ver of $REPO"
    fi
    is_github_endpoint "$_dra_api_url" || die "refusing to send GitHub token to unexpected host: $_dra_api_url"
    _dra_code="$(curl -sS -L -H "Authorization: Bearer $_dra_tok" \
      -H "Accept: application/octet-stream" \
      -w '%{http_code}' -o "$_dra_out" "$_dra_api_url")" || {
        [ "$_dra_opt" = "optional" ] && return 1
        die "network error downloading $_dra_asset from GitHub API"
      }
    case "$_dra_code" in
      200) return 0 ;;
      401|403|404)
        [ "$_dra_opt" = "optional" ] && return 1
        die_private_repo_hint "$_dra_code" "$_dra_asset ($_dra_ver)"
        ;;
      *)
        [ "$_dra_opt" = "optional" ] && return 1
        die "failed to download $_dra_asset (HTTP $_dra_code)"
        ;;
    esac
  fi

  _dra_url="https://github.com/$REPO/releases/download/$_dra_ver/$_dra_asset"
  _dra_code="$(curl -sS -L -w '%{http_code}' -o "$_dra_out" "$_dra_url")" || {
    [ "$_dra_opt" = "optional" ] && return 1
    die "network error downloading $_dra_url"
  }
  case "$_dra_code" in
    200) return 0 ;;
    401|403|404)
      [ "$_dra_opt" = "optional" ] && return 1
      die_private_repo_hint "$_dra_code" "$_dra_url"
      ;;
    *)
      [ "$_dra_opt" = "optional" ] && return 1
      die "failed to download $_dra_url (HTTP $_dra_code)"
      ;;
  esac
}

verify_and_install_binary() {
  target="$(detect_target)"
  pubkey="$(resolve_minisign_pubkey)"
  if [ -z "$pubkey" ] && [ "$ALLOW_UNSIGNED_PRERELEASE" -ne 1 ]; then
    die "refusing unsigned install: AEGIS_MINISIGN_PUBKEY is not configured.
Leshiy-AEGIS never trusts upstream bigunmd/leshiy's signing key for AEGIS binaries.
Options:
  1. Use install.sh downloaded from a signed $REPO release (which embeds the fork key), OR
  2. Export AEGIS_MINISIGN_PUBKEY='<base64-pubkey>' (see scripts/RELEASE.md), OR
  3. For local/dev prerelease testing ONLY, pass --allow-unsigned-prerelease with a prerelease tag (e.g. --version v2.0.0-rc.1), OR
  4. For upstream compatibility testing ONLY, pass --upstream-leshiy."
  fi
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
  # Download under the REAL artifact name so `sha256sum -c` (which checks the names listed
  # inside SHA256SUMS) can find the file.
  download_release_asset "$ver" "$tarball" "$tmp/$tarball" "$rel_json"
  download_release_asset "$ver" "SHA256SUMS" "$tmp/SHA256SUMS" "$rel_json"
  if [ -n "$pubkey" ]; then
    download_release_asset "$ver" "SHA256SUMS.minisig" "$tmp/SHA256SUMS.minisig" "$rel_json"
    # 1) signature over the checksum file — pass the pubkey as a base64 string via -P (no file;
    #    minisign -p expects a 2-line key FILE, -P takes the bare key line we embed above).
    have minisign || install_pkg minisign
    minisign -Vm "$tmp/SHA256SUMS" -P "$pubkey" -x "$tmp/SHA256SUMS.minisig" \
      || die "signature verification FAILED — aborting"
  fi
  # 2) checksum over the exact artifact we actually downloaded
  csum_line="$(awk -v f="$tarball" '$2 == f || $2 == ("*" f)' "$tmp/SHA256SUMS")"
  [ -n "$csum_line" ] || die "SHA256SUMS has no entry for $tarball — aborting"
  ( cd "$tmp" && printf '%s\n' "$csum_line" | sha256sum -c - ) \
    || die "checksum mismatch — aborting"
  tar -C "$tmp" -xzf "$tmp/$tarball"
  install -Dm755 "$tmp/leshiy" "$BINDIR/leshiy"
  rm -rf "$tmp"
  trap - EXIT
  echo "installed $BINDIR/leshiy"
}

install_pkg() {  # best-effort installer for a host tool ($1)
  if have apt-get; then apt-get update -qq && apt-get install -y "$1"
  elif have dnf; then dnf install -y "$1"
  elif have apk; then apk add --no-cache "$1"
  elif have pacman; then pacman -Sy --noconfirm "$1"
  else die "install $1 manually (no known package manager)"; fi
}

public_ip() { curl -fsSL https://api.ipify.org || curl -fsSL https://ifconfig.me; }

# Run the leshiy server as a plain, restart-on-failure docker container named `leshiy`.
# Host networking so it binds the public :443 (tcp+udp); root in-container to bind the
# privileged port and own its files in the /etc/leshiy bind mount. Idempotent (removes any
# existing container first).
run_server_container() {  # $1 = image ref
  docker rm -f leshiy >/dev/null 2>&1 || true
  # --ulimit nofile: the default 1024 is below what MAX_TOTAL_CONNS (4096, >=2 fds each) needs,
  # so accept() would fail with EMFILE under load. --log-opt caps the json log, which is otherwise
  # unbounded and has filled a host disk.
  docker run -d --name leshiy --restart unless-stopped \
    --user 0:0 --network host \
    --ulimit nofile=65535:65535 \
    --log-opt max-size=50m --log-opt max-file=3 \
    -v "$CFGDIR":/etc/leshiy \
    "$1" server --config /etc/leshiy/server.toml
}

install_leshiyctl() {  # day-2 dispatcher, published alongside install.sh in each server release
  # Resolve the server train explicitly (NOT /releases/latest, which may be a desktop/android
  # release without leshiyctl); honor LESHIY_BASE_URL and GITHUB_TOKEN/GH_TOKEN.
  lver="$(resolve_version)"
  ltmp="$(mktemp -d)"
  ljson=""
  if [ -z "${LESHIY_BASE_URL:-}" ] && [ -n "$(gh_token)" ]; then
    ljson="$ltmp/release.json"
    fetch_release_json "$lver" "$ljson"
  fi
  if download_release_asset "$lver" "leshiyctl" "$ltmp/leshiyctl" "$ljson" "optional"; then
    install -Dm755 "$ltmp/leshiyctl" /usr/local/bin/leshiyctl
  else
    echo "note: leshiyctl not fetched (older release?); manage directly instead"
  fi
  rm -rf "$ltmp"
}

# Let the server open unprivileged ICMP echo sockets, so `ping` works through the tunnel
# (ADR-0030). The kernel default for ping_group_range is `1 0` — an empty range that excludes
# even root. Set on the host rather than per-container because both the docker path here and the
# systemd path share the host's network namespace (--network host), and docker refuses
# `--sysctl net.*` in host-network mode. Widening this is what lets the server use
# SOCK_DGRAM/IPPROTO_ICMP instead of a raw socket: the kernel then confines it to echo, so it
# cannot be made to emit arbitrary ICMP. Best-effort — without it everything else still works and
# only `ping` through the tunnel stays silent.
enable_ping_sockets() {
  sysctl -w 'net.ipv4.ping_group_range=0 2147483647' >/dev/null 2>&1 \
    || echo "could not widen net.ipv4.ping_group_range — ping through the tunnel will not work" >&2
  mkdir -p /etc/sysctl.d 2>/dev/null || true
  printf 'net.ipv4.ping_group_range = 0 2147483647\n' \
    > /etc/sysctl.d/99-leshiy-ping.conf 2>/dev/null || true
}

open_firewall() {
  if have ufw; then
    ufw allow "$PORT/tcp"
    if [ "$QUIC" -eq 1 ]; then ufw allow "$QUIC_PORT/udp"; fi
  elif have firewall-cmd; then
    firewall-cmd --add-port="$PORT/tcp" --permanent
    if [ "$QUIC" -eq 1 ]; then firewall-cmd --add-port="$QUIC_PORT/udp" --permanent; fi
    firewall-cmd --reload
  else
    echo "no ufw/firewalld found — ensure $PORT/tcp (and $QUIC_PORT/udp if QUIC) is open"
  fi
}

ensure_user() {  # create an unprivileged system user `leshiy` if missing
  id leshiy >/dev/null 2>&1 && return 0
  if have useradd; then
    useradd --system --no-create-home --shell /usr/sbin/nologin leshiy
  elif have adduser; then  # busybox/alpine
    adduser -S -D -H -s /sbin/nologin leshiy
  else
    die "cannot create 'leshiy' system user (no useradd/adduser found)"
  fi
}

write_unit_and_start() {
  ensure_user
  # The service runs as the unprivileged `leshiy` user, which must own its
  # config+state dir (config 0600, plus the sqlite DB and control socket).
  chown -R leshiy "$CFGDIR"
  cat > /etc/systemd/system/leshiy.service <<'UNIT'
[Unit]
Description=Leshiy stealth tunnel
After=network-online.target
Wants=network-online.target
# Give up after 5 failed starts in 5 minutes instead of restarting forever. A permanent startup
# failure (e.g. the sqlite open failing on a full disk) otherwise loops indefinitely, and each
# attempt writes log lines to the very disk that is full — the loop feeds itself and pins the CPU
# in rsyslogd/journald. Failing loudly and stopping is the recoverable outcome.
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
User=leshiy
ExecStart=/usr/local/bin/leshiy server --config /etc/leshiy/server.toml
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# systemd creates /etc/leshiy (owned by the service user, 0700) BEFORE ExecStart and makes it
# read-write under ProtectSystem=strict. This replaces a bare `ReadWritePaths=/etc/leshiy`, which
# crash-loops opaquely with 226/NAMESPACE if the dir is ever missing (the sandbox mount can't be
# set up). With ConfigurationDirectory a missing dir is recreated, so a missing *config file*
# surfaces as a clear "config not found" from the binary instead of a cryptic namespace error.
ConfigurationDirectory=leshiy
ConfigurationDirectoryMode=0700
# systemd's default soft limit is 1024, but the server admits up to MAX_TOTAL_CONNS (4096)
# connections and each costs >=2 descriptors. Without this the FD ceiling is reached first and
# accept() starts failing with EMFILE while the connection cap still reads as far from full.
LimitNOFILE=65535
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable leshiy >/dev/null 2>&1 || true
  systemctl restart leshiy
}

quic_sni_arg() {  # append the optional --quic-sni override (no-op when unset)
  [ -n "$QUIC_SNI" ] && printf '%s' " --quic-sni $QUIC_SNI"
  return 0
}
quic_args() {  # echo the quic flags (word-split intentionally by caller) when enabled
  if [ "$QUIC" -eq 1 ]; then
    printf '%s' "--quic-listen 0.0.0.0:$QUIC_PORT"
    quic_sni_arg
  fi
  return 0
}

role_args() {  # echo role/exit/quic flags (word-split intentionally by caller)
  printf '%s' "--role $ROLE"
  [ -n "$EXIT_URI" ] && printf '%s' " --exit-uri $EXIT_URI"
  # Exit role needs a QUIC carrier; bind all interfaces (NAT-friendly). The server advertises
  # it to clients on the public --host, so binding 0.0.0.0 here is correct.
  if [ "$ROLE" = "exit" ] && [ "$QUIC" -eq 0 ]; then
    printf '%s' " --quic-listen 0.0.0.0:$QUIC_PORT"
    quic_sni_arg
  fi
  return 0
}

# ASSUME_YES is consumed by interactive prompts in later phases of the installer;
# reference it here so shellcheck knows it is intentionally kept for future use.
: "$ASSUME_YES"

main() {
  need_root
  have curl || install_pkg curl
  [ -n "$HOST" ] || HOST="$(public_ip):$PORT"
  [ -n "$DEST" ] || DEST="www.microsoft.com:443"

  if [ "$DOCKER" -eq 1 ]; then
    have docker || sh -c "$(curl -fsSL https://get.docker.com)"
    install -d -m700 "$CFGDIR"
    IMG_TAG="$VERSION"
    if [ "$IMG_TAG" = "latest" ]; then
      IMG_TAG="$(resolve_version)"
    fi
    # GHCR requires strictly lowercase repository paths (e.g. nIzE-666 -> nize-666).
    REPO_LC="$(printf '%s' "$REPO" | tr '[:upper:]' '[:lower:]')"
    IMG="ghcr.io/$REPO_LC:$IMG_TAG"
    if [ -f "$CFGDIR/server.toml" ]; then
      echo "existing install detected at $CFGDIR/server.toml — keeping identity, recreating container."
    else
      # Generate config inside the image, mounting the config dir. Run as root (--user 0:0):
      # the image's default 'nonroot' user can't write the root-owned /etc/leshiy bind mount.
      # shellcheck disable=SC2046  # intentional word-splitting of quic_args (0 or 2 args)
      docker run --rm --user 0:0 -v "$CFGDIR":/etc/leshiy "$IMG" \
        quickstart --host "$HOST" --dest "$DEST" --out /etc/leshiy/server.toml \
        $(quic_args) $(role_args)
    fi
    printf '{"mode":"docker","image":"%s"}\n' "$IMG" > "$CFGDIR/install.json"
    open_firewall
    # Before the container starts: it shares the host netns, so it inherits this at socket time.
    enable_ping_sockets
    run_server_container "$IMG"
    install_leshiyctl
    echo "leshiy running in docker (container: leshiy). Logs: docker logs -f leshiy"
    exit 0
  fi

  verify_and_install_binary
  install_leshiyctl
  install -d -m700 "$CFGDIR"
  if [ -f "$CFGDIR/server.toml" ]; then
    echo "existing install detected at $CFGDIR/server.toml — upgrading binary, keeping identity."
    # Ensure leshiyctl can detect the mode even on boxes first provisioned by an older installer.
    [ -f "$CFGDIR/install.json" ] || printf '{"mode":"native"}\n' > "$CFGDIR/install.json"
  else
    # Hand off to the Rust wizard; capture the JSON summary line.
    # shellcheck disable=SC2046  # intentional word-splitting of quic_args (0 or 2 args)
    summary="$("$BINDIR/leshiy" quickstart \
        --host "$HOST" --dest "$DEST" --out "$CFGDIR/server.toml" \
        $(quic_args) $(role_args) \
        --summary-json | tee /dev/tty | grep -m1 '^{')"
    printf '%s\n{"mode":"native"}\n' "$summary" > "$CFGDIR/install.json"
  fi
  open_firewall
  enable_ping_sockets
  write_unit_and_start
  if systemctl is-active --quiet leshiy; then
    echo "leshiy is running."
  else
    die "service failed to start"
  fi
}
# Run main unless sourced for testing (the smoke test sources this file to exercise
# verify_and_install_binary directly against a local fake release).
[ "${LESHIY_SOURCED:-}" = 1 ] || main
