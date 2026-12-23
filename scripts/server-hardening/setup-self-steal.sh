#!/usr/bin/env bash
# Leshiy-AEGIS Self-Steal Nginx Deployment Script
#
# Deploys a hardened, loopback-only Self-Steal Nginx origin (127.0.0.1:8443)
# with a pool of 4+ own subdomains, TLS 1.3 + HTTP/2, realistic static cover
# sites (HTML/CSS/JS/JSON), Let's Encrypt (webroot or DNS-01), and automatic
# renewal hooks for both Nginx and Leshiy QUIC certificates.
#
# Eliminates 3 major 2026 DPI threats simultaneously:
#   1. ASN <-> SNI mismatch (your own domain resolves to your Entry VPS IP)
#   2. dest IP leak (active probers are relayed locally to 127.0.0.1:8443)
#   3. Third-party donor anti-bot / WAF blocks & cert rotation surprises
#
# Usage:
#   ./setup-self-steal.sh --domain example.com --email ops@example.com --dry-run
#   sudo ./setup-self-steal.sh --domain example.com --email ops@example.com \
#       --subdomains cdn,static,api,assets --challenge dns --dns-plugin cloudflare \
#       --dns-credentials /etc/letsencrypt/cloudflare.ini

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_NAME
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly TEMPLATE_FILE="${SCRIPT_DIR}/self-steal-nginx.conf.tpl"
readonly DEPLOY_HOOK="/etc/letsencrypt/renewal-hooks/deploy/99-leshiy-aegis-reload.sh"
readonly LESHIY_CERT_DIR="/etc/leshiy/certs"

# Defaults
BASE_DOMAIN=""
SUBDOMAINS_CSV="cdn,static,api,assets"
EMAIL=""
CHALLENGE="webroot"
DNS_PLUGIN="manual"
DNS_CREDENTIALS=""
BIND_PORT="8443"
HTTP_MASQ_PORT="8080"
WEBROOT_BASE="/var/www/aegis-self-steal"
ACME_WEBROOT="/var/www/aegis-acme"
NGINX_CONF="/etc/nginx/conf.d/leshiy-self-steal.conf"
CERT_PATH=""
KEY_PATH=""
STAGING=0
DRY_RUN=0
KEEP_DEFAULT_SITE=0

declare -a DOMAINS=()
declare -a EXTRA_DOMAINS=()

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} --domain <example.com> [OPTIONS]

Required:
  --domain <DOMAIN>            Base domain you control (e.g. example.com).
                               Ensure A/AAAA DNS records for all subdomains
                               point to your Entry VPS IP.

Subdomain Pool & Ports:
  --subdomains <LIST>          Comma-separated pool of >= 4 subdomain prefixes
                               or full FQDNs (default: cdn,static,api,assets).
  --bind-port <PORT>           Loopback HTTPS port for REALITY dest (default: 8443).
  --http-masq-port <PORT>      Loopback HTTP port for QUIC masquerade_origin
                               (default: 8080).
  --webroot-base <DIR>         Directory for cover static sites
                               (default: /var/www/aegis-self-steal).
  --nginx-conf <PATH>          Output Nginx config path
                               (default: /etc/nginx/conf.d/leshiy-self-steal.conf).

TLS Certificate & Let's Encrypt:
  --challenge <MODE>           Certificate mode: webroot | dns | self-signed
                               (default: webroot).
  --email <EMAIL>              Contact email for Let's Encrypt (required for
                               webroot and dns modes).
  --dns-plugin <NAME>          Certbot DNS-01 plugin: manual | cloudflare |
                               route53 | digitalocean (default: manual).
  --dns-credentials <FILE>     Credentials file for Certbot DNS plugin
                               (e.g. /etc/letsencrypt/cloudflare.ini, mode 0600).
  --staging                    Use Let's Encrypt staging CA (for testing).
  --keep-default-site          Do not disable /etc/nginx/sites-enabled/default.

Execution:
  --dry-run                    Render Nginx config, Certbot command, and
                               server.toml snippet without modifying the host.
  -h, --help                   Show this help message.

Examples:
  # Preview rendered Nginx config and Leshiy server.toml snippet (no root needed)
  ${SCRIPT_NAME} --domain example.com --email ops@example.com --dry-run

  # Production setup via DNS-01 (Cloudflare) — ZERO port 80 exposure
  sudo ${SCRIPT_NAME} --domain example.com --email ops@example.com \\
      --challenge dns --dns-plugin cloudflare \\
      --dns-credentials /etc/letsencrypt/cloudflare.ini

  # Production setup via HTTP-01 webroot (4+ subdomains)
  sudo ${SCRIPT_NAME} --domain example.com --email ops@example.com \\
      --subdomains cdn,static,api,assets,media --challenge webroot
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

info() {
  printf '[self-steal] %s\n' "$*"
}

warn() {
  printf '[self-steal] WARNING: %s\n' "$*" >&2
}

need_arg() {
  local opt="$1"
  local val="${2:-}"
  [[ -n "$val" && "$val" != -* ]] || die "option ${opt} requires a value"
}

validate_port() {
  local name="$1"
  local p="$2"
  [[ "$p" =~ ^[0-9]+$ ]] || die "${name} must be an integer (got '${p}')"
  (( p >= 1 && p <= 65535 )) || die "${name} out of range 1..65535 (got '${p}')"
}

validate_fqdn() {
  local name="$1"
  local d="$2"
  [[ "${#d}" -le 253 ]] || die "${name} exceeds 253 chars: '${d}'"
  [[ "$d" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]] \
    || die "invalid FQDN for ${name}: '${d}'"
}

validate_label() {
  local l="$1"
  [[ "$l" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] \
    || die "invalid subdomain label: '${l}'"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --domain)
        need_arg "$1" "${2:-}"
        BASE_DOMAIN="${2,,}"
        shift 2
        ;;
      --subdomains)
        need_arg "$1" "${2:-}"
        SUBDOMAINS_CSV="${2,,}"
        shift 2
        ;;
      --email)
        need_arg "$1" "${2:-}"
        EMAIL="$2"
        shift 2
        ;;
      --challenge)
        need_arg "$1" "${2:-}"
        CHALLENGE="${2,,}"
        shift 2
        ;;
      --dns-plugin)
        need_arg "$1" "${2:-}"
        DNS_PLUGIN="${2,,}"
        shift 2
        ;;
      --dns-credentials)
        need_arg "$1" "${2:-}"
        DNS_CREDENTIALS="$2"
        shift 2
        ;;
      --bind-port)
        need_arg "$1" "${2:-}"
        BIND_PORT="$2"
        shift 2
        ;;
      --http-masq-port)
        need_arg "$1" "${2:-}"
        HTTP_MASQ_PORT="$2"
        shift 2
        ;;
      --webroot-base)
        need_arg "$1" "${2:-}"
        WEBROOT_BASE="$2"
        shift 2
        ;;
      --nginx-conf)
        need_arg "$1" "${2:-}"
        NGINX_CONF="$2"
        shift 2
        ;;
      --staging)
        STAGING=1
        shift
        ;;
      --keep-default-site)
        KEEP_DEFAULT_SITE=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown argument: $1 (see --help)"
        ;;
    esac
  done
}

validate_config() {
  [[ -f "$TEMPLATE_FILE" ]] || die "template not found: ${TEMPLATE_FILE}"
  [[ -n "$BASE_DOMAIN" ]] || die "--domain <example.com> is required"
  validate_fqdn "--domain" "$BASE_DOMAIN"

  validate_port "--bind-port" "$BIND_PORT"
  validate_port "--http-masq-port" "$HTTP_MASQ_PORT"
  [[ "$BIND_PORT" != "$HTTP_MASQ_PORT" ]] \
    || die "--bind-port and --http-masq-port must be different"
  [[ "$BIND_PORT" != "443" ]] \
    || die "--bind-port must NOT be 443 (port 443 is owned by Leshiy; use 8443)"

  case "$CHALLENGE" in
    webroot|dns|self-signed) ;;
    *) die "invalid --challenge '${CHALLENGE}' (expected webroot, dns, or self-signed)" ;;
  esac

  if [[ "$CHALLENGE" == "webroot" || "$CHALLENGE" == "dns" ]]; then
    if [[ -z "$EMAIL" && "$DRY_RUN" -eq 0 ]]; then
      die "--email is required for Let's Encrypt (--challenge ${CHALLENGE})"
    fi
  fi

  if [[ "$CHALLENGE" == "dns" ]]; then
    case "$DNS_PLUGIN" in
      manual|cloudflare|route53|digitalocean) ;;
      *) die "unsupported --dns-plugin '${DNS_PLUGIN}' (expected manual, cloudflare, route53, or digitalocean)" ;;
    esac
    if [[ "$DNS_PLUGIN" != "manual" && "$DNS_PLUGIN" != "route53" && -z "$DNS_CREDENTIALS" && "$DRY_RUN" -eq 0 ]]; then
      die "--dns-credentials <file> is required for --dns-plugin ${DNS_PLUGIN}"
    fi
  fi

  # Expand and validate subdomain pool (requires >= 4 unique FQDNs)
  local IFS=,
  local raw fqdn seen="|"
  for raw in $SUBDOMAINS_CSV; do
    raw="${raw#"${raw%%[![:space:]]*}"}"
    raw="${raw%"${raw##*[![:space:]]}"}"
    [[ -n "$raw" ]] || continue
    if [[ "$raw" == *.* ]]; then
      fqdn="$raw"
    else
      validate_label "$raw"
      fqdn="${raw}.${BASE_DOMAIN}"
    fi
    validate_fqdn "--subdomains item" "$fqdn"
    if [[ "$seen" == *"|${fqdn}|"* ]]; then
      die "duplicate subdomain in --subdomains: ${fqdn}"
    fi
    seen+="${fqdn}|"
    DOMAINS+=("$fqdn")
  done

  if (( ${#DOMAINS[@]} < 4 )); then
    die "Self-Steal SNI pool requires at least 4 subdomains (got ${#DOMAINS[@]}); e.g. --subdomains cdn,static,api,assets"
  fi

  if (( ${#DOMAINS[@]} > 4 )); then
    EXTRA_DOMAINS=("${DOMAINS[@]:4}")
  fi

  if [[ "$CHALLENGE" == "self-signed" ]]; then
    CERT_PATH="/etc/ssl/aegis-self-steal/fullchain.pem"
    KEY_PATH="/etc/ssl/aegis-self-steal/privkey.pem"
  else
    CERT_PATH="/etc/letsencrypt/live/${DOMAINS[0]}/fullchain.pem"
    KEY_PATH="/etc/letsencrypt/live/${DOMAINS[0]}/privkey.pem"
  fi
}

# Detect installed Nginx version to select compatible HTTP/2 & ssl_reject_handshake syntax.
# Defaults to Ubuntu 24.04 Nginx 1.24.0 syntax when nginx is not installed (e.g. --dry-run).
HTTP2_LISTEN_OPT="http2 "
HTTP2_LISTEN_SUFFIX=" http2"
HTTP2_DIRECTIVE="# (http2 enabled via listen directive for Nginx < 1.25.1)"
DEFAULT_SERVER_REJECT="ssl_reject_handshake on;"

detect_nginx_features() {
  if ! command -v nginx >/dev/null 2>&1; then
    return 0
  fi
  local ver
  ver="$(nginx -v 2>&1 | sed -n 's/.*nginx\/\([0-9]*\.[0-9]*\.[0-9]*\).*/\1/p')"
  [[ -n "$ver" ]] || return 0

  local IFS=.
  local major minor patch
  read -r major minor patch <<< "$ver"

  # Nginx >= 1.25.1 deprecated `listen ... http2;` in favor of `http2 on;`
  if (( major > 1 || (major == 1 && minor > 25) || (major == 1 && minor == 25 && patch >= 1) )); then
    HTTP2_LISTEN_OPT=""
    HTTP2_LISTEN_SUFFIX=""
    HTTP2_DIRECTIVE="http2 on;"
  fi

  # ssl_reject_handshake was introduced in Nginx 1.19.4
  if (( major < 1 || (major == 1 && minor < 19) || (major == 1 && minor == 19 && patch < 4) )); then
    DEFAULT_SERVER_REJECT="ssl_certificate     ${CERT_PATH};
    ssl_certificate_key ${KEY_PATH};
    return 444;"
  fi
}

render_extra_domain_blocks() {
  local out=""
  local idx=4
  local d slug
  for d in "${EXTRA_DOMAINS[@]}"; do
    slug="extra_${idx}"
    out+="
# --- Subdomain $((idx + 1)): Additional Pool Host (${d}) ---
server {
    listen 127.0.0.1:${BIND_PORT} ssl${HTTP2_LISTEN_SUFFIX};
    listen [::1]:${BIND_PORT} ssl${HTTP2_LISTEN_SUFFIX};
    ${HTTP2_DIRECTIVE}
    server_name ${d};

    server_tokens off;
    autoindex off;

    ssl_certificate     ${CERT_PATH};
    ssl_certificate_key ${KEY_PATH};
    ssl_protocols       TLSv1.3;
    ssl_ecdh_curve      X25519:secp384r1:secp256r1;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache   shared:AEGIS_SSL:10m;
    ssl_session_tickets off;

    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;
    add_header X-Content-Type-Options \"nosniff\" always;
    add_header X-Frame-Options \"SAMEORIGIN\" always;
    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;

    root ${WEBROOT_BASE}/${slug};
    index index.html;

    access_log off;
    error_log  /var/log/nginx/aegis-self-steal-error.log warn;

    location ~ /\\.(?!well-known) { deny all; }
    location ~* ^/(admin|metrics|nginx_status|server-status|debug) { return 404; }

    location /assets/ {
        limit_except GET HEAD { deny all; }
        expires 365d;
        try_files \$uri =404;
    }

    location / {
        limit_except GET HEAD { deny all; }
        expires 10m;
        try_files \$uri \$uri/ =404;
    }
}
"
    idx=$((idx + 1))
  done
  printf '%s' "$out"
}

render_acme_server_block() {
  if [[ "$CHALLENGE" != "webroot" ]]; then
    printf '# Port 80 intentionally disabled (challenge=%s — zero HTTP attack surface).\n' "$CHALLENGE"
    return 0
  fi

  cat <<EOF
# --- Minimal HTTP-01 ACME Challenge Listener (webroot mode only) -------------
# Serves ONLY /.well-known/acme-challenge/ and redirects everything else to HTTPS.
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAINS[*]};

    server_tokens off;
    autoindex off;
    access_log off;

    location ^~ /.well-known/acme-challenge/ {
        root ${ACME_WEBROOT};
        default_type "text/plain";
        try_files \$uri =404;
    }

    location / {
        return 301 https://\$host\$request_uri;
    }
}
EOF
}

render_nginx_config() {
  # Ensure literal replacement in Bash 5.2+ (disable '&' special meaning)
  shopt -u patsub_replacement 2>/dev/null || true

  local content
  content="$(<"$TEMPLATE_FILE")"

  local extra_blocks acme_block all_domains
  extra_blocks="$(render_extra_domain_blocks)"
  acme_block="$(render_acme_server_block)"
  all_domains="${DOMAINS[*]}"

  content="${content//\{\{BIND_PORT\}\}/${BIND_PORT}}"
  content="${content//\{\{HTTP_MASQ_PORT\}\}/${HTTP_MASQ_PORT}}"
  content="${content//\{\{CERT_PATH\}\}/${CERT_PATH}}"
  content="${content//\{\{KEY_PATH\}\}/${KEY_PATH}}"
  content="${content//\{\{WEBROOT_BASE\}\}/${WEBROOT_BASE}}"
  content="${content//\{\{CDN_DOMAIN\}\}/${DOMAINS[0]}}"
  content="${content//\{\{STATIC_DOMAIN\}\}/${DOMAINS[1]}}"
  content="${content//\{\{API_DOMAIN\}\}/${DOMAINS[2]}}"
  content="${content//\{\{ASSETS_DOMAIN\}\}/${DOMAINS[3]}}"
  content="${content//\{\{ALL_DOMAINS\}\}/${all_domains}}"
  content="${content//\{\{HTTP2_LISTEN_OPT\}\}/${HTTP2_LISTEN_OPT}}"
  content="${content//\{\{HTTP2_LISTEN_SUFFIX\}\}/${HTTP2_LISTEN_SUFFIX}}"
  content="${content//\{\{HTTP2_DIRECTIVE\}\}/${HTTP2_DIRECTIVE}}"
  content="${content//\{\{DEFAULT_SERVER_REJECT\}\}/${DEFAULT_SERVER_REJECT}}"
  content="${content//\{\{EXTRA_DOMAINS_BLOCKS\}\}/${extra_blocks}}"
  content="${content//\{\{ACME_SERVER_BLOCK\}\}/${acme_block}}"

  printf '%s\n' "$content"
}

# Generates realistic, self-contained HTML/CSS/JS/SVG cover sites with ZERO
# external CDN links and ZERO proxy/tunnel terminology.
write_cover_site() {
  local dir="$1"
  local fqdn="$2"
  local title="$3"
  local subtitle="$4"
  local badge="$5"

  mkdir -p "${dir}/assets"

  cat > "${dir}/robots.txt" <<'EOF'
User-agent: *
Allow: /
EOF

  cat > "${dir}/favicon.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="7" fill="#0f172a"/>
  <path d="M9 22L16 9l7 13H9z" fill="#38bdf8"/>
</svg>
EOF

  cat > "${dir}/assets/style.css" <<'EOF'
:root {
  --bg: #f8fafc;
  --fg: #0f172a;
  --muted: #475569;
  --card: #ffffff;
  --border: #e2e8f0;
  --accent: #0284c7;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--fg);
  line-height: 1.6;
  padding: 2.5rem 1.25rem;
}
main { max-width: 780px; margin: 0 auto; }
header { margin-bottom: 2rem; }
.badge {
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--accent);
  background: #e0f2fe;
  padding: 0.25rem 0.6rem;
  border-radius: 999px;
  margin-bottom: 0.75rem;
}
h1 { font-size: 1.85rem; letter-spacing: -0.02em; margin-bottom: 0.5rem; }
p.lead { color: var(--muted); font-size: 1rem; }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 1rem;
  margin-top: 1.5rem;
}
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.1rem 1.25rem;
}
.card h2 { font-size: 0.95rem; margin-bottom: 0.35rem; }
.card p { font-size: 0.875rem; color: var(--muted); }
footer {
  margin-top: 2.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.8rem;
  color: var(--muted);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 0.5rem;
}
EOF

  cat > "${dir}/assets/app.js" <<'EOF'
(function () {
  "use strict";
  var el = document.getElementById("build-meta");
  if (el) {
    var host = window.location.hostname || "edge";
    el.textContent = "Origin: " + host + " · HTTP/2 TLS 1.3 · Static Cache Ready";
  }
  var cards = document.querySelectorAll(".card");
  for (var i = 0; i < cards.length; i++) {
    cards[i].setAttribute("data-loaded", "true");
  }
})();
EOF

  cat > "${dir}/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} — ${fqdn}</title>
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/style.css">
</head>
<body>
  <main>
    <header>
      <span class="badge">${badge}</span>
      <h1>${title}</h1>
      <p class="lead">${subtitle}</p>
    </header>
    <section class="grid">
      <article class="card">
        <h2>Content Distribution</h2>
        <p>Immutable static bundles served with long-lived cache validation and gzip/brotli support.</p>
      </article>
      <article class="card">
        <h2>Transport Security</h2>
        <p>Strict TLS 1.3 transport with HTTP/2 multiplexing and HSTS preload compliance.</p>
      </article>
      <article class="card">
        <h2>Release Integrity</h2>
        <p>Versioned manifests and checksum verification for automated frontend deployments.</p>
      </article>
    </section>
    <footer>
      <span id="build-meta">Static Edge Origin</span>
      <span>${fqdn}</span>
    </footer>
  </main>
  <script src="/assets/app.js" defer></script>
</body>
</html>
EOF
}

provision_static_cover_sites() {
  info "Creating realistic static cover sites under ${WEBROOT_BASE}"
  write_cover_site "${WEBROOT_BASE}/cdn" "${DOMAINS[0]}" \
    "Edge Asset Distribution" \
    "Static package mirror and versioned frontend delivery endpoint." \
    "CDN Origin"

  write_cover_site "${WEBROOT_BASE}/static" "${DOMAINS[1]}" \
    "Documentation & Static Archive" \
    "Public technical reference bundles, schemas, and release notes." \
    "Static Mirror"

  write_cover_site "${WEBROOT_BASE}/assets" "${DOMAINS[3]}" \
    "Design System & Media Assets" \
    "Icons, typography subsets, and brand stylesheets for web clients." \
    "Asset Host"

  local idx=4 d
  for d in "${EXTRA_DOMAINS[@]}"; do
    write_cover_site "${WEBROOT_BASE}/extra_${idx}" "$d" \
      "Regional Static Node" \
      "Cached static files and media resources for ${d}." \
      "Static Edge"
    idx=$((idx + 1))
  done

  chmod -R a+rX "${WEBROOT_BASE}"
}

build_certbot_cmd() {
  local -n _cmd="$1"
  _cmd=(certbot certonly --non-interactive --agree-tos --key-type ecdsa --elliptic-curve secp256r1)
  [[ -n "$EMAIL" ]] && _cmd+=(--email "$EMAIL")
  (( STAGING == 1 )) && _cmd+=(--staging)
  _cmd+=(--cert-name "${DOMAINS[0]}")

  if [[ "$CHALLENGE" == "webroot" ]]; then
    _cmd+=(--webroot -w "$ACME_WEBROOT")
    local d
    for d in "${DOMAINS[@]}"; do
      _cmd+=(-d "$d")
    done
  elif [[ "$CHALLENGE" == "dns" ]]; then
    if [[ "$DNS_PLUGIN" == "manual" ]]; then
      _cmd=(certbot certonly --agree-tos --key-type ecdsa --elliptic-curve secp256r1)
      [[ -n "$EMAIL" ]] && _cmd+=(--email "$EMAIL")
      (( STAGING == 1 )) && _cmd+=(--staging)
      _cmd+=(--cert-name "${DOMAINS[0]}" --manual --preferred-challenges dns)
    else
      _cmd+=("--dns-${DNS_PLUGIN}")
      if [[ -n "$DNS_CREDENTIALS" ]]; then
        _cmd+=("--dns-${DNS_PLUGIN}-credentials" "$DNS_CREDENTIALS")
      fi
    fi
    # Request wildcard + explicit pool entries so SAN matches all subdomains cleanly
    _cmd+=(-d "*.${BASE_DOMAIN}")
    local d
    for d in "${DOMAINS[@]}"; do
      _cmd+=(-d "$d")
    done
  fi
}

obtain_certificates() {
  if [[ "$CHALLENGE" == "self-signed" ]]; then
    warn "Generating SELF-SIGNED certificate (LAB/STAGING ONLY — NOT for production DPI evasion!)"
    command -v openssl >/dev/null 2>&1 || die "openssl not found"
    mkdir -p /etc/ssl/aegis-self-steal
    local san="" d
    for d in "${DOMAINS[@]}"; do
      san="${san:+${san},}DNS:${d}"
    done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes -days 90 \
      -keyout "$KEY_PATH" \
      -out "$CERT_PATH" \
      -subj "/CN=${DOMAINS[0]}" \
      -addext "subjectAltName=${san}"
    chmod 640 "$KEY_PATH"
    chmod 644 "$CERT_PATH"
    return 0
  fi

  command -v certbot >/dev/null 2>&1 \
    || die "certbot not found. Install with: sudo apt-get install -y certbot"

  if [[ "$CHALLENGE" == "webroot" ]]; then
    mkdir -p "${ACME_WEBROOT}/.well-known/acme-challenge"
    chmod -R a+rX "${ACME_WEBROOT}"
    # Temporarily deploy ACME-only port 80 config so Certbot can complete HTTP-01
    # even before fullchain.pem exists on disk.
    local bootstrap_conf="/etc/nginx/conf.d/00-aegis-acme-bootstrap.conf"
    render_acme_server_block > "$bootstrap_conf"
    nginx -t
    systemctl reload nginx || systemctl restart nginx

    local -a cb_cmd=()
    build_certbot_cmd cb_cmd
    info "Running Certbot (HTTP-01 webroot)..."
    if ! "${cb_cmd[@]}"; then
      rm -f "$bootstrap_conf"
      die "Certbot webroot issuance failed. Verify DNS A/AAAA records and port 80 reachability."
    fi
    rm -f "$bootstrap_conf"
  elif [[ "$CHALLENGE" == "dns" ]]; then
    local -a cb_cmd=()
    build_certbot_cmd cb_cmd
    info "Running Certbot (DNS-01 plugin=${DNS_PLUGIN})..."
    "${cb_cmd[@]}" || die "Certbot DNS-01 issuance failed."
  fi
}

sync_leshiy_certs_and_hook() {
  mkdir -p "$LESHIY_CERT_DIR"
  cp -L "$CERT_PATH" "${LESHIY_CERT_DIR}/fullchain.pem"
  cp -L "$KEY_PATH" "${LESHIY_CERT_DIR}/privkey.pem"
  if id leshiy >/dev/null 2>&1; then
    chown root:leshiy "${LESHIY_CERT_DIR}" "${LESHIY_CERT_DIR}/fullchain.pem" "${LESHIY_CERT_DIR}/privkey.pem"
    chmod 750 "${LESHIY_CERT_DIR}"
    chmod 644 "${LESHIY_CERT_DIR}/fullchain.pem"
    chmod 640 "${LESHIY_CERT_DIR}/privkey.pem"
  else
    chmod 700 "${LESHIY_CERT_DIR}"
    chmod 600 "${LESHIY_CERT_DIR}/privkey.pem"
  fi

  if [[ "$CHALLENGE" != "self-signed" ]]; then
    mkdir -p "$(dirname "$DEPLOY_HOOK")"
    cat > "$DEPLOY_HOOK" <<EOF
#!/usr/bin/env bash
# Auto-installed by Leshiy-AEGIS setup-self-steal.sh
# Syncs renewed Let's Encrypt certs for unprivileged 'leshiy' and reloads services.
set -euo pipefail
install -d -m 750 "${LESHIY_CERT_DIR}"
cp -L "${CERT_PATH}" "${LESHIY_CERT_DIR}/fullchain.pem"
cp -L "${KEY_PATH}" "${LESHIY_CERT_DIR}/privkey.pem"
if id leshiy >/dev/null 2>&1; then
  chown root:leshiy "${LESHIY_CERT_DIR}" "${LESHIY_CERT_DIR}/fullchain.pem" "${LESHIY_CERT_DIR}/privkey.pem"
  chmod 644 "${LESHIY_CERT_DIR}/fullchain.pem"
  chmod 640 "${LESHIY_CERT_DIR}/privkey.pem"
fi
systemctl reload nginx 2>/dev/null || true
systemctl reload-or-restart leshiy 2>/dev/null || true
EOF
    chmod 755 "$DEPLOY_HOOK"
    info "Installed Certbot renewal deploy hook: ${DEPLOY_HOOK}"
  fi
}

print_leshiy_toml_snippet() {
  local sni_toml="" d
  for d in "${DOMAINS[@]}"; do
    sni_toml="${sni_toml:+${sni_toml}, }\"${d}\""
  done

  cat <<EOF

================ Leshiy-AEGIS /etc/leshiy/server.toml snippet ================
listen = "0.0.0.0:443"
dest   = "127.0.0.1:${BIND_PORT}"
server_names = [${sni_toml}]

# QUIC/HTTP-3 uses the same own-domain certificate & identical cover website
quic_listen       = "0.0.0.0:443"
quic_domain       = "${DOMAINS[0]}"
quic_cert_path    = "${LESHIY_CERT_DIR}/fullchain.pem"
quic_key_path     = "${LESHIY_CERT_DIR}/privkey.pem"
masquerade_origin = "127.0.0.1:${HTTP_MASQ_PORT}"
==============================================================================
EOF
}

main() {
  parse_args "$@"
  validate_config
  detect_nginx_features

  if (( DRY_RUN == 1 )); then
    info "DRY-RUN mode: no host files or certificates will be modified."
    info "Domain pool (${#DOMAINS[@]}): ${DOMAINS[*]}"
    info "Loopback HTTPS dest: 127.0.0.1:${BIND_PORT} | Loopback HTTP masq: 127.0.0.1:${HTTP_MASQ_PORT}"
    info "Challenge mode: ${CHALLENGE} (cert=${CERT_PATH})"

    if [[ "$CHALLENGE" != "self-signed" ]]; then
      local -a cb_cmd=()
      build_certbot_cmd cb_cmd
      printf '\n==================== Planned Certbot Command ====================\n'
      printf '%q ' "${cb_cmd[@]}"
      printf '\n'
    fi

    printf '\n==================== %s ====================\n' "$NGINX_CONF"
    render_nginx_config
    print_leshiy_toml_snippet
    info "DRY-RUN complete. Re-run with sudo (without --dry-run) to deploy."
    exit 0
  fi

  [[ "$(id -u)" -eq 0 ]] || die "must run as root (use sudo, or preview with --dry-run)"
  command -v nginx >/dev/null 2>&1 \
    || die "nginx not found. Install with: sudo apt-get install -y nginx"

  if (( KEEP_DEFAULT_SITE == 0 )) && [[ -L /etc/nginx/sites-enabled/default || -f /etc/nginx/sites-enabled/default ]]; then
    rm -f /etc/nginx/sites-enabled/default
    info "Disabled default Nginx site (/etc/nginx/sites-enabled/default) to prevent fingerprint leaks"
  fi

  provision_static_cover_sites
  obtain_certificates
  sync_leshiy_certs_and_hook

  local tmp
  tmp="$(mktemp)"
  render_nginx_config > "$tmp"
  install -Dm644 "$tmp" "$NGINX_CONF"
  rm -f "$tmp"

  nginx -t || die "nginx -t failed for ${NGINX_CONF}"
  systemctl enable nginx >/dev/null 2>&1 || true
  systemctl reload nginx || systemctl restart nginx

  info "Self-Steal Nginx deployed cleanly on 127.0.0.1:${BIND_PORT} (and [::1]:${BIND_PORT})."
  info "Verify locally: curl -skI --resolve ${DOMAINS[0]}:${BIND_PORT}:127.0.0.1 https://${DOMAINS[0]}:${BIND_PORT}/"
  info "Verify SNI reject: openssl s_client -connect 127.0.0.1:${BIND_PORT} -servername unknown.invalid </dev/null"
  print_leshiy_toml_snippet
}

main "$@"
