#!/usr/bin/env bash
# Leshiy-AEGIS Entry/Exit VPS Hardening Script (nftables + sysctl)
#
# Idempotent hardening for Linux VPS nodes running Leshiy-AEGIS:
#   - Dual-stack (IPv4 + IPv6) nftables UDP Port Hopping redirect -> QUIC port
#     with loopback `notrack` + conntrack optimization for high-rate hopping
#   - Ironclad `Ingress != Egress` output firewall for Entry VPS (`policy drop`):
#     allows outbound traffic ONLY to `lo` (local Self-Steal Nginx 127.0.0.1:8443),
#     explicit `--exit-ip`, and optional opt-in maintenance flags (`--allow-dns`,
#     `--allow-updates`, `--allow-ntp`, `--allow-ssh-out`)
#   - Automatic SSH port detection (`sshd -T`, `/etc/ssh/sshd_config*`, active
#     listening `sshd` sockets, `$SSH_CONNECTION`, plus `--ssh-port` override)
#   - Pre-apply backup of live `nft list ruleset` + `sysctl` parameters into
#     `/var/backups/leshiy-aegis/<timestamp>/`
#   - Atomic validation-first order: validates `nft -c -f` BEFORE modifying
#     sysctl or live nftables, with an `ERR` rollback trap on mid-apply failure
#   - Safe `--uninstall` / `--rollback` that removes ONLY `table inet leshiy_aegis`
#     and `/etc/sysctl.d/99-leshiy-aegis.conf` (never touches unrelated tables)
#
# Usage:
#   ./aegis-server-harden.sh --role entry --exit-ip 198.51.100.10 --dry-run
#   sudo ./aegis-server-harden.sh --role entry --exit-ip 198.51.100.10 \
#       --quic-port 443 --hop-range 20000-40000
#   sudo ./aegis-server-harden.sh --role exit --entry-ip 203.0.113.5 --quic-port 443
#   sudo ./aegis-server-harden.sh --uninstall

set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_NAME
readonly NFT_TABLE="leshiy_aegis"
readonly NFT_DIR="/etc/nftables.d"
readonly NFT_FILE="${NFT_DIR}/leshiy-aegis.nft"
readonly NFT_MAIN_CONF="/etc/nftables.conf"
readonly SYSCTL_FILE="/etc/sysctl.d/99-leshiy-aegis.conf"
readonly BACKUP_ROOT="${AEGIS_BACKUP_ROOT:-/var/backups/leshiy-aegis}"
readonly SSHD_CONFIG="${AEGIS_SSHD_CONFIG:-/etc/ssh/sshd_config}"
readonly SSHD_CONFIG_D="${AEGIS_SSHD_CONFIG_D:-/etc/ssh/sshd_config.d}"

# Defaults
ROLE=""
EXIT_IPS=""
EXIT_PORTS="443"
ENTRY_IPS=""
TCP_PORT="443"
QUIC_PORT="443"
HOP_RANGE=""
NO_HOP=0
SSH_PORTS_OVERRIDE=""
SSH_PORT_EXPLICIT=0
SSH_ALLOW_FROM=""
SELF_STEAL_PORT="8443"
ALLOW_DNS=0
DNS_SERVERS=""
ALLOW_SSH_OUT=0
ALLOW_UPDATES=0
ALLOW_NTP=0
ALLOW_HTTP_ACME=0
NO_LOG=0
DRY_RUN=0
ROLLBACK=0
RESTORE_BACKUP=0
RESTORE_BACKUP_DIR=""

# Runtime state (for traps and backups)
WORK_TMPDIR=""
CURRENT_BACKUP_DIR=""
APPLY_IN_PROGRESS=0

# Parsed arrays
declare -a EXIT_V4=()
declare -a EXIT_V6=()
declare -a ENTRY_V4=()
declare -a ENTRY_V6=()
declare -a SSH_ALLOW_V4=()
declare -a SSH_ALLOW_V6=()
declare -a DNS_V4=()
declare -a DNS_V6=()
declare -a EXIT_PORT_LIST=()
declare -a SSH_PORT_LIST=()

HOP_START=""
HOP_END=""

cleanup_tmpdir() {
  if [[ -n "$WORK_TMPDIR" && -d "$WORK_TMPDIR" ]]; then
    rm -rf "$WORK_TMPDIR"
  fi
}

trap cleanup_tmpdir EXIT

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} --role <entry|exit> [OPTIONS]
       ${SCRIPT_NAME} --uninstall|--rollback [--restore-backup [DIR]] [--dry-run]

Required (unless --uninstall / --rollback):
  --role <entry|exit>          Server role in Leshiy-AEGIS cascade.
  --exit-ip <IP[,IP...]>       Required for --role entry. Exit VPS IPv4/IPv6
                               address(es) or CIDR(s), comma-separated.

Ports & Hopping:
  --quic-port <PORT>           QUIC/HTTP-3 UDP listen port (default: 443).
  --tcp-port <PORT>            REALITY TCP listen port (default: 443).
  --exit-port <PORT[,PORT]>    Destination port(s) on Exit VPS (default: 443).
  --hop-range <START-END>      UDP Port Hopping range redirected to --quic-port
                               (default on entry: 20000-40000; off on exit
                               unless explicitly specified).
  --no-hop                     Disable UDP Port Hopping DNAT/redirect.
  --self-steal-port <PORT>     Loopback Self-Steal Nginx port (default: 8443).

Access & Egress Controls:
  --ssh-port <PORT[,PORT...]>  Explicit inbound SSH port(s) to allow. When omitted,
                               automatically detected from sshd -T, /etc/ssh/sshd_config*,
                               listening sshd sockets, and \$SSH_CONNECTION (fallback: 22).
  --ssh-allow-from <CIDR,...>  Restrict inbound SSH to listed IPv4/IPv6 CIDRs.
  --entry-ip <IP[,IP...]>      Optional for --role exit: restrict Exit tunnel
                               ports so ONLY listed Entry VPS IP(s) can connect.
  --allow-dns                  [entry] Allow outbound DNS (UDP/TCP 53).
  --dns-servers <IP[,IP...]>   [entry] Scope --allow-dns to specific resolvers.
  --allow-ntp                  [entry] Allow outbound NTP (UDP 123) for clock sync.
  --allow-ssh-out              [entry] Allow outbound SSH (TCP 22).
  --allow-updates              [entry] Allow outbound HTTP/HTTPS (80,443) + NTP
                               (use temporarily for apt/certbot maintenance).
  --allow-http-acme            [entry] Allow inbound TCP 80 for Certbot HTTP-01.
  --no-log                     [entry] Omit nftables kernel log rule on egress drop
                               (for stripped container kernels lacking nft_log).

Execution & Rollback:
  --dry-run                    Validate config + nft -c -f, print unified diff &
                               full nftables/sysctl preview, and exit 0 without
                               modifying any host state.
  --uninstall, --rollback      Remove ONLY table inet ${NFT_TABLE}, ${NFT_FILE},
                               and ${SYSCTL_FILE} without touching unrelated
                               firewall tables or services.
  --restore-backup [DIR]       Used with --uninstall/--rollback to also restore
                               prior sysctl values and table inet ${NFT_TABLE}
                               from a backup directory (default: ${BACKUP_ROOT}/latest).
  -h, --help                   Show this help message.

Backups:
  Every live apply saves pre-apply nftables + sysctl snapshots under:
    ${BACKUP_ROOT}/<UTC-timestamp>/

Examples:
  # Dry-run strict Entry VPS hardening (auto-detects SSH port, validates nft, prints diff)
  ${SCRIPT_NAME} --role entry --exit-ip 198.51.100.10 --dry-run

  # Apply strict Entry VPS hardening (Ingress != Egress, UDP Port Hopping)
  sudo ${SCRIPT_NAME} --role entry --exit-ip 198.51.100.10,2001:db8::10 \\
      --quic-port 443 --hop-range 20000-40000

  # Temporary maintenance window on Entry VPS (apt upgrade / Certbot)
  sudo ${SCRIPT_NAME} --role entry --exit-ip 198.51.100.10 --allow-dns --allow-updates

  # Apply Exit VPS hardening (accepts tunnel only from Entry IP)
  sudo ${SCRIPT_NAME} --role exit --entry-ip 203.0.113.5 --quic-port 443

  # Clean uninstall (removes only Leshiy-AEGIS table + sysctl) or restore latest backup
  sudo ${SCRIPT_NAME} --uninstall
  sudo ${SCRIPT_NAME} --rollback --restore-backup
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

info() {
  printf '[aegis-harden] %s\n' "$*"
}

warn() {
  printf '[aegis-harden] WARNING: %s\n' "$*" >&2
}

need_arg() {
  local opt="$1"
  local val="${2:-}"
  [[ -n "$val" && "$val" != -* ]] || die "option ${opt} requires a value"
}

is_valid_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 ))
}

validate_port() {
  local name="$1"
  local p="$2"
  [[ "$p" =~ ^[0-9]+$ ]] || die "${name} must be an integer (got '${p}')"
  (( 10#$p >= 1 && 10#$p <= 65535 )) || die "${name} out of range 1..65535 (got '${p}')"
}

is_ipv4_or_cidr() {
  local s="$1"
  local ip="$s"
  local prefix=""
  if [[ "$s" == */* ]]; then
    ip="${s%/*}"
    prefix="${s#*/}"
    [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    (( 10#$prefix >= 0 && 10#$prefix <= 32 )) || return 1
  fi
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=.
  local -a octets
  read -r -a octets <<< "$ip"
  local o
  for o in "${octets[@]}"; do
    (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
  done
  return 0
}

is_ipv6_or_cidr() {
  local s="$1"
  local ip="$s"
  local prefix=""
  if [[ "$s" == */* ]]; then
    ip="${s%/*}"
    prefix="${s#*/}"
    [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    (( 10#$prefix >= 0 && 10#$prefix <= 128 )) || return 1
  fi
  # Must contain at least one colon and only valid IPv6 hex/colon/dot chars.
  [[ "$ip" == *:* ]] || return 1
  [[ "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || return 1
  # Disallow triple colons or multiple '::' compressions.
  [[ "$ip" != *:::* ]] || return 1
  local stripped="${ip//::/}"
  if (( ${#ip} - ${#stripped} > 2 )); then
    return 1
  fi
  return 0
}

split_ip_list() {
  local label="$1"
  local csv="$2"
  local v4_nameref="$3"
  local v6_nameref="$4"
  local -n _v4="$v4_nameref"
  local -n _v6="$v6_nameref"

  local IFS=,
  local item
  for item in $csv; do
    # Trim surrounding whitespace
    item="${item#"${item%%[![:space:]]*}"}"
    item="${item%"${item##*[![:space:]]}"}"
    [[ -n "$item" ]] || continue
    if is_ipv4_or_cidr "$item"; then
      _v4+=("$item")
    elif is_ipv6_or_cidr "$item"; then
      _v6+=("$item")
    else
      die "invalid IPv4/IPv6 address or CIDR for ${label}: '${item}'"
    fi
  done
}

join_csv_space() {
  local out=""
  local item
  for item in "$@"; do
    if [[ -n "$out" ]]; then
      out+=", ${item}"
    else
      out="${item}"
    fi
  done
  printf '%s' "$out"
}

join_csv_compact() {
  local out=""
  local item
  for item in "$@"; do
    if [[ -n "$out" ]]; then
      out+=",${item}"
    else
      out="${item}"
    fi
  done
  printf '%s' "$out"
}

format_nft_port_expr() {
  if (( $# == 1 )); then
    printf '%s' "$1"
  else
    printf '{ %s }' "$(join_csv_space "$@")"
  fi
}

# Detect SSH listening ports from sshd -T, /etc/ssh/sshd_config*, active sshd
# sockets, and $SSH_CONNECTION so custom SSH ports are NEVER locked out.
detect_ssh_ports() {
  local -a candidates=()
  local line port addr conf_file

  # 1) Authoritative effective config via `sshd -T` (when accessible)
  if command -v sshd >/dev/null 2>&1; then
    while IFS= read -r line; do
      if [[ "$line" =~ ^[Pp][Oo][Rr][Tt][[:space:]]+([0-9]+)$ ]]; then
        port="${BASH_REMATCH[1]}"
        if is_valid_port "$port"; then
          candidates+=("$((10#$port))")
        fi
      fi
    done < <(sshd -T 2>/dev/null || true)
  fi

  # 2) Static sshd_config and sshd_config.d/*.conf (works even without root)
  local -a ssh_cfg_files=()
  if [[ -r "$SSHD_CONFIG" ]]; then
    ssh_cfg_files+=("$SSHD_CONFIG")
  fi
  if [[ -d "$SSHD_CONFIG_D" ]]; then
    for conf_file in "${SSHD_CONFIG_D}"/*.conf; do
      [[ -r "$conf_file" ]] && ssh_cfg_files+=("$conf_file")
    done
  fi
  for conf_file in "${ssh_cfg_files[@]}"; do
    while IFS= read -r line; do
      # Strip inline comments
      line="${line%%#*}"
      if [[ "$line" =~ ^[[:space:]]*[Pp][Oo][Rr][Tt][[:space:]]+([0-9]+)[[:space:]]*$ ]]; then
        port="${BASH_REMATCH[1]}"
        if is_valid_port "$port"; then
          candidates+=("$((10#$port))")
        fi
      fi
    done < "$conf_file"
  done

  # 3) Active listening sshd sockets (`ss` preferred, `netstat` fallback)
  if command -v ss >/dev/null 2>&1; then
    while IFS= read -r line; do
      [[ "$line" == *'"sshd"'* || "$line" == *'sshd'* ]] || continue
      # 4th whitespace-delimited column is Local Address:Port
      addr="$(awk '{print $4}' <<< "$line")"
      port="${addr##*:}"
      if is_valid_port "$port"; then
        candidates+=("$((10#$port))")
      fi
    done < <(ss -Htlpn 2>/dev/null || true)
  elif command -v netstat >/dev/null 2>&1; then
    while IFS= read -r line; do
      [[ "$line" == *'/sshd'* ]] || continue
      addr="$(awk '{print $4}' <<< "$line")"
      port="${addr##*:}"
      if is_valid_port "$port"; then
        candidates+=("$((10#$port))")
      fi
    done < <(netstat -tlpn 2>/dev/null || true)
  fi

  # 4) Current interactive SSH session's server port ($SSH_CONNECTION field 4)
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
    if is_valid_port "$port"; then
      candidates+=("$((10#$port))")
    fi
  fi

  # Deduplicate and sort numerically
  SSH_PORT_LIST=()
  if (( ${#candidates[@]} > 0 )); then
    while IFS= read -r port; do
      [[ -n "$port" ]] && SSH_PORT_LIST+=("$port")
    done < <(printf '%s\n' "${candidates[@]}" | sort -nu)
  fi

  if (( ${#SSH_PORT_LIST[@]} == 0 )); then
    SSH_PORT_LIST=("22")
    info "SSH port auto-detection found no custom sshd config/socket; defaulting to port 22 (override with --ssh-port)"
  else
    info "Auto-detected SSH port(s): $(join_csv_compact "${SSH_PORT_LIST[@]}") (override with --ssh-port)"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --role)
        need_arg "$1" "${2:-}"
        ROLE="$2"
        shift 2
        ;;
      --exit-ip)
        need_arg "$1" "${2:-}"
        EXIT_IPS="$2"
        shift 2
        ;;
      --exit-port)
        need_arg "$1" "${2:-}"
        EXIT_PORTS="$2"
        shift 2
        ;;
      --entry-ip)
        need_arg "$1" "${2:-}"
        ENTRY_IPS="$2"
        shift 2
        ;;
      --quic-port)
        need_arg "$1" "${2:-}"
        QUIC_PORT="$2"
        shift 2
        ;;
      --tcp-port)
        need_arg "$1" "${2:-}"
        TCP_PORT="$2"
        shift 2
        ;;
      --hop-range)
        need_arg "$1" "${2:-}"
        HOP_RANGE="$2"
        shift 2
        ;;
      --no-hop)
        NO_HOP=1
        shift
        ;;
      --ssh-port)
        need_arg "$1" "${2:-}"
        SSH_PORTS_OVERRIDE="$2"
        SSH_PORT_EXPLICIT=1
        shift 2
        ;;
      --ssh-allow-from)
        need_arg "$1" "${2:-}"
        SSH_ALLOW_FROM="$2"
        shift 2
        ;;
      --self-steal-port)
        need_arg "$1" "${2:-}"
        SELF_STEAL_PORT="$2"
        shift 2
        ;;
      --allow-dns)
        ALLOW_DNS=1
        shift
        ;;
      --dns-servers)
        need_arg "$1" "${2:-}"
        DNS_SERVERS="$2"
        ALLOW_DNS=1
        shift 2
        ;;
      --allow-ntp)
        ALLOW_NTP=1
        shift
        ;;
      --allow-ssh-out)
        ALLOW_SSH_OUT=1
        shift
        ;;
      --allow-updates)
        ALLOW_UPDATES=1
        shift
        ;;
      --allow-http-acme)
        ALLOW_HTTP_ACME=1
        shift
        ;;
      --no-log)
        NO_LOG=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --rollback|--uninstall)
        ROLLBACK=1
        shift
        ;;
      --restore-backup)
        RESTORE_BACKUP=1
        if [[ -n "${2:-}" && "${2:-}" != -* ]]; then
          RESTORE_BACKUP_DIR="$2"
          shift 2
        else
          shift
        fi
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
  if (( ROLLBACK == 1 )); then
    return 0
  fi

  case "$ROLE" in
    entry|exit) ;;
    "") die "--role is required (must be 'entry' or 'exit')" ;;
    *)  die "invalid --role '${ROLE}' (expected 'entry' or 'exit')" ;;
  esac

  validate_port "--quic-port" "$QUIC_PORT"
  validate_port "--tcp-port" "$TCP_PORT"
  validate_port "--self-steal-port" "$SELF_STEAL_PORT"

  # Resolve SSH ports: explicit override OR automatic detection
  if (( SSH_PORT_EXPLICIT == 1 )); then
    local IFS=,
    local sp
    local -a raw_ssh=()
    for sp in $SSH_PORTS_OVERRIDE; do
      validate_port "--ssh-port" "$sp"
      raw_ssh+=("$((10#$sp))")
    done
    (( ${#raw_ssh[@]} > 0 )) || die "--ssh-port cannot be empty"
    SSH_PORT_LIST=()
    while IFS= read -r sp; do
      [[ -n "$sp" ]] && SSH_PORT_LIST+=("$sp")
    done < <(printf '%s\n' "${raw_ssh[@]}" | sort -nu)

    # Warn if the active SSH_CONNECTION port is missing from the explicit override
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
      local active_ssh_port
      active_ssh_port="$(awk '{print $4}' <<< "$SSH_CONNECTION")"
      if is_valid_port "$active_ssh_port"; then
        local found=0
        for sp in "${SSH_PORT_LIST[@]}"; do
          if (( sp == 10#$active_ssh_port )); then
            found=1
            break
          fi
        done
        if (( found == 0 )); then
          warn "active SSH session uses port ${active_ssh_port}, which is NOT in --ssh-port ($(join_csv_compact "${SSH_PORT_LIST[@]}")) — you may lose SSH access!"
        fi
      fi
    fi
  else
    detect_ssh_ports
  fi

  # Parse and validate --exit-port list
  local IFS=,
  local ep
  for ep in $EXIT_PORTS; do
    validate_port "--exit-port" "$ep"
    EXIT_PORT_LIST+=("$((10#$ep))")
  done
  (( ${#EXIT_PORT_LIST[@]} > 0 )) || die "--exit-port cannot be empty"

  # Default hop-range behavior: enabled on entry (20000-40000), opt-in on exit
  if (( NO_HOP == 0 )); then
    if [[ -z "$HOP_RANGE" && "$ROLE" == "entry" ]]; then
      HOP_RANGE="20000-40000"
    fi
    if [[ -n "$HOP_RANGE" ]]; then
      [[ "$HOP_RANGE" =~ ^([0-9]+)-([0-9]+)$ ]] \
        || die "--hop-range must be START-END (e.g. 20000-40000), got '${HOP_RANGE}'"
      HOP_START="${BASH_REMATCH[1]}"
      HOP_END="${BASH_REMATCH[2]}"
      validate_port "--hop-range start" "$HOP_START"
      validate_port "--hop-range end" "$HOP_END"
      (( 10#$HOP_START >= 1024 )) || die "--hop-range start must be >= 1024 (got ${HOP_START})"
      (( 10#$HOP_START < 10#$HOP_END )) || die "--hop-range start (${HOP_START}) must be < end (${HOP_END})"
      local sp
      for sp in "${SSH_PORT_LIST[@]}"; do
        if (( sp >= 10#$HOP_START && sp <= 10#$HOP_END )); then
          warn "SSH port (${sp}) is inside UDP --hop-range (${HOP_START}-${HOP_END}); SSH uses TCP so it will not collide, but prefer separate ranges"
        fi
      done
    fi
  else
    HOP_RANGE=""
  fi

  if [[ "$ROLE" == "entry" ]]; then
    [[ -n "$EXIT_IPS" ]] || die "--exit-ip <IP> is REQUIRED when --role entry (enforces strict Ingress != Egress)"
    split_ip_list "--exit-ip" "$EXIT_IPS" EXIT_V4 EXIT_V6
    (( ${#EXIT_V4[@]} + ${#EXIT_V6[@]} > 0 )) || die "--exit-ip parsed to an empty set"
  fi

  if [[ -n "$ENTRY_IPS" ]]; then
    split_ip_list "--entry-ip" "$ENTRY_IPS" ENTRY_V4 ENTRY_V6
  fi

  if [[ -n "$SSH_ALLOW_FROM" ]]; then
    split_ip_list "--ssh-allow-from" "$SSH_ALLOW_FROM" SSH_ALLOW_V4 SSH_ALLOW_V6
  fi

  if [[ -n "$DNS_SERVERS" ]]; then
    split_ip_list "--dns-servers" "$DNS_SERVERS" DNS_V4 DNS_V6
  fi
}

render_nftables() {
  local exit_ports_set ssh_ports_expr ssh_ports_label
  exit_ports_set="$(join_csv_space "${EXIT_PORT_LIST[@]}")"
  ssh_ports_expr="$(format_nft_port_expr "${SSH_PORT_LIST[@]}")"
  ssh_ports_label="$(join_csv_compact "${SSH_PORT_LIST[@]}")"

  cat <<EOF
#!/usr/sbin/nft -f
# Generated by Leshiy-AEGIS (${SCRIPT_NAME})
# Role: ${ROLE} | TCP: ${TCP_PORT} | QUIC: ${QUIC_PORT} | Hop: ${HOP_RANGE:-disabled} | SSH: ${ssh_ports_label}
#
# Atomic idempotent reload: ensure table exists, delete old rules/sets, recreate.
table inet ${NFT_TABLE}
delete table inet ${NFT_TABLE}

table inet ${NFT_TABLE} {
EOF

  # Named IP sets
  if (( ${#EXIT_V4[@]} > 0 )); then
    cat <<EOF
    set exit_v4 {
        type ipv4_addr
        flags interval
        elements = { $(join_csv_space "${EXIT_V4[@]}") }
    }
EOF
  fi
  if (( ${#EXIT_V6[@]} > 0 )); then
    cat <<EOF
    set exit_v6 {
        type ipv6_addr
        flags interval
        elements = { $(join_csv_space "${EXIT_V6[@]}") }
    }
EOF
  fi
  if (( ${#ENTRY_V4[@]} > 0 )); then
    cat <<EOF
    set entry_v4 {
        type ipv4_addr
        flags interval
        elements = { $(join_csv_space "${ENTRY_V4[@]}") }
    }
EOF
  fi
  if (( ${#ENTRY_V6[@]} > 0 )); then
    cat <<EOF
    set entry_v6 {
        type ipv6_addr
        flags interval
        elements = { $(join_csv_space "${ENTRY_V6[@]}") }
    }
EOF
  fi
  if (( ${#SSH_ALLOW_V4[@]} > 0 )); then
    cat <<EOF
    set ssh_allow_v4 {
        type ipv4_addr
        flags interval
        elements = { $(join_csv_space "${SSH_ALLOW_V4[@]}") }
    }
EOF
  fi
  if (( ${#SSH_ALLOW_V6[@]} > 0 )); then
    cat <<EOF
    set ssh_allow_v6 {
        type ipv6_addr
        flags interval
        elements = { $(join_csv_space "${SSH_ALLOW_V6[@]}") }
    }
EOF
  fi
  if (( ${#DNS_V4[@]} > 0 )); then
    cat <<EOF
    set dns_v4 {
        type ipv4_addr
        flags interval
        elements = { $(join_csv_space "${DNS_V4[@]}") }
    }
EOF
  fi
  if (( ${#DNS_V6[@]} > 0 )); then
    cat <<EOF
    set dns_v6 {
        type ipv6_addr
        flags interval
        elements = { $(join_csv_space "${DNS_V6[@]}") }
    }
EOF
  fi

  # Raw prerouting/output chains: notrack for loopback Self-Steal & conntrack hygiene
  cat <<EOF

    # -------------------------------------------------------------------------
    # RAW hooks: bypass conntrack on loopback (Self-Steal Nginx 127.0.0.1:${SELF_STEAL_PORT})
    # Note: UDP Port Hopping redirect requires conntrack for symmetric reply port
    # restoration; conntrack pressure is bounded via fast UDP timeouts in sysctl.
    # -------------------------------------------------------------------------
    chain raw_prerouting {
        type filter hook prerouting priority raw; policy accept;
        iifname "lo" notrack comment "Skip conntrack for loopback Self-Steal"
    }

    chain raw_output {
        type filter hook output priority raw; policy accept;
        oifname "lo" notrack comment "Skip conntrack for loopback Self-Steal"
    }
EOF

  # Dual-stack UDP Port Hopping NAT chain (IPv4 + IPv6 via table inet redirect)
  if [[ -n "$HOP_RANGE" ]]; then
    cat <<EOF

    # -------------------------------------------------------------------------
    # Dual-stack (IPv4 + IPv6) UDP Port Hopping DNAT/Redirect -> QUIC:${QUIC_PORT}
    # -------------------------------------------------------------------------
    chain prerouting_nat {
        type nat hook prerouting priority dstnat; policy accept;
        iifname != "lo" udp dport ${HOP_START}-${HOP_END} counter redirect to :${QUIC_PORT} comment "AEGIS UDP port hopping (${HOP_START}-${HOP_END} -> ${QUIC_PORT})"
    }
EOF
  fi

  # Input chain
  cat <<EOF

    # -------------------------------------------------------------------------
    # INPUT filter (default DROP)
    # -------------------------------------------------------------------------
    chain input {
        type filter hook input priority filter; policy drop;

        # 1. Loopback first (matches untracked Self-Steal traffic on lo)
        iifname "lo" accept

        # 2. Stateful baseline
        ct state invalid counter drop
        ct state established,related accept

        # 3. Essential ICMP/ICMPv6 (Path MTU Discovery + NDP; rate-limited echo)
        icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        icmp type echo-request limit rate 5/second burst 10 packets accept
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
        icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
        icmpv6 type echo-request limit rate 5/second burst 10 packets accept

        # 4. Administrative SSH (port(s): ${ssh_ports_label})
EOF

  if (( ${#SSH_ALLOW_V4[@]} > 0 || ${#SSH_ALLOW_V6[@]} > 0 )); then
    if (( ${#SSH_ALLOW_V4[@]} > 0 )); then
      printf '        ip saddr @ssh_allow_v4 tcp dport %s ct state new accept comment "Admin SSH (IPv4 allowlist)"\n' "$ssh_ports_expr"
    fi
    if (( ${#SSH_ALLOW_V6[@]} > 0 )); then
      printf '        ip6 saddr @ssh_allow_v6 tcp dport %s ct state new accept comment "Admin SSH (IPv6 allowlist)"\n' "$ssh_ports_expr"
    fi
  else
    printf '        tcp dport %s ct state new accept comment "Admin SSH"\n' "$ssh_ports_expr"
  fi

  # Role-specific inbound service rules
  if [[ "$ROLE" == "entry" ]]; then
    cat <<EOF

        # 5. Leshiy-AEGIS Entry listeners (REALITY TCP + QUIC/HTTP-3 UDP incl. hopped range)
        tcp dport ${TCP_PORT} ct state new counter accept comment "AEGIS REALITY TCP"
        udp dport ${QUIC_PORT} counter accept comment "AEGIS QUIC UDP (direct + hopped)"
EOF
    if (( ALLOW_HTTP_ACME == 1 )); then
      printf '        tcp dport 80 ct state new counter accept comment "Certbot HTTP-01 ACME challenge"\n'
    fi
  else
    # Exit role
    printf '\n        # 5. Leshiy-AEGIS Exit carrier listeners\n'
    if (( ${#ENTRY_V4[@]} > 0 || ${#ENTRY_V6[@]} > 0 )); then
      if (( ${#ENTRY_V4[@]} > 0 )); then
        printf '        ip saddr @entry_v4 udp dport %s counter accept comment "Exit QUIC from Entry IPv4"\n' "$QUIC_PORT"
        printf '        ip saddr @entry_v4 tcp dport %s ct state new counter accept comment "Exit TCP from Entry IPv4"\n' "$TCP_PORT"
      fi
      if (( ${#ENTRY_V6[@]} > 0 )); then
        printf '        ip6 saddr @entry_v6 udp dport %s counter accept comment "Exit QUIC from Entry IPv6"\n' "$QUIC_PORT"
        printf '        ip6 saddr @entry_v6 tcp dport %s ct state new counter accept comment "Exit TCP from Entry IPv6"\n' "$TCP_PORT"
      fi
    else
      printf '        udp dport %s counter accept comment "Exit QUIC carrier (consider --entry-ip)"\n' "$QUIC_PORT"
      printf '        tcp dport %s ct state new counter accept comment "Exit TCP carrier (consider --entry-ip)"\n' "$TCP_PORT"
    fi
  fi

  cat <<EOF

        counter drop
    }

    # -------------------------------------------------------------------------
    # FORWARD filter (default DROP — Leshiy runs host userspace proxy, not L3 router)
    # -------------------------------------------------------------------------
    chain forward {
        type filter hook forward priority filter; policy drop;
    }
EOF

  # Output chain: Ironclad Ingress != Egress on Entry, clean egress on Exit
  if [[ "$ROLE" == "entry" ]]; then
    cat <<EOF

    # -------------------------------------------------------------------------
    # OUTPUT filter — STRICT "Ingress != Egress" LOCKDOWN (Entry VPS)
    # Prevents /32 IP ban if server.toml is ever misconfigured without connector.
    # ONLY allowed new egress:
    #   (a) lo (Self-Steal Nginx 127.0.0.1:${SELF_STEAL_PORT} / [::1]:${SELF_STEAL_PORT})
    #   (b) Explicit --exit-ip cascade hop(s)
    #   (c) Explicit opt-in maintenance flags (DNS / NTP / SSH / Updates)
    # -------------------------------------------------------------------------
    chain output {
        type filter hook output priority filter; policy drop;

        # (a) Local loopback (Self-Steal Nginx + local control socket)
        oifname "lo" accept

        # Return packets for already-accepted inbound client & SSH connections
        ct state invalid counter drop
        ct state established,related accept

        # Link-local IPv6 NDP (required to keep VPS IPv6 gateway reachable)
        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept

        # (b) Cascade hop ONLY to configured Exit VPS IP(s)
EOF
    if (( ${#EXIT_V4[@]} > 0 )); then
      printf '        ip daddr @exit_v4 udp dport { %s } counter accept comment "Entry -> Exit QUIC (IPv4)"\n' "$exit_ports_set"
      printf '        ip daddr @exit_v4 tcp dport { %s } ct state new counter accept comment "Entry -> Exit TCP (IPv4)"\n' "$exit_ports_set"
    fi
    if (( ${#EXIT_V6[@]} > 0 )); then
      printf '        ip6 daddr @exit_v6 udp dport { %s } counter accept comment "Entry -> Exit QUIC (IPv6)"\n' "$exit_ports_set"
      printf '        ip6 daddr @exit_v6 tcp dport { %s } ct state new counter accept comment "Entry -> Exit TCP (IPv6)"\n' "$exit_ports_set"
    fi

    # (c) Explicit maintenance exceptions
    if (( ALLOW_DNS == 1 )); then
      printf '\n        # (c) Opt-in outbound DNS (--allow-dns)\n'
      if (( ${#DNS_V4[@]} > 0 || ${#DNS_V6[@]} > 0 )); then
        if (( ${#DNS_V4[@]} > 0 )); then
          printf '        ip daddr @dns_v4 meta l4proto { udp, tcp } th dport 53 counter accept comment "Opt-in DNS (IPv4)"\n'
        fi
        if (( ${#DNS_V6[@]} > 0 )); then
          printf '        ip6 daddr @dns_v6 meta l4proto { udp, tcp } th dport 53 counter accept comment "Opt-in DNS (IPv6)"\n'
        fi
      else
        printf '        meta l4proto { udp, tcp } th dport 53 counter accept comment "Opt-in DNS"\n'
      fi
    fi

    if (( ALLOW_NTP == 1 || ALLOW_UPDATES == 1 )); then
      printf '\n        # (c) Opt-in outbound NTP for REALITY clock sync\n'
      printf '        udp dport 123 counter accept comment "Opt-in NTP"\n'
    fi

    if (( ALLOW_SSH_OUT == 1 )); then
      printf '\n        # (c) Opt-in outbound SSH (--allow-ssh-out)\n'
      printf '        tcp dport 22 ct state new counter accept comment "Opt-in outbound SSH"\n'
    fi

    if (( ALLOW_UPDATES == 1 )); then
      printf '\n        # (c) Opt-in OS updates & ACME (--allow-updates)\n'
      printf '        tcp dport { 80, 443 } ct state new counter accept comment "Opt-in apt/ACME updates"\n'
    fi

    printf '\n        # Hard-drop ANY unexpected direct egress from Entry IP\n'
    if (( NO_LOG == 0 )); then
      printf '        limit rate 5/second burst 10 packets log prefix "[AEGIS-EGRESS-BLOCK] " flags all counter drop\n'
    fi
    cat <<EOF
        counter drop
    }
EOF
  else
    cat <<EOF

    # -------------------------------------------------------------------------
    # OUTPUT filter (Exit VPS — clean internet egress enabled)
    # -------------------------------------------------------------------------
    chain output {
        type filter hook output priority filter; policy accept;
    }
EOF
  fi

  printf '}\n'
}

render_sysctl() {
  cat <<'EOF'
# Generated by Leshiy-AEGIS (aegis-server-harden.sh)
# Kernel TCP/QUIC/ICMP/conntrack hardening & performance tuning

# --- Congestion control & fair queueing (BBR + FQ) ---
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# --- Unprivileged ICMP echo sockets for Leshiy tunnel ping (ADR-0030) ---
net.ipv4.ping_group_range = 0 2147483647

# --- 16 MiB socket buffers for high-BDP TCP/REALITY and QUIC/HTTP-3 ---
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.core.optmem_max = 65536
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 8192
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384

# --- TCP responsiveness & Path MTU discovery ---
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_tw_reuse = 1

# --- SYN flood protection & anti-spoofing ---
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 3
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# --- Disable ICMP redirects & source routing (IPv4 + IPv6) ---
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# --- Conntrack capacity & fast UDP expiry (UDP Port Hopping resilience) ---
net.netfilter.nf_conntrack_max = 262144
net.netfilter.nf_conntrack_udp_timeout = 20
net.netfilter.nf_conntrack_udp_timeout_stream = 120
net.netfilter.nf_conntrack_tcp_timeout_established = 7200
EOF
}

# Render sysctl to $1, gracefully commenting out keys unsupported by the host kernel.
prepare_sysctl_file() {
  local target_tmp="$1"
  render_sysctl > "$target_tmp"

  if [[ -r /proc/sys/net/ipv4/tcp_available_congestion_control ]] && \
     ! grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
    warn "Kernel does not advertise 'bbr' in tcp_available_congestion_control; skipping bbr override"
    sed -i 's/^net\.ipv4\.tcp_congestion_control = bbr$/# & (unavailable on this kernel)/' "$target_tmp"
  fi

  if [[ ! -e /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    warn "/proc/sys/net/netfilter/nf_conntrack_max unavailable; skipping conntrack sysctl keys"
    sed -i 's/^net\.netfilter\.nf_conntrack_/# & (unavailable on this kernel)/' "$target_tmp"
  fi
}

# Validate rendered nftables file with `nft -c -f` (never mutates live ruleset).
# $1 = path to rendered .nft file
# $2 = "strict" (live apply as root) or "dry-run"
validate_nft_file() {
  local nft_tmp="$1"
  local mode="$2"
  local err_file
  err_file="${WORK_TMPDIR}/nft-check.err"

  if ! command -v nft >/dev/null 2>&1; then
    if [[ "$mode" == "strict" ]]; then
      die "nftables ('nft') not found. Install with: sudo apt-get install -y nftables"
    fi
    warn "'nft' binary not found — skipping kernel nft -c -f check during --dry-run"
    return 0
  fi

  local rc=0
  if [[ "$(id -u)" -eq 0 ]]; then
    nft -c -f "$nft_tmp" 2>"$err_file" || rc=$?
  elif command -v unshare >/dev/null 2>&1; then
    unshare -Urn nft -c -f "$nft_tmp" 2>"$err_file" || rc=$?
  else
    nft -c -f "$nft_tmp" 2>"$err_file" || rc=$?
  fi

  if (( rc == 0 )); then
    info "nftables validation (nft -c -f): PASSED"
    return 0
  fi

  local err_text
  err_text="$(cat "$err_file" 2>/dev/null || true)"

  if [[ "$mode" == "dry-run" && "$(id -u)" -ne 0 ]]; then
    if grep -Eiq 'Operation not permitted|Permission denied' "$err_file"; then
      warn "nft -c -f requires root or unprivileged user namespaces on this host; run 'sudo ${SCRIPT_NAME} ... --dry-run' for kernel verification."
      return 0
    fi
    if grep -Fq 'Could not process rule: No such file or directory' "$err_file" && \
       ! grep -Eiq 'syntax error|unexpected' "$err_file"; then
      warn "nftables syntax parsed cleanly, but kernel modules (e.g. nft_redir/nft_log) are not loaded in this non-root namespace:"
      printf '%s\n' "$err_text" >&2
      warn "Live apply with sudo loads these modules via modprobe (or pass --no-log / --no-hop on stripped containers)."
      return 0
    fi
  fi

  printf '%s\n' "$err_text" >&2
  die "nftables syntax/semantic check (nft -c -f) FAILED — live firewall and sysctl untouched (if kernel lacks nft_log, retry with --no-log)"
}

print_diff_preview() {
  local label="$1"
  local existing_path="$2"
  local rendered_path="$3"

  printf '\n-------------------- DIFF: %s --------------------\n' "$label"
  if [[ -f "$existing_path" ]]; then
    if [[ ! -r "$existing_path" ]]; then
      printf '(existing file %s is not readable without root; diff skipped)\n' "$existing_path"
    elif command -v diff >/dev/null 2>&1; then
      local diff_rc=0
      diff -u --label "current:${existing_path}" --label "proposed:${existing_path}" \
        "$existing_path" "$rendered_path" || diff_rc=$?
      if (( diff_rc == 0 )); then
        printf '(no changes — already matches proposed configuration)\n'
      fi
    else
      printf '(diff utility not installed; see full preview below)\n'
    fi
  else
    printf '(new file — %s does not exist yet)\n' "$existing_path"
  fi
}

# Snapshot existing live nftables ruleset, config files, and managed sysctl values
# into /var/backups/leshiy-aegis/<UTC-timestamp>/ BEFORE touching anything.
create_pre_apply_backup() {
  local ts backup_dir
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  backup_dir="${BACKUP_ROOT}/${ts}"
  # Avoid collision if invoked twice within the same second
  if [[ -e "$backup_dir" ]]; then
    backup_dir="${backup_dir}-$$"
  fi

  install -d -m 700 "$BACKUP_ROOT" "$backup_dir"
  CURRENT_BACKUP_DIR="$backup_dir"

  # 1) Full nftables ruleset + dedicated leshiy_aegis table snapshot
  if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "${backup_dir}/nft-ruleset.nft" 2>/dev/null || true
    if nft list table inet "${NFT_TABLE}" > "${backup_dir}/nft-table-${NFT_TABLE}.nft" 2>/dev/null; then
      printf 'TABLE_EXISTED=1\n' > "${backup_dir}/backup-meta.env"
    else
      rm -f "${backup_dir}/nft-table-${NFT_TABLE}.nft"
      printf 'TABLE_EXISTED=0\n' > "${backup_dir}/backup-meta.env"
    fi
  else
    printf 'TABLE_EXISTED=0\n' > "${backup_dir}/backup-meta.env"
  fi

  # 2) Existing config files
  if [[ -f "$NFT_FILE" ]]; then
    cp -a "$NFT_FILE" "${backup_dir}/leshiy-aegis.nft.orig"
    printf 'NFT_FILE_EXISTED=1\n' >> "${backup_dir}/backup-meta.env"
  else
    printf 'NFT_FILE_EXISTED=0\n' >> "${backup_dir}/backup-meta.env"
  fi

  if [[ -f "$NFT_MAIN_CONF" ]]; then
    cp -a "$NFT_MAIN_CONF" "${backup_dir}/nftables.conf.orig"
    printf 'NFT_MAIN_CONF_EXISTED=1\n' >> "${backup_dir}/backup-meta.env"
  else
    printf 'NFT_MAIN_CONF_EXISTED=0\n' >> "${backup_dir}/backup-meta.env"
  fi

  if [[ -f "$SYSCTL_FILE" ]]; then
    cp -a "$SYSCTL_FILE" "${backup_dir}/99-leshiy-aegis.conf.orig"
    printf 'SYSCTL_FILE_EXISTED=1\n' >> "${backup_dir}/backup-meta.env"
  else
    printf 'SYSCTL_FILE_EXISTED=0\n' >> "${backup_dir}/backup-meta.env"
  fi

  # 3) Live sysctl values for every key managed by render_sysctl()
  local key val
  : > "${backup_dir}/sysctl-live-before.conf"
  while IFS= read -r key; do
    [[ -n "$key" ]] || continue
    if val="$(sysctl -n "$key" 2>/dev/null)"; then
      # Collapse internal tabs/newlines into single spaces for valid sysctl.conf syntax
      val="$(printf '%s' "$val" | tr '\t\n' ' ' | sed -E 's/[[:space:]]+/ /g; s/^[[:space:]]+//; s/[[:space:]]+$//')"
      printf '%s = %s\n' "$key" "$val" >> "${backup_dir}/sysctl-live-before.conf"
    fi
  done < <(render_sysctl | sed -nE 's/^[[:space:]]*([a-z0-9._-]+)[[:space:]]*=.*/\1/p')

  sysctl -a > "${backup_dir}/sysctl-all.txt" 2>/dev/null || true
  chmod 600 "${backup_dir}"/* 2>/dev/null || true
  ln -sfn "$backup_dir" "${BACKUP_ROOT}/latest"

  info "Saved pre-apply backup to ${backup_dir}"
}

# Restore ONLY Leshiy-AEGIS managed state (table inet leshiy_aegis, managed files,
# and backed-up sysctl parameters) from a backup directory.
restore_from_backup_dir() {
  local bdir="$1"
  [[ -d "$bdir" ]] || die "backup directory not found: ${bdir}"

  local table_existed=0 nft_file_existed=0 nft_main_existed=0 sysctl_file_existed=0
  if [[ -r "${bdir}/backup-meta.env" ]]; then
    # Parse only expected boolean flags (avoid sourcing untrusted code)
    table_existed="$(sed -n 's/^TABLE_EXISTED=\([01]\)$/\1/p' "${bdir}/backup-meta.env" | head -n1)"
    nft_file_existed="$(sed -n 's/^NFT_FILE_EXISTED=\([01]\)$/\1/p' "${bdir}/backup-meta.env" | head -n1)"
    nft_main_existed="$(sed -n 's/^NFT_MAIN_CONF_EXISTED=\([01]\)$/\1/p' "${bdir}/backup-meta.env" | head -n1)"
    sysctl_file_existed="$(sed -n 's/^SYSCTL_FILE_EXISTED=\([01]\)$/\1/p' "${bdir}/backup-meta.env" | head -n1)"
    table_existed="${table_existed:-0}"
    nft_file_existed="${nft_file_existed:-0}"
    nft_main_existed="${nft_main_existed:-0}"
    sysctl_file_existed="${sysctl_file_existed:-0}"
  fi

  # 1) Restore ONLY table inet leshiy_aegis (never flush unrelated firewall tables!)
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
    if (( table_existed == 1 )) && [[ -s "${bdir}/nft-table-${NFT_TABLE}.nft" ]]; then
      nft -f "${bdir}/nft-table-${NFT_TABLE}.nft" 2>/dev/null || \
        warn "Could not reload prior table inet ${NFT_TABLE} from ${bdir}/nft-table-${NFT_TABLE}.nft"
      info "Restored prior nftables table inet ${NFT_TABLE}"
    else
      info "Removed nftables table inet ${NFT_TABLE} (did not exist prior to apply)"
    fi
  fi

  # 2) Restore managed nftables files
  if (( nft_file_existed == 1 )) && [[ -f "${bdir}/leshiy-aegis.nft.orig" ]]; then
    install -Dm644 "${bdir}/leshiy-aegis.nft.orig" "$NFT_FILE"
  else
    rm -f "$NFT_FILE"
  fi

  if (( nft_main_existed == 1 )) && [[ -f "${bdir}/nftables.conf.orig" ]]; then
    install -Dm644 "${bdir}/nftables.conf.orig" "$NFT_MAIN_CONF"
  elif [[ -f "$NFT_MAIN_CONF" ]]; then
    remove_nft_include
  fi

  # 3) Restore managed sysctl drop-in and live kernel parameters
  if (( sysctl_file_existed == 1 )) && [[ -f "${bdir}/99-leshiy-aegis.conf.orig" ]]; then
    install -Dm644 "${bdir}/99-leshiy-aegis.conf.orig" "$SYSCTL_FILE"
  else
    rm -f "$SYSCTL_FILE"
  fi

  if [[ -s "${bdir}/sysctl-live-before.conf" ]]; then
    local line key val
    while IFS= read -r line; do
      [[ "$line" == *=* ]] || continue
      key="${line%%=*}"
      val="${line#*=}"
      key="${key%"${key##*[![:space:]]}"}"
      val="${val#"${val%%[![:space:]]*}"}"
      sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
    done < "${bdir}/sysctl-live-before.conf"
    info "Restored pre-apply live sysctl parameters from ${bdir}/sysctl-live-before.conf"
  else
    sysctl --system >/dev/null 2>&1 || true
  fi
}

# Automatic ERR rollback handler invoked if anything fails mid-apply.
rollback_on_apply_error() {
  local err_line="$1"
  local err_cmd="$2"

  trap - ERR
  set +e

  if (( APPLY_IN_PROGRESS == 1 )); then
    APPLY_IN_PROGRESS=0
    warn "Apply failed at line ${err_line} (command: ${err_cmd}) — initiating automatic rollback!"
    if [[ -n "$CURRENT_BACKUP_DIR" && -d "$CURRENT_BACKUP_DIR" ]]; then
      restore_from_backup_dir "$CURRENT_BACKUP_DIR"
      warn "Automatic rollback completed using backup: ${CURRENT_BACKUP_DIR}"
    else
      warn "No backup directory was created; attempting safe cleanup of table inet ${NFT_TABLE} and ${SYSCTL_FILE}"
      command -v nft >/dev/null 2>&1 && nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
      rm -f "$NFT_FILE" "$SYSCTL_FILE"
      sysctl --system >/dev/null 2>&1 || true
    fi
  fi

  exit 1
}

ensure_nft_include() {
  local include_line="include \"${NFT_FILE}\""
  if [[ ! -f "$NFT_MAIN_CONF" ]]; then
    cat > "$NFT_MAIN_CONF" <<EOF
#!/usr/sbin/nft -f
${include_line}
EOF
    chmod 644 "$NFT_MAIN_CONF"
    return 0
  fi
  if ! grep -Fqx "$include_line" "$NFT_MAIN_CONF"; then
    printf '\n%s\n' "$include_line" >> "$NFT_MAIN_CONF"
  fi
}

remove_nft_include() {
  if [[ -f "$NFT_MAIN_CONF" ]]; then
    local tmp
    tmp="$(mktemp)"
    grep -Fv "include \"${NFT_FILE}\"" "$NFT_MAIN_CONF" > "$tmp" || true
    mv "$tmp" "$NFT_MAIN_CONF"
    chmod 644 "$NFT_MAIN_CONF"
  fi
}

do_rollback() {
  local target_backup=""
  if (( RESTORE_BACKUP == 1 )); then
    if [[ -n "$RESTORE_BACKUP_DIR" ]]; then
      target_backup="$RESTORE_BACKUP_DIR"
    else
      target_backup="${BACKUP_ROOT}/latest"
    fi
  fi

  if (( DRY_RUN == 1 )); then
    info "[DRY-RUN] Would remove ONLY nftables table inet ${NFT_TABLE} (unrelated tables untouched)"
    info "[DRY-RUN] Would remove ${NFT_FILE} and its include line in ${NFT_MAIN_CONF}"
    info "[DRY-RUN] Would remove ${SYSCTL_FILE} and reload sysctl defaults"
    if (( RESTORE_BACKUP == 1 )); then
      info "[DRY-RUN] Would restore prior sysctl values & table inet ${NFT_TABLE} from: ${target_backup}"
    fi
    return 0
  fi

  [[ "$(id -u)" -eq 0 ]] || die "uninstall/rollback requires root (run with sudo)"

  if (( RESTORE_BACKUP == 1 )); then
    local resolved_backup
    resolved_backup="$(readlink -f "$target_backup" 2>/dev/null || printf '%s' "$target_backup")"
    info "Restoring Leshiy-AEGIS backup from ${resolved_backup}..."
    restore_from_backup_dir "$resolved_backup"
    info "Rollback + backup restore complete (unrelated firewall tables untouched)."
    return 0
  fi

  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
    info "Removed nftables table inet ${NFT_TABLE} (if present; unrelated tables untouched)"
  fi

  if [[ -f "$NFT_FILE" ]]; then
    rm -f "$NFT_FILE"
    info "Removed ${NFT_FILE}"
  fi

  remove_nft_include

  if [[ -f "$SYSCTL_FILE" ]]; then
    rm -f "$SYSCTL_FILE"
    sysctl --system >/dev/null 2>&1 || true
    info "Removed ${SYSCTL_FILE} and reloaded sysctl defaults"
  fi

  info "Uninstall/rollback complete."
}

main() {
  parse_args "$@"
  validate_config

  if (( ROLLBACK == 1 )); then
    do_rollback
    exit 0
  fi

  WORK_TMPDIR="$(mktemp -d)"
  local tmp_nft tmp_sysctl ssh_label
  tmp_nft="${WORK_TMPDIR}/leshiy-aegis.nft"
  tmp_sysctl="${WORK_TMPDIR}/99-leshiy-aegis.conf"
  ssh_label="$(join_csv_compact "${SSH_PORT_LIST[@]}")"

  render_nftables > "$tmp_nft"
  prepare_sysctl_file "$tmp_sysctl"

  if (( DRY_RUN == 1 )); then
    info "DRY-RUN mode: no host changes will be made."
    info "Summary: role=${ROLE} tcp=${TCP_PORT} quic=${QUIC_PORT} hop=${HOP_RANGE:-off} ssh=${ssh_label} self_steal=${SELF_STEAL_PORT}"
    if [[ "$ROLE" == "entry" ]]; then
      info "Entry egress policy: DROP (allowed: lo, exit=[${EXIT_IPS}] ports=[${EXIT_PORTS}], dns=${ALLOW_DNS}, ntp=${ALLOW_NTP}, ssh_out=${ALLOW_SSH_OUT}, updates=${ALLOW_UPDATES})"
    fi

    # Validate generated nftables via `nft -c -f` (without mutating system state)
    validate_nft_file "$tmp_nft" "dry-run"

    # Exact diffs against currently installed host files (if present)
    print_diff_preview "$NFT_FILE" "$NFT_FILE" "$tmp_nft"
    print_diff_preview "$SYSCTL_FILE" "$SYSCTL_FILE" "$tmp_sysctl"

    printf '\n==================== %s ====================\n' "$NFT_FILE"
    cat "$tmp_nft"
    printf '\n==================== %s ====================\n' "$SYSCTL_FILE"
    cat "$tmp_sysctl"
    printf '\n'
    info "DRY-RUN complete. Re-run with sudo (without --dry-run) to apply."
    exit 0
  fi

  [[ "$(id -u)" -eq 0 ]] || die "must run as root (use sudo, or preview with --dry-run)"
  command -v nft >/dev/null 2>&1 \
    || die "nftables ('nft') not found. Install with: sudo apt-get install -y nftables"
  command -v sysctl >/dev/null 2>&1 \
    || die "'sysctl' not found. Install procps before running."

  # Load required kernel modules best-effort BEFORE validation so `nft -c -f`
  # and sysctl see the real host capabilities.
  modprobe -a nf_tables nft_ct nft_nat nft_redir nft_log 2>/dev/null || true
  modprobe tcp_bbr 2>/dev/null || true
  modprobe nf_conntrack 2>/dev/null || true

  # Re-render sysctl after modprobe in case tcp_bbr / nf_conntrack just became available
  prepare_sysctl_file "$tmp_sysctl"

  # ATOMIC VALIDATION-FIRST ORDER:
  # Validate ALL nftables rules (`nft -c -f`) BEFORE backing up or modifying
  # sysctl, /etc files, or the live firewall!
  validate_nft_file "$tmp_nft" "strict"

  # Snapshot current nftables ruleset, config files, and live sysctl values
  create_pre_apply_backup

  # Arm automatic ERR rollback trap BEFORE mutating live host state
  APPLY_IN_PROGRESS=1
  trap 'rollback_on_apply_error $LINENO "$BASH_COMMAND"' ERR

  # 1) Apply kernel sysctl tuning
  mkdir -p "$(dirname "$SYSCTL_FILE")"
  install -Dm644 "$tmp_sysctl" "$SYSCTL_FILE"
  sysctl -p "$SYSCTL_FILE" >/dev/null
  info "Applied kernel tuning via ${SYSCTL_FILE}"

  # 2) Apply atomic nftables ruleset (only table inet leshiy_aegis)
  mkdir -p "$NFT_DIR"
  install -Dm644 "$tmp_nft" "$NFT_FILE"
  nft -f "$NFT_FILE"
  ensure_nft_include
  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable nftables.service >/dev/null 2>&1 || true
  fi
  info "Loaded atomic nftables ruleset from ${NFT_FILE} (table inet ${NFT_TABLE})"

  # Disarm ERR rollback trap once all live mutations succeeded
  APPLY_IN_PROGRESS=0
  trap - ERR

  info "Hardening applied successfully for role='${ROLE}' (SSH port(s): ${ssh_label})."
  info "Pre-apply backup stored at: ${CURRENT_BACKUP_DIR}"
  if [[ "$ROLE" == "entry" ]]; then
    info "Verify strict egress lockdown: curl -m 3 https://1.1.1.1 (MUST fail & log [AEGIS-EGRESS-BLOCK])"
  fi
  info "Inspect live counters: sudo nft list table inet ${NFT_TABLE}"
  info "Uninstall safely anytime: sudo ${SCRIPT_NAME} --uninstall"
}

main "$@"
