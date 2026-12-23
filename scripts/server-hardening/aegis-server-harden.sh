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
#   - Kernel network & anti-DoS tuning (`sysctl`): BBR, fq, unprivileged ICMP
#     `ping_group_range`, 16 MiB socket buffers, no ICMP redirects, SYN cookies
#
# Usage:
#   ./aegis-server-harden.sh --role entry --exit-ip 198.51.100.10 --dry-run
#   sudo ./aegis-server-harden.sh --role entry --exit-ip 198.51.100.10 \
#       --quic-port 443 --hop-range 20000-40000
#   sudo ./aegis-server-harden.sh --role exit --entry-ip 203.0.113.5 --quic-port 443

set -euo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly NFT_TABLE="leshiy_aegis"
readonly NFT_DIR="/etc/nftables.d"
readonly NFT_FILE="${NFT_DIR}/leshiy-aegis.nft"
readonly NFT_MAIN_CONF="/etc/nftables.conf"
readonly SYSCTL_FILE="/etc/sysctl.d/99-leshiy-aegis.conf"

# Defaults
ROLE=""
EXIT_IPS=""
EXIT_PORTS="443"
ENTRY_IPS=""
TCP_PORT="443"
QUIC_PORT="443"
HOP_RANGE=""
NO_HOP=0
SSH_PORT="22"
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

HOP_START=""
HOP_END=""

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} --role <entry|exit> [OPTIONS]

Required (unless --rollback):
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
  --ssh-port <PORT>            Inbound SSH port to keep open (default: 22).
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

Execution:
  --dry-run                    Render full nftables + sysctl configs and exit
                               without modifying the host (no root needed).
  --rollback                   Remove table inet ${NFT_TABLE} and sysctl file.
  -h, --help                   Show this help message.

Examples:
  # Dry-run strict Entry VPS hardening
  ${SCRIPT_NAME} --role entry --exit-ip 198.51.100.10 --dry-run

  # Apply strict Entry VPS hardening (Ingress != Egress, UDP Port Hopping)
  sudo ${SCRIPT_NAME} --role entry --exit-ip 198.51.100.10,2001:db8::10 \\
      --quic-port 443 --hop-range 20000-40000

  # Temporary maintenance window on Entry VPS (apt upgrade / Certbot)
  sudo ${SCRIPT_NAME} --role entry --exit-ip 198.51.100.10 --allow-dns --allow-updates

  # Apply Exit VPS hardening (accepts tunnel only from Entry IP)
  sudo ${SCRIPT_NAME} --role exit --entry-ip 203.0.113.5 --quic-port 443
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

validate_port() {
  local name="$1"
  local p="$2"
  [[ "$p" =~ ^[0-9]+$ ]] || die "${name} must be an integer (got '${p}')"
  (( p >= 1 && p <= 65535 )) || die "${name} out of range 1..65535 (got '${p}')"
}

is_ipv4_or_cidr() {
  local s="$1"
  local ip="$s"
  local prefix=""
  if [[ "$s" == */* ]]; then
    ip="${s%/*}"
    prefix="${s#*/}"
    [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    (( prefix >= 0 && prefix <= 32 )) || return 1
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
    (( prefix >= 0 && prefix <= 128 )) || return 1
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
        SSH_PORT="$2"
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
      --rollback)
        ROLLBACK=1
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
  validate_port "--ssh-port" "$SSH_PORT"
  validate_port "--self-steal-port" "$SELF_STEAL_PORT"

  # Parse and validate --exit-port list
  local IFS=,
  local ep
  for ep in $EXIT_PORTS; do
    validate_port "--exit-port" "$ep"
    EXIT_PORT_LIST+=("$ep")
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
      (( HOP_START >= 1024 )) || die "--hop-range start must be >= 1024 (got ${HOP_START})"
      (( HOP_START < HOP_END )) || die "--hop-range start (${HOP_START}) must be < end (${HOP_END})"
      if (( SSH_PORT >= HOP_START && SSH_PORT <= HOP_END )); then
        warn "--ssh-port (${SSH_PORT}) is inside UDP --hop-range (${HOP_START}-${HOP_END}); SSH uses TCP so it will not collide, but prefer separate ranges"
      fi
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
  local exit_ports_set
  exit_ports_set="$(join_csv_space "${EXIT_PORT_LIST[@]}")"

  cat <<EOF
#!/usr/sbin/nft -f
# Generated by Leshiy-AEGIS (${SCRIPT_NAME})
# Role: ${ROLE} | TCP: ${TCP_PORT} | QUIC: ${QUIC_PORT} | Hop: ${HOP_RANGE:-disabled} | SSH: ${SSH_PORT}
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

        # 4. Administrative SSH (port ${SSH_PORT})
EOF

  if (( ${#SSH_ALLOW_V4[@]} > 0 || ${#SSH_ALLOW_V6[@]} > 0 )); then
    if (( ${#SSH_ALLOW_V4[@]} > 0 )); then
      printf '        ip saddr @ssh_allow_v4 tcp dport %s ct state new accept comment "Admin SSH (IPv4 allowlist)"\n' "$SSH_PORT"
    fi
    if (( ${#SSH_ALLOW_V6[@]} > 0 )); then
      printf '        ip6 saddr @ssh_allow_v6 tcp dport %s ct state new accept comment "Admin SSH (IPv6 allowlist)"\n' "$SSH_PORT"
    fi
  else
    printf '        tcp dport %s ct state new accept comment "Admin SSH"\n' "$SSH_PORT"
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

do_rollback() {
  if (( DRY_RUN == 1 )); then
    info "[DRY-RUN] Would delete nftables table inet ${NFT_TABLE}"
    info "[DRY-RUN] Would remove ${NFT_FILE} and its include in ${NFT_MAIN_CONF}"
    info "[DRY-RUN] Would remove ${SYSCTL_FILE} and reload sysctl"
    return 0
  fi

  [[ "$(id -u)" -eq 0 ]] || die "rollback requires root (run with sudo)"

  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
    info "Removed nftables table inet ${NFT_TABLE} (if present)"
  fi

  if [[ -f "$NFT_FILE" ]]; then
    rm -f "$NFT_FILE"
    info "Removed ${NFT_FILE}"
  fi

  if [[ -f "$NFT_MAIN_CONF" ]]; then
    local tmp
    tmp="$(mktemp)"
    grep -Fv "include \"${NFT_FILE}\"" "$NFT_MAIN_CONF" > "$tmp" || true
    mv "$tmp" "$NFT_MAIN_CONF"
    chmod 644 "$NFT_MAIN_CONF"
  fi

  if [[ -f "$SYSCTL_FILE" ]]; then
    rm -f "$SYSCTL_FILE"
    sysctl --system >/dev/null 2>&1 || true
    info "Removed ${SYSCTL_FILE} and reloaded sysctl defaults"
  fi

  info "Rollback complete."
}

apply_sysctl() {
  # Load kernel modules best-effort before applying sysctl
  modprobe tcp_bbr 2>/dev/null || true
  modprobe nf_conntrack 2>/dev/null || true

  mkdir -p "$(dirname "$SYSCTL_FILE")"
  local tmp
  tmp="$(mktemp)"
  render_sysctl > "$tmp"

  # If tcp_bbr is unavailable in this kernel, comment it out instead of failing
  if [[ -r /proc/sys/net/ipv4/tcp_available_congestion_control ]] && \
     ! grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
    warn "Kernel does not advertise 'bbr' in tcp_available_congestion_control; skipping bbr override"
    sed -i 's/^net\.ipv4\.tcp_congestion_control = bbr$/# & (unavailable on this kernel)/' "$tmp"
  fi

  # If nf_conntrack proc entries are absent (e.g. unprivileged container), skip them gracefully
  if [[ ! -e /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    warn "/proc/sys/net/netfilter/nf_conntrack_max unavailable; skipping conntrack sysctl keys"
    sed -i 's/^net\.netfilter\.nf_conntrack_/# & (unavailable on this kernel)/' "$tmp"
  fi

  install -Dm644 "$tmp" "$SYSCTL_FILE"
  rm -f "$tmp"

  sysctl -p "$SYSCTL_FILE" >/dev/null
  info "Applied kernel tuning via ${SYSCTL_FILE}"
}

apply_nftables() {
  command -v nft >/dev/null 2>&1 \
    || die "nftables ('nft') not found. Install with: sudo apt-get install -y nftables"

  # Load required nftables modules best-effort on standard Linux VPS kernels
  modprobe -a nf_tables nft_ct nft_nat nft_redir nft_log 2>/dev/null || true

  mkdir -p "$NFT_DIR"
  local tmp
  tmp="$(mktemp)"
  render_nftables > "$tmp"

  # Validate syntax against kernel BEFORE replacing live ruleset
  if ! nft -c -f "$tmp"; then
    rm -f "$tmp"
    die "nftables syntax/semantic check failed — live firewall untouched (if kernel lacks nft_log, retry with --no-log)"
  fi

  install -Dm644 "$tmp" "$NFT_FILE"
  rm -f "$tmp"

  nft -f "$NFT_FILE"
  ensure_nft_include
  if command -v systemctl >/dev/null 2>&1; then
    systemctl enable nftables.service >/dev/null 2>&1 || true
  fi
  info "Loaded atomic nftables ruleset from ${NFT_FILE} (table inet ${NFT_TABLE})"
}

main() {
  parse_args "$@"
  validate_config

  if (( ROLLBACK == 1 )); then
    do_rollback
    exit 0
  fi

  if (( DRY_RUN == 1 )); then
    info "DRY-RUN mode: no host changes will be made."
    info "Summary: role=${ROLE} tcp=${TCP_PORT} quic=${QUIC_PORT} hop=${HOP_RANGE:-off} ssh=${SSH_PORT} self_steal=${SELF_STEAL_PORT}"
    if [[ "$ROLE" == "entry" ]]; then
      info "Entry egress policy: DROP (allowed: lo, exit=[${EXIT_IPS}] ports=[${EXIT_PORTS}], dns=${ALLOW_DNS}, ntp=${ALLOW_NTP}, ssh_out=${ALLOW_SSH_OUT}, updates=${ALLOW_UPDATES})"
    fi
    printf '\n==================== %s ====================\n' "$NFT_FILE"
    render_nftables
    printf '\n==================== %s ====================\n' "$SYSCTL_FILE"
    render_sysctl
    printf '\n'
    info "DRY-RUN complete. Re-run with sudo (without --dry-run) to apply."
    exit 0
  fi

  [[ "$(id -u)" -eq 0 ]] || die "must run as root (use sudo, or preview with --dry-run)"

  apply_sysctl
  apply_nftables

  info "Hardening applied successfully for role='${ROLE}'."
  if [[ "$ROLE" == "entry" ]]; then
    info "Verify strict egress lockdown: curl -m 3 https://1.1.1.1 (MUST fail & log [AEGIS-EGRESS-BLOCK])"
    info "Inspect live counters: sudo nft list table inet ${NFT_TABLE}"
  else
    info "Inspect live counters: sudo nft list table inet ${NFT_TABLE}"
  fi
}

main "$@"
