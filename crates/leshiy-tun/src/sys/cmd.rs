//! Small `unsafe`-free helpers for the macOS/Windows backends: run a privileged
//! command and map a non-zero exit to an `io::Error`, plus pure argument builders
//! (unit-tested) so command construction is verifiable without invoking anything.
//!
//! The runner functions (`run`/`run_capture`) compile for the real macOS / Windows targets
//! where the backends use them, and also under host `test` (so the host-type-checked macOS
//! backend can call them on Linux); the pure argument-builders likewise compile under
//! `test`, so they (and their unit tests) run on the Linux host via `cargo test`.

/// Run `program args...`, mapping spawn failure or a non-zero exit to `io::Error`.
/// Best-effort callers (teardown) ignore the `Result`; setup callers propagate it.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
pub(crate) fn run(program: &str, args: &[&str]) -> std::io::Result<()> {
    let out = std::process::Command::new(program).args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Run a command and return its captured stdout as a `String` (trimmed).
/// Used to read state we must restore later (e.g. the current DNS servers).
#[cfg(any(target_os = "macos", target_os = "windows", test))]
pub(crate) fn run_capture(program: &str, args: &[&str]) -> std::io::Result<String> {
    let out = std::process::Command::new(program).args(args).output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(std::io::Error::other(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

// ---------------------------------------------------------------------------
// Windows `netsh` argument builders (pure; OS-independent; host-testable).
//
// These live here — not in `windows.rs` — because the `windows` module is
// `#[cfg(target_os = "windows")]`, so it is never compiled on the Linux host and its
// `#[cfg(test)]` would not run here. Placed in `cmd` (gated `any(macos, windows, test)`)
// they compile and unit-test under host `cargo test -p leshiy-tun`. `win_`-prefixed so a
// future macOS builder set can coexist in this shared module without a name clash.
// `windows.rs::start()` calls these via `cmd::win_*`.

/// `netsh interface ipv4 set dnsservers name=<iface> static <ip> primary`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_dns_set_static_args(iface: &str, dns: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={iface}"),
        "static".into(),
        dns.to_string(),
        "primary".into(),
    ]
}

/// `netsh interface ipv4 set dnsservers name=<iface> dhcp` — restore DHCP-assigned DNS.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_dns_reset_dhcp_args(iface: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={iface}"),
        "dhcp".into(),
    ]
}

/// `netsh interface ipv4 add route <dest_cidr> <iface> <gateway>` — host-exception
/// (server) route out the original interface via the original gateway.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_route_add_via_gateway_args(
    dest_cidr: &str,
    gateway: &str,
    orig_iface: &str,
) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "add".into(),
        "route".into(),
        dest_cidr.to_string(),
        orig_iface.to_string(),
        gateway.to_string(),
    ]
}

/// Split `line` into its first `n` whitespace-delimited columns plus the untouched remainder.
/// `netsh`'s last column (Name) may contain spaces (`vEthernet (WSL)`, `Ethernet 2`), so it must
/// be taken as the rest of the line, never as a single token.
#[cfg(any(target_os = "windows", test))]
fn split_columns(line: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut rest = line.trim_start();
    let mut cols = Vec::with_capacity(n);
    for _ in 0..n {
        let end = rest.find(char::is_whitespace)?;
        cols.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    Some((cols, rest.trim_end()))
}

/// The interface name for `want_idx` in `netsh interface ipv4 show interfaces` output.
///
/// Keyed on the **interface index**, which the caller takes from the live default route, because
/// that is the only authoritative statement of which interface is the egress. Selecting by
/// "lowest metric" or "first connected" instead is wrong on real hosts: a WSL2 box's
/// `vEthernet (WSL)` is connected and typically out-metrics the physical NIC despite having no
/// default route, and the Wintun adapter — created before this runs — out-metrics both.
///
/// Rows whose first column isn't a number (the header and `---` separator) can never match.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_win_iface_name(table: &str, want_idx: u32) -> Option<String> {
    table.lines().find_map(|line| {
        // Columns: Idx  Met  MTU  State  Name — Name is the remainder, spaces and all.
        let (cols, name) = split_columns(line, 4)?;
        (cols[0].parse::<u32>().ok()? == want_idx && !name.is_empty()).then(|| name.to_string())
    })
}

/// Fixed prefix for every PowerShell invocation: no profile (an operator's `$PROFILE` must not
/// change what a privileged helper runs) and non-interactive (never block waiting on a prompt).
#[cfg(any(target_os = "windows", test))]
fn powershell_prefix() -> Vec<String> {
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
    ]
}

/// Read whether IPv6 (`ms_tcpip6`) is bound to the adapter carrying `ifindex`.
///
/// Keyed on the interface index rather than a name: it comes from the live default route, so it
/// needs no parsing and cannot be confused by an adapter whose name has a space in it.
/// `ifindex` is a `u32` formatted into the command, so there is nothing here to quote or escape.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_v6_binding_query_args(ifindex: u32) -> Vec<String> {
    let mut v = powershell_prefix();
    v.push(format!(
        "(Get-NetAdapter -InterfaceIndex {ifindex} | \
         Get-NetAdapterBinding -ComponentID ms_tcpip6).Enabled"
    ));
    v
}

/// Bind or unbind IPv6 (`ms_tcpip6`) on the adapter carrying `ifindex`.
///
/// This is the Windows analogue of Linux's `disable_ipv6` sysctl and macOS's
/// `networksetup -setv6off`: it takes IPv6 off the NIC outright, so there is no source address
/// and `connect()` fails immediately rather than hanging — which is what lets RFC 6724 fall
/// straight back to IPv4. Measured on real Windows: a v6-only connect fails in 48ms this way
/// versus 10s (i.e. never) with a route blackhole. See ADR-0032.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_v6_binding_set_args(ifindex: u32, enable: bool) -> Vec<String> {
    let verb = if enable { "Enable" } else { "Disable" };
    let mut v = powershell_prefix();
    v.push(format!(
        "Get-NetAdapter -InterfaceIndex {ifindex} | \
         {verb}-NetAdapterBinding -ComponentID ms_tcpip6"
    ));
    v
}

/// PowerShell renders a `[bool]` as `True`/`False`. Anything else (an error, an empty result from
/// a vanished adapter) is `None` — the caller must not guess.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_powershell_bool(out: &str) -> Option<bool> {
    match out.trim() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

/// `netsh interface ipv6 add address <iface> <v6>` — add an IPv6 address to the tun adapter so
/// IPv6 can ride the tunnel (the `tun` crate assigns only the v4 address at creation).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_v6_addr_add_args(iface: &str, v6: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv6".into(),
        "add".into(),
        "address".into(),
        iface.to_string(),
        v6.to_string(),
    ]
}

/// `netsh interface ipv4 delete route <dest_cidr> <iface> <gateway>` — remove a bypass route
/// on teardown. Mirrors the gateway add builder. (via_tun / include routes are managed through
/// the net_route IP Helper API, not netsh, so there's no `*_via_iface` builder.)
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_route_del_via_gateway_args(
    dest_cidr: &str,
    gateway: &str,
    orig_iface: &str,
) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "delete".into(),
        "route".into(),
        dest_cidr.to_string(),
        orig_iface.to_string(),
        gateway.to_string(),
    ]
}

/// `netsh interface ipv6 delete route <dest_cidr> <iface> <gateway>` — remove an IPv6 bypass
/// route on teardown.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_route_del_via_gateway_v6_args(
    dest_cidr: &str,
    gateway: &str,
    orig_iface: &str,
) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv6".into(),
        "delete".into(),
        "route".into(),
        dest_cidr.to_string(),
        orig_iface.to_string(),
        gateway.to_string(),
    ]
}

/// Windows Firewall / WFP rule group tag shared by all AEGIS kill-switch rules so clean teardown
/// and [`crate::emergency_restore_network`] can remove them cleanly without touching unrelated
/// rules.
#[cfg(any(target_os = "windows", test))]
pub const WIN_KILLSWITCH_GROUP: &str = "Leshiy-AEGIS-KillSwitch";

/// Display name of the VPN server allowlist rule so live `server_ip` updates modify its
/// `-RemoteAddress` atomically in place.
#[cfg(any(target_os = "windows", test))]
pub const WIN_KILLSWITCH_SERVER_RULE: &str = "Leshiy AEGIS KillSwitch Allow Server";

/// Display name of the explicit IPv4 outbound `Block` rule installed on all non-TUN adapters so
/// pre-existing OS/third-party explicit `Allow` rules cannot bypass the kill-switch.
#[cfg(any(target_os = "windows", test))]
pub const WIN_KILLSWITCH_BLOCK_V4_RULE: &str = "Leshiy AEGIS KillSwitch Block NonTunnel IPv4";

/// Display name of the explicit IPv6 outbound `Block` rule installed on all non-TUN adapters so
/// pre-existing OS/third-party explicit `Allow` rules cannot bypass the kill-switch.
#[cfg(any(target_os = "windows", test))]
pub const WIN_KILLSWITCH_BLOCK_V6_RULE: &str = "Leshiy AEGIS KillSwitch Block NonTunnel IPv6";

/// PowerShell path where pre-existing Windows Firewall per-profile settings (`Domain`, `Private`,
/// `Public`: `Name`, `Enabled`, `DefaultOutboundAction`) are persisted atomically before enabling
/// the kill-switch and restored individually on teardown or crash recovery.
#[cfg(any(target_os = "windows", test))]
pub const WIN_KILLSWITCH_BACKUP_PATH: &str =
    r"$env:ProgramData\Leshiy-AEGIS\firewall-profiles-backup.json";

/// Compute inclusive `(start, end)` integer bounds for an IPv4 CIDR block.
#[cfg(any(target_os = "windows", test))]
fn ipv4_cidr_bounds(base: std::net::Ipv4Addr, prefix: u8) -> (u32, u32) {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let start = u32::from(base) & mask;
    let end = start | !mask;
    (start, end)
}

/// Compute inclusive `(start, end)` integer bounds for an IPv6 CIDR block.
#[cfg(any(target_os = "windows", test))]
fn ipv6_cidr_bounds(base: std::net::Ipv6Addr, prefix: u8) -> (u128, u128) {
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    let start = u128::from(base) & mask;
    let end = start | !mask;
    (start, end)
}

/// Subtract `excluded` inclusive `[start..=end]` intervals from `[0u32..=u32::MAX]`, returning
/// sorted, non-overlapping, non-inverted complement intervals.
#[cfg(any(target_os = "windows", test))]
fn complement_u32_ranges(mut excluded: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    excluded.retain(|&(s, e)| s <= e);
    excluded.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(excluded.len());
    for (s, e) in excluded {
        if let Some((_, prev_e)) = merged.last_mut()
            && s <= prev_e.saturating_add(1)
        {
            *prev_e = (*prev_e).max(e);
        } else {
            merged.push((s, e));
        }
    }
    let mut out = Vec::with_capacity(merged.len() + 1);
    let mut cursor: Option<u32> = Some(0);
    for (ex_s, ex_e) in merged {
        if let Some(cur) = cursor {
            if cur < ex_s {
                out.push((cur, ex_s - 1));
            }
            cursor = if ex_e == u32::MAX {
                None
            } else {
                Some(ex_e + 1)
            };
        }
    }
    if let Some(cur) = cursor {
        out.push((cur, u32::MAX));
    }
    out
}

/// Subtract `excluded` inclusive `[start..=end]` intervals from `[0u128..=u128::MAX]`, returning
/// sorted, non-overlapping, non-inverted complement intervals.
#[cfg(any(target_os = "windows", test))]
fn complement_u128_ranges(mut excluded: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    excluded.retain(|&(s, e)| s <= e);
    excluded.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(excluded.len());
    for (s, e) in excluded {
        if let Some((_, prev_e)) = merged.last_mut()
            && s <= prev_e.saturating_add(1)
        {
            *prev_e = (*prev_e).max(e);
        } else {
            merged.push((s, e));
        }
    }
    let mut out = Vec::with_capacity(merged.len() + 1);
    let mut cursor: Option<u128> = Some(0);
    for (ex_s, ex_e) in merged {
        if let Some(cur) = cursor {
            if cur < ex_s {
                out.push((cur, ex_s - 1));
            }
            cursor = if ex_e == u128::MAX {
                None
            } else {
                Some(ex_e + 1)
            };
        }
    }
    if let Some(cur) = cursor {
        out.push((cur, u128::MAX));
    }
    out
}

/// Compute the complement IPv4 address ranges to pass to Windows Firewall's explicit
/// `New-NetFirewallRule -Action Block -RemoteAddress` rule on physical / non-TUN adapters.
///
/// Starts from the entire IPv4 space `[0.0.0.0..=255.255.255.255]` and subtracts:
/// - Loopback `127.0.0.0/8`
/// - DHCP broadcast `255.255.255.255/32`
/// - Every IP in `allowed_servers` (primary + failover backup servers)
/// - When `allow_lan_bypass == true`: RFC 1918 + IPv4 link-local (`10.0.0.0/8`, `172.16.0.0/12`,
///   `192.168.0.0/16`, `169.254.0.0/16`)
///
/// Each remaining interval is formatted as `"a.b.c.d-e.f.g.h"` (or `"a.b.c.d"` when `start == end`),
/// matching native Windows `New-NetFirewallRule -RemoteAddress` syntax.
#[cfg(any(target_os = "windows", test))]
pub fn compute_ipv4_block_ranges(
    allowed_servers: &[std::net::Ipv4Addr],
    allow_lan_bypass: bool,
) -> Vec<String> {
    use std::net::Ipv4Addr;

    let mut excluded = Vec::with_capacity(allowed_servers.len() + 6);
    excluded.push(ipv4_cidr_bounds(Ipv4Addr::new(127, 0, 0, 0), 8));
    excluded.push(ipv4_cidr_bounds(Ipv4Addr::new(255, 255, 255, 255), 32));
    if allow_lan_bypass {
        excluded.push(ipv4_cidr_bounds(Ipv4Addr::new(10, 0, 0, 0), 8));
        excluded.push(ipv4_cidr_bounds(Ipv4Addr::new(172, 16, 0, 0), 12));
        excluded.push(ipv4_cidr_bounds(Ipv4Addr::new(192, 168, 0, 0), 16));
        excluded.push(ipv4_cidr_bounds(Ipv4Addr::new(169, 254, 0, 0), 16));
    }
    for &ip in allowed_servers {
        let v = u32::from(ip);
        excluded.push((v, v));
    }

    complement_u32_ranges(excluded)
        .into_iter()
        .map(|(s, e)| {
            let start = Ipv4Addr::from(s);
            if s == e {
                start.to_string()
            } else {
                format!("{start}-{}", Ipv4Addr::from(e))
            }
        })
        .collect()
}

/// Compute the complement IPv6 address ranges to pass to Windows Firewall's explicit
/// `New-NetFirewallRule -Action Block -RemoteAddress` rule on physical / non-TUN adapters.
///
/// Starts from the entire IPv6 space `[::..=ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]` and
/// subtracts:
/// - Loopback `::1/128`
/// - Every IP in `allowed_servers` (primary + failover backup servers)
/// - When `allow_lan_bypass == true`: link-local `fe80::/10` and ULA `fc00::/7`
///
/// Each remaining interval is formatted as `"start-end"` (or `"addr"` when `start == end`),
/// matching native Windows `New-NetFirewallRule -RemoteAddress` syntax.
#[cfg(any(target_os = "windows", test))]
pub fn compute_ipv6_block_ranges(
    allowed_servers: &[std::net::Ipv6Addr],
    allow_lan_bypass: bool,
) -> Vec<String> {
    use std::net::Ipv6Addr;

    let mut excluded = Vec::with_capacity(allowed_servers.len() + 3);
    excluded.push(ipv6_cidr_bounds(Ipv6Addr::LOCALHOST, 128));
    if allow_lan_bypass {
        excluded.push(ipv6_cidr_bounds(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            10,
        ));
        excluded.push(ipv6_cidr_bounds(
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
            7,
        ));
    }
    for &ip in allowed_servers {
        let v = u128::from(ip);
        excluded.push((v, v));
    }

    complement_u128_ranges(excluded)
        .into_iter()
        .map(|(s, e)| {
            let start = Ipv6Addr::from(s);
            if s == e {
                start.to_string()
            } else {
                format!("{start}-{}", Ipv6Addr::from(e))
            }
        })
        .collect()
}

/// Escape a string for safe embedding inside a PowerShell single-quoted literal (`'...'`).
/// Strips control characters (newlines/NUL) and doubles single quotes — the only metacharacter
/// inside single-quoted PowerShell strings.
#[cfg(any(target_os = "windows", test))]
fn sanitize_ps_single_quoted(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| {
            if c == '\'' {
                ['\'', '\''].into_iter().take(2)
            } else {
                [c, '\0'].into_iter().take(1)
            }
        })
        .collect()
}

/// Format a slice of displayable, quote-free items (IPs or IP ranges) as a PowerShell string
/// array literal `@('a','b',...)`.
#[cfg(any(target_os = "windows", test))]
fn format_ps_string_array<T: std::fmt::Display>(items: &[T]) -> String {
    let inner = items
        .iter()
        .map(|item| format!("'{item}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!("@({inner})")
}

/// Deduplicate server IPs while preserving order and split them by address family.
#[cfg(any(target_os = "windows", test))]
fn partition_server_ips(
    server_ips: &[std::net::IpAddr],
) -> (
    Vec<std::net::IpAddr>,
    Vec<std::net::Ipv4Addr>,
    Vec<std::net::Ipv6Addr>,
) {
    let mut all = Vec::with_capacity(server_ips.len());
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for &ip in server_ips {
        if !all.contains(&ip) {
            all.push(ip);
            match ip {
                std::net::IpAddr::V4(a) => v4.push(a),
                std::net::IpAddr::V6(a) => v6.push(a),
            }
        }
    }
    (all, v4, v6)
}

/// Wrap a PowerShell script with `-NoProfile -NonInteractive -Command <script>`.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn win_powershell_command_args(script: String) -> Vec<String> {
    let mut v = powershell_prefix();
    v.push(script);
    v
}

/// Build the PowerShell script that enables the Windows Firewall / WFP kill-switch for
/// `KillSwitchMode::AlwaysOn` / `Strict` (`plan.block_non_tunnel == true`).
///
/// 1. **Per-profile backup:** before touching any firewall profile, if
///    [`WIN_KILLSWITCH_BACKUP_PATH`] does not already exist, captures each profile's exact prior
///    `(Name, Enabled, DefaultOutboundAction)` for `Domain`, `Private`, `Public` as JSON and
///    saves it atomically (never overwriting an existing backup on crash-restart).
/// 2. **Allow rules** in `-Group 'Leshiy-AEGIS-KillSwitch'`: loopback, Wintun `InterfaceAlias`,
///    ALL `server_ips` (primary + pre-authorized failover backups), DHCP UDP 67/68, and LAN CIDRs
///    ONLY when `allow_lan_bypass == true`.
/// 3. **Explicit `-Action Block` rules** (`WIN_KILLSWITCH_BLOCK_V4_RULE`,
///    `WIN_KILLSWITCH_BLOCK_V6_RULE`) scoped to every non-Wintun adapter (`$nonTun`) using the
///    complement IPv4/IPv6 ranges from [`compute_ipv4_block_ranges`] /
///    [`compute_ipv6_block_ranges`]. Because explicit `Block` rules take precedence over
///    pre-existing OS and third-party explicit `Allow` rules in WFP, non-tunnel apps cannot leak
///    on physical adapters.
/// 4. **Defense-in-depth:** enables `Domain,Private,Public` firewall profiles with
///    `-DefaultOutboundAction Block` so newly attached adapters (e.g. USB Ethernet plugged in
///    mid-session) also fail closed.
#[cfg(any(target_os = "windows", test))]
pub fn win_killswitch_enable_script(
    tun_alias: &str,
    server_ips: &[std::net::IpAddr],
    allow_lan_bypass: bool,
) -> String {
    let safe_alias = sanitize_ps_single_quoted(tun_alias);
    let (all_servers, v4_servers, v6_servers) = partition_server_ips(server_ips);
    let v4_block_ranges = compute_ipv4_block_ranges(&v4_servers, allow_lan_bypass);
    let v6_block_ranges = compute_ipv6_block_ranges(&v6_servers, allow_lan_bypass);

    let mut stmts = vec![
        "$ErrorActionPreference = 'Stop'".to_string(),
        // Step A: Atomic per-profile backup BEFORE modifying any profile (never overwrite an
        // existing backup left by a previous crashed session).
        format!(
            "$backupPath = \"{WIN_KILLSWITCH_BACKUP_PATH}\"; \
             if (-not (Test-Path -LiteralPath $backupPath)) {{ \
                 $backupDir = Split-Path -Parent $backupPath; \
                 New-Item -ItemType Directory -Path $backupDir -Force | Out-Null; \
                 $tmpPath = \"$backupPath.tmp.$PID\"; \
                 @(Get-NetFirewallProfile -Name Domain,Private,Public | \
                     Select-Object Name,Enabled,DefaultOutboundAction | \
                     ForEach-Object {{ [PSCustomObject]@{{ Name = \"$($_.Name)\"; Enabled = \"$($_.Enabled)\"; DefaultOutboundAction = \"$($_.DefaultOutboundAction)\" }} }}) | \
                     ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $tmpPath -Encoding UTF8; \
                 Move-Item -LiteralPath $tmpPath -Destination $backupPath -Force \
             }}"
        ),
        format!(
            "Remove-NetFirewallRule -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue"
        ),
        // Step B: Install explicit Allow rules first so active tunnel + loopback + server traffic
        // experience zero transient blockage.
        format!(
            "New-NetFirewallRule -DisplayName 'Leshiy AEGIS KillSwitch Allow Loopback' \
             -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Profile Any \
             -RemoteAddress @('127.0.0.0/8','::1/128') | Out-Null"
        ),
        format!(
            "New-NetFirewallRule -DisplayName 'Leshiy AEGIS KillSwitch Allow Tunnel' \
             -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Profile Any \
             -InterfaceAlias '{safe_alias}' | Out-Null"
        ),
    ];
    if !all_servers.is_empty() {
        let server_addrs = format_ps_string_array(&all_servers);
        stmts.push(format!(
            "New-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_SERVER_RULE}' \
             -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Profile Any \
             -RemoteAddress {server_addrs} | Out-Null"
        ));
    }
    stmts.push(format!(
        "New-NetFirewallRule -DisplayName 'Leshiy AEGIS KillSwitch Allow DHCP' \
         -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Profile Any \
         -Protocol UDP -RemotePort 67,68 | Out-Null"
    ));
    if allow_lan_bypass {
        stmts.push(format!(
            "New-NetFirewallRule -DisplayName 'Leshiy AEGIS KillSwitch Allow LAN' \
             -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Profile Any \
             -RemoteAddress @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','fe80::/10','fc00::/7') | Out-Null"
        ));
    }

    // Step C: Explicit Action Block rules on every non-TUN adapter with complement ranges so
    // pre-existing explicit Allow rules (browsers, Windows services) CANNOT leak on physical NICs.
    let mut block_body = Vec::new();
    if !v4_block_ranges.is_empty() {
        let v4_addrs = format_ps_string_array(&v4_block_ranges);
        block_body.push(format!(
            "New-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_BLOCK_V4_RULE}' \
             -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Block -Profile Any \
             -InterfaceAlias $nonTun -RemoteAddress {v4_addrs} | Out-Null"
        ));
    }
    if !v6_block_ranges.is_empty() {
        let v6_addrs = format_ps_string_array(&v6_block_ranges);
        block_body.push(format!(
            "New-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_BLOCK_V6_RULE}' \
             -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Block -Profile Any \
             -InterfaceAlias $nonTun -RemoteAddress {v6_addrs} | Out-Null"
        ));
    }
    if !block_body.is_empty() {
        stmts.push(format!(
            "$nonTun = @(Get-NetAdapter | Where-Object {{ $_.Name -ne '{safe_alias}' }} | Select-Object -ExpandProperty Name); \
             if ($nonTun.Count -gt 0) {{ {} }}",
            block_body.join("; ")
        ));
    }

    // Step D: Defense-in-depth profile default outbound Block (covers newly attached adapters).
    stmts.push(
        "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultOutboundAction Block"
            .to_string(),
    );
    stmts.join("; ")
}

/// Build the PowerShell script that atomically updates BOTH the allowed VPN server rule
/// (`WIN_KILLSWITCH_SERVER_RULE`) AND the explicit non-TUN complement block rules
/// (`WIN_KILLSWITCH_BLOCK_V4_RULE` / `WIN_KILLSWITCH_BLOCK_V6_RULE`) whenever the authorized
/// server IP set changes (e.g. DNS rotation or failover).
#[cfg(any(target_os = "windows", test))]
pub fn win_killswitch_update_servers_script(
    tun_alias: &str,
    server_ips: &[std::net::IpAddr],
    allow_lan_bypass: bool,
) -> String {
    let safe_alias = sanitize_ps_single_quoted(tun_alias);
    let (all_servers, v4_servers, v6_servers) = partition_server_ips(server_ips);
    let v4_block_ranges = compute_ipv4_block_ranges(&v4_servers, allow_lan_bypass);
    let v6_block_ranges = compute_ipv6_block_ranges(&v6_servers, allow_lan_bypass);

    let mut stmts = vec!["$ErrorActionPreference = 'Stop'".to_string()];

    // 1. Update Allow Server rule FIRST so newly added IPs are permitted as soon as Block ranges open.
    if all_servers.is_empty() {
        stmts.push(format!(
            "Remove-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_SERVER_RULE}' \
             -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue"
        ));
    } else {
        let server_addrs = format_ps_string_array(&all_servers);
        stmts.push(format!(
            "if (Get-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_SERVER_RULE}' -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue) {{ \
                 Set-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_SERVER_RULE}' -Group '{WIN_KILLSWITCH_GROUP}' -RemoteAddress {server_addrs} | Out-Null \
             }} else {{ \
                 New-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_SERVER_RULE}' -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Allow -Profile Any -RemoteAddress {server_addrs} | Out-Null \
             }}"
        ));
    }

    // 2. Update explicit Block rules on all non-TUN adapters with the new complement ranges.
    let update_block_rule = |rule_name: &str, ranges: &[String]| -> String {
        if ranges.is_empty() {
            format!(
                "Remove-NetFirewallRule -DisplayName '{rule_name}' \
                 -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue"
            )
        } else {
            let addrs = format_ps_string_array(ranges);
            format!(
                "if (Get-NetFirewallRule -DisplayName '{rule_name}' -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue) {{ \
                     Set-NetFirewallRule -DisplayName '{rule_name}' -Group '{WIN_KILLSWITCH_GROUP}' -InterfaceAlias $nonTun -RemoteAddress {addrs} | Out-Null \
                 }} else {{ \
                     New-NetFirewallRule -DisplayName '{rule_name}' -Group '{WIN_KILLSWITCH_GROUP}' -Direction Outbound -Action Block -Profile Any -InterfaceAlias $nonTun -RemoteAddress {addrs} | Out-Null \
                 }}"
            )
        }
    };
    let v4_upd = update_block_rule(WIN_KILLSWITCH_BLOCK_V4_RULE, &v4_block_ranges);
    let v6_upd = update_block_rule(WIN_KILLSWITCH_BLOCK_V6_RULE, &v6_block_ranges);
    stmts.push(format!(
        "$nonTun = @(Get-NetAdapter | Where-Object {{ $_.Name -ne '{safe_alias}' }} | Select-Object -ExpandProperty Name); \
         if ($nonTun.Count -gt 0) {{ \
             {v4_upd}; {v6_upd} \
         }} else {{ \
             Remove-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_BLOCK_V4_RULE}' -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue; \
             Remove-NetFirewallRule -DisplayName '{WIN_KILLSWITCH_BLOCK_V6_RULE}' -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue \
         }}"
    ));

    stmts.join("; ")
}

/// Backward-compatible single-server wrapper around [`win_killswitch_update_servers_script`].
#[cfg(any(target_os = "windows", test))]
pub fn win_killswitch_update_server_script(server_ip: std::net::IpAddr) -> String {
    win_killswitch_update_servers_script("leshiy0", &[server_ip], false)
}

/// Build the PowerShell script that disables the Windows Firewall / WFP kill-switch and removes
/// all rules in `-Group 'Leshiy-AEGIS-KillSwitch'`.
///
/// - If [`WIN_KILLSWITCH_BACKUP_PATH`] exists, restores **each profile (`Domain`, `Private`,
///   `Public`) individually** to its exact prior `Enabled` and `DefaultOutboundAction` values and
///   then removes the backup file.
/// - Only if no backup file exists AND rules in `-Group 'Leshiy-AEGIS-KillSwitch'` exist (orphan
///   recovery after manual deletion), resets profiles to `-DefaultOutboundAction NotConfigured`
///   (Windows safe default) rather than blindly forcing `Allow`.
/// - On a clean host with neither backup nor AEGIS rules, leaves firewall profiles untouched.
#[cfg(any(target_os = "windows", test))]
pub fn win_killswitch_disable_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $backupPath = \"{WIN_KILLSWITCH_BACKUP_PATH}\"; \
         if (Test-Path -LiteralPath $backupPath) {{ \
             $saved = @(Get-Content -LiteralPath $backupPath -Raw | ConvertFrom-Json); \
             foreach ($p in $saved) {{ \
                 if ($p.Name) {{ \
                     Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -DefaultOutboundAction $p.DefaultOutboundAction \
                 }} \
             }}; \
             Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue \
         }} elseif (Get-NetFirewallRule -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue) {{ \
             Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured \
         }}; \
         Remove-NetFirewallRule -Group '{WIN_KILLSWITCH_GROUP}' -ErrorAction SilentlyContinue"
    )
}

// ---------------------------------------------------------------------------
// macOS `networksetup` / BSD `route` argument builders (pure; host-testable).
// `mac_`-prefixed to coexist with the `win_*` builders in this shared module.
// `macos.rs::start()` calls these via `cmd::mac_*`.

/// `networksetup -setdnsservers <service> <ip...>`. An empty list clears DNS via the
/// literal `empty` keyword (networksetup's reset sentinel).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn mac_dns_set_args(service: &str, dns: &[std::net::IpAddr]) -> Vec<String> {
    let mut v = vec!["-setdnsservers".to_string(), service.to_string()];
    if dns.is_empty() {
        v.push("empty".to_string());
    } else {
        v.extend(dns.iter().map(|ip| ip.to_string()));
    }
    v
}

/// `route -n add -net <dest>/<prefix> <gateway>` — host-exception (server) route via the
/// original gateway. Used as a fallback if `net-route`'s gateway add is rejected.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn mac_route_add_via_gateway_args(dest: &str, prefix: u8, gateway: &str) -> Vec<String> {
    vec![
        "-n".into(),
        "add".into(),
        "-net".into(),
        format!("{dest}/{prefix}"),
        gateway.to_string(),
    ]
}

/// `route -n add -net <dest>/<prefix> -interface <iface>` — send a CIDR through the utun
/// device by *name* (no ifindex FFI needed).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn mac_route_add_via_iface_args(dest: &str, prefix: u8, iface: &str) -> Vec<String> {
    vec![
        "-n".into(),
        "add".into(),
        "-net".into(),
        format!("{dest}/{prefix}"),
        "-interface".into(),
        iface.to_string(),
    ]
}

/// `route -n delete -net <dest>/<prefix>` — remove a route by destination (BSD `route`
/// matches on the destination net). Used for split-tunnel teardown / dynamic removal.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn mac_route_del_args(dest: &str, prefix: u8) -> Vec<String> {
    vec![
        "-n".into(),
        "delete".into(),
        "-net".into(),
        format!("{dest}/{prefix}"),
    ]
}

/// `ifconfig <iface> inet6 <v6> prefixlen 64 alias` — add an IPv6 address to the utun so IPv6
/// can ride the tunnel (the `tun` crate assigns only the v4 address at creation).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn mac_ifconfig_v6_add_args(iface: &str, v6: &str) -> Vec<String> {
    vec![
        iface.to_string(),
        "inet6".into(),
        v6.to_string(),
        "prefixlen".into(),
        "64".into(),
        "alias".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_set_static_args() {
        let args = win_dns_set_static_args("leshiy0", "1.1.1.1");
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=leshiy0",
                "static",
                "1.1.1.1",
                "primary"
            ]
        );
    }

    #[test]
    fn dns_reset_dhcp_args() {
        let args = win_dns_reset_dhcp_args("leshiy0");
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=leshiy0",
                "dhcp"
            ]
        );
    }

    #[test]
    fn route_add_via_gateway_args_win() {
        let args = win_route_add_via_gateway_args("203.0.113.7/32", "192.168.1.1", "Ethernet");
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv4",
                "add",
                "route",
                "203.0.113.7/32",
                "Ethernet",
                "192.168.1.1"
            ]
        );
    }

    #[test]
    fn mac_dns_set_args_lists_each_server() {
        let dns: Vec<std::net::IpAddr> =
            vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()];
        let args = mac_dns_set_args("Wi-Fi", &dns);
        assert_eq!(args, vec!["-setdnsservers", "Wi-Fi", "1.1.1.1", "9.9.9.9"]);
    }

    #[test]
    fn mac_dns_set_args_empty_uses_empty_keyword() {
        let args = mac_dns_set_args("Wi-Fi", &[]);
        assert_eq!(args, vec!["-setdnsservers", "Wi-Fi", "empty"]);
    }

    #[test]
    fn mac_route_add_via_gateway_args_v4() {
        let args = mac_route_add_via_gateway_args("203.0.113.7", 32, "192.168.1.1");
        assert_eq!(
            args,
            vec!["-n", "add", "-net", "203.0.113.7/32", "192.168.1.1"]
        );
    }

    #[test]
    fn mac_route_add_via_iface_args_v4() {
        let args = mac_route_add_via_iface_args("0.0.0.0", 1, "utun7");
        assert_eq!(
            args,
            vec!["-n", "add", "-net", "0.0.0.0/1", "-interface", "utun7"]
        );
    }

    #[test]
    fn win_route_del_via_gateway_args_builds() {
        let args = win_route_del_via_gateway_args("198.51.100.0/24", "192.168.1.1", "Ethernet");
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv4",
                "delete",
                "route",
                "198.51.100.0/24",
                "Ethernet",
                "192.168.1.1"
            ]
        );
    }

    #[test]
    fn mac_route_del_args_builds() {
        let args = mac_route_del_args("198.51.100.0", 24);
        assert_eq!(args, vec!["-n", "delete", "-net", "198.51.100.0/24"]);
    }

    /// Verbatim `netsh interface ipv4 show interfaces` output from a WSL2 host with the Wintun
    /// adapter already up — the layout every case below is drawn from. Note the metric order:
    /// leshiy0 (5) < vEthernet (WSL) (15) < Wi-Fi (25). The physical egress is Wi-Fi, idx 12.
    const WSL2_HOST_IFACES: &str = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
 33           5        1500  connected     leshiy0
 25          15        1500  connected     vEthernet (WSL)
 12          25        1500  connected     Wi-Fi
  8          25        1500  disconnected  Ethernet 2
";

    #[test]
    fn parses_the_egress_name_by_ifindex() {
        assert_eq!(
            parse_win_iface_name(WSL2_HOST_IFACES, 12),
            Some("Wi-Fi".to_string())
        );
    }

    /// The Name column is the rest of the line. Truncating at the first space (the old
    /// `split_whitespace().nth(4)`) yielded "vEthernet", which names no real adapter, so every
    /// netsh command built from it silently failed.
    #[test]
    fn keeps_multi_word_interface_names_intact() {
        assert_eq!(
            parse_win_iface_name(WSL2_HOST_IFACES, 25),
            Some("vEthernet (WSL)".to_string())
        );
        assert_eq!(
            parse_win_iface_name(WSL2_HOST_IFACES, 8),
            Some("Ethernet 2".to_string())
        );
        assert_eq!(
            parse_win_iface_name(WSL2_HOST_IFACES, 1),
            Some("Loopback Pseudo-Interface 1".to_string())
        );
    }

    /// Keying on the default route's ifindex is what keeps the tunnel from being selected as its
    /// own bypass interface: leshiy0 is connected and lowest-metric, but never holds the default
    /// route, so it is simply never asked for.
    #[test]
    fn ifindex_lookup_is_exact_not_positional() {
        // 25 is vEthernet's *Idx* and also Wi-Fi's and Ethernet 2's *Met* — must not cross-match.
        assert_eq!(
            parse_win_iface_name(WSL2_HOST_IFACES, 25),
            Some("vEthernet (WSL)".to_string())
        );
        // 1500 appears in every MTU cell; 75 is loopback's Met. Neither is an Idx here.
        assert_eq!(parse_win_iface_name(WSL2_HOST_IFACES, 1500), None);
        assert_eq!(parse_win_iface_name(WSL2_HOST_IFACES, 75), None);
    }

    #[test]
    fn header_separator_and_unknown_ifindex_yield_none() {
        assert_eq!(parse_win_iface_name(WSL2_HOST_IFACES, 999), None);
        assert_eq!(parse_win_iface_name("", 12), None);
        // The header row's "Idx" and the separator's "---" must not parse as an index.
        assert_eq!(
            parse_win_iface_name(
                "Idx     Met         MTU          State                Name",
                12
            ),
            None
        );
        assert_eq!(parse_win_iface_name("---  ---  ---  ---  ---", 12), None);
    }

    /// A row with no Name column must not yield `Some("")` — an empty interface name would be
    /// passed straight into netsh.
    #[test]
    fn row_without_a_name_column_yields_none() {
        assert_eq!(
            parse_win_iface_name(" 12          25        1500  connected", 12),
            None
        );
    }

    /// The exact commands verified by hand on real Windows (ADR-0032): 382ms to disable with no
    /// adapter rebind, after which a v6-only connect fails in 48ms.
    #[test]
    fn win_v6_binding_args_build() {
        assert_eq!(
            win_v6_binding_set_args(7, false),
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-NetAdapter -InterfaceIndex 7 | Disable-NetAdapterBinding -ComponentID ms_tcpip6",
            ]
        );
        assert_eq!(
            win_v6_binding_set_args(7, true),
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-NetAdapter -InterfaceIndex 7 | Enable-NetAdapterBinding -ComponentID ms_tcpip6",
            ]
        );
        assert_eq!(
            win_v6_binding_query_args(7),
            vec![
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-NetAdapter -InterfaceIndex 7 | Get-NetAdapterBinding -ComponentID ms_tcpip6).Enabled",
            ]
        );
    }

    /// `-NoProfile` is not cosmetic: without it an operator's `$PROFILE` runs inside a privileged
    /// helper's subprocess and can redefine the very cmdlets we rely on.
    #[test]
    fn powershell_is_invoked_without_a_profile_and_non_interactively() {
        for args in [
            win_v6_binding_set_args(1, true),
            win_v6_binding_set_args(1, false),
            win_v6_binding_query_args(1),
        ] {
            assert_eq!(&args[0], "-NoProfile", "{args:?}");
            assert_eq!(&args[1], "-NonInteractive", "{args:?}");
        }
    }

    #[test]
    fn powershell_bool_parses_only_a_real_bool() {
        assert_eq!(parse_powershell_bool("True\r\n"), Some(true));
        assert_eq!(parse_powershell_bool("False\n"), Some(false));
        assert_eq!(parse_powershell_bool(" True "), Some(true));
        // An empty result (adapter gone) or an error must not be read as "already disabled" —
        // that would have us skip the kill-switch and leak, or "restore" a binding we never
        // touched.
        assert_eq!(parse_powershell_bool(""), None);
        assert_eq!(
            parse_powershell_bool("Get-NetAdapter : No matching interface"),
            None
        );
        assert_eq!(parse_powershell_bool("true"), None);
    }

    #[test]
    fn win_v6_addr_add_args_builds() {
        let args = win_v6_addr_add_args("leshiy0", "fd00:71::2");
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv6",
                "add",
                "address",
                "leshiy0",
                "fd00:71::2"
            ]
        );
    }

    #[test]
    fn mac_ifconfig_v6_add_args_builds() {
        let args = mac_ifconfig_v6_add_args("utun7", "fd00:71::2");
        assert_eq!(
            args,
            vec!["utun7", "inet6", "fd00:71::2", "prefixlen", "64", "alias"]
        );
    }

    /// Parse formatted IPv4 complement range strings (`"a.b.c.d"` or `"a.b.c.d-e.f.g.h"`) and
    /// assert strict structural invariants: valid syntax, `start <= end`, strictly ascending,
    /// and non-overlapping.
    fn parse_and_validate_v4_ranges(ranges: &[String]) -> Vec<(u32, u32)> {
        let mut parsed = Vec::with_capacity(ranges.len());
        for r in ranges {
            let (s, e) = if let Some((a, b)) = r.split_once('-') {
                let start: std::net::Ipv4Addr = a.parse().expect("valid IPv4 range start");
                let end: std::net::Ipv4Addr = b.parse().expect("valid IPv4 range end");
                assert!(
                    u32::from(start) < u32::from(end),
                    "hyphenated range must have start < end, got {r}"
                );
                (u32::from(start), u32::from(end))
            } else {
                let single: std::net::Ipv4Addr = r.parse().expect("valid single IPv4");
                let v = u32::from(single);
                (v, v)
            };
            if let Some(&(_, prev_e)) = parsed.last() {
                assert!(
                    s > prev_e,
                    "ranges must be strictly ordered and non-overlapping: prev_end={}, next_start={}",
                    std::net::Ipv4Addr::from(prev_e),
                    std::net::Ipv4Addr::from(s)
                );
            }
            parsed.push((s, e));
        }
        parsed
    }

    fn v4_is_blocked(ranges: &[(u32, u32)], ip: &str) -> bool {
        let v = u32::from(ip.parse::<std::net::Ipv4Addr>().unwrap());
        ranges.iter().any(|&(s, e)| v >= s && v <= e)
    }

    /// Parse formatted IPv6 complement range strings (`"addr"` or `"start-end"`) and assert
    /// strict structural invariants: valid syntax, `start <= end`, strictly ascending, and
    /// non-overlapping.
    fn parse_and_validate_v6_ranges(ranges: &[String]) -> Vec<(u128, u128)> {
        let mut parsed = Vec::with_capacity(ranges.len());
        for r in ranges {
            let (s, e) = if let Some((a, b)) = r.split_once('-') {
                let start: std::net::Ipv6Addr = a.parse().expect("valid IPv6 range start");
                let end: std::net::Ipv6Addr = b.parse().expect("valid IPv6 range end");
                assert!(
                    u128::from(start) < u128::from(end),
                    "hyphenated range must have start < end, got {r}"
                );
                (u128::from(start), u128::from(end))
            } else {
                let single: std::net::Ipv6Addr = r.parse().expect("valid single IPv6");
                let v = u128::from(single);
                (v, v)
            };
            if let Some(&(_, prev_e)) = parsed.last() {
                assert!(
                    s > prev_e,
                    "v6 ranges must be strictly ordered and non-overlapping: prev_end={}, next_start={}",
                    std::net::Ipv6Addr::from(prev_e),
                    std::net::Ipv6Addr::from(s)
                );
            }
            parsed.push((s, e));
        }
        parsed
    }

    fn v6_is_blocked(ranges: &[(u128, u128)], ip: &str) -> bool {
        let v = u128::from(ip.parse::<std::net::Ipv6Addr>().unwrap());
        ranges.iter().any(|&(s, e)| v >= s && v <= e)
    }

    #[test]
    fn compute_ipv4_block_ranges_strict_blocks_public_and_lan_but_allows_servers() {
        let servers = [
            "198.51.100.10".parse().unwrap(),
            "203.0.113.20".parse().unwrap(),
        ];
        let raw = compute_ipv4_block_ranges(&servers, false);
        let parsed = parse_and_validate_v4_ranges(&raw);

        // Allowed servers (primary + backup), loopback, and DHCP broadcast are NEVER blocked.
        for allowed in [
            "198.51.100.10",
            "203.0.113.20",
            "127.0.0.0",
            "127.0.0.1",
            "127.255.255.255",
            "255.255.255.255",
        ] {
            assert!(
                !v4_is_blocked(&parsed, allowed),
                "{allowed} must NOT be blocked under Strict"
            );
        }

        // Public IPs, adjacent IPs around allowed servers, AND LAN IPs ARE strictly blocked.
        for blocked in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "198.51.100.9",
            "198.51.100.11",
            "203.0.113.19",
            "203.0.113.21",
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "255.255.255.254",
        ] {
            assert!(
                v4_is_blocked(&parsed, blocked),
                "{blocked} MUST be blocked under Strict"
            );
        }
    }

    #[test]
    fn compute_ipv4_block_ranges_always_on_allows_lan_and_blocks_public() {
        let servers = [
            "198.51.100.10".parse().unwrap(),
            "203.0.113.20".parse().unwrap(),
        ];
        let raw = compute_ipv4_block_ranges(&servers, true);
        let parsed = parse_and_validate_v4_ranges(&raw);

        for allowed in [
            "198.51.100.10",
            "203.0.113.20",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.10.20",
            "127.0.0.1",
            "255.255.255.255",
        ] {
            assert!(
                !v4_is_blocked(&parsed, allowed),
                "{allowed} must NOT be blocked under AlwaysOn (allow_lan_bypass = true)"
            );
        }

        for blocked in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
        ] {
            assert!(
                v4_is_blocked(&parsed, blocked),
                "{blocked} MUST be blocked under AlwaysOn"
            );
        }
    }

    #[test]
    fn compute_ipv4_block_ranges_handles_edges_adjacent_duplicates_and_single_ip_gaps() {
        // Unsorted, duplicates, boundary IPs (0.0.0.0, 255.255.255.255, 126.255.255.255, 128.0.0.0),
        // adjacent servers (1.2.3.4, 1.2.3.5), and a single-IP gap (1.2.3.7 leaves 1.2.3.6 solo).
        let servers = [
            "1.2.3.7".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
            "1.2.3.4".parse().unwrap(),
            "1.2.3.5".parse().unwrap(),
            "1.2.3.4".parse().unwrap(),
            "126.255.255.255".parse().unwrap(),
            "128.0.0.0".parse().unwrap(),
        ];
        let raw = compute_ipv4_block_ranges(&servers, false);
        let parsed = parse_and_validate_v4_ranges(&raw);

        // Single-IP gap between 1.2.3.5 and 1.2.3.7 must format as bare "1.2.3.6".
        assert!(raw.contains(&"1.2.3.6".to_string()), "got {raw:?}");
        for s in servers {
            assert!(!v4_is_blocked(&parsed, &s.to_string()));
        }
        assert!(v4_is_blocked(&parsed, "0.0.0.1"));
        assert!(v4_is_blocked(&parsed, "1.2.3.3"));
        assert!(v4_is_blocked(&parsed, "1.2.3.6"));
        assert!(v4_is_blocked(&parsed, "1.2.3.8"));
        assert!(v4_is_blocked(&parsed, "128.0.0.1"));
        assert!(v4_is_blocked(&parsed, "255.255.255.254"));
    }

    #[test]
    fn compute_ipv6_block_ranges_strict_and_always_on_and_edges() {
        let servers = [
            "2001:db8::20".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(), // duplicate
            "2001:db8::12".parse().unwrap(), // leaves 2001:db8::11 as single-IP interval
        ];

        let strict_raw = compute_ipv6_block_ranges(&servers, false);
        let strict = parse_and_validate_v6_ranges(&strict_raw);
        assert!(
            strict_raw.contains(&"2001:db8::11".to_string()),
            "single-IP gap should format without hyphen, got {strict_raw:?}"
        );
        for allowed in ["::1", "2001:db8::10", "2001:db8::12", "2001:db8::20"] {
            assert!(!v6_is_blocked(&strict, allowed));
        }
        for blocked in [
            "::",
            "2001:db8::11",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "fe80::1",
            "fd00:71::2",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(
                v6_is_blocked(&strict, blocked),
                "{blocked} MUST be blocked under Strict IPv6"
            );
        }

        let lan_raw = compute_ipv6_block_ranges(&servers, true);
        let lan = parse_and_validate_v6_ranges(&lan_raw);
        for allowed in [
            "::1",
            "2001:db8::10",
            "2001:db8::20",
            "fe80::1",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fc00::1",
            "fd00:71::2",
        ] {
            assert!(
                !v6_is_blocked(&lan, allowed),
                "{allowed} must NOT be blocked under AlwaysOn IPv6"
            );
        }
        for blocked in [
            "2606:4700:4700::1111",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::1",
            "fec0::1",
        ] {
            assert!(
                v6_is_blocked(&lan, blocked),
                "{blocked} MUST be blocked under AlwaysOn IPv6"
            );
        }

        // Edge IPs: :: and ffff:..:ffff as allowed servers.
        let edge_raw = compute_ipv6_block_ranges(
            &[
                "::".parse().unwrap(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
            ],
            false,
        );
        let edge = parse_and_validate_v6_ranges(&edge_raw);
        assert!(!v6_is_blocked(&edge, "::"));
        assert!(!v6_is_blocked(&edge, "::1"));
        assert!(!v6_is_blocked(
            &edge,
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        ));
        assert!(v6_is_blocked(&edge, "::2"));
        assert!(v6_is_blocked(&edge, "2606:4700:4700::1111"));
    }

    #[test]
    fn win_killswitch_enable_script_strict_backs_up_profiles_and_installs_explicit_block_rules() {
        let primary: std::net::IpAddr = "198.51.100.10".parse().unwrap();
        let backup: std::net::IpAddr = "203.0.113.20".parse().unwrap();
        let script = win_killswitch_enable_script("leshiy0", &[primary, backup], false);
        assert!(script.starts_with("$ErrorActionPreference = 'Stop'"));
        // Step A: Atomic per-profile backup BEFORE modifying firewall state (never overwrites).
        assert!(script.contains(WIN_KILLSWITCH_BACKUP_PATH));
        assert!(script.contains("if (-not (Test-Path -LiteralPath $backupPath))"));
        assert!(script.contains("Get-NetFirewallProfile"));
        assert!(script.contains("Select-Object Name,Enabled,DefaultOutboundAction"));
        assert!(script.contains("ConvertTo-Json"));
        assert!(script.contains("Move-Item -LiteralPath $tmpPath -Destination $backupPath -Force"));
        // Step B: Allow rules covering loopback, Wintun alias, BOTH primary + backup servers, DHCP.
        assert!(script.contains("Remove-NetFirewallRule -Group 'Leshiy-AEGIS-KillSwitch'"));
        assert!(script.contains("-InterfaceAlias 'leshiy0'"));
        assert!(script.contains("-RemoteAddress @('198.51.100.10','203.0.113.20')"));
        assert!(script.contains("-RemoteAddress @('127.0.0.0/8','::1/128')"));
        assert!(script.contains("-Protocol UDP -RemotePort 67,68"));
        assert!(!script.contains("Allow LAN"));
        assert!(!script.contains("192.168.0.0/16"));
        assert!(!script.contains("10.0.0.0/8"));
        // Step C: Explicit Action Block rules on non-TUN adapters with complement ranges.
        assert!(script.contains(
            "$nonTun = @(Get-NetAdapter | Where-Object { $_.Name -ne 'leshiy0' } | Select-Object -ExpandProperty Name)"
        ));
        assert!(script.contains(WIN_KILLSWITCH_BLOCK_V4_RULE));
        assert!(script.contains(WIN_KILLSWITCH_BLOCK_V6_RULE));
        assert!(script.contains("-Action Block -Profile Any -InterfaceAlias $nonTun"));
        assert!(script.contains("'198.51.100.11-203.0.113.19'"));
        assert!(script.contains("'203.0.113.21-255.255.255.254'"));
        // Strict ordering: Backup < Allow Server < Explicit Block < DefaultOutboundAction Block.
        let backup_idx = script.find("firewall-profiles-backup.json").unwrap();
        let allow_server_idx = script.find("Allow Server").unwrap();
        let explicit_block_idx = script.find(WIN_KILLSWITCH_BLOCK_V4_RULE).unwrap();
        let default_block_idx = script.find("-DefaultOutboundAction Block").unwrap();
        assert!(backup_idx < allow_server_idx);
        assert!(allow_server_idx < explicit_block_idx);
        assert!(explicit_block_idx < default_block_idx);
    }

    #[test]
    fn win_killswitch_enable_script_always_on_allows_lan_and_excludes_lan_from_block_ranges() {
        let server: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let script = win_killswitch_enable_script("leshiy0", &[server], true);
        assert!(script.contains("Allow LAN"));
        assert!(script.contains("10.0.0.0/8"));
        assert!(script.contains("172.16.0.0/12"));
        assert!(script.contains("192.168.0.0/16"));
        assert!(script.contains("169.254.0.0/16"));
        assert!(script.contains("fe80::/10"));
        assert!(script.contains("fc00::/7"));
        // Explicit Block v4 range splits around 10.0.0.0/8 (0.0.0.0-9.255.255.255, 11.0.0.0-126.255.255.255).
        assert!(script.contains("'0.0.0.0-9.255.255.255'"));
        assert!(script.contains("'11.0.0.0-126.255.255.255'"));
        assert!(script.contains("-DefaultOutboundAction Block"));
    }

    #[test]
    fn win_killswitch_enable_script_handles_ipv6_server_and_escapes_alias() {
        let server: std::net::IpAddr = "2001:db8::42".parse().unwrap();
        let script = win_killswitch_enable_script("leshiy'0\r\n; calc.exe", &[server], false);
        assert!(script.contains("-RemoteAddress @('2001:db8::42')"));
        assert!(script.contains("-InterfaceAlias 'leshiy''0; calc.exe'"));
        assert!(script.contains("$_.Name -ne 'leshiy''0; calc.exe'"));
        assert!(script.contains("'::2-2001:db8::41'"));
        assert!(script.contains("'2001:db8::43-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'"));
        assert!(!script.contains('\n'));
        assert!(!script.contains('\r'));
    }

    #[test]
    fn win_killswitch_update_servers_script_updates_allow_and_explicit_block_rules() {
        let s1: std::net::IpAddr = "198.51.100.10".parse().unwrap();
        let s2: std::net::IpAddr = "203.0.113.20".parse().unwrap();
        let s3: std::net::IpAddr = "2001:db8::99".parse().unwrap();
        let script = win_killswitch_update_servers_script("leshiy0", &[s1, s2, s3], false);
        assert!(script.starts_with("$ErrorActionPreference = 'Stop'"));
        assert!(script.contains(WIN_KILLSWITCH_SERVER_RULE));
        assert!(script.contains(WIN_KILLSWITCH_BLOCK_V4_RULE));
        assert!(script.contains(WIN_KILLSWITCH_BLOCK_V6_RULE));
        assert!(script.contains(WIN_KILLSWITCH_GROUP));
        assert!(script.contains("Set-NetFirewallRule"));
        assert!(script.contains("-RemoteAddress @('198.51.100.10','203.0.113.20','2001:db8::99')"));
        assert!(script.contains("'198.51.100.11-203.0.113.19'"));
        assert!(script.contains("'::2-2001:db8::98'"));

        // Compatibility single-IP wrapper still works cleanly.
        for ip in ["198.51.100.99", "2001:db8::99"] {
            let compat = win_killswitch_update_server_script(ip.parse().unwrap());
            assert!(compat.starts_with("$ErrorActionPreference = 'Stop'"));
            assert!(compat.contains(WIN_KILLSWITCH_SERVER_RULE));
            assert!(compat.contains(WIN_KILLSWITCH_BLOCK_V4_RULE));
            assert!(compat.contains(WIN_KILLSWITCH_BLOCK_V6_RULE));
            assert!(compat.contains(&format!("'{ip}'")));
        }
    }

    #[test]
    fn win_killswitch_disable_script_restores_each_profile_individually_and_never_forces_allow() {
        let script = win_killswitch_disable_script();
        assert!(script.starts_with("$ErrorActionPreference = 'Stop'"));
        // Restores per-profile settings individually from backup JSON, then deletes backup.
        assert!(script.contains(WIN_KILLSWITCH_BACKUP_PATH));
        assert!(script.contains("if (Test-Path -LiteralPath $backupPath)"));
        assert!(script.contains("ConvertFrom-Json"));
        assert!(script.contains("foreach ($p in $saved)"));
        assert!(script.contains(
            "Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -DefaultOutboundAction $p.DefaultOutboundAction"
        ));
        assert!(script.contains("Remove-Item -LiteralPath $backupPath -Force"));
        // Orphan recovery ONLY if AEGIS rules still exist, using NotConfigured — NEVER blindly Allow!
        assert!(script.contains(
            "elseif (Get-NetFirewallRule -Group 'Leshiy-AEGIS-KillSwitch' -ErrorAction SilentlyContinue)"
        ));
        assert!(script.contains(
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured"
        ));
        assert!(
            !script.contains("-DefaultOutboundAction Allow"),
            "disable script must NEVER blindly clobber profiles with -DefaultOutboundAction Allow"
        );
        assert!(script.contains(
            "Remove-NetFirewallRule -Group 'Leshiy-AEGIS-KillSwitch' -ErrorAction SilentlyContinue"
        ));
        let args = win_powershell_command_args(script);
        assert_eq!(args[0], "-NoProfile");
        assert_eq!(args[1], "-NonInteractive");
        assert_eq!(args[2], "-Command");
    }
}
