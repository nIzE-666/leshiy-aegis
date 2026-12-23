//! Linux privileged ops: TUN device (rust-tun), routes (net-route), DNS (resolv.conf),
//! fail-closed IPv6 kill-switch, and kernel nftables kill-switch (`table inet leshiy_aegis_ks`)
//! — all restored on teardown.
use super::{PrivilegedOps, RouteController, TunSession};
use crate::route_plan::{Cidr, Ipv6Policy, KillSwitchMode, RoutePlan, ServerException};
use net_route::{Handle, Route};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

pub struct LinuxOps;

const RESOLV: &str = "/etc/resolv.conf";
const IPV6_ALL: &str = "/proc/sys/net/ipv6/conf/all/disable_ipv6";
const IPV6_DEFAULT: &str = "/proc/sys/net/ipv6/conf/default/disable_ipv6";
/// iproute2 binary, used for batched route install/teardown and emergency cleanup.
const IP: &str = "ip";
/// nftables binary for kernel-level kill-switch enforcement (`table inet leshiy_aegis_ks`).
const NFT: &str = "nft";
/// Fallback absolute path in case a privileged service's `PATH` omits `/usr/sbin`.
const NFT_FALLBACK: &str = "/usr/sbin/nft";

/// Dedicated nftables table owned exclusively by Leshiy AEGIS kill-switch enforcement.
pub const LINUX_KILLSWITCH_TABLE: &str = "leshiy_aegis_ks";

/// Policy routing for the full-tunnel default override. Rather than blanket the *main* table
/// with `0.0.0.0/1`+`128.0.0.0/1` (which trips docker/IPAM's "candidate subnet overlaps a host
/// route" check → "all predefined address pools have been fully subnetted"), the override rides
/// a private table selected by two `ip rule`s, leaving the main table with only specific routes
/// plus the untouched real default (which docker ignores):
///   pref 32764: `table main suppress_prefixlength 0` — use main but NOT its default route, so
///               the server `/32`, LAN, docker bridges, and split includes/excludes still win.
///   pref 32765: `table 51821`                         — else fall through to the tunnel default.
/// Both priorities sit just above the main table's own rule (32766) so main's specific routes
/// are consulted first. The private-table routes point at the TUN and auto-clear when it drops;
/// the two rules do NOT, so teardown deletes them explicitly.
const RT_TABLE: &str = "51821";
const RULE_PREF_SUPPRESS: &str = "32764";
const RULE_PREF_TUN: &str = "32765";

/// Active nftables kill-switch parameters held by [`LinuxController`] so live `server_ip`
/// reconnect updates can atomically refresh `table inet leshiy_aegis_ks`.
#[derive(Clone, Debug)]
struct LinuxKillSwitchConfig {
    tun_name: String,
    allow_lan_bypass: bool,
    effective_ipv6_policy: Ipv6Policy,
}

/// Sanitize a TUN interface name before interpolating it into an nftables quoted string.
/// Linux interface names are ASCII alphanumeric plus `_`, `-`, `.`; stripping everything else
/// prevents rule injection even if a caller passes a malformed interface name.
fn sanitize_nft_iface_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect()
}

/// Pure, unit-testable renderer for the Linux nftables kill-switch ruleset
/// (`table inet leshiy_aegis_ks`).
///
/// The ruleset atomically replaces any prior table in one `nft -f -` transaction:
/// - `chain output { type filter hook output priority 0; policy drop; }`
/// - Allows loopback (`oifname "lo"`), ALL authorized VPN server hosts (primary + failover
///   backups: `ip daddr <v4>` / `ip daddr { a, b }` and `ip6 daddr <v6>` / `ip6 daddr { ... }`),
///   the TUN interface (`oifname "<tun_name>"`), DHCP (`udp dport { 67, 68 }`), and RFC1918 /
///   link-local LAN CIDRs ONLY when `allow_lan_bypass == true`.
/// - When `ipv6_policy` is `BlockIpv6` or `Ipv4Only`, drops all non-loopback/non-server IPv6
///   traffic (`meta nfproto ipv6 drop`) and omits IPv6 LAN bypass rules.
pub fn render_linux_killswitch_nft(
    tun_name: &str,
    server_ips: &[IpAddr],
    allow_lan_bypass: bool,
    ipv6_policy: Ipv6Policy,
) -> String {
    let safe_tun = sanitize_nft_iface_name(tun_name);
    let block_v6 = matches!(ipv6_policy, Ipv6Policy::BlockIpv6 | Ipv6Policy::Ipv4Only);
    let mut v4_servers: Vec<Ipv4Addr> = Vec::new();
    let mut v6_servers: Vec<Ipv6Addr> = Vec::new();
    for &ip in server_ips {
        match ip {
            IpAddr::V4(v4) => {
                if !v4_servers.contains(&v4) {
                    v4_servers.push(v4);
                }
            }
            IpAddr::V6(v6) => {
                if !v6_servers.contains(&v6) {
                    v6_servers.push(v6);
                }
            }
        }
    }

    let mut out = String::new();
    // Atomic idempotent replacement: create empty table if absent, delete it, then install fresh.
    out.push_str(&format!("table inet {LINUX_KILLSWITCH_TABLE}\n"));
    out.push_str(&format!("delete table inet {LINUX_KILLSWITCH_TABLE}\n"));
    out.push_str(&format!("table inet {LINUX_KILLSWITCH_TABLE} {{\n"));
    out.push_str("    chain output {\n");
    out.push_str("        type filter hook output priority 0; policy drop;\n");
    out.push_str("        oifname \"lo\" accept\n");
    match v4_servers.as_slice() {
        [] => {}
        [single] => {
            out.push_str(&format!("        ip daddr {single} accept\n"));
        }
        many => {
            let list = many
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("        ip daddr {{ {list} }} accept\n"));
        }
    }
    match v6_servers.as_slice() {
        [] => {}
        [single] => {
            out.push_str(&format!("        ip6 daddr {single} accept\n"));
            // Allow Neighbor Discovery so an IPv6-reached VPN server can resolve its L2 gateway.
            out.push_str(
                "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n",
            );
        }
        many => {
            let list = many
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("        ip6 daddr {{ {list} }} accept\n"));
            // Allow Neighbor Discovery so IPv6-reached VPN servers can resolve their L2 gateway.
            out.push_str(
                "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept\n",
            );
        }
    }
    if block_v6 {
        out.push_str("        meta nfproto ipv6 drop\n");
    }
    out.push_str(&format!("        oifname \"{safe_tun}\" accept\n"));
    out.push_str("        udp dport { 67, 68 } accept\n");
    if allow_lan_bypass {
        out.push_str("        ip daddr 10.0.0.0/8 accept\n");
        out.push_str("        ip daddr 172.16.0.0/12 accept\n");
        out.push_str("        ip daddr 192.168.0.0/16 accept\n");
        out.push_str("        ip daddr 169.254.0.0/16 accept\n");
        if !block_v6 {
            out.push_str("        ip6 daddr fc00::/7 accept\n");
            out.push_str("        ip6 daddr fe80::/10 accept\n");
        }
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

fn spawn_nft(args: &[&str], piped_stdin: bool) -> std::io::Result<std::process::Child> {
    let try_spawn = |bin: &str| {
        let mut cmd = std::process::Command::new(bin);
        cmd.args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if piped_stdin {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        cmd.spawn()
    };
    match try_spawn(NFT) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => try_spawn(NFT_FALLBACK),
        other => other,
    }
}

/// Atomically apply an nftables ruleset via `nft -f -`.
fn apply_linux_killswitch_nft(ruleset: &str) -> std::io::Result<()> {
    let child = spawn_nft(&["-f", "-"], true).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("failed to launch nftables (`nft -f -`) for kill-switch: {e}"),
        )
    })?;
    let out = finish_batch(child, ruleset)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "nftables kill-switch apply failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Remove `table inet leshiy_aegis_ks` if present. Succeeds idempotently when the table does not
/// exist.
fn delete_linux_killswitch_nft() -> std::io::Result<()> {
    let child = spawn_nft(&["delete", "table", "inet", LINUX_KILLSWITCH_TABLE], false)?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "nft delete table inet {LINUX_KILLSWITCH_TABLE} failed ({}): {}",
        out.status,
        stderr.trim()
    )))
}

/// Build the `ip -batch` cleanup script used by [`emergency_restore_network`] to remove any stale
/// policy rules and private-table routes left behind by a crashed session.
fn emergency_policy_cleanup_script() -> String {
    format!(
        "rule del priority {RULE_PREF_SUPPRESS} table main suppress_prefixlength 0\n\
         rule del priority {RULE_PREF_TUN} table {RT_TABLE}\n\
         route flush table {RT_TABLE}\n\
         -6 rule del priority {RULE_PREF_SUPPRESS} table main suppress_prefixlength 0\n\
         -6 rule del priority {RULE_PREF_TUN} table {RT_TABLE}\n\
         -6 route flush table {RT_TABLE}\n"
    )
}

/// Standalone emergency network recovery for Linux: deletes any stale `table inet leshiy_aegis_ks`
/// nftables kill-switch table and removes stale policy routing rules / private table `51821`
/// left behind after a process crash. Safe to run on a clean host.
pub fn emergency_restore_network() -> std::io::Result<()> {
    let nft_result = match delete_linux_killswitch_nft() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!("nft binary not found during emergency restore; skipping table delete");
            Ok(())
        }
        Err(e) => Err(e),
    };
    ip_batch_quiet(&emergency_policy_cleanup_script());
    nft_result
}

#[async_trait::async_trait]
impl PrivilegedOps for LinuxOps {
    const CARRIES_V6: bool = true;

    async fn start(
        &self,
        tun_name: &str,
        mtu: u16,
        plan: &RoutePlan,
        dns: &[IpAddr],
        force_dns: bool,
        ipv6_killswitch: bool,
    ) -> std::io::Result<TunSession> {
        // Startup has no suspension points: all installer children finish before rollback can
        // run, even if the caller is cancelled or the runtime shuts down. This blocks one worker.
        // The TUN interface always carries an IPv4 address; IPv6 is dual-stacked on top when
        // `plan.tun_addr6` is set (else it stays fail-closed via the kill-switch below).
        let IpAddr::V4(tun4) = plan.tun_addr else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "tun_addr must be IPv4",
            ));
        };

        // 1. Create + bring up the TUN device.
        let mut cfg = tun::Configuration::default();
        cfg.tun_name(tun_name)
            .address(tun4)
            .netmask(Ipv4Addr::new(255, 255, 255, 0))
            .mtu(mtu)
            .up();
        cfg.platform_config(|p| {
            p.ensure_root_privileges(true);
        });
        let device = tun::create_as_async(&cfg).map_err(to_io)?;

        // 1b. Dual-stack: assign the IPv6 TUN address so IPv6 can ride the tunnel. Best-effort —
        //     if the host has IPv6 disabled the `ip -6 addr add` fails; we then fall closed to
        //     the kill-switch (below) rather than leave IPv6 leaking around a half-set-up tunnel.
        let carry_v6 = match plan.tun_addr6 {
            Some(IpAddr::V6(v6)) => match add_v6_addr(tun_name, v6) {
                Ok(()) => true,
                Err(e) => {
                    tracing::error!(%v6, "failed to assign IPv6 TUN address ({e}); failing closed to the IPv6 kill-switch");
                    false
                }
            },
            _ => false,
        };

        // 2. Routes — applied in ONE `ip -batch` process: the server-host exception (so
        //    encrypted packets to the server escape the tunnel), the specific include CIDRs
        //    (`dev tun`, main table), the bypass routes (excluded CIDRs via the original
        //    gateway), and — for the full-tunnel default override — a single `default`/`::/0` in
        //    the private [`RT_TABLE`] selected by policy `ip rule`s.
        let ifindex = ifindex_of(tun_name)?;
        let batch = build_route_batch(plan, tun_name, carry_v6);
        let installed_bypass: Arc<Mutex<Vec<Cidr>>> = Arc::new(Mutex::new(batch.bypass));
        let handle = Handle::new()?;
        // Own rollback BEFORE the first route or firewall mutation so ANY subsequent `?`
        // failure immediately tears down everything already installed (fail-closed).
        let mut guard = LinuxTeardown {
            resolv_backup: None,
            ipv6_all_backup: None,
            ipv6_default_backup: None,
            installed_bypass: installed_bypass.clone(),
            policy_rules_teardown: batch.teardown_rules,
            killswitch_active: false,
        };
        // Best-effort pre-clean of any policy rules / stale server exceptions left by a hard crash.
        ip_batch_quiet(&batch.preclean);
        let server_dests: Vec<Cidr> = plan
            .all_server_exceptions()
            .into_iter()
            .map(|e| e.dest)
            .collect();
        ip_batch_checked(
            &batch.install,
            &server_dests,
            plan.kill_switch,
            plan.block_non_tunnel,
        )?;

        // 3. DNS: force the configured resolver(s) so queries ride the tunnel. Skipped in
        //    Include mode (most traffic is direct; the system resolver is left untouched).
        if force_dns && !dns.is_empty() {
            // Do not overwrite DNS unless its prior contents can be restored, even on a partial write.
            guard.resolv_backup = Some(std::fs::read(RESOLV)?);
            let body: String = dns.iter().map(|ip| format!("nameserver {ip}\n")).collect();
            std::fs::write(RESOLV, body)?;
        }

        // 4. IPv6 kill-switch (fail-closed): disable v6 so it can't leak around the tunnel.
        //    Applied when the caller asked for it (IPv4-only session) OR when we intended to
        //    carry v6 but couldn't assign the address (so v6 would otherwise leak). Skipped when
        //    v6 is genuinely carried, and in Include mode (the un-tunneled majority stays direct).
        let apply_killswitch = ipv6_killswitch || (plan.tun_addr6.is_some() && !carry_v6);
        if apply_killswitch {
            guard.ipv6_all_backup = Some(std::fs::read_to_string(IPV6_ALL)?);
            guard.ipv6_default_backup = Some(std::fs::read_to_string(IPV6_DEFAULT)?);
            std::fs::write(IPV6_ALL, "1")?;
            std::fs::write(IPV6_DEFAULT, "1")?;
        }

        // 5. Kernel-level nftables kill-switch when `plan.block_non_tunnel` is true
        //    (`KillSwitchMode::AlwaysOn` / `Strict`). Failure immediately rolls back `guard`
        //    (routes, policy rules, DNS, IPv6 sysctls, and any partial table) and fails closed.
        let initial_server_ips = plan.all_server_ips();
        let killswitch_cfg = if plan.block_non_tunnel {
            let effective_ipv6_policy = if apply_killswitch {
                Ipv6Policy::BlockIpv6
            } else {
                plan.ipv6_policy
            };
            let ruleset = render_linux_killswitch_nft(
                tun_name,
                &initial_server_ips,
                plan.allow_lan_bypass,
                effective_ipv6_policy,
            );
            guard.killswitch_active = true;
            apply_linux_killswitch_nft(&ruleset)?;
            Some(LinuxKillSwitchConfig {
                tun_name: tun_name.to_string(),
                allow_lan_bypass: plan.allow_lan_bypass,
                effective_ipv6_policy,
            })
        } else {
            None
        };

        let pinned_server_ips: Vec<IpAddr> = plan
            .extra_server_exceptions
            .iter()
            .map(|e| e.dest.addr)
            .collect();
        let controller = Arc::new(LinuxController {
            handle,
            gateway4: plan.orig_gateway4,
            gateway6: plan.orig_gateway6,
            ifindex,
            carry_v6,
            installed_bypass: installed_bypass.clone(),
            killswitch: killswitch_cfg,
            allowed_server_ips: Mutex::new(initial_server_ips),
            pinned_server_ips,
        });
        Ok(TunSession {
            device,
            guard: Box::new(guard),
            controller,
        })
    }
}

/// Live runtime route control for the Linux session: `net_route` add/delete for resolved domain
/// routes and live server-IP reconnect synchronization (including atomic nftables kill-switch
/// server allowlist updates). Bypass additions are tracked in `installed_bypass` so teardown can
/// remove them even on a hard abort; via_tun routes auto-clear on device drop.
struct LinuxController {
    handle: Handle,
    /// Original IPv4 default gateway (from the plan).
    gateway4: Option<IpAddr>,
    /// Original IPv6 default gateway (from the plan).
    gateway6: Option<IpAddr>,
    ifindex: u32,
    /// Whether IPv6 is carried through the tunnel this session. When false, resolved v6 domain
    /// routes are ignored (v6 is either fail-closed or out of scope).
    carry_v6: bool,
    installed_bypass: Arc<Mutex<Vec<Cidr>>>,
    /// Active nftables kill-switch config when `plan.block_non_tunnel` is enabled.
    killswitch: Option<LinuxKillSwitchConfig>,
    /// Live set of server IPs currently permitted by the OS kill-switch and bypass routes.
    allowed_server_ips: Mutex<Vec<IpAddr>>,
    /// Pre-configured failover backup server IPs that must never be evicted during reconnects.
    pinned_server_ips: Vec<IpAddr>,
}

impl LinuxController {
    /// The original gateway to bypass a resolved domain CIDR through, by address family. `None`
    /// for a v6 CIDR when v6 isn't carried or no v6 gateway is known — the CIDR rides the tunnel.
    fn bypass_gateway(&self, c: &Cidr) -> Option<IpAddr> {
        if c.addr.is_ipv4() {
            self.gateway4
        } else if self.carry_v6 {
            self.gateway6
        } else {
            None
        }
    }

    /// Gateway for a VPN server host exception route (may be IPv6 even when payload `carry_v6`
    /// is false).
    fn server_gateway(&self, c: &Cidr) -> Option<IpAddr> {
        if c.addr.is_ipv4() {
            self.gateway4
        } else {
            self.gateway6
        }
    }

    async fn add_server_route(&self, exc: &ServerException) -> std::io::Result<()> {
        let inserted = {
            let mut list = self
                .installed_bypass
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if list.contains(&exc.dest) {
                false
            } else {
                list.push(exc.dest);
                true
            }
        };
        let route = Route::new(exc.dest.addr, exc.dest.prefix).with_gateway(exc.gateway);
        match self.handle.add(&route).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Replace any stale route for the same destination so the gateway is guaranteed.
                let _ = self.handle.delete(&route).await;
                self.handle.add(&route).await
            }
            Err(e) => {
                if inserted {
                    self.installed_bypass
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|x| x != &exc.dest);
                }
                Err(e)
            }
        }
    }

    async fn remove_server_route(&self, exc: &ServerException) -> std::io::Result<()> {
        let route = Route::new(exc.dest.addr, exc.dest.prefix).with_gateway(exc.gateway);
        let res = self.handle.delete(&route).await;
        self.installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|x| x != &exc.dest);
        res
    }
}

#[async_trait::async_trait]
impl RouteController for LinuxController {
    async fn add_bypass(&self, c: &Cidr) -> std::io::Result<()> {
        let Some(gw) = self.bypass_gateway(c) else {
            tracing::debug!(cidr = %c, "split-tunnel: no gateway for this family; bypass rides the tunnel");
            return Ok(());
        };
        // Record BEFORE the OS call: if this task is aborted mid-syscall the kernel may already
        // have installed the route, so teardown must know to remove it — otherwise a bypass route
        // pointing at the original gateway leaks and survives disconnect (H7). A failed add leaves
        // a spurious entry, which teardown's best-effort delete simply no-ops.
        self.installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(*c);
        self.handle
            .add(&Route::new(c.addr, c.prefix).with_gateway(gw))
            .await?;
        Ok(())
    }
    async fn remove_bypass(&self, c: &Cidr) -> std::io::Result<()> {
        let Some(gw) = self.bypass_gateway(c) else {
            return Ok(());
        };
        self.handle
            .delete(&Route::new(c.addr, c.prefix).with_gateway(gw))
            .await?;
        self.installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|x| x != c);
        Ok(())
    }
    async fn add_via_tun(&self, c: &Cidr) -> std::io::Result<()> {
        // A v6 via-tun route only makes sense when v6 is carried (the TUN has a v6 address).
        if c.addr.is_ipv6() && !self.carry_v6 {
            return Ok(());
        }
        self.handle
            .add(&Route::new(c.addr, c.prefix).with_ifindex(self.ifindex))
            .await
    }
    async fn remove_via_tun(&self, c: &Cidr) -> std::io::Result<()> {
        if c.addr.is_ipv6() && !self.carry_v6 {
            return Ok(());
        }
        self.handle
            .delete(&Route::new(c.addr, c.prefix).with_ifindex(self.ifindex))
            .await
    }
    async fn update_server_bypass(&self, old: &Cidr, new: &Cidr) -> std::io::Result<()> {
        if old == new {
            return Ok(());
        }
        let Some(new_gw) = self.server_gateway(new) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("no gateway available for server bypass {new}"),
            ));
        };
        let active = ServerException {
            dest: *new,
            gateway: new_gw,
        };
        let removed = self.server_gateway(old).map(|gw| ServerException {
            dest: *old,
            gateway: gw,
        });
        self.update_server_exception(removed.as_ref(), &active)
            .await
    }
    async fn add_server_exception(&self, active: &ServerException) -> std::io::Result<()> {
        let was_allowed = self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&active.dest.addr);
        // 1. Install the server bypass route FIRST so dial packets never loop into the TUN.
        self.add_server_route(active).await?;
        // 2. Add the IP to the active nftables kill-switch allowlist WITHOUT removing existing IPs.
        let mut next_ips = self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !next_ips.contains(&active.dest.addr) {
            next_ips.push(active.dest.addr);
        }
        if let Some(ks) = &self.killswitch {
            let ruleset = render_linux_killswitch_nft(
                &ks.tun_name,
                &next_ips,
                ks.allow_lan_bypass,
                ks.effective_ipv6_policy,
            );
            if let Err(e) = apply_linux_killswitch_nft(&ruleset) {
                if !was_allowed {
                    let _ = self.remove_server_route(active).await;
                }
                return Err(e);
            }
        }
        *self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = next_ips;
        Ok(())
    }
    async fn update_server_exception(
        &self,
        removed: Option<&ServerException>,
        active: &ServerException,
    ) -> std::io::Result<()> {
        if removed == Some(active) {
            return Ok(());
        }
        let was_allowed = self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&active.dest.addr);
        // 1. Install the new server bypass route FIRST so traffic to the new IP never loops.
        self.add_server_route(active).await?;
        // 2. Compute next allowed server set: keep all pinned failover backup IPs, add `active`,
        //    and drop `removed` only if it is neither `active` nor a pinned backup server.
        let mut next_ips = self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !next_ips.contains(&active.dest.addr) {
            next_ips.push(active.dest.addr);
        }
        let evict_old = removed.is_some_and(|old| {
            old.dest != active.dest && !self.pinned_server_ips.contains(&old.dest.addr)
        });
        if evict_old && let Some(old) = removed {
            next_ips.retain(|ip| *ip != old.dest.addr);
        }
        for &pinned in &self.pinned_server_ips {
            if !next_ips.contains(&pinned) {
                next_ips.push(pinned);
            }
        }
        // 3. If the nftables kill-switch is active, atomically refresh the server allowlist rule.
        if let Some(ks) = &self.killswitch {
            let ruleset = render_linux_killswitch_nft(
                &ks.tun_name,
                &next_ips,
                ks.allow_lan_bypass,
                ks.effective_ipv6_policy,
            );
            if let Err(e) = apply_linux_killswitch_nft(&ruleset) {
                if !was_allowed {
                    let _ = self.remove_server_route(active).await;
                }
                return Err(e);
            }
        }
        *self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = next_ips;
        // 4. Clean up the stale non-pinned server host bypass route.
        if evict_old && let Some(old) = removed {
            let _ = self.remove_server_route(old).await;
        }
        Ok(())
    }
}

/// Assign an IPv6 address to the TUN interface (`ip -6 addr add <v6>/64 dev <name>`). The
/// interface's IPv4 address is set by rust-tun at creation; rust-tun's config carries only one
/// address, so the v6 one is added out-of-band here. Fails if the host has IPv6 disabled.
fn add_v6_addr(tun_name: &str, v6: Ipv6Addr) -> std::io::Result<()> {
    let status = std::process::Command::new(IP)
        .args(["-6", "addr", "add", &format!("{v6}/64"), "dev", tun_name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "ip -6 addr add {v6}/64 dev {tun_name} exited {status}"
        )))
    }
}

/// Restores DNS + IPv6 state on drop, deletes any active nftables kill-switch table, removes any
/// split-tunnel `bypass` routes, and deletes the policy `ip rule`s that selected the private-table
/// default override.
struct LinuxTeardown {
    resolv_backup: Option<Vec<u8>>,
    ipv6_all_backup: Option<String>,
    ipv6_default_backup: Option<String>,
    /// All bypass routes still installed (static + resolver-added) — removed on teardown.
    installed_bypass: Arc<Mutex<Vec<Cidr>>>,
    /// `ip -batch` `rule del` lines for the policy rules (empty when no override was installed).
    policy_rules_teardown: String,
    /// Whether `table inet leshiy_aegis_ks` was enabled (or attempted) and must be removed.
    killswitch_active: bool,
}

impl Drop for LinuxTeardown {
    fn drop(&mut self) {
        // Best-effort; teardown must never panic. Remove the nftables kill-switch table first so
        // normal network connectivity is restored cleanly on explicit disconnect or startup rollback.
        if self.killswitch_active
            && let Err(e) = delete_linux_killswitch_nft()
        {
            tracing::error!(
                "failed to delete nftables kill-switch table {LINUX_KILLSWITCH_TABLE}: {e}"
            );
        }
        // `Drop` is synchronous, so batch route + policy-rule deletes through one `ip -batch`
        // process rather than thousands of `ip route del` spawns. Poison-tolerant lock so a panic
        // elsewhere never skips DNS/IPv6 restore (M11).
        let mut batch: String = self
            .installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|c| {
                if c.addr.is_ipv6() {
                    format!("-6 route del {c}\n")
                } else {
                    format!("route del {c}\n")
                }
            })
            .collect();
        batch.push_str(&self.policy_rules_teardown);
        if !batch.is_empty() {
            use std::io::Write;
            if let Ok(mut child) = std::process::Command::new(IP)
                .args(["-force", "-batch", "-"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(batch.as_bytes());
                }
                let _ = child.wait();
            }
        }
        if let Some(b) = &self.resolv_backup {
            let _ = std::fs::write(RESOLV, b);
        }
        if let Some(v) = &self.ipv6_all_backup {
            let _ = std::fs::write(IPV6_ALL, v.trim());
        }
        if let Some(v) = &self.ipv6_default_backup {
            let _ = std::fs::write(IPV6_DEFAULT, v.trim());
        }
    }
}

/// The `ip -batch` scripts derived from a [`RoutePlan`], plus the bypass CIDRs to track.
struct RouteBatch {
    /// Best-effort `rule del` / stale server route `del`s run BEFORE `install`, uncounted, to
    /// clear any state a prior hard-killed session left behind.
    preclean: String,
    /// Route/rule commands to install (main-table specifics + the private-table default + the
    /// two policy `ip rule`s). One `ip -batch` line each.
    install: String,
    /// Commands run on teardown to delete the policy `ip rule`s (empty when no override was
    /// installed). The private-table routes auto-clear with the TUN, so only the rules are here.
    teardown_rules: String,
    /// Bypass CIDRs installed in the main table (via the original gateway) — tracked so teardown
    /// removes them (they point at the original gateway, so they don't auto-clear with the TUN).
    bypass: Vec<Cidr>,
}

/// Pure translation of a [`RoutePlan`] into `ip -batch` scripts. Kept side-effect-free (no
/// process spawns, no logging) so it's unit-testable on any host — the privileged `ip` calls
/// live in [`LinuxOps::start`]. `carry_v6` gates whether IPv6 entries are emitted (the TUN got a
/// v6 address); when false, v6 is fail-closed by the caller's kill-switch and skipped here.
///
/// The default-override halves (`0.0.0.0/1`+`128.0.0.0/1`, `::/1`+`8000::/1`) are pulled OUT of
/// the main table and expressed as a single `default`/`::/0` in the private [`RT_TABLE`] plus
/// the policy rules — this is what keeps the main table free of a covering route so docker's
/// IPAM can still auto-allocate a bridge subnet while the tunnel is up.
fn build_route_batch(plan: &RoutePlan, tun_name: &str, carry_v6: bool) -> RouteBatch {
    let mut install = String::new();
    let mut preclean = String::new();
    let mut bypass = Vec::new();

    // All server-host exceptions (primary + pre-authorized failover backups) escape the tunnel
    // via the original gateway (main table), so encrypted packets to any configured server don't
    // loop back in. Under policy routing each is a specific `/32`|`/128` in main, honored ahead
    // of the tunnel default by the suppress rule.
    for exc in plan.all_server_exceptions() {
        if exc.dest.addr.is_ipv4() || carry_v6 {
            let p = if exc.dest.addr.is_ipv6() { "-6 " } else { "" };
            // Pre-delete any stale host route for the server left by a prior hard-killed session
            // so the mandatory `route add` below never hits a false `File exists`.
            preclean.push_str(&format!("{p}route del {}\n", exc.dest));
            install.push_str(&format!("{p}route add {} via {}\n", exc.dest, exc.gateway));
            // Track it for teardown like any other main-table route: it points at the original
            // gateway, so it does NOT auto-clear with the TUN.
            bypass.push(exc.dest);
        }
    }

    // Partition `via_tun` into the default-override halves (→ private-table default, below) and
    // the specific include routes (→ main table, `dev tun`, as before). Includes stay in main so
    // the suppress rule lets them win over the tunnel default via longest-prefix-match.
    let mut v4_override = false;
    let mut v6_override = false;
    for c in &plan.via_tun {
        if c.is_default_override() {
            if c.addr.is_ipv4() {
                v4_override = true;
            } else if carry_v6 {
                v6_override = true;
            }
            continue;
        }
        if c.addr.is_ipv4() || carry_v6 {
            install.push_str(&format!("route add {} dev {}\n", c, tun_name));
        }
    }

    // Bypass (Exclude) routes escape via the family-appropriate original gateway (main table).
    for b in &plan.bypass {
        if b.dest.addr.is_ipv6() && !carry_v6 {
            continue;
        }
        install.push_str(&format!("route add {} via {}\n", b.dest, b.gateway));
        bypass.push(b.dest);
    }

    // Policy routing for the default override(s): a single default in the private table plus the
    // two selector rules, per address family that carries an override.
    let mut teardown_rules = String::new();
    let mut emit_policy = |fam6: bool| {
        let p = if fam6 { "-6 " } else { "" };
        let dst = if fam6 { "::/0" } else { "default" };
        let suppress = format!("priority {RULE_PREF_SUPPRESS} table main suppress_prefixlength 0");
        let tun_rule = format!("priority {RULE_PREF_TUN} table {RT_TABLE}");
        // Pre-delete (in the uncounted `preclean` pass) makes install idempotent: a session
        // hard-killed before teardown leaves its rules behind, and `ip rule add` doesn't dedupe.
        preclean.push_str(&format!("{p}rule del {suppress}\n"));
        preclean.push_str(&format!("{p}rule del {tun_rule}\n"));
        install.push_str(&format!(
            "{p}route add {dst} dev {tun_name} table {RT_TABLE}\n"
        ));
        install.push_str(&format!("{p}rule add {suppress}\n"));
        install.push_str(&format!("{p}rule add {tun_rule}\n"));
        teardown_rules.push_str(&format!("{p}rule del {suppress}\n"));
        teardown_rules.push_str(&format!("{p}rule del {tun_rule}\n"));
    };
    if v4_override {
        emit_policy(false);
    }
    if v6_override {
        emit_policy(true);
    }

    RouteBatch {
        preclean,
        install,
        teardown_rules,
        bypass,
    }
}

/// Pair `ip -batch` stderr diagnostics (e.g. `RTNETLINK answers: ...` followed by
/// `Command failed -:3`) against the input script lines.
fn parse_ip_batch_failures(script: &str, stderr: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = script.lines().collect();
    let mut out = Vec::new();
    let mut pending_diag: Vec<&str> = Vec::new();
    for raw in stderr.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some((_, rest)) = raw.rsplit_once("-:")
            && let Some(n) = rest
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|s| s.parse::<usize>().ok())
        {
            let cmd = lines
                .get(n.saturating_sub(1))
                .copied()
                .unwrap_or("<unknown>")
                .to_string();
            let msg = if pending_diag.is_empty() {
                raw.to_string()
            } else {
                let prefix = pending_diag.join("; ");
                pending_diag.clear();
                format!("{prefix}; {raw}")
            };
            out.push((cmd, msg));
        } else {
            pending_diag.push(raw);
        }
    }
    if !pending_diag.is_empty() {
        out.push(("<unknown>".to_string(), pending_diag.join("; ")));
    }
    out
}

/// Whether a single `ip -batch` command is mandatory (cannot be skipped without breaking tunnel
/// integrity or causing a routing loop / leak).
fn is_mandatory_linux_batch_cmd(cmd: &str, server_dests: &[Cidr], strict_all: bool) -> bool {
    if strict_all {
        return true;
    }
    let is_server_add = server_dests.iter().any(|server_dest| {
        cmd.starts_with(&format!("route add {server_dest} "))
            || cmd.starts_with(&format!("-6 route add {server_dest} "))
    });
    is_server_add
        || cmd.contains(&format!("table {RT_TABLE}"))
        || cmd.contains("rule add ")
        || cmd == "<unknown>"
}

/// Pure, unit-testable fail-closed evaluator for `ip -batch` results.
///
/// - When `block_non_tunnel` is true (`AlwaysOn` / `Strict`): ANY route or rule failure returns
///   `Err(...)` (fail-closed -> triggers immediate rollback).
/// - When `kill_switch` is `Session`: ANY mandatory route/rule failure (server exceptions,
///   private-table default override, policy `ip rule`, or unparsed batch error) returns `Err(...)`.
///   Non-mandatory bulk subscription CIDRs warn and continue.
/// - When `kill_switch` is `Off`: logs warnings and returns `Ok(())`.
fn evaluate_ip_batch_result(
    script: &str,
    stderr: &str,
    exit_success: bool,
    server_dests: &[Cidr],
    kill_switch: KillSwitchMode,
    block_non_tunnel: bool,
) -> std::io::Result<()> {
    let failed = parse_ip_batch_failures(script, stderr);
    if failed.is_empty() && exit_success {
        return Ok(());
    }
    let fail_closed_mandatory = block_non_tunnel || kill_switch != KillSwitchMode::Off;
    let mut mandatory_errors: Vec<String> = Vec::new();
    for (cmd, msg) in &failed {
        if fail_closed_mandatory
            && is_mandatory_linux_batch_cmd(cmd, server_dests, block_non_tunnel)
        {
            mandatory_errors.push(format!("ip {cmd} ({msg})"));
        } else {
            tracing::warn!(command = %format!("ip {cmd}"), error = %msg, "route install failed");
        }
    }
    if !mandatory_errors.is_empty() {
        return Err(std::io::Error::other(format!(
            "mandatory Linux route setup failed (fail-closed): {}",
            mandatory_errors.join("; ")
        )));
    }
    if !exit_success && fail_closed_mandatory && failed.is_empty() {
        return Err(std::io::Error::other(
            "ip -batch exited non-zero without diagnostics (fail-closed)",
        ));
    }
    if !failed.is_empty() {
        tracing::warn!(
            failures = failed.len(),
            "some routes failed to install (ip -batch); matching traffic may not be routed as planned"
        );
    }
    Ok(())
}

/// Apply many route changes in a SINGLE `ip -batch` process, enforcing fail-closed semantics on
/// mandatory routes and under `AlwaysOn` / `Strict` kill-switch modes.
fn ip_batch_checked(
    script: &str,
    server_dests: &[Cidr],
    kill_switch: KillSwitchMode,
    block_non_tunnel: bool,
) -> std::io::Result<()> {
    if script.is_empty() {
        return Ok(());
    }
    let child = std::process::Command::new(IP)
        .args(["-force", "-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let out = finish_batch(child, script)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    evaluate_ip_batch_result(
        script,
        &stderr,
        out.status.success(),
        server_dests,
        kill_switch,
        block_non_tunnel,
    )
}

/// Like [`ip_batch_checked`] but for commands EXPECTED to fail harmlessly (idempotency pre-clean
/// and emergency best-effort cleanup): stderr is discarded and no warning is emitted.
fn ip_batch_quiet(script: &str) {
    if script.is_empty() {
        return;
    }
    let Ok(child) = std::process::Command::new(IP)
        .args(["-force", "-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    let _ = finish_batch(child, script);
}

fn finish_batch(
    mut child: std::process::Child,
    script: &str,
) -> std::io::Result<std::process::Output> {
    use std::io::Write;
    // Feed concurrently with stderr draining: a large failing batch can fill both pipes.
    std::thread::scope(|scope| {
        let stdin = child.stdin.take();
        let writer = scope.spawn(move || {
            if let Some(mut stdin) = stdin {
                stdin.write_all(script.as_bytes())
            } else {
                Ok(())
            }
        });
        // wait_with_output drains stderr and reaps the installer before rollback can run.
        let output = child.wait_with_output();
        writer
            .join()
            .map_err(|_| std::io::Error::other("batch writer panicked"))??;
        output
    })
}

fn to_io<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Read an interface's index from sysfs (Linux), avoiding any `unsafe` FFI.
fn ifindex_of(name: &str) -> std::io::Result<u32> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))?;
    s.trim()
        .parse::<u32>()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn failed_batch_write_still_reaps_installer() {
        let child = std::process::Command::new("sh")
            .args(["-c", "exec 0<&-; sleep 0.05"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let result = super::finish_batch(child, &"x".repeat(1024 * 1024));
        assert!(result.is_err());
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "child must be reaped before returning write error"
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_installer_cannot_mutate_after_rollback() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let running = Arc::new(AtomicBool::new(false));
        let signal = running.clone();
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = events.clone();
        let task = tokio::spawn(async move {
            struct Rollback(Arc<Mutex<Vec<&'static str>>>);
            impl Drop for Rollback {
                fn drop(&mut self) {
                    self.0.lock().unwrap().push("rollback");
                }
            }
            let _guard = Rollback(recorded.clone());
            let child = std::process::Command::new("sh")
                .args(["-c", "sleep 0.1; printf late"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            signal.store(true, Ordering::SeqCst);
            let output = super::finish_batch(child, "").unwrap();
            assert_eq!(output.stdout, b"late");
            recorded.lock().unwrap().push("installed");
        });
        while !running.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        task.abort();
        let _ = task.await;
        assert_eq!(*events.lock().unwrap(), ["installed", "rollback"]);
    }

    use super::*;
    use crate::route_plan::RoutePlan;
    use leshiy_client::SplitMode;

    fn v4_full_tunnel() -> RoutePlan {
        RoutePlan::full_tunnel(
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
        )
        .unwrap()
    }

    /// The exception points at the ORIGINAL gateway, so unlike the `dev tun` routes it does
    /// not disappear with the TUN. Untracked, it outlived the session: the next connect hit
    /// "RTNETLINK answers: File exists", and once the gateway changed the stale entry aimed
    /// the tunnel's own packets at a gateway that could no longer reach the server.
    #[test]
    fn the_server_exception_is_torn_down_with_the_session() {
        let b = build_route_batch(&v4_full_tunnel(), "leshiy0", false);
        assert!(
            b.bypass
                .iter()
                .any(|c| c.to_string().contains("203.0.113.7")),
            "server exception must be tracked for teardown, got {:?}",
            b.bypass
        );
    }

    #[test]
    fn full_tunnel_keeps_main_table_clear_of_the_override() {
        let b = build_route_batch(&v4_full_tunnel(), "leshiy0", false);
        // The default override rides a PRIVATE table + policy rules, never the main table — this
        // is what stops docker's IPAM seeing every candidate subnet as already routed.
        assert!(
            b.install
                .contains("route add default dev leshiy0 table 51821")
        );
        assert!(
            b.install
                .contains("rule add priority 32764 table main suppress_prefixlength 0")
        );
        assert!(b.install.contains("rule add priority 32765 table 51821"));
        // No blanket /1 halves anywhere (they'd trip the docker overlap check).
        assert!(
            !b.install.contains("0.0.0.0/1"),
            "no v4 override in the batch"
        );
        assert!(!b.install.contains("128.0.0.0/1"));
        // The server host still escapes via the original gateway (specific route, main table).
        assert!(
            b.install
                .contains("route add 203.0.113.7/32 via 192.168.1.1")
        );
        // v4-only: nothing v6.
        assert!(!b.install.contains("-6 "));
        // The counted install batch adds rules but never deletes — the idempotency pre-deletes
        // live in the uncounted `preclean` pass so they can't inflate the failure warning.
        assert!(
            !b.install.contains("rule del"),
            "install must not delete rules"
        );
        assert!(
            b.preclean
                .contains("rule del priority 32764 table main suppress_prefixlength 0")
        );
        assert!(b.preclean.contains("rule del priority 32765 table 51821"));
        // Teardown removes exactly the two policy rules; the private-table route auto-clears.
        assert!(
            b.teardown_rules
                .contains("rule del priority 32764 table main suppress_prefixlength 0")
        );
        assert!(
            b.teardown_rules
                .contains("rule del priority 32765 table 51821")
        );
        // The server exception is the one main-table route a full tunnel installs, so it is
        // also the one thing teardown has to remove.
        assert_eq!(
            b.bypass.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            ["203.0.113.7/32"]
        );
    }

    #[test]
    fn dual_stack_full_tunnel_adds_v6_policy_routing() {
        let plan = RoutePlan::with_split(
            SplitMode::Exclude,
            &[],
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
            Some("fd00:71::2".parse().unwrap()),
        )
        .unwrap();
        let b = build_route_batch(&plan, "leshiy0", true);
        assert!(
            b.install
                .contains("-6 route add ::/0 dev leshiy0 table 51821")
        );
        assert!(
            b.install
                .contains("-6 rule add priority 32764 table main suppress_prefixlength 0")
        );
        assert!(
            b.teardown_rules
                .contains("-6 rule del priority 32765 table 51821")
        );
        // No blanket v6 override halves in the batch.
        assert!(!b.install.contains("::/1"));
        assert!(!b.install.contains("8000::/1"));
    }

    #[test]
    fn include_mode_installs_no_policy_routing() {
        // Include mode has no default override → no private table, no rules, and it never had the
        // docker collision (the main table's default is untouched).
        let plan = RoutePlan::with_split(
            SplitMode::Include,
            &[Cidr {
                addr: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            }],
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        let b = build_route_batch(&plan, "leshiy0", false);
        assert!(b.install.contains("route add 10.0.0.0/8 dev leshiy0"));
        assert!(!b.install.contains("table 51821"));
        assert!(!b.install.contains("rule add"));
        assert!(b.teardown_rules.is_empty());
    }

    #[test]
    fn exclude_bypass_is_tracked_for_teardown() {
        let plan = RoutePlan::with_split(
            SplitMode::Exclude,
            &[Cidr {
                addr: "198.51.100.0".parse().unwrap(),
                prefix: 24,
            }],
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        let b = build_route_batch(&plan, "leshiy0", false);
        // The excluded net bypasses via the original gateway (main table) and is tracked so the
        // teardown guard removes it (it doesn't auto-clear with the device).
        assert!(
            b.install
                .contains("route add 198.51.100.0/24 via 192.168.1.1")
        );
        // Both main-table routes are tracked: the exclude AND the server exception.
        assert_eq!(
            b.bypass.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            ["203.0.113.7/32", "198.51.100.0/24"]
        );
        // The default override still applies under an Exclude base.
        assert!(
            b.install
                .contains("route add default dev leshiy0 table 51821")
        );
    }

    // Needs root + CAP_NET_ADMIN to create a real TUN and install routes, so it can't run on
    // a sandboxed host. `#[ignore]`d; an operator opts in explicitly. The non-ignored value is
    // that it compiles (type-checks the split-tunnel `start` path) under `cargo test`.
    #[tokio::test]
    #[ignore = "requires root + CAP_NET_ADMIN; run: sudo -E cargo test -p leshiy-tun -- --ignored linux_split_exclude_up"]
    async fn linux_split_exclude_up() {
        let excl = Cidr {
            addr: "198.51.100.0".parse().unwrap(),
            prefix: 24,
        };
        let plan = RoutePlan::with_split(
            SplitMode::Exclude,
            &[excl],
            "203.0.113.7".parse().unwrap(),
            "127.0.0.1".parse().unwrap(), // harmless gateway for the smoke
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        let sess = LinuxOps
            .start(
                "leshiy9",
                1400,
                &plan,
                &["1.1.1.1".parse().unwrap()],
                true,
                true,
            )
            .await
            .expect("tun + split routes should come up");
        // `ip route` should now show 198.51.100.0/24 via 127.0.0.1 and 0/1+128/1 via leshiy9.
        drop(sess); // restores DNS/IPv6 and deletes the bypass route
    }

    // Exercises the live RouteController used for resolved domain rules: add a dynamic bypass
    // route, then remove it. Needs a real default gateway so `net_route add ... via gw`
    // succeeds. `#[ignore]`d; runtime-only.
    #[tokio::test]
    #[ignore = "requires root + CAP_NET_ADMIN + a real default gateway; run: sudo -E cargo test -p leshiy-tun -- --ignored linux_controller_bypass_add_remove"]
    async fn linux_controller_bypass_add_remove() {
        let gw = crate::discover::default_gateway_v4()
            .await
            .expect("a default gateway");
        let plan = RoutePlan::full_tunnel(
            "203.0.113.7".parse().unwrap(),
            gw,
            "10.71.0.2".parse().unwrap(),
        )
        .unwrap();
        let sess = LinuxOps
            .start(
                "leshiy8",
                1400,
                &plan,
                &["1.1.1.1".parse().unwrap()],
                true,
                true,
            )
            .await
            .expect("tun up");
        let c = Cidr {
            addr: "198.51.100.0".parse().unwrap(),
            prefix: 24,
        };
        sess.controller.add_bypass(&c).await.expect("add bypass");
        sess.controller
            .remove_bypass(&c)
            .await
            .expect("remove bypass");
        drop(sess); // teardown restores DNS/IPv6 and removes any remaining bypass routes
    }

    #[test]
    fn render_linux_killswitch_nft_strict_ipv4_only() {
        let nft = render_linux_killswitch_nft(
            "leshiy0",
            &["203.0.113.7".parse().unwrap()],
            false,
            Ipv6Policy::Ipv4Only,
        );
        assert!(nft.contains("table inet leshiy_aegis_ks\n"));
        assert!(nft.contains("delete table inet leshiy_aegis_ks\n"));
        assert!(nft.contains("type filter hook output priority 0; policy drop;"));
        assert!(nft.contains("oifname \"lo\" accept"));
        assert!(nft.contains("ip daddr 203.0.113.7 accept"));
        assert!(nft.contains("meta nfproto ipv6 drop"));
        assert!(nft.contains("oifname \"leshiy0\" accept"));
        assert!(nft.contains("udp dport { 67, 68 } accept"));
        // Strict (`allow_lan_bypass = false`): zero RFC1918 or link-local rules.
        assert!(!nft.contains("10.0.0.0/8"));
        assert!(!nft.contains("172.16.0.0/12"));
        assert!(!nft.contains("192.168.0.0/16"));
        assert!(!nft.contains("169.254.0.0/16"));
        assert!(!nft.contains("fc00::/7"));
        assert!(!nft.contains("fe80::/10"));
    }

    #[test]
    fn render_linux_killswitch_nft_always_on_allows_lan_v4_only() {
        let nft = render_linux_killswitch_nft(
            "leshiy0",
            &["203.0.113.7".parse().unwrap()],
            true,
            Ipv6Policy::Ipv4Only,
        );
        assert!(nft.contains("ip daddr 10.0.0.0/8 accept"));
        assert!(nft.contains("ip daddr 172.16.0.0/12 accept"));
        assert!(nft.contains("ip daddr 192.168.0.0/16 accept"));
        assert!(nft.contains("ip daddr 169.254.0.0/16 accept"));
        assert!(nft.contains("meta nfproto ipv6 drop"));
        assert!(!nft.contains("fc00::/7"));
        assert!(!nft.contains("fe80::/10"));
    }

    #[test]
    fn render_linux_killswitch_nft_dual_stack_with_lan_and_v6_server() {
        let nft = render_linux_killswitch_nft(
            "leshiy0",
            &["2001:db8::1".parse().unwrap()],
            true,
            Ipv6Policy::DualStackVpn,
        );
        assert!(nft.contains("ip6 daddr 2001:db8::1 accept"));
        assert!(nft.contains("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept"));
        assert!(!nft.contains("meta nfproto ipv6 drop"));
        assert!(nft.contains("ip daddr 192.168.0.0/16 accept"));
        assert!(nft.contains("ip6 daddr fc00::/7 accept"));
        assert!(nft.contains("ip6 daddr fe80::/10 accept"));
    }

    #[test]
    fn render_linux_killswitch_nft_block_ipv6_drops_v6_even_with_lan() {
        let nft = render_linux_killswitch_nft(
            "leshiy0",
            &["203.0.113.7".parse().unwrap()],
            true,
            Ipv6Policy::BlockIpv6,
        );
        assert!(nft.contains("meta nfproto ipv6 drop"));
        assert!(nft.contains("ip daddr 10.0.0.0/8 accept"));
        assert!(!nft.contains("fc00::/7"));
        assert!(!nft.contains("fe80::/10"));
    }

    #[test]
    fn render_linux_killswitch_nft_sanitizes_tun_name() {
        let nft = render_linux_killswitch_nft(
            "leshiy0\" accept\nallow all",
            &["203.0.113.7".parse().unwrap()],
            false,
            Ipv6Policy::Ipv4Only,
        );
        assert!(nft.contains("oifname \"leshiy0acceptallowall\" accept"));
        assert!(!nft.contains("leshiy0\" accept\n"));
    }

    #[test]
    fn render_linux_killswitch_nft_allows_multiple_v4_and_v6_failover_servers_under_strict() {
        let server_a: IpAddr = "198.51.100.10".parse().unwrap();
        let server_b: IpAddr = "203.0.113.20".parse().unwrap();
        let v6_a: IpAddr = "2001:db8::10".parse().unwrap();
        let v6_b: IpAddr = "2001:db8::20".parse().unwrap();

        let plan = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &[],
            server_a,
            "192.168.1.1".parse().unwrap(),
            Some("fe80::1".parse().unwrap()),
            "10.71.0.2".parse().unwrap(),
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap()
        .with_extra_server_ips(&[server_b, server_a, v6_a, v6_b, v6_a]);

        let nft = render_linux_killswitch_nft(
            "leshiy0",
            &plan.all_server_ips(),
            plan.allow_lan_bypass,
            plan.ipv6_policy,
        );
        assert!(
            nft.contains("ip daddr { 198.51.100.10, 203.0.113.20 } accept"),
            "Strict nftables ruleset must pre-authorize primary and backup IPv4 servers, got:\n{nft}"
        );
        assert!(
            nft.contains("ip6 daddr { 2001:db8::10, 2001:db8::20 } accept"),
            "Strict nftables ruleset must pre-authorize backup IPv6 servers, got:\n{nft}"
        );
        assert!(nft.contains("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept"));
        // IPv6 server allow rules must appear BEFORE `meta nfproto ipv6 drop`.
        let v6_allow_idx = nft
            .find("ip6 daddr { 2001:db8::10, 2001:db8::20 }")
            .unwrap();
        let v6_drop_idx = nft.find("meta nfproto ipv6 drop").unwrap();
        assert!(v6_allow_idx < v6_drop_idx);
        assert!(!nft.contains("192.168.0.0/16"));
    }

    #[test]
    fn build_route_batch_includes_extra_server_exceptions_and_tracks_for_teardown() {
        let server_a: IpAddr = "198.51.100.10".parse().unwrap();
        let server_b: IpAddr = "203.0.113.20".parse().unwrap();
        let plan = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &[],
            server_a,
            "192.168.1.1".parse().unwrap(),
            None,
            "10.71.0.2".parse().unwrap(),
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap()
        .with_extra_server_ips(&[server_b]);

        let b = build_route_batch(&plan, "leshiy0", false);
        assert!(b.preclean.contains("route del 198.51.100.10/32"));
        assert!(b.preclean.contains("route del 203.0.113.20/32"));
        assert!(
            b.install
                .contains("route add 198.51.100.10/32 via 192.168.1.1")
        );
        assert!(
            b.install
                .contains("route add 203.0.113.20/32 via 192.168.1.1")
        );
        assert_eq!(
            b.bypass.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            ["198.51.100.10/32", "203.0.113.20/32"]
        );

        // Failing to install the backup server route must fail closed under Session/Strict.
        let server_dests: Vec<Cidr> = plan
            .all_server_exceptions()
            .into_iter()
            .map(|e| e.dest)
            .collect();
        let backup_err = "RTNETLINK answers: Network is unreachable\nCommand failed -:2\n";
        assert!(
            evaluate_ip_batch_result(
                &b.install,
                backup_err,
                false,
                &server_dests,
                KillSwitchMode::Session,
                false,
            )
            .is_err()
        );
        assert!(
            evaluate_ip_batch_result(
                &b.install,
                backup_err,
                false,
                &server_dests,
                KillSwitchMode::Strict,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn evaluate_ip_batch_result_fails_closed_on_mandatory_and_strict_errors() {
        let server_dests = [Cidr {
            addr: "203.0.113.7".parse().unwrap(),
            prefix: 32,
        }];
        let script = "\
route add 203.0.113.7/32 via 192.168.1.1
route add 198.51.100.0/24 dev leshiy0
route add default dev leshiy0 table 51821
rule add priority 32764 table main suppress_prefixlength 0
rule add priority 32765 table 51821
";

        // Clean batch succeeds across all modes.
        for (ks, block) in [
            (KillSwitchMode::Off, false),
            (KillSwitchMode::Session, false),
            (KillSwitchMode::AlwaysOn, true),
            (KillSwitchMode::Strict, true),
        ] {
            evaluate_ip_batch_result(script, "", true, &server_dests, ks, block).unwrap();
        }

        // Line 1 (server exception) failure -> MUST fail closed in Session, AlwaysOn, Strict.
        let server_err = "RTNETLINK answers: Network is unreachable\nCommand failed -:1\n";
        for (ks, block) in [
            (KillSwitchMode::Session, false),
            (KillSwitchMode::AlwaysOn, true),
            (KillSwitchMode::Strict, true),
        ] {
            assert!(
                evaluate_ip_batch_result(script, server_err, false, &server_dests, ks, block)
                    .is_err(),
                "{ks:?} must fail closed on server exception failure"
            );
        }

        // Line 3 (default override table 51821) and Line 4 (policy rule) -> fail closed.
        for err in ["Command failed -:3\n", "Command failed -:4\n"] {
            assert!(
                evaluate_ip_batch_result(
                    script,
                    err,
                    false,
                    &server_dests,
                    KillSwitchMode::Session,
                    false
                )
                .is_err(),
                "Session must fail closed on mandatory policy route/rule failure: {err}"
            );
        }

        // Line 2 (non-mandatory split include route): fails closed in AlwaysOn/Strict, warns in Session/Off.
        let include_err = "RTNETLINK answers: File exists\nCommand failed -:2\n";
        assert!(
            evaluate_ip_batch_result(
                script,
                include_err,
                false,
                &server_dests,
                KillSwitchMode::AlwaysOn,
                true
            )
            .is_err()
        );
        assert!(
            evaluate_ip_batch_result(
                script,
                include_err,
                false,
                &server_dests,
                KillSwitchMode::Strict,
                true
            )
            .is_err()
        );
        assert!(
            evaluate_ip_batch_result(
                script,
                include_err,
                false,
                &server_dests,
                KillSwitchMode::Session,
                false
            )
            .is_ok()
        );
        assert!(
            evaluate_ip_batch_result(
                script,
                include_err,
                false,
                &server_dests,
                KillSwitchMode::Off,
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn emergency_policy_cleanup_script_covers_v4_and_v6_rules_and_table() {
        let s = emergency_policy_cleanup_script();
        assert!(s.contains("rule del priority 32764 table main suppress_prefixlength 0"));
        assert!(s.contains("rule del priority 32765 table 51821"));
        assert!(s.contains("route flush table 51821"));
        assert!(s.contains("-6 rule del priority 32764 table main suppress_prefixlength 0"));
        assert!(s.contains("-6 rule del priority 32765 table 51821"));
        assert!(s.contains("-6 route flush table 51821"));
    }
}
