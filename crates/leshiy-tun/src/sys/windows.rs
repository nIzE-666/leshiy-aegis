//! Windows privileged ops: Wintun device (`tun` crate; requires `wintun.dll` beside the
//! binary), routes (`net-route` + `netsh`), DNS (`netsh`), smart-multi-homed-resolution
//! disable, IPv6 leak mitigation, and Windows Firewall / WFP kill-switch
//! (`Leshiy-AEGIS-KillSwitch`), all restored on teardown.
//!
//! Compiled under `#[cfg(any(target_os = "windows", test))]` (matching `macos.rs`) so the
//! fail-closed logic and controller wiring are type-checked, clippy-checked, and unit-tested
//! on Linux; runtime-verified on real Windows via the `#[ignore]`d `windows_tun_up` smoke.
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]
use super::cmd;
use super::{PrivilegedOps, RouteController, TunSession};
use crate::route_plan::{Cidr, KillSwitchMode, RoutePlan, ServerException};
use net_route::{Handle, Route};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tun::AbstractDevice; // brings `tun_name()` into scope for the Wintun adapter

const NETSH: &str = "netsh";
const REG: &str = "reg";
/// PowerShell executable used for IPv6 adapter binding and Windows Firewall / WFP kill-switch.
const POWERSHELL: &str = "powershell";

pub struct WindowsOps;

/// Pure, unit-testable fail-closed policy derived from a [`RoutePlan`].
///
/// - `AlwaysOn` / `Strict` (`block_non_tunnel == true`): EVERY mandatory route, via-tun route,
///   forced DNS / Smart Multi-Homed Name Resolution hardening, IPv6 kill-switch, and Windows
///   Firewall kill-switch rule MUST succeed — any failure rolls back and aborts startup.
/// - `Session`: mandatory server-exception, default-override routes (`0.0.0.0/1`, `128.0.0.0/1`,
///   `::/1`, `8000::/1`), forced tunnel DNS, and IPv6 kill-switch MUST succeed (fail-closed);
///   individual optional split-tunnel subscription CIDRs warn and continue.
/// - `Off`: best-effort warning behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WinFailClosedPolicy {
    fail_closed_mandatory: bool,
    fail_closed_all: bool,
}

impl WinFailClosedPolicy {
    fn from_plan(plan: &RoutePlan) -> Self {
        Self {
            fail_closed_mandatory: plan.block_non_tunnel || plan.kill_switch != KillSwitchMode::Off,
            fail_closed_all: plan.block_non_tunnel,
        }
    }

    fn must_fail_server_exception(self) -> bool {
        self.fail_closed_mandatory
    }

    fn must_fail_via_tun(self, cidr: &Cidr) -> bool {
        self.fail_closed_all || (self.fail_closed_mandatory && cidr.is_default_override())
    }

    fn must_fail_dns(self) -> bool {
        self.fail_closed_mandatory
    }

    fn must_fail_smart_resolution(self) -> bool {
        self.fail_closed_all
    }

    fn must_fail_ipv6_killswitch(self) -> bool {
        self.fail_closed_mandatory
    }

    fn must_fail_firewall(self) -> bool {
        self.fail_closed_all
    }
}

/// Standalone emergency network recovery for Windows: restores each Windows Firewall profile
/// (`Domain`, `Private`, `Public`) individually from
/// `%ProgramData%\Leshiy-AEGIS\firewall-profiles-backup.json` (or resets to `NotConfigured` if the
/// backup is missing while AEGIS rules remain) and deletes all rules in
/// `-Group 'Leshiy-AEGIS-KillSwitch'`. Safe to call after an app/helper crash or on a clean host.
pub fn emergency_restore_network() -> std::io::Result<()> {
    let args = cmd::win_powershell_command_args(cmd::win_killswitch_disable_script());
    cmd::run(POWERSHELL, &as_argv(&args))
}

#[async_trait::async_trait]
impl PrivilegedOps for WindowsOps {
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
        let policy = WinFailClosedPolicy::from_plan(plan);

        // The Wintun adapter always carries an IPv4 address; IPv6 is dual-stacked on top when
        // `plan.tun_addr6` is set (else it stays fail-closed by disabling v6 on the NIC).
        let IpAddr::V4(tun4) = plan.tun_addr else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "tun_addr must be IPv4",
            ));
        };

        // 0. Capture the pre-session egress — ifindex first, then its name — BEFORE the adapter
        //    exists. Wintun comes up "connected" and, reporting a high link speed, is assigned a
        //    *lower* metric than the physical NIC, so anything that enumerates interfaces after
        //    creation can select the tunnel as its own bypass interface.
        let handle = Handle::new()?;
        let orig_idx = handle
            .default_route()
            .await
            .ok()
            .flatten()
            .and_then(|r| r.ifindex);
        let orig_iface = orig_idx.and_then(original_iface_name);
        let orig_iface_str = orig_iface.clone().unwrap_or_default();

        // 1. Create the Wintun adapter. REQUIRES wintun.dll beside the binary (Task 3.9).
        let mut cfg = tun::Configuration::default();
        cfg.tun_name(tun_name)
            .address(tun4)
            .netmask(std::net::Ipv4Addr::new(255, 255, 255, 0))
            .mtu(mtu)
            .up();
        let device = tun::create_as_async(&cfg).map_err(|e| {
            std::io::Error::other(format!(
                "failed to create the Wintun adapter: {e}. Ensure wintun.dll is present next to \
                 leshiy-helper.exe (it is bundled with the installer) and that the helper is \
                 running elevated."
            ))
        })?;
        let iface = device.tun_name().map_err(to_io)?;
        let tun_idx = device.tun_index().ok().map(|i| i as u32);

        // Construct the RAII rollback guard BEFORE mutating any routes, DNS, registry, IPv6
        // binding, or Windows Firewall rules so ANY early `?` return immediately rolls back
        // everything installed so far (fail-closed).
        let installed_bypass: Arc<Mutex<Vec<Cidr>>> = Arc::new(Mutex::new(Vec::new()));
        let mut guard = WindowsTeardown {
            tun_iface: iface.clone(),
            orig_iface: orig_iface_str.clone(),
            gateway4: plan.orig_gateway4.map(|g| g.to_string()),
            gateway6: plan.orig_gateway6.map(|g| g.to_string()),
            v6_disabled_idx: None,
            smart_backup: None,
            smart_modified: false,
            dns_modified: false,
            killswitch_active: false,
            installed_bypass: installed_bypass.clone(),
        };

        // 1b. Dual-stack: add the IPv6 address to the adapter so IPv6 can ride the tunnel.
        //     Requires `tun_idx` so v6 routes can target the Wintun adapter; otherwise fall closed
        //     to disabling IPv6 on the egress NIC in Step 4.
        let carry_v6 = match (plan.tun_addr6, tun_idx) {
            (Some(IpAddr::V6(v6)), Some(_)) => {
                let args = cmd::win_v6_addr_add_args(&iface, &v6.to_string());
                let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                match cmd::run(NETSH, &argv) {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::error!(%v6, "failed to assign IPv6 adapter address ({e}); failing closed");
                        false
                    }
                }
            }
            (Some(IpAddr::V6(v6)), None) => {
                tracing::error!(%v6, "Wintun adapter ifindex unavailable for IPv6 routing; failing closed");
                false
            }
            _ => false,
        };

        // 2a. Server host-exceptions FIRST (primary + pre-authorized failover backups) via the
        //     original gateway so encrypted tunnel packets and failover dials never loop back into
        //     Wintun. Tracked in `installed_bypass` so rollback/teardown removes all physical-
        //     gateway host routes cleanly.
        for exc in plan.all_server_exceptions() {
            let exc_idx = if exc.dest.addr.is_ipv4() {
                orig_idx
            } else {
                None
            };
            let inserted = {
                let mut list = installed_bypass.lock().unwrap_or_else(|e| e.into_inner());
                if list.contains(&exc.dest) {
                    false
                } else {
                    list.push(exc.dest);
                    true
                }
            };
            let exc_route = gateway_route(exc.dest.addr, exc.dest.prefix, exc.gateway, exc_idx);
            let exc_res = match handle.add(&exc_route).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = handle.delete(&exc_route).await;
                    handle.add(&exc_route).await
                }
                Err(e) if exc.dest.addr.is_ipv4() && !orig_iface_str.is_empty() => {
                    let args = cmd::win_route_add_via_gateway_args(
                        &format!("{}/{}", exc.dest.addr, exc.dest.prefix),
                        &exc.gateway.to_string(),
                        &orig_iface_str,
                    );
                    cmd::run(NETSH, &as_argv(&args)).map_err(|fallback_err| {
                        std::io::Error::other(format!(
                            "net_route ({e}) and netsh fallback ({fallback_err}) both failed"
                        ))
                    })
                }
                Err(e) => Err(e),
            };
            if let Err(e) = exc_res {
                if inserted {
                    installed_bypass
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|c| c != &exc.dest);
                }
                if policy.must_fail_server_exception() {
                    return Err(std::io::Error::other(format!(
                        "failed to install mandatory server exception route {} via {}: {e}",
                        exc.dest, exc.gateway
                    )));
                }
                tracing::warn!(
                    dest = %exc.dest,
                    gateway = %exc.gateway,
                    "server exception route install failed (KillSwitchMode::Off): {e}"
                );
            }
        }

        // 2b. via_tun routes (default override halves + split includes) via net_route (IP Helper API).
        let mut via_tun_failures = 0usize;
        for c in &plan.via_tun {
            if c.addr.is_ipv6() && !carry_v6 {
                continue;
            }
            let route = match tun_idx {
                Some(idx) => Route::new(c.addr, c.prefix).with_ifindex(idx),
                None => Route::new(c.addr, c.prefix).with_gateway(IpAddr::V4(tun4)),
            };
            if let Err(e) = handle.add(&route).await {
                if policy.must_fail_via_tun(c) {
                    return Err(std::io::Error::other(format!(
                        "failed to install mandatory via-tun route {c} on {iface}: {e}"
                    )));
                }
                via_tun_failures += 1;
            }
        }
        if via_tun_failures > 0 {
            tracing::warn!(
                failures = via_tun_failures,
                "some non-mandatory via-tun routes failed to install; matching traffic may bypass the tunnel"
            );
        }

        // 2c. Split-tunnel bypass routes (Exclude): each CIDR escapes via the original gateway.
        //     Under `Strict`, `plan.bypass` is empty; under `AlwaysOn`, only LAN CIDRs remain.
        for b in &plan.bypass {
            if b.dest.addr.is_ipv6() && !carry_v6 {
                continue;
            }
            let idx = if b.dest.addr.is_ipv4() {
                orig_idx
            } else {
                None
            };
            installed_bypass
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(b.dest);
            let _ = handle
                .add(&gateway_route(b.dest.addr, b.dest.prefix, b.gateway, idx))
                .await; // best-effort: a failed bypass rides the tunnel (fail-safe)
        }

        // 3. DNS on the tun interface (static) + Smart Multi-Homed Name Resolution hardening.
        if force_dns {
            if let Some(first) = dns.first() {
                let args = cmd::win_dns_set_static_args(&iface, &first.to_string());
                guard.dns_modified = true;
                if let Err(e) = cmd::run(NETSH, &as_argv(&args)) {
                    if policy.must_fail_dns() {
                        return Err(std::io::Error::other(format!(
                            "failed to configure mandatory tunnel DNS {first} on {iface}: {e}"
                        )));
                    }
                    tracing::warn!("failed to configure tunnel DNS {first}: {e}");
                }
            }
            // Disable smart multi-homed name resolution so Windows cannot fan queries out the
            // physical NIC. Back up the prior registry value before mutating.
            guard.smart_backup = read_smart_resolution_policy();
            guard.smart_modified = true;
            if let Err(e) = cmd::run(
                REG,
                &[
                    "add",
                    r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                    "/v",
                    "DisableSmartNameResolution",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
            ) {
                if policy.must_fail_smart_resolution() {
                    return Err(std::io::Error::other(format!(
                        "failed to enforce DisableSmartNameResolution policy: {e}"
                    )));
                }
                tracing::warn!("failed to set DisableSmartNameResolution policy: {e}");
            }
        }

        // 4. IPv6 leak mitigation (fail-closed): unbind IPv6 from the egress adapter so v6 has
        //    no source address and `connect()` fails immediately (ADR-0032).
        let apply_v6off = ipv6_killswitch || (plan.tun_addr6.is_some() && !carry_v6);
        if apply_v6off {
            match orig_idx {
                Some(idx) => match v6_binding_enabled(idx) {
                    Some(true) => {
                        match cmd::run(
                            POWERSHELL,
                            &as_argv(&cmd::win_v6_binding_set_args(idx, false)),
                        ) {
                            Ok(()) => guard.v6_disabled_idx = Some(idx),
                            Err(e) => {
                                if policy.must_fail_ipv6_killswitch() {
                                    return Err(std::io::Error::other(format!(
                                        "failed to disable IPv6 on egress adapter {idx} (fail-closed): {e}"
                                    )));
                                }
                                tracing::error!(
                                    "failed to disable IPv6 on the egress adapter ({e}); IPv6 will bypass the tunnel"
                                );
                            }
                        }
                    }
                    Some(false) => tracing::debug!("IPv6 already unbound on the egress adapter"),
                    None => {
                        if policy.must_fail_ipv6_killswitch() {
                            return Err(std::io::Error::other(format!(
                                "could not read IPv6 binding state on egress adapter {idx} (fail-closed)"
                            )));
                        }
                        tracing::error!(
                            "could not read the egress adapter's IPv6 binding; IPv6 may bypass the tunnel"
                        );
                    }
                },
                None => {
                    if policy.must_fail_ipv6_killswitch() {
                        return Err(std::io::Error::other(
                            "cannot enforce IPv6 kill-switch: physical egress adapter ifindex unknown (fail-closed)",
                        ));
                    }
                    tracing::error!("cannot disable IPv6: physical egress adapter ifindex unknown");
                }
            }
        }

        // 5. Windows Firewall / WFP kill-switch when `plan.block_non_tunnel` is true
        //    (`KillSwitchMode::AlwaysOn` / `Strict`). Persists across app/helper crashes until
        //    explicitly torn down or restored via `emergency_restore_network()`.
        let initial_server_ips = plan.all_server_ips();
        if plan.block_non_tunnel {
            let script = cmd::win_killswitch_enable_script(
                &iface,
                &initial_server_ips,
                plan.allow_lan_bypass,
            );
            let args = cmd::win_powershell_command_args(script);
            // Mark active BEFORE invoking PowerShell so even a partial rule install gets cleaned
            // up by `WindowsTeardown::drop` if this call fails.
            guard.killswitch_active = true;
            if let Err(e) = cmd::run(POWERSHELL, &as_argv(&args)) {
                if policy.must_fail_firewall() {
                    return Err(std::io::Error::other(format!(
                        "failed to enable Windows Firewall / WFP kill-switch (fail-closed): {e}"
                    )));
                }
                tracing::error!("failed to enable Windows Firewall kill-switch: {e}");
            }
        }

        let pinned_server_ips: Vec<IpAddr> = plan
            .extra_server_exceptions
            .iter()
            .map(|e| e.dest.addr)
            .collect();
        let controller = Arc::new(WindowsController {
            handle: Handle::new()?,
            tun_iface: iface,
            tun_idx,
            tun_addr: tun4,
            gateway4: plan.orig_gateway4,
            gateway6: plan.orig_gateway6,
            orig_idx,
            orig_iface: orig_iface_str,
            carry_v6,
            installed_bypass,
            killswitch_active: plan.block_non_tunnel,
            allow_lan_bypass: plan.allow_lan_bypass,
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

/// Live runtime route control for the Windows session via the net_route `Handle` (IP Helper
/// API) plus live server-IP reconnect synchronization (including Windows Firewall server allowlist
/// and explicit non-TUN complement block rule updates).
struct WindowsController {
    handle: Handle,
    /// Wintun adapter alias used when updating Windows Firewall kill-switch rules.
    tun_iface: String,
    tun_idx: Option<u32>,
    tun_addr: std::net::Ipv4Addr,
    gateway4: Option<IpAddr>,
    gateway6: Option<IpAddr>,
    /// Physical NIC ifindex — required for net_route to install a gateway route on Windows.
    orig_idx: Option<u32>,
    /// Physical NIC name for `netsh` fallback on server host exception routes.
    orig_iface: String,
    /// Whether IPv6 is carried this session (gates resolved v6 domain via-tun / bypass routes).
    carry_v6: bool,
    installed_bypass: Arc<Mutex<Vec<Cidr>>>,
    /// Whether Windows Firewall kill-switch group `Leshiy-AEGIS-KillSwitch` is active.
    killswitch_active: bool,
    /// Whether LAN CIDRs remain excluded from the explicit non-TUN block rules (`AlwaysOn` vs `Strict`).
    allow_lan_bypass: bool,
    /// Live set of server IPs currently permitted by Windows Firewall and host bypass routes.
    allowed_server_ips: Mutex<Vec<IpAddr>>,
    /// Pre-configured failover backup server IPs that must never be evicted during reconnects.
    pinned_server_ips: Vec<IpAddr>,
}

impl WindowsController {
    fn via_tun_route(&self, c: &Cidr) -> Route {
        match self.tun_idx {
            Some(idx) => Route::new(c.addr, c.prefix).with_ifindex(idx),
            None => Route::new(c.addr, c.prefix).with_gateway(IpAddr::V4(self.tun_addr)),
        }
    }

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

    fn server_gateway(&self, c: &Cidr) -> Option<IpAddr> {
        if c.addr.is_ipv4() {
            self.gateway4
        } else {
            self.gateway6
        }
    }

    async fn add_server_route(&self, exc: &ServerException) -> std::io::Result<()> {
        let idx = if exc.dest.addr.is_ipv4() {
            self.orig_idx
        } else {
            None
        };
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
        let route = gateway_route(exc.dest.addr, exc.dest.prefix, exc.gateway, idx);
        let res = match self.handle.add(&route).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = self.handle.delete(&route).await;
                self.handle.add(&route).await
            }
            Err(e) if exc.dest.addr.is_ipv4() && !self.orig_iface.is_empty() => {
                let args = cmd::win_route_add_via_gateway_args(
                    &format!("{}/{}", exc.dest.addr, exc.dest.prefix),
                    &exc.gateway.to_string(),
                    &self.orig_iface,
                );
                cmd::run(NETSH, &as_argv(&args)).map_err(|_| e)
            }
            Err(e) => Err(e),
        };
        if res.is_err() && inserted {
            self.installed_bypass
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|x| x != &exc.dest);
        }
        res
    }

    async fn remove_server_route(&self, exc: &ServerException) -> std::io::Result<()> {
        let idx = if exc.dest.addr.is_ipv4() {
            self.orig_idx
        } else {
            None
        };
        let route = gateway_route(exc.dest.addr, exc.dest.prefix, exc.gateway, idx);
        let res = match self.handle.delete(&route).await {
            Ok(()) => Ok(()),
            Err(e) if !self.orig_iface.is_empty() => {
                let dest = format!("{}/{}", exc.dest.addr, exc.dest.prefix);
                let args = if exc.dest.addr.is_ipv4() {
                    cmd::win_route_del_via_gateway_args(
                        &dest,
                        &exc.gateway.to_string(),
                        &self.orig_iface,
                    )
                } else {
                    cmd::win_route_del_via_gateway_v6_args(
                        &dest,
                        &exc.gateway.to_string(),
                        &self.orig_iface,
                    )
                };
                cmd::run(NETSH, &as_argv(&args)).map_err(|_| e)
            }
            Err(e) => Err(e),
        };
        self.installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|x| x != &exc.dest);
        res
    }
}

#[async_trait::async_trait]
impl RouteController for WindowsController {
    async fn add_bypass(&self, c: &Cidr) -> std::io::Result<()> {
        let Some(gw) = self.bypass_gateway(c) else {
            tracing::debug!(cidr = %c, "split-tunnel: no gateway for this family; bypass rides the tunnel");
            return Ok(());
        };
        // Record BEFORE the OS call so an abort mid-syscall can't leak an untracked bypass route
        // that survives disconnect (H7). A failed add leaves a spurious entry that teardown no-ops.
        self.installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(*c);
        let idx = if c.addr.is_ipv4() {
            self.orig_idx
        } else {
            None
        };
        self.handle
            .add(&gateway_route(c.addr, c.prefix, gw, idx))
            .await?;
        Ok(())
    }
    async fn remove_bypass(&self, c: &Cidr) -> std::io::Result<()> {
        let Some(gw) = self.bypass_gateway(c) else {
            return Ok(());
        };
        let idx = if c.addr.is_ipv4() {
            self.orig_idx
        } else {
            None
        };
        self.handle
            .delete(&gateway_route(c.addr, c.prefix, gw, idx))
            .await?;
        self.installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|x| x != c);
        Ok(())
    }
    async fn add_via_tun(&self, c: &Cidr) -> std::io::Result<()> {
        if c.addr.is_ipv6() && (!self.carry_v6 || self.tun_idx.is_none()) {
            return Ok(());
        }
        self.handle.add(&self.via_tun_route(c)).await
    }
    async fn remove_via_tun(&self, c: &Cidr) -> std::io::Result<()> {
        if c.addr.is_ipv6() && (!self.carry_v6 || self.tun_idx.is_none()) {
            return Ok(());
        }
        self.handle.delete(&self.via_tun_route(c)).await
    }
    async fn teardown_bypass(&self) {
        // Keep fallback ownership across errors and cancellation. Successful removals
        // clear their entries through remove_bypass; Drop retries anything left behind.
        super::cleanup::remove_owned(&self.installed_bypass, |c| async move {
            let Some(gw) = self.server_gateway(&c) else {
                return Err(std::io::Error::other("route requires fallback teardown"));
            };
            self.remove_server_route(&ServerException {
                dest: c,
                gateway: gw,
            })
            .await
        })
        .await;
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
        // 1. Install the server host bypass route FIRST.
        self.add_server_route(active).await?;
        // 2. Add the IP to the active Windows Firewall allowlist and remove it from the explicit
        //    non-TUN complement block rules WITHOUT removing existing server IPs.
        let mut next_ips = self
            .allowed_server_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !next_ips.contains(&active.dest.addr) {
            next_ips.push(active.dest.addr);
        }
        if self.killswitch_active {
            let script = cmd::win_killswitch_update_servers_script(
                &self.tun_iface,
                &next_ips,
                self.allow_lan_bypass,
            );
            let args = cmd::win_powershell_command_args(script);
            if let Err(e) = cmd::run(POWERSHELL, &as_argv(&args)) {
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
        // 1. Install the new server host bypass route FIRST.
        self.add_server_route(active).await?;
        // 2. Compute next allowed server set: preserve all pinned failover backup IPs, add
        //    `active`, and drop `removed` only if it is neither `active` nor a pinned backup.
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
        // 3. If Windows Firewall kill-switch is active, atomically update both Allow Server and
        //    explicit non-TUN Block complement ranges before removing the stale bypass route.
        if self.killswitch_active {
            let script = cmd::win_killswitch_update_servers_script(
                &self.tun_iface,
                &next_ips,
                self.allow_lan_bypass,
            );
            let args = cmd::win_powershell_command_args(script);
            if let Err(e) = cmd::run(POWERSHELL, &as_argv(&args)) {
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
        // 4. Remove the stale non-pinned server host bypass route.
        if evict_old && let Some(old) = removed {
            let _ = self.remove_server_route(old).await;
        }
        Ok(())
    }
}

/// Build a next-hop (gateway) route. On Windows net_route needs the egress interface index to
/// install a gateway route — a gateway alone is rejected — so attach the physical NIC's ifindex
/// when known. Used for the server exception and all bypass routes.
fn gateway_route(addr: IpAddr, prefix: u8, gateway: IpAddr, ifindex: Option<u32>) -> Route {
    let route = Route::new(addr, prefix).with_gateway(gateway);
    match ifindex {
        Some(i) => route.with_ifindex(i),
        None => route,
    }
}

/// The name of the physical egress interface carrying `idx` (the live default route's ifindex),
/// used for the host-exception netsh fallback and bypass-route teardown.
fn original_iface_name(idx: u32) -> Option<String> {
    let out = cmd::run_capture(NETSH, &["interface", "ipv4", "show", "interfaces"]).ok()?;
    cmd::parse_win_iface_name(&out, idx)
}

/// Borrow a built arg list as the `&[&str]` the runner takes.
fn as_argv(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// Whether IPv6 is currently bound to the adapter carrying `idx`. `None` if it can't be read —
/// which the caller must treat as "don't touch" (or fail closed), never as "already off".
fn v6_binding_enabled(idx: u32) -> Option<bool> {
    let out = cmd::run_capture(POWERSHELL, &as_argv(&cmd::win_v6_binding_query_args(idx))).ok()?;
    cmd::parse_powershell_bool(&out)
}

/// Read the current `DisableSmartNameResolution` policy value (as a string), or `None`
/// if unset — so teardown can restore exactly (delete vs. set back).
fn read_smart_resolution_policy() -> Option<String> {
    let out = cmd::run_capture(
        REG,
        &[
            "query",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "/v",
            "DisableSmartNameResolution",
        ],
    )
    .ok()?;
    // The value appears as "...DisableSmartNameResolution    REG_DWORD    0x1".
    out.split_whitespace().last().map(str::to_string)
}

/// Restores Windows Firewall kill-switch rules, DNS, the smart-resolution policy, and IPv6 on
/// drop, and removes any server-exception / split-tunnel `bypass` routes.
struct WindowsTeardown {
    tun_iface: String,
    /// Physical interface name (empty if it couldn't be resolved) — needed to delete bypass
    /// routes that were added out this interface.
    orig_iface: String,
    /// Original IPv4 gateway, when known.
    gateway4: Option<String>,
    /// Original IPv6 gateway, when known.
    gateway6: Option<String>,
    /// `Some(ifindex)` only if we actually unbound IPv6 from that adapter and the command
    /// succeeded — so teardown can never re-enable IPv6 that the operator had off to begin with.
    v6_disabled_idx: Option<u32>,
    smart_backup: Option<String>,
    /// True only if we actually mutated `DisableSmartNameResolution`.
    smart_modified: bool,
    /// True only if we actually set static DNS on `tun_iface`.
    dns_modified: bool,
    /// True when Windows Firewall kill-switch (`Leshiy-AEGIS-KillSwitch`) was enabled or
    /// attempted and must be removed on teardown/rollback.
    killswitch_active: bool,
    /// All bypass routes still installed (server exception + static + resolver-added).
    installed_bypass: Arc<Mutex<Vec<Cidr>>>,
}

impl Drop for WindowsTeardown {
    fn drop(&mut self) {
        // Best-effort; teardown must never panic.
        if self.killswitch_active
            && let Err(e) = emergency_restore_network()
        {
            tracing::error!(
                "failed to disable Windows Firewall kill-switch ({}): {e}",
                cmd::WIN_KILLSWITCH_GROUP
            );
        }

        for c in self
            .installed_bypass
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            let dest = format!("{}/{}", c.addr, c.prefix);
            let args = if c.addr.is_ipv4() {
                self.gateway4
                    .as_deref()
                    .map(|gw| cmd::win_route_del_via_gateway_args(&dest, gw, &self.orig_iface))
            } else {
                self.gateway6
                    .as_deref()
                    .map(|gw| cmd::win_route_del_via_gateway_v6_args(&dest, gw, &self.orig_iface))
            };
            if let Some(args) = args {
                let _ = cmd::run(NETSH, &as_argv(&args));
            }
        }

        if self.dns_modified {
            let args = cmd::win_dns_reset_dhcp_args(&self.tun_iface);
            let _ = cmd::run(NETSH, &as_argv(&args));
        }

        if self.smart_modified {
            match &self.smart_backup {
                // Restore the prior explicit value.
                Some(v) => {
                    let _ = cmd::run(
                        REG,
                        &[
                            "add",
                            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                            "/v",
                            "DisableSmartNameResolution",
                            "/t",
                            "REG_DWORD",
                            "/d",
                            if v.ends_with('1') { "1" } else { "0" },
                            "/f",
                        ],
                    );
                }
                // No prior value: delete the key we added.
                None => {
                    let _ = cmd::run(
                        REG,
                        &[
                            "delete",
                            r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                            "/v",
                            "DisableSmartNameResolution",
                            "/f",
                        ],
                    );
                }
            }
        }

        // Give the user their IPv6 back. Only fires when we were the one that took it away.
        if let Some(idx) = self.v6_disabled_idx {
            let args = cmd::win_v6_binding_set_args(idx, true);
            if let Err(e) = cmd::run(POWERSHELL, &as_argv(&args)) {
                tracing::error!(
                    ifindex = idx,
                    "failed to restore IPv6 on the egress adapter ({e}); re-enable it with: \
                     Get-NetAdapter -InterfaceIndex {idx} | \
                     Enable-NetAdapterBinding -ComponentID ms_tcpip6"
                );
            }
        }
    }
}

fn to_io<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_plan::Ipv6Policy;
    use leshiy_client::SplitMode;

    #[test]
    fn win_fail_closed_policy_enforces_mandatory_routes_and_strict_mode() {
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();
        let default_half = Cidr {
            addr: "0.0.0.0".parse().unwrap(),
            prefix: 1,
        };
        let specific_include = Cidr {
            addr: "198.51.100.0".parse().unwrap(),
            prefix: 24,
        };

        // Strict & AlwaysOn: fail-closed on EVERYTHING (server exception, default halves,
        // specific via_tun, DNS, SmartNameResolution, IPv6 kill-switch, Windows Firewall).
        for mode in [KillSwitchMode::AlwaysOn, KillSwitchMode::Strict] {
            let plan = RoutePlan::from_split_with_policy(
                SplitMode::Exclude,
                &[specific_include],
                &[],
                server,
                gw4,
                None,
                tun4,
                None,
                Ipv6Policy::Ipv4Only,
                mode,
            )
            .unwrap();
            let p = WinFailClosedPolicy::from_plan(&plan);
            assert!(p.must_fail_server_exception());
            assert!(p.must_fail_via_tun(&default_half));
            assert!(p.must_fail_via_tun(&specific_include));
            assert!(p.must_fail_dns());
            assert!(p.must_fail_smart_resolution());
            assert!(p.must_fail_ipv6_killswitch());
            assert!(p.must_fail_firewall());
        }

        // Session: fail-closed on mandatory server exception, default-override halves, tunnel
        // DNS, and IPv6 kill-switch; optional split-tunnel include routes warn-only.
        let session = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[specific_include],
            &[],
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Session,
        )
        .unwrap();
        let ps = WinFailClosedPolicy::from_plan(&session);
        assert!(ps.must_fail_server_exception());
        assert!(ps.must_fail_via_tun(&default_half));
        assert!(!ps.must_fail_via_tun(&specific_include));
        assert!(ps.must_fail_dns());
        assert!(!ps.must_fail_smart_resolution());
        assert!(ps.must_fail_ipv6_killswitch());
        assert!(!ps.must_fail_firewall());

        // Off: no fail-closed errors.
        let off = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[specific_include],
            &[],
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Off,
        )
        .unwrap();
        let po = WinFailClosedPolicy::from_plan(&off);
        assert!(!po.must_fail_server_exception());
        assert!(!po.must_fail_via_tun(&default_half));
        assert!(!po.must_fail_dns());
        assert!(!po.must_fail_ipv6_killswitch());
        assert!(!po.must_fail_firewall());
    }

    // Gated to Windows: the smoke needs Administrator + `wintun.dll` on real Windows.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    #[ignore = "requires Admin + wintun.dll on real Windows; run elevated: cargo test -p leshiy-tun -- --ignored windows_tun_up"]
    async fn windows_tun_up() {
        let plan = RoutePlan::full_tunnel(
            "203.0.113.7".parse().unwrap(),
            "192.168.1.1".parse().unwrap(), // a plausible LAN gateway for the smoke
            "10.71.0.2".parse().unwrap(),
        )
        .unwrap();
        let sess = WindowsOps
            .start(
                "leshiy0",
                1400,
                &plan,
                &["1.1.1.1".parse().unwrap()],
                true,
                true,
            )
            .await
            .expect("Wintun adapter should come up (wintun.dll present, elevated)");
        drop(sess); // should restore DNS + smart-resolution + IPv6 cleanly
    }
}
