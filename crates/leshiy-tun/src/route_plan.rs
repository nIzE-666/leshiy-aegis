//! Pure route planning. The split-tunnel inclusion/exclusion layer extends this without
//! touching the engine. No OS calls here — `sys` applies the plan.
//!
//! **IPv6:** when a v6 TUN address is present (`tun_addr6`), IPv6 is carried *through* the
//! tunnel — the `::/1`+`8000::/1` override rides the device the same way the v4 `0.0.0.0/1`
//! halves do, and v6 excludes bypass via the original v6 gateway ([`RoutePlan::orig_gateway6`]).
//! When no v6 TUN address is present, IPv6 is fail-closed: the backend disables it (sysctl /
//! per-service kill-switch) while the session is up and restores it on teardown — never leaking
//! around the tunnel.
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Kill-switch policy governing how non-tunnel traffic is handled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KillSwitchMode {
    /// No kill-switch enforcement beyond normal tunnel routing.
    Off,
    /// Session-scoped kill-switch (default): fail-closed while the VPN session is active;
    /// split-tunnel excludes and LAN bypasses work as configured.
    #[default]
    Session,
    /// Always-on kill-switch: force full-tunnel routing and block non-tunnel traffic except
    /// the explicit VPN server bypass and allowed LAN bypass routes.
    AlwaysOn,
    /// Strict kill-switch: force full-tunnel routing and block ALL non-tunnel traffic except
    /// the explicit VPN server bypass (no split excludes, no LAN bypasses).
    Strict,
}

impl KillSwitchMode {
    /// Whether a split-tunnel bypass route for `cidr` is permitted under this kill-switch mode.
    ///
    /// Shared by static route planning ([`RoutePlan::from_split_with_policy`]) and dynamic
    /// split-tunnel domain resolution ([`crate::resolver`]):
    /// - [`Off`](Self::Off) | [`Session`](Self::Session): `true` (normal exclusions allowed).
    /// - [`AlwaysOn`](Self::AlwaysOn): `cidr.is_lan()` ONLY (blocks external non-tunnel
    ///   domain/CIDR bypasses while preserving local LAN bypasses).
    /// - [`Strict`](Self::Strict): `false` (zero bypass routes allowed — neither static nor
    ///   dynamic domain exclusions).
    pub fn allows_bypass_cidr(self, cidr: Cidr) -> bool {
        match self {
            KillSwitchMode::Off | KillSwitchMode::Session => true,
            KillSwitchMode::AlwaysOn => cidr.is_lan(),
            KillSwitchMode::Strict => false,
        }
    }
}

/// IPv6 handling policy for a TUN session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Policy {
    /// IPv4-only tunnel (default): fail-close IPv6 via blackhole/kill-switch routes when
    /// tunneling the default route so IPv6 never leaks around an IPv4-only tunnel.
    #[default]
    Ipv4Only,
    /// Automatically carry IPv6 through the tunnel when a host IPv6 gateway is present;
    /// otherwise fail-close IPv6 via blackhole/kill-switch routes.
    Auto,
    /// Dual-stack VPN: carry IPv6 through the tunnel (`::/1` + `8000::/1` via TUN).
    DualStackVpn,
    /// Explicitly block all IPv6 traffic via blackhole/kill-switch routes regardless of
    /// split-tunnel mode or `tun_addr6`.
    BlockIpv6,
}

/// Errors from building or updating a route plan.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RoutePlanError {
    #[error("server IP {server} and gateway {gateway} are different address families")]
    FamilyMismatch { server: IpAddr, gateway: IpAddr },
}

/// A CIDR route to send through the TUN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Cidr {
    /// True for one of the four default-override halves a full-tunnel (Exclude-base) plan
    /// installs: `0.0.0.0/1`, `128.0.0.0/1`, and (dual-stack) `::/1`, `8000::/1`. Together each
    /// pair blankets an entire address family — the WireGuard "override the default without
    /// deleting it" trick. In the *main* routing table those covering routes trip docker/IPAM's
    /// "candidate subnet overlaps an existing host route" check ("all predefined address pools
    /// have been fully subnetted"); a backend that uses policy routing pulls these out of
    /// `via_tun` and installs a single `default`/`::/0` in a private table instead, keeping the
    /// main table free of any covering route.
    pub fn is_default_override(&self) -> bool {
        if self.prefix != 1 {
            return false;
        }
        match self.addr {
            IpAddr::V4(a) => a == Ipv4Addr::UNSPECIFIED || a == Ipv4Addr::new(128, 0, 0, 0),
            IpAddr::V6(a) => {
                a == Ipv6Addr::UNSPECIFIED || a == Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)
            }
        }
    }

    /// True if this CIDR lies strictly within a local/private LAN range (RFC 1918, IPv4/IPv6
    /// link-local, loopback, or IPv6 ULA `fc00::/7`). Enforces minimum prefix lengths so broad
    /// prefixes like `10.0.0.0/1` cannot spoof LAN membership.
    pub fn is_lan(&self) -> bool {
        match self.addr {
            IpAddr::V4(a) => {
                let [o0, o1, ..] = a.octets();
                (o0 == 10 && self.prefix >= 8)
                    || (o0 == 172 && (16..=31).contains(&o1) && self.prefix >= 12)
                    || (o0 == 192 && o1 == 168 && self.prefix >= 16)
                    || (o0 == 169 && o1 == 254 && self.prefix >= 16)
                    || (o0 == 127 && self.prefix >= 8)
            }
            IpAddr::V6(a) => {
                let seg0 = a.segments()[0];
                ((seg0 & 0xfe00) == 0xfc00 && self.prefix >= 7)
                    || ((seg0 & 0xffc0) == 0xfe80 && self.prefix >= 10)
                    || (a.is_loopback() && self.prefix == 128)
            }
        }
    }
}

/// A host route that escapes the tunnel (the VPN server itself) via the original gateway,
/// installed *before* the default-route override so the encrypted packets to the server
/// don't loop back into the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerException {
    pub dest: Cidr,
    pub gateway: IpAddr,
}

/// Diff returned by [`RoutePlan::update_server_ip`] so callers can synchronize live OS bypass
/// routes (install `active` before deleting `removed` to avoid a transient routing loop).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerIpUpdate {
    /// Previous server host bypass to remove (`None` if the server IP did not change).
    pub removed: Option<ServerException>,
    /// Currently active server host bypass.
    pub active: ServerException,
}

/// Default IPv6 ULA assigned to the TUN interface when dual-stack is active.
const DEFAULT_TUN_ADDR6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0071, 0, 0, 0, 0, 0, 2);

/// The full set of routing changes for a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    /// IPv4 address assigned to the TUN interface.
    pub tun_addr: IpAddr,
    /// IPv6 address for the TUN interface. `Some` enables dual-stack: IPv6 is carried
    /// *through* the tunnel (the `::/1`+`8000::/1` override is added under an Exclude
    /// base) instead of being fail-closed by the kill-switch. `None` = IPv4-only tunnel.
    pub tun_addr6: Option<IpAddr>,
    pub via_tun: Vec<Cidr>,
    pub server_exception: ServerException,
    /// Pre-authorized failover / backup VPN server host bypass routes via the original gateway
    /// of each IP's address family. Always installed alongside `server_exception` (even under
    /// `KillSwitchMode::Strict`) so failover dials can reach backup servers without looping into
    /// a dead TUN or getting dropped by the kill-switch.
    pub extra_server_exceptions: Vec<ServerException>,
    /// Split-tunnel **Exclude**-mode routes: each listed CIDR escapes the tunnel via the
    /// original gateway of its own address family (structurally a `ServerException`). Empty
    /// for plain full-tunnel, Include mode, and `KillSwitchMode::Strict`.
    pub bypass: Vec<ServerException>,
    /// The original IPv4 default gateway, when known (used to synchronize IPv4 server bypasses
    /// if the dialer switches to a new resolved IP).
    pub orig_gateway4: Option<IpAddr>,
    /// The original IPv6 default gateway, when known. The static `bypass` entries already carry
    /// their own per-family gateway, but the live resolver installs v6 domain-rule bypass routes
    /// at runtime and needs this to route them via the right next-hop. `None` when v6 is not
    /// carried (or no v6 default route exists) — a resolved v6 bypass is then a safe no-op.
    pub orig_gateway6: Option<IpAddr>,
    /// Active IPv6 handling policy for this plan.
    pub ipv6_policy: Ipv6Policy,
    /// Active kill-switch policy for this plan.
    pub kill_switch: KillSwitchMode,
    /// Blackhole routes to install when traffic must fail closed (e.g. `::/1` + `8000::/1`
    /// under `Ipv6Policy::BlockIpv6`, `Ipv6Policy::Ipv4Only` full-tunnel, or `Ipv6Policy::Auto`
    /// without a v6 gateway).
    pub blackhole: Vec<Cidr>,
    /// Whether OS-level IPv6 fail-closed kill-switch mitigation should be engaged.
    pub ipv6_killswitch: bool,
    /// Whether non-tunnel egress must be blocked outside `server_exception` (+ allowed LAN
    /// bypasses under `KillSwitchMode::AlwaysOn`).
    pub block_non_tunnel: bool,
    /// Whether LAN CIDRs are allowed to bypass the tunnel (`false` under `KillSwitchMode::Strict`).
    pub allow_lan_bypass: bool,
}

/// Convert a `leshiy-client` split CIDR into the route planner's `Cidr` at the crate boundary
/// (the two are field-identical; this avoids a `leshiy-client -> leshiy-tun` dependency cycle).
impl From<leshiy_client::SplitCidr> for Cidr {
    fn from(c: leshiy_client::SplitCidr) -> Self {
        Cidr {
            addr: c.addr,
            prefix: c.prefix,
        }
    }
}

impl RoutePlan {
    /// Full-tunnel plan: `0.0.0.0/1` + `128.0.0.0/1` via the TUN (these override the
    /// default route without deleting it, the WireGuard trick), with the server host
    /// excepted via the original gateway.
    ///
    /// The server-exception prefix follows the address family (`/32` for IPv4, `/128`
    /// for IPv6). `server_ip` and `orig_gateway` must share a family.
    ///
    /// Equivalent to `with_split(SplitMode::Exclude, &[], ...)` (the empty-Exclude case).
    pub fn full_tunnel(
        server_ip: IpAddr,
        orig_gateway: IpAddr,
        tun_addr: IpAddr,
    ) -> Result<RoutePlan, RoutePlanError> {
        Self::with_split(
            leshiy_client::SplitMode::Exclude,
            &[],
            server_ip,
            orig_gateway,
            tun_addr,
            None,
        )
    }

    /// Single-direction convenience over [`from_split`](Self::from_split): Exclude puts
    /// `static_cidrs` in the bypass set, Include puts them in the via-tun set. `tun_addr6`
    /// (an IPv6 TUN address) enables carrying IPv6 through the tunnel; `None` keeps it
    /// IPv4-only.
    pub fn with_split(
        mode: leshiy_client::SplitMode,
        static_cidrs: &[Cidr],
        server_ip: IpAddr,
        orig_gateway: IpAddr,
        tun_addr: IpAddr,
        tun_addr6: Option<IpAddr>,
    ) -> Result<RoutePlan, RoutePlanError> {
        match mode {
            leshiy_client::SplitMode::Exclude => Self::from_split(
                mode,
                &[],
                static_cidrs,
                server_ip,
                orig_gateway,
                None,
                tun_addr,
                tun_addr6,
            ),
            leshiy_client::SplitMode::Include => Self::from_split(
                mode,
                static_cidrs,
                &[],
                server_ip,
                orig_gateway,
                None,
                tun_addr,
                tun_addr6,
            ),
        }
    }

    /// Build a two-directional plan with default [`KillSwitchMode::Session`] and an inferred
    /// [`Ipv6Policy`] (`DualStackVpn` when `tun_addr6.is_some()`, else `Ipv4Only`).
    #[allow(clippy::too_many_arguments)] // a routing plan legitimately needs all of these
    pub fn from_split(
        base_mode: leshiy_client::SplitMode,
        include_cidrs: &[Cidr],
        exclude_cidrs: &[Cidr],
        server_ip: IpAddr,
        orig_gateway: IpAddr,
        orig_gateway6: Option<IpAddr>,
        tun_addr: IpAddr,
        tun_addr6: Option<IpAddr>,
    ) -> Result<RoutePlan, RoutePlanError> {
        let inferred_policy = if tun_addr6.is_some() {
            Ipv6Policy::DualStackVpn
        } else {
            Ipv6Policy::Ipv4Only
        };
        Self::from_split_with_policy(
            base_mode,
            include_cidrs,
            exclude_cidrs,
            server_ip,
            orig_gateway,
            orig_gateway6,
            tun_addr,
            tun_addr6,
            inferred_policy,
            KillSwitchMode::Session,
        )
    }

    /// Build a policy-aware two-directional plan honoring [`Ipv6Policy`] and [`KillSwitchMode`]:
    ///
    /// - **`Ipv6Policy::BlockIpv6`**: installs IPv6 blackhole/kill-switch routes (`::/1`,
    ///   `8000::/1`) unconditionally and drops IPv6 TUN address / v6 split routes.
    /// - **`Ipv6Policy::Ipv4Only`**: keeps the tunnel IPv4-only and installs IPv6 blackhole /
    ///   kill-switch routes whenever full-tunnel routing is active (`Exclude` base or
    ///   `AlwaysOn`/`Strict` kill-switch).
    /// - **`Ipv6Policy::Auto`**: carries IPv6 through the tunnel when a v6 gateway is available;
    ///   otherwise falls back to `Ipv4Only` with IPv6 blackhole/kill-switch routes.
    /// - **`Ipv6Policy::DualStackVpn`**: carries IPv6 through the tunnel (`::/1` + `8000::/1` via
    ///   TUN under full-tunnel), never installing IPv6 blackhole routes.
    /// - **`KillSwitchMode::Off` / `Session`**: respects `base_mode` and all configured excludes.
    /// - **`KillSwitchMode::AlwaysOn`**: forces full-tunnel override, sets `block_non_tunnel`, and
    ///   restricts bypasses to `server_exception` plus LAN CIDRs (`Cidr::is_lan`).
    /// - **`KillSwitchMode::Strict`**: forces full-tunnel override, sets `block_non_tunnel`, and
    ///   drops ALL bypass routes (including LAN), leaving only `server_exception`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_split_with_policy(
        base_mode: leshiy_client::SplitMode,
        include_cidrs: &[Cidr],
        exclude_cidrs: &[Cidr],
        server_ip: IpAddr,
        orig_gateway: IpAddr,
        orig_gateway6: Option<IpAddr>,
        tun_addr: IpAddr,
        tun_addr6: Option<IpAddr>,
        ipv6_policy: Ipv6Policy,
        kill_switch: KillSwitchMode,
    ) -> Result<RoutePlan, RoutePlanError> {
        if server_ip.is_ipv4() != orig_gateway.is_ipv4() {
            return Err(RoutePlanError::FamilyMismatch {
                server: server_ip,
                gateway: orig_gateway,
            });
        }
        let host_prefix = if server_ip.is_ipv4() { 32 } else { 128 };
        let server_exception = ServerException {
            dest: Cidr {
                addr: server_ip,
                prefix: host_prefix,
            },
            gateway: orig_gateway,
        };

        let orig_gateway4 = orig_gateway.is_ipv4().then_some(orig_gateway);
        let v6_gateway = if orig_gateway.is_ipv6() {
            Some(orig_gateway)
        } else {
            orig_gateway6
        };

        let block_non_tunnel = matches!(
            kill_switch,
            KillSwitchMode::AlwaysOn | KillSwitchMode::Strict
        );
        let allow_lan_bypass = !matches!(kill_switch, KillSwitchMode::Strict);
        let full_tunnel =
            matches!(base_mode, leshiy_client::SplitMode::Exclude) || block_non_tunnel;

        let default_v6 = IpAddr::V6(DEFAULT_TUN_ADDR6);
        let (effective_tun_addr6, ipv6_killswitch) = match ipv6_policy {
            Ipv6Policy::BlockIpv6 => (None, true),
            Ipv6Policy::DualStackVpn => (Some(tun_addr6.unwrap_or(default_v6)), false),
            Ipv6Policy::Auto => {
                if v6_gateway.is_some() {
                    (Some(tun_addr6.unwrap_or(default_v6)), false)
                } else {
                    (None, full_tunnel)
                }
            }
            Ipv6Policy::Ipv4Only => (None, full_tunnel),
        };

        let blackhole = if ipv6_killswitch {
            vec![
                Cidr {
                    addr: "::".parse().unwrap(),
                    prefix: 1,
                },
                Cidr {
                    addr: "8000::".parse().unwrap(),
                    prefix: 1,
                },
            ]
        } else {
            Vec::new()
        };

        let mut via_tun = if full_tunnel {
            let mut v = vec![
                Cidr {
                    addr: "0.0.0.0".parse().unwrap(),
                    prefix: 1,
                },
                Cidr {
                    addr: "128.0.0.0".parse().unwrap(),
                    prefix: 1,
                },
            ];
            if effective_tun_addr6.is_some() {
                v.push(Cidr {
                    addr: "::".parse().unwrap(),
                    prefix: 1,
                });
                v.push(Cidr {
                    addr: "8000::".parse().unwrap(),
                    prefix: 1,
                });
            }
            v
        } else {
            Vec::new()
        };

        for c in include_cidrs {
            if ipv6_policy == Ipv6Policy::BlockIpv6 && c.addr.is_ipv6() {
                continue;
            }
            // Never install an exact host via-tun route for the VPN server itself (avoids loops).
            if *c == server_exception.dest {
                continue;
            }
            via_tun.push(*c);
        }

        // Bypass routes escape via the original gateway of their OWN address family.
        // Static and dynamic bypass filtering share `KillSwitchMode::allows_bypass_cidr`:
        // - Strict: no bypass routes at all (only `server_exception` escapes).
        // - AlwaysOn: only LAN CIDRs may bypass; non-LAN excludes are dropped.
        // - Off / Session: all configured excludes bypass via their family's gateway.
        let bypass = exclude_cidrs
            .iter()
            .filter(|c| {
                if ipv6_policy == Ipv6Policy::BlockIpv6 && c.addr.is_ipv6() {
                    return false;
                }
                kill_switch.allows_bypass_cidr(**c)
            })
            .filter_map(|c| {
                let gw = if c.addr.is_ipv4() {
                    orig_gateway4
                } else {
                    v6_gateway
                };
                gw.map(|gateway| ServerException { dest: *c, gateway })
            })
            .collect();

        Ok(RoutePlan {
            tun_addr,
            tun_addr6: effective_tun_addr6,
            via_tun,
            server_exception,
            extra_server_exceptions: Vec::new(),
            bypass,
            orig_gateway4,
            orig_gateway6: v6_gateway,
            ipv6_policy,
            kill_switch,
            blackhole,
            ipv6_killswitch,
            block_non_tunnel,
            allow_lan_bypass,
        })
    }

    /// Pre-authorize additional failover / backup VPN server IPs by installing host bypass
    /// [`ServerException`] entries (`/32` or `/128` via the matching-family original gateway) in
    /// [`extra_server_exceptions`](Self::extra_server_exceptions) and stripping any conflicting
    /// exact-host routes from [`via_tun`](Self::via_tun).
    ///
    /// Entries matching the primary [`server_exception`](Self::server_exception), duplicates, or
    /// IPs whose address family has no known original gateway (`orig_gateway4` / `orig_gateway6`)
    /// are safely skipped.
    #[must_use]
    pub fn with_extra_server_ips(mut self, extra_ips: &[IpAddr]) -> Self {
        for &ip in extra_ips {
            let _ = self.add_server_ip(ip);
        }
        self
    }

    /// All deduplicated VPN server IPs authorized by this plan: the active primary
    /// [`server_exception`](Self::server_exception) first, followed by every entry in
    /// [`extra_server_exceptions`](Self::extra_server_exceptions).
    pub fn all_server_ips(&self) -> Vec<IpAddr> {
        let mut ips = Vec::with_capacity(1 + self.extra_server_exceptions.len());
        ips.push(self.server_exception.dest.addr);
        for exc in &self.extra_server_exceptions {
            if !ips.contains(&exc.dest.addr) {
                ips.push(exc.dest.addr);
            }
        }
        ips
    }

    /// All deduplicated server host bypass exceptions (primary first, then extras).
    pub fn all_server_exceptions(&self) -> Vec<ServerException> {
        let mut excs = Vec::with_capacity(1 + self.extra_server_exceptions.len());
        excs.push(self.server_exception.clone());
        for exc in &self.extra_server_exceptions {
            if !excs.iter().any(|existing| existing.dest == exc.dest) {
                excs.push(exc.clone());
            }
        }
        excs
    }

    /// Pre-authorize an additional server IP (e.g. a DNS-rotated failover candidate) WITHOUT
    /// removing the current active [`server_exception`](Self::server_exception).
    ///
    /// Returns `Some(ServerException)` when a new host bypass entry was added to
    /// [`extra_server_exceptions`](Self::extra_server_exceptions) (also stripping any conflicting
    /// exact-host `via_tun` route), or `None` if `new_ip` is already authorized or has no
    /// matching-family original gateway.
    pub fn add_server_ip(&mut self, new_ip: IpAddr) -> Option<ServerException> {
        if new_ip == self.server_exception.dest.addr
            || self
                .extra_server_exceptions
                .iter()
                .any(|e| e.dest.addr == new_ip)
        {
            return None;
        }
        let gateway = if new_ip.is_ipv4() {
            self.orig_gateway4
        } else {
            self.orig_gateway6
        }?;
        let host_prefix = if new_ip.is_ipv4() { 32 } else { 128 };
        let exc = ServerException {
            dest: Cidr {
                addr: new_ip,
                prefix: host_prefix,
            },
            gateway,
        };
        // Strip any conflicting exact-host via_tun route so server traffic never loops.
        self.via_tun.retain(|c| *c != exc.dest);
        self.extra_server_exceptions.push(exc.clone());
        Some(exc)
    }

    /// Synchronize the server host bypass route when the dialer resolves or reconnects to a
    /// different server IP, preventing tunneling loops back into the TUN interface.
    ///
    /// Uses the stored original gateway matching `new_ip`'s address family (`orig_gateway4` or
    /// `orig_gateway6`). Returns [`RoutePlanError::FamilyMismatch`] if no gateway of that family
    /// is known. Removes any exact host route matching `new_ip` from `via_tun` while preserving
    /// [`extra_server_exceptions`](Self::extra_server_exceptions).
    pub fn update_server_ip(&mut self, new_ip: IpAddr) -> Result<ServerIpUpdate, RoutePlanError> {
        if new_ip == self.server_exception.dest.addr {
            return Ok(ServerIpUpdate {
                removed: None,
                active: self.server_exception.clone(),
            });
        }
        let gateway = if new_ip.is_ipv4() {
            self.orig_gateway4
        } else {
            self.orig_gateway6
        }
        .ok_or(RoutePlanError::FamilyMismatch {
            server: new_ip,
            gateway: self.server_exception.gateway,
        })?;
        self.update_server_ip_with_gateway(new_ip, gateway)
    }

    /// Like [`update_server_ip`](Self::update_server_ip), but also accepts an explicit
    /// same-family `gateway` (e.g. after a network interface / gateway transition).
    pub fn update_server_ip_with_gateway(
        &mut self,
        new_ip: IpAddr,
        gateway: IpAddr,
    ) -> Result<ServerIpUpdate, RoutePlanError> {
        if new_ip.is_ipv4() != gateway.is_ipv4() {
            return Err(RoutePlanError::FamilyMismatch {
                server: new_ip,
                gateway,
            });
        }
        if new_ip.is_ipv4() {
            self.orig_gateway4 = Some(gateway);
        } else {
            self.orig_gateway6 = Some(gateway);
        }
        let host_prefix = if new_ip.is_ipv4() { 32 } else { 128 };
        let new_exc = ServerException {
            dest: Cidr {
                addr: new_ip,
                prefix: host_prefix,
            },
            gateway,
        };
        if self.server_exception == new_exc {
            return Ok(ServerIpUpdate {
                removed: None,
                active: new_exc,
            });
        }
        // Strip any conflicting exact-host via_tun route so server traffic never loops.
        self.via_tun.retain(|c| *c != new_exc.dest);
        let old = std::mem::replace(&mut self.server_exception, new_exc.clone());
        // Never mark a pre-authorized extra server exception for removal so backup failover routes
        // stay intact across reconnects.
        let old_is_extra = self
            .extra_server_exceptions
            .iter()
            .any(|e| e.dest == old.dest);
        Ok(ServerIpUpdate {
            removed: (!old_is_extra).then_some(old),
            active: new_exc,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::SplitMode;
    use std::net::Ipv4Addr;

    #[test]
    fn empty_exclude_split_equals_full_tunnel() {
        let server = "203.0.113.7".parse().unwrap();
        let gw: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        let tun = "10.71.0.2".parse().unwrap();
        let a = RoutePlan::full_tunnel(server, gw, tun).unwrap();
        let b = RoutePlan::with_split(SplitMode::Exclude, &[], server, gw, tun, None).unwrap();
        assert_eq!(a.via_tun, b.via_tun);
        assert_eq!(a.server_exception, b.server_exception);
        assert!(a.bypass.is_empty());
        assert!(b.bypass.is_empty());
    }

    #[test]
    fn exclude_split_adds_bypass_routes_via_orig_gateway() {
        let server = "203.0.113.7".parse().unwrap();
        let gw: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        let excl = [Cidr {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 8,
        }];
        let plan = RoutePlan::with_split(
            SplitMode::Exclude,
            &excl,
            server,
            gw,
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        // The default override is still installed.
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "128.0.0.0/1"));
        // The excluded net bypasses via the original gateway.
        assert_eq!(plan.bypass.len(), 1);
        assert_eq!(plan.bypass[0].dest.to_string(), "10.0.0.0/8");
        assert_eq!(plan.bypass[0].gateway, gw);
    }

    #[test]
    fn include_split_only_routes_listed_cidrs_via_tun_no_override() {
        let server = "203.0.113.7".parse().unwrap();
        let gw = Ipv4Addr::new(192, 168, 1, 1).into();
        let incl = [Cidr {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 8,
        }];
        let plan = RoutePlan::with_split(
            SplitMode::Include,
            &incl,
            server,
            gw,
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        // No 0/1 + 128/1 override; only the listed CIDR rides the TUN.
        assert!(!plan.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert_eq!(plan.via_tun.len(), 1);
        assert_eq!(plan.via_tun[0].to_string(), "10.0.0.0/8");
        assert!(plan.bypass.is_empty());
    }

    #[test]
    fn ipv6_exclude_is_dropped_from_bypass() {
        // No v6 gateway is plumbed, so a v6 exclude is NOT routed via the v4 gateway; it is
        // dropped and (under a dual-stack Exclude base) rides the `::/1` override through the
        // tunnel — fail-safe, never leaked around it.
        let plan = RoutePlan::with_split(
            SplitMode::Exclude,
            &[Cidr {
                addr: "2001:db8::".parse().unwrap(),
                prefix: 32,
            }],
            "203.0.113.7".parse().unwrap(),
            Ipv4Addr::new(192, 168, 1, 1).into(),
            "10.71.0.2".parse().unwrap(),
            Some("fd00:71::2".parse().unwrap()),
        )
        .unwrap();
        assert!(
            plan.bypass.is_empty(),
            "v6 exclude must not bypass via a v4 gateway"
        );
        // No v6 gateway known → the live resolver has none either, so a resolved v6 bypass is a
        // safe no-op rather than being routed via the v4 gateway.
        assert_eq!(plan.orig_gateway6, None);
    }

    #[test]
    fn ipv6_exclude_bypasses_via_v6_gateway_when_present() {
        // With a v6 gateway supplied, a v6 exclude escapes the tunnel via it (v4 server).
        let plan = RoutePlan::from_split(
            SplitMode::Exclude,
            &[],
            &[Cidr {
                addr: "2001:db8::".parse().unwrap(),
                prefix: 32,
            }],
            "203.0.113.7".parse().unwrap(),       // v4 server
            Ipv4Addr::new(192, 168, 1, 1).into(), // v4 gateway
            Some("fe80::1".parse().unwrap()),     // v6 gateway
            "10.71.0.2".parse().unwrap(),
            Some("fd00:71::2".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(plan.bypass.len(), 1);
        assert_eq!(plan.bypass[0].dest.to_string(), "2001:db8::/32");
        assert_eq!(plan.bypass[0].gateway, "fe80::1".parse::<IpAddr>().unwrap());
        // The same v6 gateway is exposed on the plan so the live resolver can bypass runtime-
        // resolved v6 domain rules through it (not just the static excludes above).
        assert_eq!(
            plan.orig_gateway6,
            Some("fe80::1".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn dual_stack_full_tunnel_adds_v6_override() {
        // With a v6 TUN address, the Exclude base also overrides all IPv6 via the tunnel.
        let plan = RoutePlan::from_split(
            SplitMode::Exclude,
            &[],
            &[],
            "203.0.113.7".parse().unwrap(),
            Ipv4Addr::new(192, 168, 1, 1).into(),
            None,
            "10.71.0.2".parse().unwrap(),
            Some("fd00:71::2".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(plan.tun_addr6, Some("fd00:71::2".parse().unwrap()));
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "::/1"));
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "8000::/1"));
    }

    #[test]
    fn ipv4_only_tunnel_has_no_v6_override() {
        // Without a v6 TUN address, no `::/1` override is emitted (IPv6 stays fail-closed).
        let plan = RoutePlan::full_tunnel(
            "203.0.113.7".parse().unwrap(),
            Ipv4Addr::new(192, 168, 1, 1).into(),
            "10.71.0.2".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(plan.tun_addr6, None);
        assert!(!plan.via_tun.iter().any(|r| r.addr.is_ipv6()));
    }

    #[test]
    fn from_split_mixes_include_and_exclude_with_exclude_base() {
        let inc = [Cidr {
            addr: "1.2.3.0".parse().unwrap(),
            prefix: 24,
        }];
        let exc = [Cidr {
            addr: "1.0.0.0".parse().unwrap(),
            prefix: 8,
        }];
        let plan = RoutePlan::from_split(
            SplitMode::Exclude,
            &inc,
            &exc,
            "203.0.113.7".parse().unwrap(),
            Ipv4Addr::new(192, 168, 1, 1).into(),
            None,
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        // Exclude base keeps the default override.
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        // The included /24 is ALSO via tun (more specific than the excluded /8 → wins).
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "1.2.3.0/24"));
        // The excluded /8 bypasses via the gateway.
        assert_eq!(plan.bypass.len(), 1);
        assert_eq!(plan.bypass[0].dest.to_string(), "1.0.0.0/8");
    }

    #[test]
    fn from_split_include_base_has_no_override() {
        let inc = [Cidr {
            addr: "1.2.3.0".parse().unwrap(),
            prefix: 24,
        }];
        let plan = RoutePlan::from_split(
            SplitMode::Include,
            &inc,
            &[],
            "203.0.113.7".parse().unwrap(),
            Ipv4Addr::new(192, 168, 1, 1).into(),
            None,
            "10.71.0.2".parse().unwrap(),
            None,
        )
        .unwrap();
        assert!(!plan.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert_eq!(plan.via_tun.len(), 1);
    }

    #[test]
    fn default_override_halves_are_recognized() {
        for s in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
            let (addr, prefix) = s.split_once('/').unwrap();
            let c = Cidr {
                addr: addr.parse().unwrap(),
                prefix: prefix.parse().unwrap(),
            };
            assert!(c.is_default_override(), "{s} should be a default override");
        }
        // Specific includes / excludes and the true default are NOT override halves.
        for s in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "192.168.1.0/24",
            "1.2.3.0/1",
            "::/0",
            "2000::/1",
        ] {
            let (addr, prefix) = s.split_once('/').unwrap();
            let c = Cidr {
                addr: addr.parse().unwrap(),
                prefix: prefix.parse().unwrap(),
            };
            assert!(
                !c.is_default_override(),
                "{s} must not be a default override"
            );
        }
    }

    #[test]
    fn split_cidr_converts_to_route_cidr() {
        let sc = leshiy_client::SplitCidr {
            addr: "10.0.0.0".parse().unwrap(),
            prefix: 8,
        };
        let c: Cidr = sc.into();
        assert_eq!(c.to_string(), "10.0.0.0/8");
    }

    #[test]
    fn full_tunnel_overrides_default_and_excludes_server() {
        let plan = RoutePlan::full_tunnel(
            "203.0.113.7".parse().unwrap(),       // server public IP
            Ipv4Addr::new(192, 168, 1, 1).into(), // original gateway
            "10.71.0.2".parse().unwrap(),         // tun address
        )
        .unwrap();
        // Two /1 routes override the default without deleting it.
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert!(plan.via_tun.iter().any(|r| r.to_string() == "128.0.0.0/1"));
        // Server IP escapes the tunnel via the original gateway, /32 for IPv4.
        assert_eq!(plan.server_exception.dest.to_string(), "203.0.113.7/32");
        assert_eq!(
            plan.server_exception.gateway,
            IpAddr::from(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn ipv6_server_exception_is_slash_128() {
        let plan = RoutePlan::full_tunnel(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::ffff".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(plan.server_exception.dest.prefix, 128);
        assert_eq!(plan.server_exception.dest.to_string(), "2001:db8::1/128");
    }

    #[test]
    fn mismatched_families_are_rejected() {
        let err = RoutePlan::full_tunnel(
            "2001:db8::1".parse().unwrap(),       // IPv6 server
            Ipv4Addr::new(192, 168, 1, 1).into(), // IPv4 gateway
            "10.71.0.2".parse().unwrap(),
        )
        .unwrap_err();
        assert!(matches!(err, RoutePlanError::FamilyMismatch { .. }));
    }

    #[test]
    fn kill_switch_and_ipv6_policy_defaults_and_serde_kebab_case() {
        assert_eq!(KillSwitchMode::default(), KillSwitchMode::Session);
        assert_eq!(Ipv6Policy::default(), Ipv6Policy::Ipv4Only);

        for (mode, expected_json) in [
            (KillSwitchMode::Off, "\"off\""),
            (KillSwitchMode::Session, "\"session\""),
            (KillSwitchMode::AlwaysOn, "\"always-on\""),
            (KillSwitchMode::Strict, "\"strict\""),
        ] {
            let serialized = serde_json::to_string(&mode).unwrap();
            assert_eq!(serialized, expected_json);
            let parsed: KillSwitchMode = serde_json::from_str(&serialized).unwrap();
            assert_eq!(parsed, mode);
        }

        for (policy, expected_json) in [
            (Ipv6Policy::Ipv4Only, "\"ipv4-only\""),
            (Ipv6Policy::Auto, "\"auto\""),
            (Ipv6Policy::DualStackVpn, "\"dual-stack-vpn\""),
            (Ipv6Policy::BlockIpv6, "\"block-ipv6\""),
        ] {
            let serialized = serde_json::to_string(&policy).unwrap();
            assert_eq!(serialized, expected_json);
            let parsed: Ipv6Policy = serde_json::from_str(&serialized).unwrap();
            assert_eq!(parsed, policy);
        }
    }

    #[test]
    fn lan_cidr_detection_handles_private_and_rejects_widened_or_public() {
        for lan in [
            "10.0.0.0/8",
            "10.20.30.0/24",
            "172.16.0.0/12",
            "172.31.255.0/24",
            "192.168.1.0/24",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "fc00::/7",
            "fd00:71::/64",
            "fe80::/10",
            "::1/128",
        ] {
            let (addr, prefix) = lan.split_once('/').unwrap();
            let c = Cidr {
                addr: addr.parse().unwrap(),
                prefix: prefix.parse().unwrap(),
            };
            assert!(c.is_lan(), "{lan} should be recognized as LAN");
        }
        for non_lan in [
            "10.0.0.0/7",
            "10.0.0.0/1",
            "172.15.0.0/16",
            "172.32.0.0/16",
            "172.16.0.0/11",
            "192.168.0.0/15",
            "198.51.100.0/24",
            "8.8.8.8/32",
            "2001:db8::/32",
            "fc00::/6",
            "fe80::/9",
            "::1/64",
        ] {
            let (addr, prefix) = non_lan.split_once('/').unwrap();
            let c = Cidr {
                addr: addr.parse().unwrap(),
                prefix: prefix.parse().unwrap(),
            };
            assert!(!c.is_lan(), "{non_lan} must not be treated as LAN");
        }
    }

    #[test]
    fn ipv6_policy_all_four_variants() {
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let gw4: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        let gw6: IpAddr = "fe80::1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();
        let tun6: IpAddr = "fd00:71::2".parse().unwrap();
        let v6_inc = [Cidr {
            addr: "2001:db8:1::".parse().unwrap(),
            prefix: 48,
        }];
        let v6_exc = [Cidr {
            addr: "2001:db8:2::".parse().unwrap(),
            prefix: 48,
        }];

        // 1. Ipv4Only (Exclude base): IPv6 blackhole installed, no v6 TUN address or v6 via_tun override.
        let v4_only = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &[],
            server,
            gw4,
            Some(gw6),
            tun4,
            Some(tun6), // ignored by Ipv4Only
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Session,
        )
        .unwrap();
        assert_eq!(v4_only.ipv6_policy, Ipv6Policy::Ipv4Only);
        assert_eq!(v4_only.tun_addr6, None);
        assert!(v4_only.ipv6_killswitch);
        assert!(v4_only.blackhole.iter().any(|r| r.to_string() == "::/1"));
        assert!(
            v4_only
                .blackhole
                .iter()
                .any(|r| r.to_string() == "8000::/1")
        );
        assert!(!v4_only.via_tun.iter().any(|r| r.addr.is_ipv6()));

        // 2a. Auto WITHOUT v6 gateway: falls back to IPv4-only + IPv6 blackhole/killswitch.
        let auto_no_gw6 = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &[],
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Auto,
            KillSwitchMode::Session,
        )
        .unwrap();
        assert_eq!(auto_no_gw6.ipv6_policy, Ipv6Policy::Auto);
        assert_eq!(auto_no_gw6.tun_addr6, None);
        assert!(auto_no_gw6.ipv6_killswitch);
        assert_eq!(auto_no_gw6.blackhole.len(), 2);

        // 2b. Auto WITH v6 gateway: carries IPv6 through TUN, no IPv6 blackhole.
        let auto_with_gw6 = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &v6_exc,
            server,
            gw4,
            Some(gw6),
            tun4,
            None,
            Ipv6Policy::Auto,
            KillSwitchMode::Session,
        )
        .unwrap();
        assert_eq!(auto_with_gw6.ipv6_policy, Ipv6Policy::Auto);
        assert_eq!(auto_with_gw6.tun_addr6, Some(tun6));
        assert!(!auto_with_gw6.ipv6_killswitch);
        assert!(auto_with_gw6.blackhole.is_empty());
        assert!(
            auto_with_gw6
                .via_tun
                .iter()
                .any(|r| r.to_string() == "::/1")
        );
        assert!(
            auto_with_gw6
                .via_tun
                .iter()
                .any(|r| r.to_string() == "8000::/1")
        );
        assert_eq!(auto_with_gw6.bypass.len(), 1);

        // 3. DualStackVpn: always carries IPv6 through TUN even without a host v6 gateway.
        let dual = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &[],
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::DualStackVpn,
            KillSwitchMode::Session,
        )
        .unwrap();
        assert_eq!(dual.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert_eq!(dual.tun_addr6, Some(tun6));
        assert!(!dual.ipv6_killswitch);
        assert!(dual.blackhole.is_empty());
        assert!(dual.via_tun.iter().any(|r| r.to_string() == "::/1"));
        assert!(dual.via_tun.iter().any(|r| r.to_string() == "8000::/1"));

        // 4. BlockIpv6: unconditionally blocks IPv6 even in Include mode with tun_addr6/v6 gateway.
        let blocked = RoutePlan::from_split_with_policy(
            SplitMode::Include,
            &v6_inc,
            &v6_exc,
            server,
            gw4,
            Some(gw6),
            tun4,
            Some(tun6),
            Ipv6Policy::BlockIpv6,
            KillSwitchMode::Off,
        )
        .unwrap();
        assert_eq!(blocked.ipv6_policy, Ipv6Policy::BlockIpv6);
        assert_eq!(blocked.tun_addr6, None);
        assert!(blocked.ipv6_killswitch);
        assert!(blocked.blackhole.iter().any(|r| r.to_string() == "::/1"));
        assert!(
            blocked
                .blackhole
                .iter()
                .any(|r| r.to_string() == "8000::/1")
        );
        assert!(!blocked.via_tun.iter().any(|r| r.addr.is_ipv6()));
        assert!(!blocked.bypass.iter().any(|b| b.dest.addr.is_ipv6()));
    }

    #[test]
    fn kill_switch_all_four_variants() {
        let server: IpAddr = "203.0.113.7".parse().unwrap();
        let gw4: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();
        let lan_cidr = Cidr {
            addr: "192.168.1.0".parse().unwrap(),
            prefix: 24,
        };
        let public_cidr = Cidr {
            addr: "198.51.100.0".parse().unwrap(),
            prefix: 24,
        };
        let excludes = [lan_cidr, public_cidr];

        // 1. Off: no non-tunnel block, honors Include mode and all excludes.
        let off = RoutePlan::from_split_with_policy(
            SplitMode::Include,
            &[],
            &excludes,
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Off,
        )
        .unwrap();
        assert_eq!(off.kill_switch, KillSwitchMode::Off);
        assert!(!off.block_non_tunnel);
        assert!(off.allow_lan_bypass);
        assert!(!off.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert_eq!(off.bypass.len(), 2);

        // 2. Session: session-scoped; honors Exclude base and all excludes (LAN + public).
        let session = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &excludes,
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Session,
        )
        .unwrap();
        assert_eq!(session.kill_switch, KillSwitchMode::Session);
        assert!(!session.block_non_tunnel);
        assert!(session.allow_lan_bypass);
        assert!(session.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert_eq!(session.bypass.len(), 2);

        // 3. AlwaysOn: blocks non-tunnel traffic, forces full-tunnel even on Include base,
        //    retains LAN bypass + server exception, drops public excludes.
        let always_on = RoutePlan::from_split_with_policy(
            SplitMode::Include,
            &[],
            &excludes,
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::AlwaysOn,
        )
        .unwrap();
        assert_eq!(always_on.kill_switch, KillSwitchMode::AlwaysOn);
        assert!(always_on.block_non_tunnel);
        assert!(always_on.allow_lan_bypass);
        assert!(
            always_on
                .via_tun
                .iter()
                .any(|r| r.to_string() == "0.0.0.0/1")
        );
        assert!(
            always_on
                .via_tun
                .iter()
                .any(|r| r.to_string() == "128.0.0.0/1")
        );
        assert!(always_on.ipv6_killswitch);
        assert_eq!(
            always_on.server_exception.dest.to_string(),
            "203.0.113.7/32"
        );
        assert_eq!(always_on.bypass.len(), 1);
        assert_eq!(always_on.bypass[0].dest, lan_cidr);

        // 4. Strict: blocks ALL non-tunnel traffic including LAN; ONLY server_exception bypasses.
        let strict = RoutePlan::from_split_with_policy(
            SplitMode::Include,
            &[],
            &excludes,
            server,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap();
        assert_eq!(strict.kill_switch, KillSwitchMode::Strict);
        assert!(strict.block_non_tunnel);
        assert!(!strict.allow_lan_bypass);
        assert!(strict.via_tun.iter().any(|r| r.to_string() == "0.0.0.0/1"));
        assert!(strict.ipv6_killswitch);
        assert_eq!(strict.server_exception.dest.to_string(), "203.0.113.7/32");
        assert!(
            strict.bypass.is_empty(),
            "Strict kill-switch must drop all bypasses including LAN"
        );
    }

    #[test]
    fn update_server_ip_synchronizes_bypass_and_prevents_loops() {
        let old_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let new_ip: IpAddr = "198.51.100.42".parse().unwrap();
        let new_v6: IpAddr = "2001:db8::99".parse().unwrap();
        let gw4: IpAddr = Ipv4Addr::new(192, 168, 1, 1).into();
        let gw6: IpAddr = "fe80::1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        // Include the new server IP explicitly in `via_tun` to confirm `update_server_ip` strips
        // conflicting host routes and prevents a tunneling loop.
        let mut plan = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[Cidr {
                addr: new_ip,
                prefix: 32,
            }],
            &[],
            old_ip,
            gw4,
            Some(gw6),
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap();

        // Same IP is a no-op.
        let noop = plan.update_server_ip(old_ip).unwrap();
        assert_eq!(noop.removed, None);
        assert_eq!(noop.active.dest.to_string(), "203.0.113.7/32");

        // Switch to another IPv4: old bypass is returned for removal, new bypass becomes active,
        // and the conflicting host route in `via_tun` is removed.
        let upd = plan.update_server_ip(new_ip).unwrap();
        assert_eq!(
            upd.removed.as_ref().map(|e| e.dest.to_string()),
            Some("203.0.113.7/32".into())
        );
        assert_eq!(upd.active.dest.to_string(), "198.51.100.42/32");
        assert_eq!(upd.active.gateway, gw4);
        assert_eq!(plan.server_exception, upd.active);
        assert!(
            !plan.via_tun.contains(&Cidr {
                addr: new_ip,
                prefix: 32
            }),
            "new server host route must be stripped from via_tun to avoid routing loops"
        );

        // Switch to IPv6 when orig_gateway6 is known: switches cleanly to /128 via gw6.
        let upd_v6 = plan.update_server_ip(new_v6).unwrap();
        assert_eq!(
            upd_v6.removed.as_ref().map(|e| e.dest.to_string()),
            Some("198.51.100.42/32".into())
        );
        assert_eq!(upd_v6.active.dest.to_string(), "2001:db8::99/128");
        assert_eq!(upd_v6.active.gateway, gw6);

        // Without a v6 gateway, switching to an IPv6 server IP fails with FamilyMismatch.
        let mut v4_only_plan = RoutePlan::full_tunnel(old_ip, gw4, tun4).unwrap();
        let err = v4_only_plan.update_server_ip(new_v6).unwrap_err();
        assert!(matches!(err, RoutePlanError::FamilyMismatch { .. }));
        assert_eq!(
            v4_only_plan.server_exception.dest.to_string(),
            "203.0.113.7/32"
        );
    }

    #[test]
    fn kill_switch_allows_bypass_cidr_policy() {
        let parse = |s: &str| {
            let (addr, prefix) = s.split_once('/').unwrap();
            Cidr {
                addr: addr.parse().unwrap(),
                prefix: prefix.parse().unwrap(),
            }
        };
        let lan_cidrs = [
            parse("10.0.0.1/32"),
            parse("172.16.5.0/24"),
            parse("192.168.1.42/32"),
            parse("169.254.10.1/32"),
            parse("127.0.0.1/32"),
            parse("fe80::1/128"),
            parse("fd00:71::1/128"),
            parse("::1/128"),
        ];
        let public_cidrs = [
            parse("1.1.1.1/32"),
            parse("8.8.8.8/32"),
            parse("198.51.100.0/24"),
            parse("2001:db8::1/128"),
            parse("10.0.0.0/7"), // widened non-LAN prefix must not pass
        ];

        for c in lan_cidrs {
            assert!(KillSwitchMode::Off.allows_bypass_cidr(c));
            assert!(KillSwitchMode::Session.allows_bypass_cidr(c));
            assert!(
                KillSwitchMode::AlwaysOn.allows_bypass_cidr(c),
                "AlwaysOn must allow LAN CIDR {c}"
            );
            assert!(
                !KillSwitchMode::Strict.allows_bypass_cidr(c),
                "Strict must block even LAN CIDR {c}"
            );
            assert!(!KillSwitchMode::allows_bypass_cidr(
                KillSwitchMode::Strict,
                c
            ));
        }

        for c in public_cidrs {
            assert!(KillSwitchMode::Off.allows_bypass_cidr(c));
            assert!(KillSwitchMode::Session.allows_bypass_cidr(c));
            assert!(
                !KillSwitchMode::AlwaysOn.allows_bypass_cidr(c),
                "AlwaysOn must block public CIDR {c}"
            );
            assert!(
                !KillSwitchMode::Strict.allows_bypass_cidr(c),
                "Strict must block public CIDR {c}"
            );
        }
    }

    #[test]
    fn extra_server_ips_preauthorized_under_strict_and_strip_conflicting_via_tun() {
        let server_a: IpAddr = "198.51.100.10".parse().unwrap();
        let server_b: IpAddr = "203.0.113.20".parse().unwrap();
        let server_v6: IpAddr = "2001:db8::20".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let gw6: IpAddr = "fe80::1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let conflict_b = Cidr {
            addr: server_b,
            prefix: 32,
        };
        let lan_exclude = Cidr {
            addr: "192.168.1.0".parse().unwrap(),
            prefix: 24,
        };
        let plan = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[conflict_b],
            &[lan_exclude],
            server_a,
            gw4,
            Some(gw6),
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap()
        .with_extra_server_ips(&[server_a, server_b, server_b, server_v6]);

        // Strict still drops all non-server bypasses (including LAN).
        assert!(plan.bypass.is_empty());
        // Both Server A (primary) and Server B + v6 backup are pre-authorized via original gateways.
        assert_eq!(plan.server_exception.dest.addr, server_a);
        assert_eq!(plan.extra_server_exceptions.len(), 2);
        assert_eq!(
            plan.extra_server_exceptions[0].dest.to_string(),
            "203.0.113.20/32"
        );
        assert_eq!(plan.extra_server_exceptions[0].gateway, gw4);
        assert_eq!(
            plan.extra_server_exceptions[1].dest.to_string(),
            "2001:db8::20/128"
        );
        assert_eq!(plan.extra_server_exceptions[1].gateway, gw6);
        assert_eq!(plan.all_server_ips(), vec![server_a, server_b, server_v6]);
        // Conflicting exact-host via_tun route for backup Server B was stripped to prevent loops.
        assert!(!plan.via_tun.contains(&conflict_b));

        // Without a v6 gateway, IPv6 extra server IPs are safely skipped while IPv4 extras stay.
        let v4_only = RoutePlan::full_tunnel(server_a, gw4, tun4)
            .unwrap()
            .with_extra_server_ips(&[server_b, server_v6]);
        assert_eq!(v4_only.all_server_ips(), vec![server_a, server_b]);
    }

    #[test]
    fn add_server_ip_and_update_server_ip_preserve_extra_server_exceptions() {
        let server_a: IpAddr = "198.51.100.10".parse().unwrap();
        let server_b: IpAddr = "203.0.113.20".parse().unwrap();
        let server_c: IpAddr = "198.51.100.99".parse().unwrap();
        let server_d: IpAddr = "198.51.100.100".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let mut plan = RoutePlan::full_tunnel(server_a, gw4, tun4)
            .unwrap()
            .with_extra_server_ips(&[server_b]);

        // Adding already-present primary or backup returns None.
        assert_eq!(plan.add_server_ip(server_a), None);
        assert_eq!(plan.add_server_ip(server_b), None);

        // Pre-dial add_server_ip adds Server C without removing Server A or Server B.
        let added = plan
            .add_server_ip(server_c)
            .expect("new server IP should be added");
        assert_eq!(added.dest.to_string(), "198.51.100.99/32");
        assert_eq!(added.gateway, gw4);
        assert_eq!(plan.server_exception.dest.addr, server_a);
        assert_eq!(plan.all_server_ips(), vec![server_a, server_b, server_c]);

        // update_server_ip to Server D removes non-extra Server A while preserving extras B and C.
        let upd = plan.update_server_ip(server_d).unwrap();
        assert_eq!(upd.removed.as_ref().map(|e| e.dest.addr), Some(server_a));
        assert_eq!(upd.active.dest.addr, server_d);
        assert_eq!(plan.all_server_ips(), vec![server_d, server_b, server_c]);

        // Switching to extra Server B and then updating to Server A must NOT remove protected B.
        let upd_to_b = plan.update_server_ip(server_b).unwrap();
        assert_eq!(
            upd_to_b.removed.as_ref().map(|e| e.dest.addr),
            Some(server_d)
        );
        assert_eq!(upd_to_b.active.dest.addr, server_b);
        let upd_from_b = plan.update_server_ip(server_a).unwrap();
        assert_eq!(
            upd_from_b.removed, None,
            "protected extra Server B must never be returned as removed"
        );
        assert_eq!(upd_from_b.active.dest.addr, server_a);
        assert_eq!(plan.all_server_ips(), vec![server_a, server_b, server_c]);
    }
}
