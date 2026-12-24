//! The TUN engine: device → userspace netstack → leshiy `Tunnel`.
//!
//! Each TCP flow opens a mux stream to its destination; each UDP flow opens a datagram
//! association. The `TunSession` guard (held for the engine's lifetime) restores DNS/IPv6
//! on exit, and the override routes auto-clear when the device drops.
use crate::netstack;
use crate::route_plan::RoutePlan;
pub use crate::route_plan::{Ipv6Policy, KillSwitchMode};
use crate::sys::{PlatformOps, PrivilegedOps, RouteController, TunSession};
use ipstack::IpStackStream;
use leshiy_client::{ByteCounters, ProxyStream, Tunnel};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::sync::Semaphore;
use tun::AbstractDevice;

/// Safe TUN MTU for Russian LTE / NAT64 / obfuscated transport paths. Leaves headroom for
/// outer IP + UDP/TCP + TLS/QUIC + mux/padding overhead without triggering PMTU blackholes.
pub const AEGIS_SAFE_MTU: u16 = 1340;

/// Lower bound for TUN MTU (RFC 8200 minimum IPv6 link MTU).
pub const MIN_TUN_MTU: u16 = 1280;

/// Upper bound for TUN MTU to prevent outer-transport fragmentation over LTE / PPPoE / NAT64.
pub const MAX_TUN_MTU: u16 = 1420;

/// Clamp a requested TUN MTU into the safe operational range `[MIN_TUN_MTU..=MAX_TUN_MTU]`
/// (`1280..=1420`).
pub fn clamp_tun_mtu(mtu: u16) -> u16 {
    mtu.clamp(MIN_TUN_MTU, MAX_TUN_MTU)
}

/// Configuration for one full-tunnel session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunConfig {
    pub tun_name: String,
    /// TUN MTU — defaults to [`AEGIS_SAFE_MTU`] (`1340`) and is clamped to
    /// `[MIN_TUN_MTU..=MAX_TUN_MTU]` (`1280..=1420`) before bringing up the interface.
    pub mtu: u16,
    pub tun_addr: IpAddr,
    /// IPv6 address for the TUN interface. `Some` carries IPv6 *through* the tunnel
    /// (dual-stack); `None` keeps the session IPv4-only with the v6 kill-switch. Best-effort
    /// on the host side — a backend that can't assign it fails closed to the kill-switch.
    /// Kept synchronized with [`ipv6_policy`](Self::ipv6_policy) for backward compatibility.
    pub tun_addr6: Option<IpAddr>,
    /// The VPN server's own IP (excepted from the tunnel to avoid a routing loop).
    pub server_ip: IpAddr,
    /// Additional pre-configured failover / backup VPN server IPs that must be pre-authorized in
    /// the OS routing table (host bypass via original gateway) and active kill-switch allowlist
    /// so failover dials succeed even under `KillSwitchMode::Strict` / `AlwaysOn`. Defaults to
    /// empty (`Vec::new()`).
    pub extra_server_ips: Vec<IpAddr>,
    /// The original default gateway (server-family), captured before routes are changed.
    pub orig_gateway: IpAddr,
    /// The original IPv6 default gateway, for routing IPv6 split-tunnel excludes (bypass) around
    /// the tunnel when the server is reached over IPv4. `None` = no v6 gateway (v6 excludes then
    /// ride the tunnel).
    pub orig_gateway6: Option<IpAddr>,
    /// DNS resolver(s) forced while the tunnel is up (queries ride the tunnel).
    pub dns: Vec<IpAddr>,
    /// Two-directional split-tunnel plan (manual rules + subscriptions, merged). Empty (the
    /// default) = plain full tunnel.
    pub split: leshiy_client::SplitPlan,
    /// Synthesize local empty DNS `NOERROR` (`ANCOUNT = 0`) responses for UDP/53 `AAAA` queries
    /// when the tunnel is IPv4-only (`effective_tun_addr6().is_none()`), preventing 30–180 s
    /// app stalls on broken IPv6 fallbacks. Defaults to `false` in [`TunConfig::default`] and
    /// `true` in [`TunConfig::aegis_default`].
    pub suppress_aaaa_when_v4_only: bool,
    /// Kill-switch policy controlling non-tunnel traffic blocking (`Off`, `Session`, `AlwaysOn`,
    /// `Strict`). Defaults to [`KillSwitchMode::Session`].
    pub kill_switch: KillSwitchMode,
    /// IPv6 routing policy (`Ipv4Only`, `Auto`, `DualStackVpn`, `BlockIpv6`). Defaults to
    /// [`Ipv6Policy::Ipv4Only`].
    pub ipv6_policy: Ipv6Policy,
}

impl Default for TunConfig {
    fn default() -> Self {
        TunConfig {
            tun_name: "leshiy0".into(),
            mtu: AEGIS_SAFE_MTU,
            tun_addr: "10.71.0.2".parse().unwrap(),
            // IPv4-only by default; dual-stack is opt-in via `with_ipv6()` or `ipv6_policy`.
            // Carrying IPv6 through the tunnel requires the *server* to have working outbound v6 —
            // otherwise the client OS (which prefers IPv6) blackholes every v6-preferred flow and
            // the VPN appears dead. The default therefore fail-closes v6 with the kill-switch;
            // callers that know their server carries v6 opt in explicitly.
            tun_addr6: None,
            server_ip: "0.0.0.0".parse().unwrap(),
            extra_server_ips: Vec::new(),
            orig_gateway: "0.0.0.0".parse().unwrap(),
            orig_gateway6: None,
            dns: vec!["1.1.1.1".parse().unwrap()],
            split: leshiy_client::SplitPlan::default(),
            suppress_aaaa_when_v4_only: false,
            kill_switch: KillSwitchMode::Session,
            ipv6_policy: Ipv6Policy::Ipv4Only,
        }
    }
}

impl TunConfig {
    /// AEGIS-hardened defaults tuned for Russian LTE / NAT64 / DPI-obfuscated networks:
    /// - Sets MTU to [`AEGIS_SAFE_MTU`] (`1340`).
    /// - Enables local empty `AAAA` synthesis (`suppress_aaaa_when_v4_only = true`) while IPv4-only.
    pub fn aegis_default() -> Self {
        Self {
            mtu: AEGIS_SAFE_MTU,
            suppress_aaaa_when_v4_only: true,
            ..Self::default()
        }
    }

    /// The IPv6 ULA assigned to the TUN interface when dual-stack is opted into. A ULA
    /// (`fd00::/8`) so it never collides with a real prefix; the `::/1`+`8000::/1` override
    /// carries all v6 through the tunnel.
    pub fn default_tun_addr6() -> IpAddr {
        "fd00:71::2".parse().unwrap()
    }

    /// Opt into carrying IPv6 *through* the tunnel (dual-stack), assigning the TUN's v6 ULA and
    /// setting `ipv6_policy = Ipv6Policy::DualStackVpn`. Only meaningful when the server has
    /// working outbound IPv6; otherwise leave it off so v6 is fail-closed by the kill-switch.
    /// Backends that can't carry v6 (Android/stub) still zero this via the
    /// [`PrivilegedOps::CARRIES_V6`](crate::sys::PrivilegedOps::CARRIES_V6) gate.
    #[must_use]
    pub fn with_ipv6(mut self) -> Self {
        self.tun_addr6 = Some(Self::default_tun_addr6());
        self.ipv6_policy = Ipv6Policy::DualStackVpn;
        self
    }

    /// Configure [`ipv6_policy`](Self::ipv6_policy) and keep `tun_addr6` synchronized.
    #[must_use]
    pub fn with_ipv6_policy(mut self, policy: Ipv6Policy) -> Self {
        self.ipv6_policy = policy;
        match policy {
            Ipv6Policy::DualStackVpn => {
                if self.tun_addr6.is_none() {
                    self.tun_addr6 = Some(Self::default_tun_addr6());
                }
            }
            Ipv6Policy::Ipv4Only | Ipv6Policy::BlockIpv6 => {
                self.tun_addr6 = None;
            }
            Ipv6Policy::Auto => {}
        }
        self
    }

    /// Configure [`kill_switch`](Self::kill_switch).
    #[must_use]
    pub fn with_kill_switch(mut self, mode: KillSwitchMode) -> Self {
        self.kill_switch = mode;
        self
    }

    /// Pre-authorize additional failover / backup VPN server IPs.
    #[must_use]
    pub fn with_extra_server_ips(mut self, extra_server_ips: Vec<IpAddr>) -> Self {
        self.extra_server_ips = extra_server_ips;
        self
    }

    /// True if either `orig_gateway` or `orig_gateway6` provides an IPv6 default gateway.
    fn has_v6_gateway(&self) -> bool {
        self.orig_gateway.is_ipv6() || self.orig_gateway6.is_some()
    }

    /// Effective IPv6 policy reconciling legacy callers that set `tun_addr6 = Some(..)` while
    /// leaving `ipv6_policy` at `Ipv6Policy::Ipv4Only`.
    pub fn effective_ipv6_policy(&self) -> Ipv6Policy {
        if self.tun_addr6.is_some() && self.ipv6_policy == Ipv6Policy::Ipv4Only {
            Ipv6Policy::DualStackVpn
        } else {
            self.ipv6_policy
        }
    }

    /// Effective IPv6 TUN address after applying [`effective_ipv6_policy`](Self::effective_ipv6_policy).
    pub fn effective_tun_addr6(&self) -> Option<IpAddr> {
        match self.effective_ipv6_policy() {
            Ipv6Policy::DualStackVpn => {
                Some(self.tun_addr6.unwrap_or_else(Self::default_tun_addr6))
            }
            Ipv6Policy::Auto => self
                .has_v6_gateway()
                .then(|| self.tun_addr6.unwrap_or_else(Self::default_tun_addr6)),
            Ipv6Policy::Ipv4Only | Ipv6Policy::BlockIpv6 => None,
        }
    }

    /// Force the system DNS through the tunnel? Active when the base policy is Exclude
    /// (full-tunnel) OR when `kill_switch` is `AlwaysOn`/`Strict` (which enforces full-tunnel).
    /// Under an Include base with `Off`/`Session`, most traffic is direct, so the resolver is left
    /// untouched.
    pub fn force_dns(&self) -> bool {
        matches!(self.split.base_mode, leshiy_client::SplitMode::Exclude)
            || matches!(
                self.kill_switch,
                KillSwitchMode::AlwaysOn | KillSwitchMode::Strict
            )
    }

    /// Apply the IPv6 fail-closed kill-switch?
    /// - `BlockIpv6`: always `true`.
    /// - `DualStackVpn`: always `false` (v6 rides the tunnel).
    /// - `Auto`: `false` when a host v6 gateway is available; otherwise follows `Ipv4Only`.
    /// - `Ipv4Only`: `true` whenever full-tunnel routing is active (`Exclude` base or
    ///   `AlwaysOn`/`Strict` kill-switch).
    pub fn ipv6_killswitch(&self) -> bool {
        let full_tunnel = matches!(self.split.base_mode, leshiy_client::SplitMode::Exclude)
            || matches!(
                self.kill_switch,
                KillSwitchMode::AlwaysOn | KillSwitchMode::Strict
            );
        match self.effective_ipv6_policy() {
            Ipv6Policy::BlockIpv6 => true,
            Ipv6Policy::DualStackVpn => false,
            Ipv6Policy::Auto => !self.has_v6_gateway() && full_tunnel,
            Ipv6Policy::Ipv4Only => full_tunnel,
        }
    }

    /// Synthesize empty `NOERROR` replies for UDP/53 `AAAA` queries? Active only when
    /// `suppress_aaaa_when_v4_only` is enabled AND the tunnel does not carry IPv6
    /// (`effective_tun_addr6().is_none()`).
    pub fn should_suppress_aaaa(&self) -> bool {
        self.suppress_aaaa_when_v4_only && self.effective_tun_addr6().is_none()
    }
}

/// Snapshot signalled by [`TunEngine::run_with_ready`] once the TUN interface, routes, DNS,
/// IPv6 policy, and userspace netstack have all been initialized and are ready to pass traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunReadyInfo {
    /// Actual OS TUN interface name (e.g. `leshiy0` or `utun7`).
    pub tun_name: String,
    /// Assigned TUN IPv4 address.
    pub tun_addr: IpAddr,
    /// Assigned TUN IPv6 address when dual-stack is active (`None` when IPv4-only / blocked).
    pub tun_addr6: Option<IpAddr>,
    /// Applied (clamped) MTU in `[MIN_TUN_MTU..=MAX_TUN_MTU]`.
    pub applied_mtu: u16,
    /// DNS servers forced on the tunnel (empty if DNS was not overridden, e.g. Include mode).
    pub dns_servers: Vec<IpAddr>,
    /// Effective IPv6 policy applied to the session.
    pub ipv6_policy: Ipv6Policy,
    /// Effective kill-switch mode applied to the session.
    pub kill_switch: KillSwitchMode,
    /// Whether local `AAAA` DNS suppression is active.
    pub suppress_aaaa: bool,
    /// VPN server IP excepted from the tunnel.
    pub server_ip: IpAddr,
}

/// Format a destination as the `host:port` target the egress expects. `SocketAddr`'s Display
/// brackets IPv6 correctly (`[2001:db8::1]:443`), which the egress/resolver parse; the old V6
/// arm emitted an unbracketed, unresolvable `2001:db8::1:443`.
pub(crate) fn target_of(dst: SocketAddr) -> String {
    dst.to_string()
}

/// Idle timeout for a UDP association (no teardown signal on UDP). Kept short so an
/// idle device (e.g. after a DNS burst) lets the tunnel quiesce sooner, which matters
/// for battery on mobile.
const UDP_IDLE: Duration = Duration::from_secs(30);

/// Above this many installed routes, warn about routing-table bloat / slow per-OS install.
const ROUTE_WARN_THRESHOLD: usize = 5000;

/// Cap on concurrently-serviced flows (TCP + UDP + ICMP-echo). Each device flow spawns a task
/// holding a mux stream and a per-flow buffer; without a cap a local process opening sockets (or
/// `ping -f`-ing many hosts) faster than they complete grows tasks/mux-streams without bound and
/// exhausts memory (M10). Past the cap, new flows are dropped — which to the originating app looks
/// like ordinary packet loss / an unreachable host, exactly what an overloaded link produces.
const MAX_CONCURRENT_FLOWS: usize = 4096;

/// Aborts the wrapped task on drop. Ties the detached domain-resolver task's lifetime to the
/// engine future, so it stops the instant the session ends or is aborted (rather than
/// continuing to mutate routes after disconnect).
///
/// On the *normal* shutdown path, prefer [`shutdown`](Self::shutdown), which additionally awaits
/// the task's termination so no route-installing `.await` is still in flight (and racing the
/// bypass teardown that runs next) — the `Drop` path is only the abnormal-cancellation backstop.
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }
    /// Abort the task and wait for it to actually stop before returning. Combined with the
    /// backends recording each bypass route *before* issuing its OS call, this guarantees the
    /// resolver can neither leave a route unrecorded nor push a new one concurrently with the
    /// teardown that runs immediately after — closing the cross-session route-leak (H7).
    async fn shutdown(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
            let _ = handle.await; // returns Err(Cancelled); we only need it fully stopped
        }
    }
}
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = &self.0 {
            handle.abort();
        }
    }
}

/// Filter split-tunnel domain lists against `kill_switch` BEFORE spawning the background domain
/// resolver: under [`KillSwitchMode::Strict`], all exclude domains are dropped so no dynamic
/// bypass routes are resolved or installed (and no resolver task is spawned when only exclude
/// domains were configured). Under [`KillSwitchMode::AlwaysOn`], exclude domains are retained
/// here and filtered per-resolved-CIDR via [`KillSwitchMode::allows_bypass_cidr`] (LAN-only).
fn effective_resolver_domains(
    kill_switch: KillSwitchMode,
    include_domains: Vec<String>,
    exclude_domains: Vec<String>,
) -> (Vec<String>, Vec<String>) {
    if kill_switch == KillSwitchMode::Strict {
        if !exclude_domains.is_empty() {
            tracing::info!(
                blocked_domains = exclude_domains.len(),
                "kill-switch Strict: skipping dynamic exclude-domain bypass installation"
            );
        }
        (include_domains, Vec::new())
    } else {
        (include_domains, exclude_domains)
    }
}

/// Apply one live `server_ip` change transactionally:
/// - If `new_ip` is already the active primary `plan.server_exception`, returns `Ok(false)`.
/// - If `new_ip` is ALREADY in `plan.all_server_ips()` (i.e. pre-authorized in
///   `plan.extra_server_exceptions`), updates `plan.server_exception` to `new_ip` and retains
///   the previous active exception in `plan.extra_server_exceptions` WITHOUT tearing down any
///   backup route or churning the OS kill-switch.
/// - If `new_ip` is NOT yet in `plan.all_server_ips()` (e.g. DNS rotated to a new IP), computes
///   the [`RoutePlan`] diff on a candidate clone, installs the new bypass route + kill-switch
///   allowlist entry via `controller` (before tearing down any stale non-extra IP), strips any
///   conflicting `via_tun` host route, and commits `plan` ONLY on success so failed updates never
///   drift from OS state or leak routes.
///
/// Returns `Ok(true)` if the active server IP changed and was synchronized, `Ok(false)` if
/// `new_ip` already matched `plan.server_exception.dest.addr`.
async fn apply_server_ip_change(
    plan: &mut RoutePlan,
    controller: &dyn RouteController,
    new_ip: IpAddr,
) -> std::io::Result<bool> {
    if new_ip == plan.server_exception.dest.addr {
        return Ok(false);
    }
    // Pre-authorized failover server: bypass route + kill-switch allow entry are ALREADY active.
    // Switch `plan.server_exception` in-place while preserving both the previous active server
    // and all configured backups so failback remains seamless with zero route/firewall churn.
    if let Some(existing) = plan
        .extra_server_exceptions
        .iter()
        .find(|e| e.dest.addr == new_ip)
        .cloned()
    {
        let had_conflicting_via_tun = plan.via_tun.contains(&existing.dest);
        if had_conflicting_via_tun {
            let _ = controller.remove_via_tun(&existing.dest).await;
            plan.via_tun.retain(|c| *c != existing.dest);
        }
        let prev = std::mem::replace(&mut plan.server_exception, existing);
        if !plan
            .extra_server_exceptions
            .iter()
            .any(|e| e.dest == prev.dest)
        {
            plan.extra_server_exceptions.push(prev);
        }
        return Ok(true);
    }

    let mut candidate = plan.clone();
    let update = candidate
        .update_server_ip(new_ip)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let had_conflicting_via_tun = plan.via_tun.contains(&update.active.dest);
    if update.removed.is_some() {
        controller
            .update_server_exception(update.removed.as_ref(), &update.active)
            .await?;
    } else {
        controller.add_server_exception(&update.active).await?;
    }
    if had_conflicting_via_tun {
        let _ = controller.remove_via_tun(&update.active.dest).await;
    }
    *plan = candidate;
    Ok(true)
}

/// Watch `server_ip_rx` for newly resolved / reconnected VPN server IPs and synchronize both
/// `plan` and the live OS bypass route / kill-switch allowlist without looping or leaking routes.
async fn sync_server_ip_loop(
    plan: &mut RoutePlan,
    controller: &dyn RouteController,
    server_ip_rx: &mut tokio::sync::watch::Receiver<Option<IpAddr>>,
) {
    // Check any IP already published before this task started (e.g. a failover during TUN setup).
    let initial_ip = *server_ip_rx.borrow_and_update();
    if let Some(ip) = initial_ip
        && ip != plan.server_exception.dest.addr
    {
        match apply_server_ip_change(plan, controller, ip).await {
            Ok(true) => {
                tracing::info!(
                    server_ip = %ip,
                    gateway = %plan.server_exception.gateway,
                    "synchronized initial live server bypass route"
                );
            }
            Ok(false) => {}
            Err(e) => {
                tracing::error!(new_ip = %ip, "live server_ip route sync failed: {e}");
            }
        }
    }
    while server_ip_rx.changed().await.is_ok() {
        let maybe_ip = *server_ip_rx.borrow_and_update();
        if let Some(new_ip) = maybe_ip
            && new_ip != plan.server_exception.dest.addr
        {
            match apply_server_ip_change(plan, controller, new_ip).await {
                Ok(true) => {
                    tracing::info!(
                        server_ip = %new_ip,
                        gateway = %plan.server_exception.gateway,
                        "synchronized live server bypass route and kill-switch allowlist"
                    );
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::error!(new_ip = %new_ip, "live server_ip route sync failed: {e}");
                }
            }
        }
    }
}

pub struct TunEngine;

impl TunEngine {
    /// Run until the device errors or the process is signalled. Owns the `TunSession`
    /// guard for the duration, so DNS/IPv6 are restored when this future is dropped.
    ///
    /// `counters` accumulate tunneled bytes (up = device→tunnel, down = tunnel→device); the
    /// helper samples them for the GUI's live throughput. Callers that don't display stats
    /// (e.g. the `leshiy tun` CLI) can pass a throwaway `Arc::new(ByteCounters::new())`.
    /// Run until cancelled. Equivalent to [`run_with_reattach`](Self::run_with_reattach) with a
    /// reattach signal that never fires — which is every platform but Android.
    pub async fn run(
        tunnel: Arc<dyn Tunnel>,
        cfg: TunConfig,
        counters: Arc<ByteCounters>,
        cancel: Arc<Notify>,
    ) -> std::io::Result<()> {
        Self::run_inner(
            tunnel,
            cfg,
            counters,
            cancel,
            Arc::new(Notify::new()),
            None,
            None,
        )
        .await
    }

    /// As [`run`](Self::run), signalling `ready_tx` with [`TunReadyInfo`] ONLY AFTER the TUN
    /// device, routes, DNS, IPv6 policy, and userspace netstack have all been brought up
    /// successfully. If any startup step fails, `ready_tx` is dropped without sending so callers
    /// never publish a premature `Connected` state.
    pub async fn run_with_ready(
        tunnel: Arc<dyn Tunnel>,
        cfg: TunConfig,
        counters: Arc<ByteCounters>,
        cancel: Arc<Notify>,
        ready_tx: tokio::sync::oneshot::Sender<TunReadyInfo>,
    ) -> std::io::Result<()> {
        Self::run_inner(
            tunnel,
            cfg,
            counters,
            cancel,
            Arc::new(Notify::new()),
            Some(ready_tx),
            None,
        )
        .await
    }

    /// As [`run_with_ready`](Self::run_with_ready), plus live server-IP route & kill-switch
    /// synchronization: whenever `server_ip_rx` publishes a new `Some(new_ip)` differing from the
    /// active server IP (e.g. after DNS re-resolution or reconnect failover), the engine updates
    /// [`RoutePlan`], installs the new server host bypass + OS kill-switch allowlist rule, and
    /// removes the stale server bypass.
    pub async fn run_with_ready_and_server_ip(
        tunnel: Arc<dyn Tunnel>,
        cfg: TunConfig,
        counters: Arc<ByteCounters>,
        cancel: Arc<Notify>,
        ready_tx: Option<tokio::sync::oneshot::Sender<TunReadyInfo>>,
        server_ip_rx: Option<tokio::sync::watch::Receiver<Option<IpAddr>>>,
    ) -> std::io::Result<()> {
        Self::run_inner(
            tunnel,
            cfg,
            counters,
            cancel,
            Arc::new(Notify::new()),
            ready_tx,
            server_ip_rx,
        )
        .await
    }

    /// As [`run`](Self::run), but re-attaches to a newly-established TUN device each time
    /// `reattach` fires, keeping the dialed tunnel.
    ///
    /// Android's route updates work this way: a `VpnService` interface's routes are immutable, so
    /// changing them means `establish()`ing a new one and picking up its fd. See
    /// [`PrivilegedOps::reattach_device`](crate::sys::PrivilegedOps::reattach_device).
    pub async fn run_with_reattach(
        tunnel: Arc<dyn Tunnel>,
        cfg: TunConfig,
        counters: Arc<ByteCounters>,
        cancel: Arc<Notify>,
        reattach: Arc<Notify>,
    ) -> std::io::Result<()> {
        Self::run_inner(tunnel, cfg, counters, cancel, reattach, None, None).await
    }

    /// Core engine entry point combining Android reattach and optional readiness signalling.
    pub async fn run_with_reattach_and_ready(
        tunnel: Arc<dyn Tunnel>,
        cfg: TunConfig,
        counters: Arc<ByteCounters>,
        cancel: Arc<Notify>,
        reattach: Arc<Notify>,
        ready_tx: Option<tokio::sync::oneshot::Sender<TunReadyInfo>>,
    ) -> std::io::Result<()> {
        Self::run_inner(tunnel, cfg, counters, cancel, reattach, ready_tx, None).await
    }

    async fn run_inner(
        tunnel: Arc<dyn Tunnel>,
        cfg: TunConfig,
        counters: Arc<ByteCounters>,
        cancel: Arc<Notify>,
        reattach: Arc<Notify>,
        ready_tx: Option<tokio::sync::oneshot::Sender<TunReadyInfo>>,
        server_ip_rx: Option<tokio::sync::watch::Receiver<Option<IpAddr>>>,
    ) -> std::io::Result<()> {
        // Platforms whose backend doesn't carry IPv6 (Android/stub) must not leave a v6 TUN
        // address set — otherwise the kill-switch would be skipped and v6 would leak around a
        // v6-unaware backend. Fail closed here on those platforms.
        let mut cfg = cfg;
        let mut effective_ipv6_policy = cfg.effective_ipv6_policy();
        if !<PlatformOps as PrivilegedOps>::CARRIES_V6 {
            cfg.tun_addr6 = None;
            if matches!(
                effective_ipv6_policy,
                Ipv6Policy::DualStackVpn | Ipv6Policy::Auto
            ) {
                effective_ipv6_policy = Ipv6Policy::Ipv4Only;
            }
            cfg.ipv6_policy = effective_ipv6_policy;
        }
        let clamped_mtu = clamp_tun_mtu(cfg.mtu);
        if clamped_mtu != cfg.mtu {
            tracing::warn!(
                requested_mtu = cfg.mtu,
                clamped_mtu,
                "tun MTU clamped to safe range [{MIN_TUN_MTU}..={MAX_TUN_MTU}]"
            );
            cfg.mtu = clamped_mtu;
        }
        // Drop provably-redundant rules (e.g. Include rules under an Exclude base with no
        // excludes are already tunneled) before installing routes / resolving domains.
        let (eff_include, eff_exclude) = cfg.split.effective();
        let include_cidrs: Vec<crate::route_plan::Cidr> =
            eff_include.cidrs.iter().copied().map(Into::into).collect();
        let exclude_cidrs: Vec<crate::route_plan::Cidr> =
            eff_exclude.cidrs.iter().copied().map(Into::into).collect();
        let plan = RoutePlan::from_split_with_policy(
            cfg.split.base_mode,
            &include_cidrs,
            &exclude_cidrs,
            cfg.server_ip,
            cfg.orig_gateway,
            cfg.orig_gateway6,
            cfg.tun_addr,
            cfg.tun_addr6,
            effective_ipv6_policy,
            cfg.kill_switch,
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?
        .with_extra_server_ips(&cfg.extra_server_ips);
        let suppress_aaaa = cfg.suppress_aaaa_when_v4_only && plan.tun_addr6.is_none();
        let (resolver_include_domains, resolver_exclude_domains) =
            effective_resolver_domains(plan.kill_switch, eff_include.domains, eff_exclude.domains);
        // Large rule sets bloat the routing table — and on macOS/Windows each route is a
        // separate `route`/`netsh` subprocess, so a big list installs slowly. Warn so it's
        // diagnosable (the engine still proceeds).
        // Include a lower-bound estimate of the domain-driven routes (≥1 per domain) so a large
        // subscription list warns up front, not only once the resolver installs them (M12).
        let domain_route_estimate = resolver_include_domains.len() + resolver_exclude_domains.len();
        let route_count = plan.via_tun.len() + plan.bypass.len() + domain_route_estimate;
        if route_count > ROUTE_WARN_THRESHOLD {
            tracing::warn!(
                route_count,
                domain_route_estimate,
                "split-tunnel: large rule set; route installation may be slow (esp. macOS/Windows)"
            );
        }
        let TunSession {
            device,
            guard,
            controller,
        } = PlatformOps
            .start(
                &cfg.tun_name,
                cfg.mtu,
                &plan,
                &cfg.dns,
                cfg.force_dns(),
                plan.ipv6_killswitch,
            )
            .await?;

        let actual_tun_name = device.tun_name().unwrap_or_else(|_| cfg.tun_name.clone());
        // Build the initial userspace netstack BEFORE signalling readiness so a netstack failure
        // tears down `guard` cleanly and never reports a false Connected state.
        let ip_stack = match netstack::build(device, cfg.mtu) {
            Ok(stack) => stack,
            Err(e) => {
                controller.teardown_bypass().await;
                drop(guard);
                return Err(e);
            }
        };

        tracing::info!(
            tun = %actual_tun_name,
            mtu = cfg.mtu,
            server_ip = %cfg.server_ip,
            ipv6_policy = ?plan.ipv6_policy,
            kill_switch = ?plan.kill_switch,
            suppress_aaaa,
            "tun engine running; reading packets from the device"
        );

        // Keep a handle to the controller for the fast in-process bypass teardown below (the
        // resolver and server-IP sync task, if spawned, take their own clones).
        let teardown_controller = controller.clone();
        // Domain rules (if any) are resolved + refreshed by a background task, enforcing
        // `plan.kill_switch` (`Strict` skips exclude-domain bypasses completely; `AlwaysOn`
        // allows LAN CIDRs only). `AbortOnDrop` (declared after `guard`, so dropped before it)
        // stops the task before `guard`'s teardown removes installed routes.
        let has_domains =
            !resolver_include_domains.is_empty() || !resolver_exclude_domains.is_empty();
        let mut resolver = has_domains.then(|| {
            let resolver_ctrl = controller.clone();
            let ks = plan.kill_switch;
            AbortOnDrop::new(tokio::spawn(
                crate::resolver::run_resolver_with_kill_switch(
                    resolver_ctrl,
                    resolver_include_domains,
                    resolver_exclude_domains,
                    ks,
                    crate::resolver::REFRESH,
                ),
            ))
        });

        // Live server-IP reconnect synchronization (Problem #4): watches `server_ip_rx` and
        // updates both `RoutePlan` and the OS server bypass + kill-switch allowlist whenever the
        // dialer resolves or reconnects to a different server IP.
        let mut server_ip_sync = server_ip_rx.map(|mut rx| {
            let mut sync_plan = plan.clone();
            let sync_ctrl = controller.clone();
            AbortOnDrop::new(tokio::spawn(async move {
                sync_server_ip_loop(&mut sync_plan, &*sync_ctrl, &mut rx).await;
            }))
        });

        // Signal readiness ONLY AFTER device creation, route installation, DNS/IPv6 setup, and
        // userspace netstack construction have all succeeded.
        if let Some(tx) = ready_tx {
            let _ = tx.send(TunReadyInfo {
                tun_name: actual_tun_name,
                tun_addr: plan.tun_addr,
                tun_addr6: plan.tun_addr6,
                applied_mtu: cfg.mtu,
                dns_servers: if cfg.force_dns() {
                    cfg.dns.clone()
                } else {
                    Vec::new()
                },
                ipv6_policy: plan.ipv6_policy,
                kill_switch: plan.kill_switch,
                suppress_aaaa,
                server_ip: plan.server_exception.dest.addr,
            });
        }

        // Run until the accept loop errors OR the caller signals a graceful stop. We must NOT rely
        // on the spawned task being aborted for teardown: aborting drops the netstack mid-flight,
        // and the Wintun reader's blocking `WaitForMultipleObjects` is only released by the
        // session's clean shutdown path — which a cancellation-context drop skips. The adapter then
        // never releases and the next session fails with "rings already registered" (0x4DF). So the
        // caller signals `cancel`; we return normally and tear down in a controlled order, which
        // guarantees the route/DNS restore (`guard`) runs to completion before we return.
        let result = pump_stack(
            ip_stack,
            cfg.mtu,
            suppress_aaaa,
            tunnel,
            counters,
            cancel,
            reattach,
        )
        .await;
        // Stop background route-mutating tasks BEFORE teardown removes their routes — and *await*
        // their termination, so no in-flight route install can push into `installed_bypass` after
        // teardown drains it (H7).
        if let Some(s) = server_ip_sync.as_mut() {
            s.shutdown().await;
        }
        drop(server_ip_sync);
        if let Some(r) = resolver.as_mut() {
            r.shutdown().await;
        }
        drop(resolver);
        // Remove bypass routes in-process (fast) BEFORE dropping the guard, so a large rule set
        // doesn't hit the guard's slow per-route subprocess fallback (which makes disconnect take
        // minutes and wedges reconnect). No-op on Linux (its guard batches) / when there are none.
        teardown_controller.teardown_bypass().await;
        // `pump_stack` already dropped the netstack + device (override routes auto-clear).
        drop(guard); // restore DNS + IPv6 + kill-switch (bypass list now empty) — runs to completion here
        result
    }
}

/// What ended a pump iteration.
enum Pumped {
    Stop(std::io::Result<()>),
    Reattach,
}

/// Read packets until cancelled, rebuilding the netstack whenever `reattach` fires.
///
/// The netstack owns the device, so re-attaching means constructing a new one — and its per-flow
/// session state does not survive, because there is nothing to migrate it into. In-flight
/// connections therefore break, which is why callers must only reattach when the route set
/// genuinely changed. What *does* survive is the dialed tunnel, so a route change costs no
/// REALITY handshake.
///
/// This returns before the caller's teardown so the netstack and device are released in the
/// controlled order the Wintun path needs (see `run_with_reattach`).
async fn pump_stack(
    mut ip_stack: ipstack::IpStack,
    mtu: u16,
    suppress_aaaa: bool,
    tunnel: Arc<dyn Tunnel>,
    counters: Arc<ByteCounters>,
    cancel: Arc<Notify>,
    reattach: Arc<Notify>,
) -> std::io::Result<()> {
    // Shared across reattach so the flow cap is global to the session, not reset per device.
    let flow_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_FLOWS));
    loop {
        let pumped = tokio::select! {
            biased;
            () = cancel.notified() => {
                tracing::info!("tun engine cancel requested; tearing down");
                Pumped::Stop(Ok(()))
            }
            () = reattach.notified() => Pumped::Reattach,
            r = accept_loop(&mut ip_stack, tunnel.clone(), counters.clone(), flow_sem.clone(), suppress_aaaa) => {
                tracing::info!(?r, "tun engine accept loop exited");
                Pumped::Stop(r)
            }
        };
        // Release the old netstack and its fd before taking the new one. The platform requires a
        // superseded interface's fd to be closed; dropping the device does that.
        drop(ip_stack);
        match pumped {
            Pumped::Stop(r) => return r,
            Pumped::Reattach => {
                let device = PlatformOps.reattach_device().await?;
                ip_stack = netstack::build(device, mtu)?;
                tracing::info!("tun device reattached; routes updated, tunnel kept");
            }
        }
    }
}

async fn accept_loop(
    ip_stack: &mut ipstack::IpStack,
    tunnel: Arc<dyn Tunnel>,
    counters: Arc<ByteCounters>,
    flow_sem: Arc<Semaphore>,
    suppress_aaaa: bool,
) -> std::io::Result<()> {
    loop {
        match ip_stack.accept().await.map_err(to_io)? {
            IpStackStream::Tcp(tcp) => {
                let dst = tcp.peer_addr();
                // Bound concurrent flows (M10): drop the flow if we're at the cap. Held for the
                // task's lifetime, so the permit frees when the flow ends.
                let Ok(permit) = flow_sem.clone().try_acquire_owned() else {
                    tracing::debug!(%dst, "flow cap reached; dropping tcp flow");
                    continue;
                };
                tracing::debug!(%dst, "tcp flow opened");
                let t = tunnel.clone();
                let c = counters.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = pump_tcp(t, dst, tcp, c).await {
                        tracing::info!(%dst, "tcp flow ended: {e}");
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                let dst = udp.peer_addr();
                let Ok(permit) = flow_sem.clone().try_acquire_owned() else {
                    tracing::debug!(%dst, "flow cap reached; dropping udp flow");
                    continue;
                };
                tracing::debug!(%dst, "udp flow opened");
                let t = tunnel.clone();
                let c = counters.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = pump_udp(t, dst, udp, c, suppress_aaaa).await {
                        tracing::info!(%dst, "udp flow ended: {e}");
                    }
                });
            }
            // ipstack surfaces every non-TCP/UDP packet here, one accept per packet with no
            // session behind it, so an echo request is handled start-to-finish in one task.
            // ICMP echo rides the tunnel (ADR-0030); everything else is still dropped.
            IpStackStream::UnknownTransport(u) => {
                let Ok(permit) = flow_sem.clone().try_acquire_owned() else {
                    tracing::debug!("flow cap reached; dropping icmp echo");
                    continue;
                };
                let t = tunnel.clone();
                let c = counters.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = relay_icmp_echo(t, u, c).await {
                        tracing::debug!("icmp echo dropped: {e}");
                    }
                });
            }
            IpStackStream::UnknownNetwork(_) => {
                tracing::debug!("read an unparseable packet (dropped)")
            }
        }
    }
}

/// How long to wait for an echo reply before giving up on one request. Past this the association
/// is dropped and the packet is simply never answered — which is what an unreachable host looks
/// like anyway, so `ping` reports the loss it should.
const ICMP_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// Relay one ICMP echo request through the tunnel and write the reply back to the device.
///
/// One association per request. That sounds wasteful until you notice ipstack hands us each
/// non-TCP/UDP packet as an independent one-shot with no session behind it, so there is nothing
/// to keep alive between packets — and `ping` emits one per second, so the four frames this costs
/// are noise. It buys us no cache, no idle expiry, and no lifetime bugs.
///
/// Anything that is not an echo request is dropped here, before it reaches the tunnel: Redirect
/// and friends only mean something relative to a routing topology the exit does not share.
async fn relay_icmp_echo(
    tunnel: Arc<dyn Tunnel>,
    u: ipstack::IpStackUnknownTransport,
    counters: Arc<ByteCounters>,
) -> std::io::Result<()> {
    use leshiy_core::icmp;

    let (src, dst) = (u.src_addr(), u.dst_addr());
    let v6 = dst.is_ipv6();
    let want = if v6 {
        icmp::IPPROTO_ICMPV6
    } else {
        icmp::IPPROTO_ICMPV4
    };
    if u.ip_protocol().0 != want {
        return Err(std::io::Error::other("not ICMP"));
    }
    let req = u.payload().to_vec();
    if icmp::parse_echo_request(&req, v6).is_none() {
        return Err(std::io::Error::other("not an echo request"));
    }

    // The association target is a bare IP — ICMP has no ports.
    let mut flow = tunnel
        .open_icmp(&dst.to_string())
        .await
        .map_err(|e| std::io::Error::other(format!("open: {e}")))?;
    counters.add_up(req.len() as u64);
    flow.send(req.into())
        .await
        .map_err(|e| std::io::Error::other(format!("send: {e}")))?;

    let reply = tokio::time::timeout(ICMP_REPLY_TIMEOUT, flow.recv_datagram())
        .await
        .map_err(|_| std::io::Error::other("echo reply timed out"))?
        .map_err(|e| std::io::Error::other(format!("recv: {e}")))?
        .ok_or_else(|| std::io::Error::other("icmp association closed before echo reply"))?;
    counters.add_down(reply.len() as u64);
    let _ = flow.close().await;

    let mut reply = reply.to_vec();
    if !icmp::is_echo_reply(&reply, v6) {
        return Err(std::io::Error::other("peer returned a non-echo-reply"));
    }
    // The server restored the identifier but could only finish a v4 checksum: a v6 one covers a
    // pseudo-header of both addresses, and the server has no business knowing our TUN address.
    // We do, so we complete it here. ipstack writes the payload verbatim with no transport
    // checksum of its own, so an unfinished one would just be dropped by the local stack.
    if v6 && let (IpAddr::V6(s), IpAddr::V6(d)) = (dst, src) {
        // Reply direction: it comes *from* the pinged host *to* us.
        if !icmp::set_v6_checksum(&mut reply, &s.octets(), &d.octets()) {
            return Err(std::io::Error::other("reply too short to checksum"));
        }
    }
    u.send(reply)
}

async fn pump_tcp(
    tunnel: Arc<dyn Tunnel>,
    dst: SocketAddr,
    flow: ipstack::IpStackTcpStream,
    counters: Arc<ByteCounters>,
) -> std::io::Result<()> {
    let stream = tunnel.open(&target_of(dst)).await.map_err(to_io)?;
    relay_tcp(flow, stream, &counters).await
}

/// Maximum silence allowed in the remaining direction after the opposite direction has cleanly
/// half-closed on the TUN TCP relay.
const TUN_HALF_CLOSE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Hard total cap for draining a half-closed TUN TCP relay.
const TUN_HALF_CLOSE_TOTAL_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);

/// Bidirectional copy between a device flow and a tunnel stream, metering bytes:
/// device→tunnel counts as **up**, tunnel→device as **down**. Generic over the flow so the
/// counting is unit-testable with an in-memory duplex.
///
/// Never silently treats a `ProxyStream::recv` error as clean EOF; propagates the root cause and
/// triggers urgent `stream.reset()` on failure. When `stream.supports_half_close()` is `true`,
/// preserves independent FIN in both directions so slow TUN readers finish draining after server
/// EOF and client write-FINs still receive delayed server responses.
async fn relay_tcp<F>(
    flow: F,
    stream: Box<dyn ProxyStream>,
    counters: &ByteCounters,
) -> std::io::Result<()>
where
    F: AsyncRead + AsyncWrite + Unpin,
{
    relay_tcp_with_limits(
        flow,
        stream,
        counters,
        TUN_HALF_CLOSE_IDLE_TIMEOUT,
        TUN_HALF_CLOSE_TOTAL_LIMIT,
    )
    .await
}

/// Hard ceiling on post-relay `stream.reset()` / `stream.close()` cleanup so a wedged writer
/// channel cannot pin a TUN flow task after the relay has already terminated.
const TUN_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

async fn await_tun_half_close_step<F, T>(
    fut: F,
    peer_done: &tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    idle_limit: std::time::Duration,
    total_limit: std::time::Duration,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    let mut peer_done = peer_done.clone();
    loop {
        let done = *peer_done.borrow_and_update();
        if let Some(done_at) = done {
            let total_rem =
                (done_at + total_limit).saturating_duration_since(tokio::time::Instant::now());
            if total_rem.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TUN half-close drain total limit exceeded",
                ));
            }
            let budget = idle_limit.min(total_rem);
            return tokio::time::timeout(budget, &mut fut).await.map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TUN half-close drain idle timeout",
                )
            });
        }
        tokio::select! {
            biased;
            res = &mut fut => return Ok(res),
            changed = peer_done.changed() => {
                if changed.is_err() {
                    return Ok(fut.await);
                }
            }
        }
    }
}

async fn relay_tcp_with_limits<F>(
    flow: F,
    stream: Box<dyn ProxyStream>,
    counters: &ByteCounters,
    idle_limit: std::time::Duration,
    total_limit: std::time::Duration,
) -> std::io::Result<()>
where
    F: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut reader, mut writer) = tokio::io::split(flow);
    let half_close = stream.supports_half_close();
    let result: std::io::Result<()> = if half_close {
        let (peer_done_tx, peer_done_rx) =
            tokio::sync::watch::channel::<Option<tokio::time::Instant>>(None);
        let mark_done = || {
            peer_done_tx.send_if_modified(|slot| {
                if slot.is_none() {
                    *slot = Some(tokio::time::Instant::now());
                    true
                } else {
                    false
                }
            });
        };

        let upload = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let n = await_tun_half_close_step(
                    reader.read(&mut buf),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await??;
                if n == 0 {
                    // P0.2: record first EOF BEFORE calling `shutdown_write()` so both this
                    // shutdown and the reverse download direction are strictly bounded by
                    // `idle_limit` / `total_limit` even if the mux writer queue is wedged.
                    mark_done();
                    await_tun_half_close_step(
                        stream.shutdown_write(),
                        &peer_done_rx,
                        idle_limit,
                        total_limit,
                    )
                    .await?
                    .map_err(to_io)?;
                    return Ok(());
                }
                await_tun_half_close_step(
                    stream.send(bytes::Bytes::copy_from_slice(&buf[..n])),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await?
                .map_err(to_io)?;
                counters.add_up(n as u64);
            }
        };
        let download = async {
            loop {
                match await_tun_half_close_step(
                    stream.recv(),
                    &peer_done_rx,
                    idle_limit,
                    total_limit,
                )
                .await?
                .map_err(to_io)?
                {
                    b if !b.is_empty() => {
                        // Account each partial `write()` increment accurately instead of
                        // blindly crediting the whole chunk before write completion.
                        let mut written = 0usize;
                        while written < b.len() {
                            let n = await_tun_half_close_step(
                                writer.write(&b[written..]),
                                &peer_done_rx,
                                idle_limit,
                                total_limit,
                            )
                            .await??;
                            if n == 0 {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "failed to write whole buffer to TUN flow",
                                ));
                            }
                            written += n;
                            counters.add_down(n as u64);
                        }
                    }
                    _ => {
                        // P0.2 / H1 (`ipstack 1.0.0` boundary):
                        // - `ipstack 1.0.0`'s `IpStackTcpStream::poll_shutdown` returns
                        //   `Poll::Pending` until `TcpState::Closed` and does not wake on
                        //   `write_notify` when inflight segments are ACKed, so an unbounded
                        //   `writer.shutdown().await` can hang a TUN flow task forever.
                        // - `ipstack 1.0.0` also closes local TCP directly on peer FIN when no
                        //   unacked data is queued, causing subsequent writes/shutdowns to fail
                        //   with `BrokenPipe`.
                        // Record first EOF BEFORE `writer.shutdown()` so both `writer.shutdown()`
                        // and the reverse upload direction are strictly bounded, and propagate
                        // shutdown/BrokenPipe errors instead of swallowing them.
                        mark_done();
                        await_tun_half_close_step(
                            writer.shutdown(),
                            &peer_done_rx,
                            idle_limit,
                            total_limit,
                        )
                        .await??;
                        return Ok(());
                    }
                }
            }
        };
        tokio::try_join!(upload, download).map(|_| ())
    } else {
        // Legacy stream without independent half-close: still propagate `stream.recv()` and
        // `writer.shutdown()` errors (never treat Err as clean EOF) and bound `writer.shutdown()`
        // against `ipstack 1.0.0`'s `poll_shutdown` waker stall (H1).
        let upload = async {
            let mut buf = vec![0u8; 16384];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                stream
                    .send(bytes::Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .map_err(to_io)?;
                counters.add_up(n as u64);
            }
        };
        let download = async {
            loop {
                match stream.recv().await.map_err(to_io)? {
                    b if !b.is_empty() => {
                        let mut written = 0usize;
                        while written < b.len() {
                            let n = writer.write(&b[written..]).await?;
                            if n == 0 {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "failed to write whole buffer to TUN flow",
                                ));
                            }
                            written += n;
                            counters.add_down(n as u64);
                        }
                    }
                    _ => {
                        tokio::time::timeout(idle_limit, writer.shutdown())
                            .await
                            .map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TUN writer shutdown timed out",
                                )
                            })??;
                        return Ok(());
                    }
                }
            }
        };
        tokio::select! {
            result = upload => result,
            result = download => result,
        }
    };

    let cleanup_budget = idle_limit.min(TUN_CLEANUP_TIMEOUT);
    if result.is_err() {
        // Preserve original error in `result` even if cleanup reset fails or times out.
        match tokio::time::timeout(cleanup_budget, stream.reset()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "TUN TCP cleanup reset failed after primary error");
            }
            Err(_) => {
                tracing::warn!("TUN TCP cleanup reset timed out after primary error");
            }
        }
        return result;
    }
    match tokio::time::timeout(cleanup_budget, stream.close()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "TUN TCP graceful stream close failed; resetting stream");
            match tokio::time::timeout(cleanup_budget, stream.reset()).await {
                Ok(Ok(())) => {}
                Ok(Err(re)) => {
                    tracing::debug!(error = %re, "TUN TCP fallback reset failed after close error");
                }
                Err(_) => {
                    tracing::warn!("TUN TCP fallback reset timed out after close error");
                }
            }
            Err(match e {
                leshiy_client::error::ClientError::Io(io) => io,
                other => to_io(other),
            })
        }
        Err(_) => {
            tracing::warn!("TUN TCP graceful stream close timed out; resetting stream");
            match tokio::time::timeout(cleanup_budget, stream.reset()).await {
                Ok(Ok(())) => {}
                Ok(Err(re)) => {
                    tracing::debug!(
                        error = %re,
                        "TUN TCP fallback reset failed after close timeout"
                    );
                }
                Err(_) => {
                    tracing::warn!("TUN TCP fallback reset timed out after close timeout");
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TUN TCP stream close timed out",
            ))
        }
    }
}

async fn pump_udp(
    tunnel: Arc<dyn Tunnel>,
    dst: SocketAddr,
    flow: ipstack::IpStackUdpStream,
    counters: Arc<ByteCounters>,
    suppress_aaaa: bool,
) -> std::io::Result<()> {
    relay_udp(tunnel, dst, flow, &counters, suppress_aaaa).await
}

async fn recv_optional_datagram(
    assoc: &mut Option<Box<dyn leshiy_client::DatagramFlow>>,
) -> leshiy_client::Result<Option<bytes::Bytes>> {
    match assoc.as_mut() {
        Some(a) => a.recv_datagram().await,
        None => std::future::pending().await,
    }
}

/// Bidirectional UDP relay between a device flow and a tunnel datagram association.
///
/// When `suppress_aaaa` is `true` and `dst.port() == 53`, well-formed single-question DNS
/// `AAAA` queries are answered locally in 0 RTT with an empty `NOERROR` reply without opening
/// a tunnel association. Non-`AAAA` queries on the same socket lazily open the tunnel
/// association and pass through untouched.
async fn relay_udp<F>(
    tunnel: Arc<dyn Tunnel>,
    dst: SocketAddr,
    mut flow: F,
    counters: &ByteCounters,
    suppress_aaaa: bool,
) -> std::io::Result<()>
where
    F: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let intercept_dns = suppress_aaaa && dst.port() == crate::dns_guard::DNS_PORT;
    let mut assoc: Option<Box<dyn leshiy_client::DatagramFlow>> = if intercept_dns {
        None
    } else {
        Some(tunnel.open_datagram(&target_of(dst)).await.map_err(to_io)?)
    };
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            inbound = recv_optional_datagram(&mut assoc), if assoc.is_some() => match inbound {
                Ok(Some(b)) => {
                    if b.is_empty() {
                        // Preserve genuine 0-byte UDP datagrams without breaking the relay loop
                        // (R4-05 / N8): tokio's `write_all(&[])` is a no-op, whereas `write(&[])`
                        // invokes `IpStackUdpStream::poll_write(&[])` to emit the 0-byte packet.
                        let _ = flow.write(&[]).await?;
                    } else {
                        counters.add_down(b.len() as u64);
                        flow.write_all(&b).await?;
                    }
                }
                Ok(None) | Err(_) => break,
            },
            r = flow.read(&mut buf) => {
                let n = r?;
                if n == 0 {
                    break;
                }
                if intercept_dns
                    && let Some(reply) = crate::dns_guard::synthesize_empty_aaaa_response(&buf[..n])
                {
                    tracing::trace!(
                        %dst,
                        "synthesized empty NOERROR reply for AAAA query on IPv4-only VPN"
                    );
                    flow.write_all(&reply).await?;
                    continue;
                }
                let a = match assoc.as_mut() {
                    Some(a) => a,
                    None => {
                        let opened = tunnel.open_datagram(&target_of(dst)).await.map_err(to_io)?;
                        assoc.insert(opened)
                    }
                };
                counters.add_up(n as u64);
                a.send(bytes::Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .map_err(to_io)?;
            }
            _ = tokio::time::sleep(UDP_IDLE) => break,
        }
    }
    if let Some(mut a) = assoc {
        let _ = a.close().await;
    }
    Ok(())
}

fn to_io<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_string_ipv4_is_host_port() {
        let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
        assert_eq!(target_of(dst), "1.2.3.4:443");
    }

    #[test]
    fn target_string_ipv6_is_bracketed() {
        let dst: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(target_of(dst), "[2001:db8::1]:443");
    }

    #[test]
    fn default_mtu_is_aegis_safe_1340() {
        assert_eq!(AEGIS_SAFE_MTU, 1340);
        assert_eq!(TunConfig::default().mtu, AEGIS_SAFE_MTU);
    }

    #[test]
    fn default_split_is_empty_exclude() {
        let c = TunConfig::default();
        assert!(c.split.is_empty());
        assert_eq!(c.split.base_mode, leshiy_client::SplitMode::Exclude);
    }

    #[test]
    fn default_is_ipv4_only_with_killswitch() {
        // Dual-stack is opt-in: the default session is IPv4-only (Exclude base), so DNS is forced
        // and IPv6 is fail-closed by the kill-switch rather than carried through the tunnel.
        let c = TunConfig::default();
        assert_eq!(c.tun_addr6, None);
        assert_eq!(c.kill_switch, KillSwitchMode::Session);
        assert_eq!(c.ipv6_policy, Ipv6Policy::Ipv4Only);
        assert!(c.force_dns());
        assert!(c.ipv6_killswitch());
    }

    #[test]
    fn opt_in_ipv6_carries_v6_and_drops_killswitch() {
        // Explicitly opting into dual-stack assigns the TUN's v6 ULA and, under the Exclude base,
        // carries IPv6 through the tunnel (no kill-switch).
        let c = TunConfig::default().with_ipv6();
        assert_eq!(c.tun_addr6, Some(TunConfig::default_tun_addr6()));
        assert_eq!(c.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert!(c.force_dns());
        assert!(!c.ipv6_killswitch());
    }

    #[test]
    fn ipv4_only_applies_killswitch() {
        // Without a v6 TUN address, IPv6 is fail-closed under an Exclude base.
        let c = TunConfig {
            tun_addr6: None,
            ..TunConfig::default()
        };
        assert!(c.ipv6_killswitch());
    }

    #[test]
    fn include_mode_disables_dns_and_ipv6_killswitch() {
        use leshiy_client::{SplitMode, SplitPlan};
        let c = TunConfig {
            split: SplitPlan {
                base_mode: SplitMode::Include,
                ..Default::default()
            },
            ..TunConfig::default()
        };
        assert!(!c.force_dns());
        assert!(!c.ipv6_killswitch());
    }

    use async_trait::async_trait;
    use leshiy_client::Result as ClientResult;

    /// Fake tunnel stream: `recv` yields `to_return` once (then EOF), `send` is discarded.
    struct FakeStream {
        to_return: std::sync::Mutex<Option<bytes::Bytes>>,
        /// When true, `recv` never resolves — used to isolate the upload direction.
        recv_pends: bool,
    }

    #[async_trait]
    impl ProxyStream for FakeStream {
        async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
            Ok(())
        }
        async fn recv(&self) -> ClientResult<bytes::Bytes> {
            if self.recv_pends {
                std::future::pending::<()>().await;
            }
            // Some(bytes) once, then an empty chunk which callers treat as EOF.
            Ok(self.to_return.lock().unwrap().take().unwrap_or_default())
        }
        async fn close(&self) -> ClientResult<()> {
            Ok(())
        }
    }

    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct BlockedSend {
        sending: tokio::sync::Notify,
        release: Arc<tokio::sync::Notify>,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    #[async_trait]
    impl ProxyStream for BlockedSend {
        async fn send(&self, data: bytes::Bytes) -> ClientResult<()> {
            // A partial write before blocking catches accidental cancellation/retry.
            self.sent.lock().unwrap().extend_from_slice(&data[..1]);
            self.sending.notify_one();
            self.release.notified().await;
            self.sent.lock().unwrap().extend_from_slice(&data[1..]);
            Ok(())
        }
        async fn recv(&self) -> ClientResult<bytes::Bytes> {
            self.sending.notified().await;
            Ok(bytes::Bytes::from_static(b"reply"))
        }
        async fn close(&self) -> ClientResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn blocked_upload_does_not_block_download() {
        let (client, mut peer) = tokio::io::duplex(64);
        let release = Arc::new(tokio::sync::Notify::new());
        let sent = Arc::new(Mutex::new(Vec::new()));
        let stream = BlockedSend {
            sending: tokio::sync::Notify::new(),
            release: release.clone(),
            sent: sent.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let peer = async {
                peer.write_all(b"request").await.unwrap();
                let mut reply = [0; 5];
                peer.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"reply");
                assert_eq!(&*sent.lock().unwrap(), b"r");
                release.notify_one();
                peer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(relay_tcp(client, Box::new(stream), &counters), peer);
            result.unwrap();
        })
        .await
        .expect("blocked upload prevented reverse progress");
        assert_eq!(counters.totals(), (7, 5));
        assert_eq!(&*sent.lock().unwrap(), b"request");
    }

    struct DownloadBlocked {
        incoming: Mutex<Option<bytes::Bytes>>,
        sent: Arc<Mutex<Vec<u8>>>,
    }
    #[async_trait]
    impl ProxyStream for DownloadBlocked {
        async fn send(&self, data: bytes::Bytes) -> ClientResult<()> {
            self.sent.lock().unwrap().extend_from_slice(&data);
            Ok(())
        }
        async fn recv(&self) -> ClientResult<bytes::Bytes> {
            let chunk = self.incoming.lock().unwrap().take();
            if let Some(chunk) = chunk {
                return Ok(chunk);
            }
            std::future::pending().await
        }
        async fn close(&self) -> ClientResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn blocked_download_does_not_block_upload() {
        // The download chunk exceeds the entire local socket capacity. Do not drain
        // it until the upload has crossed the tunnel boundary.
        let (client, mut peer) = tokio::io::duplex(8);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let fake = DownloadBlocked {
            incoming: Mutex::new(Some(bytes::Bytes::from_static(
                b"download larger than socket",
            ))),
            sent: sent.clone(),
        };
        let counters = Arc::new(ByteCounters::new());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let peer_work = async {
                while counters.totals().1 == 0 {
                    tokio::task::yield_now().await;
                }
                peer.write_all(b"request").await.unwrap();
                while sent.lock().unwrap().is_empty() {
                    tokio::task::yield_now().await;
                }
                assert_eq!(&*sent.lock().unwrap(), b"request");
                let mut data = [0; 27];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"download larger than socket");
                peer.shutdown().await.unwrap();
            };
            let (result, ()) =
                tokio::join!(relay_tcp(client, Box::new(fake), &counters), peer_work);
            result.unwrap();
        })
        .await
        .expect("blocked download prevented reverse progress");
        assert_eq!(counters.totals(), (7, 27));
    }

    #[tokio::test]
    async fn relay_counts_upload_bytes() {
        use tokio::io::AsyncWriteExt;
        let counters = ByteCounters::new();
        // Test holds one duplex end; the relay reads the other as its `flow`.
        let (mut near, far) = tokio::io::duplex(64);
        near.write_all(b"hello").await.unwrap(); // 5 bytes device→tunnel (up)
        near.shutdown().await.unwrap(); // EOF so the relay's flow.read returns 0 → break
        let stream = Box::new(FakeStream {
            to_return: std::sync::Mutex::new(None),
            recv_pends: true, // no download traffic in this test
        });
        relay_tcp(far, stream, &counters).await.unwrap();
        assert_eq!(counters.totals(), (5, 0));
    }

    #[tokio::test]
    async fn relay_counts_download_bytes() {
        let counters = ByteCounters::new();
        // Keep `near` alive (unread) so the relay's flow.read stays pending; the loop ends
        // when the fake stream returns its one chunk and then an empty (EOF) Vec.
        let (_near, far) = tokio::io::duplex(64);
        let stream = Box::new(FakeStream {
            to_return: std::sync::Mutex::new(Some(bytes::Bytes::from_static(b"world!"))), // 6 bytes tunnel→device (down)
            recv_pends: false,
        });
        relay_tcp(far, stream, &counters).await.unwrap();
        assert_eq!(counters.totals(), (0, 6));
    }

    #[tokio::test]
    async fn relay_tcp_propagates_stream_recv_error_not_silent_eof() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct RecvErrStream {
            reset_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for RecvErrStream {
            async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                Err(leshiy_client::error::ClientError::ConnectFailed)
            }
            async fn close(&self) -> ClientResult<()> {
                Ok(())
            }
            async fn reset(&self) -> ClientResult<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
        }
        let counters = ByteCounters::new();
        let (_near, far) = tokio::io::duplex(64);
        let reset_called = Arc::new(AtomicBool::new(false));
        let stream = Box::new(RecvErrStream {
            reset_called: reset_called.clone(),
        });
        let err = relay_tcp(far, stream, &counters)
            .await
            .expect_err("TUN relay_tcp must NOT treat ProxyStream::recv Err as clean EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert!(reset_called.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn relay_tcp_half_close_preserves_slow_tun_tail_and_delivers_eof() {
        struct SlowServerStream {
            chunks: Mutex<std::collections::VecDeque<bytes::Bytes>>,
        }
        #[async_trait]
        impl ProxyStream for SlowServerStream {
            async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                Ok(self.chunks.lock().unwrap().pop_front().unwrap_or_default())
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                Ok(())
            }
            async fn close(&self) -> ClientResult<()> {
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        // Tiny duplex simulates an artificially slow TUN reader while the server emits its
        // final blocks and immediately signals FIN.
        let (mut near, far) = tokio::io::duplex(1024);
        let expected: Vec<u8> = (0..65_536usize)
            .map(|i| ((i * 7 + 5) & 0xff) as u8)
            .collect();
        let mut q = std::collections::VecDeque::new();
        for c in expected.chunks(8192) {
            q.push_back(bytes::Bytes::copy_from_slice(c));
        }
        let stream = Box::new(SlowServerStream {
            chunks: Mutex::new(q),
        });
        let counters = ByteCounters::new();

        let reader_task = tokio::spawn(async move {
            near.shutdown().await.unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = near.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            got
        });

        relay_tcp(far, stream, &counters).await.unwrap();
        let got = reader_task.await.unwrap();
        assert_eq!(got, expected);
        assert_eq!(counters.totals(), (0, expected.len() as u64));
    }

    struct ShutdownBehaviorFlow {
        inner: tokio::io::DuplexStream,
        shutdown_mode: ShutdownMode,
    }

    #[derive(Clone, Copy)]
    enum ShutdownMode {
        PendingForever,
        BrokenPipe,
    }

    impl AsyncRead for ShutdownBehaviorFlow {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ShutdownBehaviorFlow {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.shutdown_mode {
                ShutdownMode::PendingForever => std::task::Poll::Pending,
                ShutdownMode::BrokenPipe => std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "ipstack local TCP already closed",
                ))),
            }
        }
    }

    #[tokio::test]
    async fn relay_tcp_variant_a_local_eof_with_pending_shutdown_write_times_out_and_resets() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct PendingShutdownWriteStream {
            reset_called: Arc<AtomicBool>,
            close_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for PendingShutdownWriteStream {
            async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                std::future::pending().await
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                std::future::pending().await
            }
            async fn close(&self) -> ClientResult<()> {
                self.close_called.store(true, Ordering::Release);
                Ok(())
            }
            async fn reset(&self) -> ClientResult<()> {
                self.reset_called.store(true, Ordering::Release);
                Err(leshiy_client::error::ClientError::ConnectFailed)
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let (mut near, far) = tokio::io::duplex(64);
        near.write_all(b"req").await.unwrap();
        near.shutdown().await.unwrap(); // local EOF arrives first while shutdown_write pends

        let reset_called = Arc::new(AtomicBool::new(false));
        let close_called = Arc::new(AtomicBool::new(false));
        let stream = Box::new(PendingShutdownWriteStream {
            reset_called: reset_called.clone(),
            close_called: close_called.clone(),
        });
        let counters = ByteCounters::new();

        let res = tokio::time::timeout(
            Duration::from_secs(1),
            relay_tcp_with_limits(
                far,
                stream,
                &counters,
                Duration::from_millis(50),
                Duration::from_millis(200),
            ),
        )
        .await
        .expect("Variant A: pending shutdown_write after local EOF must not hang");

        let err = res.expect_err("Variant A must return TimedOut error");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(reset_called.load(Ordering::Acquire));
        assert!(!close_called.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn relay_tcp_variant_b_remote_eof_with_pending_or_broken_pipe_local_shutdown() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct EofStream {
            half_close: bool,
            chunk: Mutex<Option<bytes::Bytes>>,
            reset_called: Arc<AtomicBool>,
            close_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for EofStream {
            async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                Ok(self.chunk.lock().unwrap().take().unwrap_or_default())
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                Ok(())
            }
            async fn close(&self) -> ClientResult<()> {
                self.close_called.store(true, Ordering::Release);
                Ok(())
            }
            async fn reset(&self) -> ClientResult<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                self.half_close
            }
        }

        // B1: Pending local poll_shutdown (simulates ipstack 1.0.0 missed waker) in both modes.
        for half_close in [true, false] {
            let (_near, far) = tokio::io::duplex(64);
            let flow = ShutdownBehaviorFlow {
                inner: far,
                shutdown_mode: ShutdownMode::PendingForever,
            };
            let reset_called = Arc::new(AtomicBool::new(false));
            let close_called = Arc::new(AtomicBool::new(false));
            let stream = Box::new(EofStream {
                half_close,
                chunk: Mutex::new(Some(bytes::Bytes::from_static(b"tail"))),
                reset_called: reset_called.clone(),
                close_called: close_called.clone(),
            });
            let counters = ByteCounters::new();

            let res = tokio::time::timeout(
                Duration::from_secs(1),
                relay_tcp_with_limits(
                    flow,
                    stream,
                    &counters,
                    Duration::from_millis(50),
                    Duration::from_millis(200),
                ),
            )
            .await
            .expect("Variant B1: pending local poll_shutdown must be bounded by timeout");

            let err = res.expect_err("Variant B1 must propagate TimedOut error");
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(reset_called.load(Ordering::Acquire));
            assert!(!close_called.load(Ordering::Acquire));
        }

        // B2: BrokenPipe from local poll_shutdown must propagate (never swallowed) in both modes.
        for half_close in [true, false] {
            let (_near, far) = tokio::io::duplex(64);
            let flow = ShutdownBehaviorFlow {
                inner: far,
                shutdown_mode: ShutdownMode::BrokenPipe,
            };
            let reset_called = Arc::new(AtomicBool::new(false));
            let close_called = Arc::new(AtomicBool::new(false));
            let stream = Box::new(EofStream {
                half_close,
                chunk: Mutex::new(None),
                reset_called: reset_called.clone(),
                close_called: close_called.clone(),
            });
            let counters = ByteCounters::new();

            let err = relay_tcp_with_limits(
                flow,
                stream,
                &counters,
                Duration::from_millis(50),
                Duration::from_millis(200),
            )
            .await
            .expect_err("Variant B2: BrokenPipe from writer.shutdown() must propagate");

            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(reset_called.load(Ordering::Acquire));
            assert!(!close_called.load(Ordering::Acquire));
        }
    }

    #[tokio::test]
    async fn relay_tcp_variant_c_local_fin_receives_delayed_large_response_over_small_buffer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct DelayedReplyStream {
            sent: Arc<Mutex<Vec<u8>>>,
            fin_seen: Arc<AtomicBool>,
            fin_notify: Arc<tokio::sync::Notify>,
            chunks: Mutex<std::collections::VecDeque<bytes::Bytes>>,
            reset_called: Arc<AtomicBool>,
            close_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for DelayedReplyStream {
            async fn send(&self, data: bytes::Bytes) -> ClientResult<()> {
                self.sent.lock().unwrap().extend_from_slice(&data);
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                while !self.fin_seen.load(Ordering::Acquire) {
                    self.fin_notify.notified().await;
                }
                if !self.chunks.lock().unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Ok(self.chunks.lock().unwrap().pop_front().unwrap_or_default())
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                self.fin_seen.store(true, Ordering::Release);
                self.fin_notify.notify_waiters();
                Ok(())
            }
            async fn close(&self) -> ClientResult<()> {
                self.close_called.store(true, Ordering::Release);
                Ok(())
            }
            async fn reset(&self) -> ClientResult<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        let (mut near, far) = tokio::io::duplex(2048);
        let expected: Vec<u8> = (0..(64 * 1024 + 17))
            .map(|i| ((i * 13 + 3) & 0xff) as u8)
            .collect();
        let mut q = std::collections::VecDeque::new();
        for c in expected.chunks(8192) {
            q.push_back(bytes::Bytes::copy_from_slice(c));
        }

        let sent = Arc::new(Mutex::new(Vec::new()));
        let reset_called = Arc::new(AtomicBool::new(false));
        let close_called = Arc::new(AtomicBool::new(false));
        let stream = Box::new(DelayedReplyStream {
            sent: sent.clone(),
            fin_seen: Arc::new(AtomicBool::new(false)),
            fin_notify: Arc::new(tokio::sync::Notify::new()),
            chunks: Mutex::new(q),
            reset_called: reset_called.clone(),
            close_called: close_called.clone(),
        });
        let counters = ByteCounters::new();

        let peer = tokio::spawn(async move {
            near.write_all(b"POST /delayed").await.unwrap();
            near.shutdown().await.unwrap();
            let mut got = Vec::new();
            near.read_to_end(&mut got).await.unwrap();
            got
        });

        relay_tcp_with_limits(
            far,
            stream,
            &counters,
            Duration::from_millis(500),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let got = peer.await.unwrap();
        assert_eq!(got, expected);
        assert_eq!(&*sent.lock().unwrap(), b"POST /delayed");
        assert_eq!(counters.totals(), (13, expected.len() as u64));
        assert!(close_called.load(Ordering::Acquire));
        assert!(!reset_called.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn relay_tcp_rst_abort_preserves_error_and_accounts_only_written_bytes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct ResetErrorStream {
            chunk: Mutex<Option<bytes::Bytes>>,
            reset_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for ResetErrorStream {
            async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                match self.chunk.lock().unwrap().take() {
                    Some(b) => Ok(b),
                    None => Err(leshiy_client::error::ClientError::ConnectFailed),
                }
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                Ok(())
            }
            async fn close(&self) -> ClientResult<()> {
                Ok(())
            }
            async fn reset(&self) -> ClientResult<()> {
                self.reset_called.store(true, Ordering::Release);
                Err(leshiy_client::error::ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "cleanup reset also failed",
                )))
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        // Case 1: peer drops mid-write on an 8-byte duplex while 27 bytes are written ->
        // preserves original BrokenPipe (even when reset() fails) and accounts ONLY the 8 bytes
        // that actually succeeded rather than blindly accounting all 27.
        let (near, far) = tokio::io::duplex(8);
        let reset_called = Arc::new(AtomicBool::new(false));
        let stream = Box::new(ResetErrorStream {
            chunk: Mutex::new(Some(bytes::Bytes::from_static(
                b"download larger than socket",
            ))),
            reset_called: reset_called.clone(),
        });
        let counters = ByteCounters::new();
        let drop_peer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(near);
        });
        let err = relay_tcp_with_limits(
            far,
            stream,
            &counters,
            Duration::from_millis(200),
            Duration::from_secs(2),
        )
        .await
        .expect_err("mid-write peer drop must return BrokenPipe");
        drop_peer.await.unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(reset_called.load(Ordering::Acquire));
        assert_eq!(
            counters.totals().1,
            8,
            "must account only the 8 bytes actually written before BrokenPipe"
        );

        // Case 2: normal bidirectional idle stream before first EOF must NOT time out even when
        // idle longer than `idle_limit`.
        struct EchoTwoWay {
            tx: tokio::sync::mpsc::UnboundedSender<bytes::Bytes>,
            rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<bytes::Bytes>>,
        }
        #[async_trait]
        impl ProxyStream for EchoTwoWay {
            async fn send(&self, data: bytes::Bytes) -> ClientResult<()> {
                let _ = self.tx.send(data);
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                Ok(self.rx.lock().await.recv().await.unwrap_or_default())
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                let _ = self.tx.send(bytes::Bytes::new());
                Ok(())
            }
            async fn close(&self) -> ClientResult<()> {
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (mut near2, far2) = tokio::io::duplex(64);
        let counters2 = ByteCounters::new();
        let peer2 = tokio::spawn(async move {
            near2.write_all(b"ping1").await.unwrap();
            let mut b1 = [0u8; 5];
            near2.read_exact(&mut b1).await.unwrap();
            assert_eq!(&b1, b"ping1");
            // Idle longer than idle_limit (40ms) BEFORE any EOF!
            tokio::time::sleep(Duration::from_millis(100)).await;
            near2.write_all(b"ping2").await.unwrap();
            let mut b2 = [0u8; 5];
            near2.read_exact(&mut b2).await.unwrap();
            assert_eq!(&b2, b"ping2");
            near2.shutdown().await.unwrap();
            let mut eof = [0u8; 1];
            assert_eq!(near2.read(&mut eof).await.unwrap(), 0);
        });
        relay_tcp_with_limits(
            far2,
            Box::new(EchoTwoWay {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }),
            &counters2,
            Duration::from_millis(40),
            Duration::from_millis(400),
        )
        .await
        .expect("normal bidirectional idle before first EOF must not time out");
        peer2.await.unwrap();
        assert_eq!(counters2.totals(), (10, 10));
    }

    #[test]
    fn clamp_tun_mtu_enforces_safe_bounds() {
        assert_eq!(AEGIS_SAFE_MTU, 1340);
        assert_eq!(MIN_TUN_MTU, 1280);
        assert_eq!(MAX_TUN_MTU, 1420);
        assert_eq!(clamp_tun_mtu(0), MIN_TUN_MTU);
        assert_eq!(clamp_tun_mtu(576), MIN_TUN_MTU);
        assert_eq!(clamp_tun_mtu(1280), 1280);
        assert_eq!(clamp_tun_mtu(1340), 1340);
        assert_eq!(clamp_tun_mtu(1400), 1400);
        assert_eq!(clamp_tun_mtu(1420), 1420);
        assert_eq!(clamp_tun_mtu(1500), MAX_TUN_MTU);
        assert_eq!(clamp_tun_mtu(9000), MAX_TUN_MTU);
    }

    #[test]
    fn default_vs_aegis_default_config() {
        let d = TunConfig::default();
        assert_eq!(d.mtu, AEGIS_SAFE_MTU);
        assert_eq!(d.kill_switch, KillSwitchMode::Session);
        assert_eq!(d.ipv6_policy, Ipv6Policy::Ipv4Only);
        assert!(!d.suppress_aaaa_when_v4_only);
        assert!(!d.should_suppress_aaaa());

        let aegis = TunConfig::aegis_default();
        assert_eq!(aegis.mtu, AEGIS_SAFE_MTU);
        assert!(aegis.suppress_aaaa_when_v4_only);
        assert_eq!(aegis.tun_addr6, None);
        assert!(aegis.should_suppress_aaaa());

        // Enabling IPv6 dual-stack automatically disables AAAA suppression.
        let aegis_v6 = TunConfig::aegis_default().with_ipv6();
        assert!(aegis_v6.suppress_aaaa_when_v4_only);
        assert!(!aegis_v6.should_suppress_aaaa());
    }

    #[test]
    fn tun_config_honors_all_ipv6_policies_and_legacy_tun_addr6() {
        use leshiy_client::{SplitMode, SplitPlan};

        // Legacy struct-literal caller setting tun_addr6 with ..TunConfig::default()
        let legacy_v6 = TunConfig {
            tun_addr6: Some(TunConfig::default_tun_addr6()),
            suppress_aaaa_when_v4_only: true,
            ..TunConfig::default()
        };
        assert_eq!(legacy_v6.effective_ipv6_policy(), Ipv6Policy::DualStackVpn);
        assert!(!legacy_v6.ipv6_killswitch());
        assert!(!legacy_v6.should_suppress_aaaa());

        // BlockIpv6 always enables kill-switch & suppresses AAAA even in Include mode or with tun_addr6.
        let blocked = TunConfig {
            split: SplitPlan {
                base_mode: SplitMode::Include,
                ..Default::default()
            },
            tun_addr6: Some(TunConfig::default_tun_addr6()),
            suppress_aaaa_when_v4_only: true,
            ipv6_policy: Ipv6Policy::BlockIpv6,
            ..TunConfig::default()
        };
        assert_eq!(blocked.effective_tun_addr6(), None);
        assert!(blocked.ipv6_killswitch());
        assert!(blocked.should_suppress_aaaa());

        // Auto without v6 gateway fails closed and suppresses AAAA.
        let auto_no_gw = TunConfig {
            suppress_aaaa_when_v4_only: true,
            ipv6_policy: Ipv6Policy::Auto,
            orig_gateway6: None,
            ..TunConfig::default()
        };
        assert_eq!(auto_no_gw.effective_tun_addr6(), None);
        assert!(auto_no_gw.ipv6_killswitch());
        assert!(auto_no_gw.should_suppress_aaaa());

        // Auto with v6 gateway carries IPv6 and disables AAAA suppression.
        let auto_with_gw = TunConfig {
            suppress_aaaa_when_v4_only: true,
            ipv6_policy: Ipv6Policy::Auto,
            orig_gateway6: Some("fe80::1".parse().unwrap()),
            ..TunConfig::default()
        };
        assert_eq!(
            auto_with_gw.effective_tun_addr6(),
            Some(TunConfig::default_tun_addr6())
        );
        assert!(!auto_with_gw.ipv6_killswitch());
        assert!(!auto_with_gw.should_suppress_aaaa());

        // AlwaysOn and Strict force DNS + IPv6 kill-switch even under Include base.
        for mode in [KillSwitchMode::AlwaysOn, KillSwitchMode::Strict] {
            let ks = TunConfig {
                split: SplitPlan {
                    base_mode: SplitMode::Include,
                    ..Default::default()
                },
                kill_switch: mode,
                ..TunConfig::default()
            };
            assert!(ks.force_dns(), "{mode:?} must force DNS");
            assert!(ks.ipv6_killswitch(), "{mode:?} must enable v6 kill-switch");
        }
    }

    fn make_dns_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
        q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        q.extend_from_slice(&[0; 6]); // AN/NS/AR = 0
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
        q
    }

    struct RecordingDatagramFlow {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        reply: Option<bytes::Bytes>,
    }

    #[async_trait]
    impl leshiy_client::DatagramFlow for RecordingDatagramFlow {
        async fn send(&mut self, data: bytes::Bytes) -> ClientResult<()> {
            self.sent.lock().unwrap().push(data.to_vec());
            Ok(())
        }
        async fn recv(&mut self) -> ClientResult<bytes::Bytes> {
            match self.reply.take() {
                Some(b) => Ok(b),
                None => std::future::pending().await,
            }
        }
        async fn close(&mut self) -> ClientResult<()> {
            Ok(())
        }
    }

    struct RecordingUdpTunnel {
        opens: Arc<std::sync::atomic::AtomicUsize>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        reply: Mutex<Option<bytes::Bytes>>,
    }

    #[async_trait]
    impl Tunnel for RecordingUdpTunnel {
        async fn open(&self, _target: &str) -> ClientResult<Box<dyn ProxyStream>> {
            Err(leshiy_client::ClientError::ConnectFailed)
        }
        async fn open_datagram(
            &self,
            _target: &str,
        ) -> ClientResult<Box<dyn leshiy_client::DatagramFlow>> {
            self.opens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(RecordingDatagramFlow {
                sent: self.sent.clone(),
                reply: self.reply.lock().unwrap().take(),
            }))
        }
        async fn closed(&self) {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn relay_udp_synthesizes_aaaa_without_opening_tunnel() {
        let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let tunnel = Arc::new(RecordingUdpTunnel {
            opens: opens.clone(),
            sent: sent.clone(),
            reply: Mutex::new(None),
        });
        let counters = ByteCounters::new();
        let (mut device_end, relay_end) = tokio::io::duplex(512);
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        let query = make_dns_query(0x4242, "instagram.com", 28);
        let peer_task = async {
            device_end.write_all(&query).await.unwrap();
            let mut reply = vec![0u8; query.len()];
            device_end.read_exact(&mut reply).await.unwrap();
            device_end.shutdown().await.unwrap();
            reply
        };

        let (res, reply) = tokio::join!(
            relay_udp(tunnel, dst, relay_end, &counters, true),
            peer_task
        );
        res.unwrap();

        // Answered locally: zero tunnel datagram opens, zero tunneled bytes.
        assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(sent.lock().unwrap().is_empty());
        assert_eq!(counters.totals(), (0, 0));

        // Verify RFC 1035 empty NOERROR reply fields.
        assert_eq!(&reply[0..2], &[0x42, 0x42]);
        let flags = u16::from_be_bytes([reply[2], reply[3]]);
        assert_ne!(flags & 0x8000, 0, "QR must be 1");
        assert_eq!(flags & 0x000F, 0, "RCODE must be NOERROR (0)");
        assert_eq!(u16::from_be_bytes([reply[4], reply[5]]), 1); // QDCOUNT=1
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0); // ANCOUNT=0
        assert_eq!(&reply[12..], &query[12..]);
    }

    #[tokio::test]
    async fn relay_udp_forwards_a_query_untouched_when_suppress_aaaa_enabled() {
        let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let upstream_reply = b"fake-a-response";
        let tunnel = Arc::new(RecordingUdpTunnel {
            opens: opens.clone(),
            sent: sent.clone(),
            reply: Mutex::new(Some(bytes::Bytes::from_static(upstream_reply))),
        });
        let counters = ByteCounters::new();
        let (mut device_end, relay_end) = tokio::io::duplex(512);
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();

        let a_query = make_dns_query(0x5555, "instagram.com", 1);
        let peer_task = async {
            device_end.write_all(&a_query).await.unwrap();
            let mut reply = vec![0u8; upstream_reply.len()];
            device_end.read_exact(&mut reply).await.unwrap();
            device_end.shutdown().await.unwrap();
            reply
        };

        let (res, reply) = tokio::join!(
            relay_udp(tunnel, dst, relay_end, &counters, true),
            peer_task
        );
        res.unwrap();

        assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(*sent.lock().unwrap(), vec![a_query.clone()]);
        assert_eq!(reply, upstream_reply);
        assert_eq!(
            counters.totals(),
            (a_query.len() as u64, upstream_reply.len() as u64)
        );
    }

    #[tokio::test]
    async fn relay_udp_forwards_aaaa_when_disabled_or_non_dns_port() {
        for (port, suppress_aaaa) in [(53u16, false), (5353u16, true)] {
            let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let sent = Arc::new(Mutex::new(Vec::new()));
            let tunnel = Arc::new(RecordingUdpTunnel {
                opens: opens.clone(),
                sent: sent.clone(),
                reply: Mutex::new(None),
            });
            let counters = ByteCounters::new();
            let (mut device_end, relay_end) = tokio::io::duplex(512);
            let dst: SocketAddr = format!("1.1.1.1:{port}").parse().unwrap();

            let aaaa_query = make_dns_query(0x7777, "telegram.org", 28);
            let peer_task = async {
                device_end.write_all(&aaaa_query).await.unwrap();
                device_end.shutdown().await.unwrap();
            };

            let (res, ()) = tokio::join!(
                relay_udp(tunnel, dst, relay_end, &counters, suppress_aaaa),
                peer_task
            );
            res.unwrap();

            assert_eq!(opens.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(*sent.lock().unwrap(), vec![aaaa_query]);
        }
    }

    #[derive(Default)]
    struct RecordingServerSyncController {
        server_updates: Mutex<
            Vec<(
                Option<crate::route_plan::ServerException>,
                crate::route_plan::ServerException,
            )>,
        >,
        added_servers: Mutex<Vec<crate::route_plan::ServerException>>,
        via_tun_removed: Mutex<Vec<crate::route_plan::Cidr>>,
        fail_updates: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl RouteController for RecordingServerSyncController {
        async fn add_bypass(&self, _cidr: &crate::route_plan::Cidr) -> std::io::Result<()> {
            Ok(())
        }
        async fn remove_bypass(&self, _cidr: &crate::route_plan::Cidr) -> std::io::Result<()> {
            Ok(())
        }
        async fn add_via_tun(&self, _cidr: &crate::route_plan::Cidr) -> std::io::Result<()> {
            Ok(())
        }
        async fn remove_via_tun(&self, cidr: &crate::route_plan::Cidr) -> std::io::Result<()> {
            self.via_tun_removed.lock().unwrap().push(*cidr);
            Ok(())
        }
        async fn add_server_exception(
            &self,
            active: &crate::route_plan::ServerException,
        ) -> std::io::Result<()> {
            if self.fail_updates.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("injected controller sync failure"));
            }
            self.added_servers.lock().unwrap().push(active.clone());
            Ok(())
        }
        async fn update_server_exception(
            &self,
            removed: Option<&crate::route_plan::ServerException>,
            active: &crate::route_plan::ServerException,
        ) -> std::io::Result<()> {
            if self.fail_updates.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("injected controller sync failure"));
            }
            self.server_updates
                .lock()
                .unwrap()
                .push((removed.cloned(), active.clone()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn server_ip_sync_updates_route_plan_and_controller_without_leaks_or_loops() {
        use crate::route_plan::{Cidr, ServerException};
        use leshiy_client::SplitMode;

        let initial_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let next_v4: IpAddr = "198.51.100.42".parse().unwrap();
        let next_v6: IpAddr = "2001:db8::99".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let gw6: IpAddr = "fe80::1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let conflict_host = Cidr {
            addr: next_v4,
            prefix: 32,
        };
        let mut plan = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[conflict_host],
            &[],
            initial_ip,
            gw4,
            Some(gw6),
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap();

        let ctrl = Arc::new(RecordingServerSyncController::default());
        let (tx, mut rx) = tokio::sync::watch::channel(Some(initial_ip));

        let ctrl_clone = ctrl.clone();
        let sync_task = tokio::spawn(async move {
            sync_server_ip_loop(&mut plan, &*ctrl_clone, &mut rx).await;
            plan
        });

        // 1. Publishing the same IP or None must be a no-op (no churn / no loops).
        tx.send(Some(initial_ip)).unwrap();
        tx.send(None).unwrap();
        tokio::task::yield_now().await;
        assert!(ctrl.server_updates.lock().unwrap().is_empty());

        // 2. Publish new IPv4 server IP -> invokes update_server_exception with exact old/new
        //    ServerException and strips the conflicting host route from via_tun.
        tx.send(Some(next_v4)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctrl.server_updates.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("v4 server IP update should propagate");

        // 3. Duplicate send of next_v4 must NOT emit a second update.
        tx.send(Some(next_v4)).unwrap();
        tokio::task::yield_now().await;

        // 4. Switch to IPv6 server IP -> old next_v4 removed, active next_v6 installed via gw6.
        tx.send(Some(next_v6)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while ctrl.server_updates.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("v6 server IP update should propagate");

        // 5. Dropping sender terminates the sync loop cleanly.
        drop(tx);
        let final_plan = tokio::time::timeout(Duration::from_secs(2), sync_task)
            .await
            .expect("sync loop must terminate when watch sender drops")
            .unwrap();

        let updates = ctrl.server_updates.lock().unwrap();
        assert_eq!(updates.len(), 2);
        assert_eq!(
            updates[0],
            (
                Some(ServerException {
                    dest: Cidr {
                        addr: initial_ip,
                        prefix: 32
                    },
                    gateway: gw4,
                }),
                ServerException {
                    dest: Cidr {
                        addr: next_v4,
                        prefix: 32
                    },
                    gateway: gw4,
                },
            )
        );
        assert_eq!(
            updates[1],
            (
                Some(ServerException {
                    dest: Cidr {
                        addr: next_v4,
                        prefix: 32
                    },
                    gateway: gw4,
                }),
                ServerException {
                    dest: Cidr {
                        addr: next_v6,
                        prefix: 128
                    },
                    gateway: gw6,
                },
            )
        );
        assert_eq!(*ctrl.via_tun_removed.lock().unwrap(), vec![conflict_host]);
        assert!(!final_plan.via_tun.contains(&conflict_host));
        assert_eq!(
            final_plan.server_exception,
            ServerException {
                dest: Cidr {
                    addr: next_v6,
                    prefix: 128
                },
                gateway: gw6,
            }
        );
    }

    #[tokio::test]
    async fn server_ip_sync_keeps_route_plan_unchanged_on_controller_or_family_error() {
        let initial_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let next_v4: IpAddr = "198.51.100.42".parse().unwrap();
        let v6_no_gw: IpAddr = "2001:db8::99".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let mut plan = RoutePlan::full_tunnel(initial_ip, gw4, tun4).unwrap();
        let ctrl = RecordingServerSyncController::default();

        // FamilyMismatch (v6 server with no v6 gateway) -> error, plan stays on initial_ip.
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, v6_no_gw)
                .await
                .is_err()
        );
        assert_eq!(plan.server_exception.dest.addr, initial_ip);
        assert!(ctrl.server_updates.lock().unwrap().is_empty());

        // Controller failure -> error, plan stays on initial_ip so subsequent retry removes initial_ip.
        ctrl.fail_updates
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, next_v4)
                .await
                .is_err()
        );
        assert_eq!(plan.server_exception.dest.addr, initial_ip);

        // Retry once controller succeeds -> removes initial_ip cleanly (zero leaked routes).
        ctrl.fail_updates
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, next_v4)
                .await
                .unwrap()
        );
        assert_eq!(plan.server_exception.dest.addr, next_v4);
        let updates = ctrl.server_updates.lock().unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0.as_ref().map(|e| e.dest.addr), Some(initial_ip));
        assert_eq!(updates[0].1.dest.addr, next_v4);
    }

    #[tokio::test]
    async fn server_ip_sync_processes_initial_changed_value_on_startup() {
        let initial_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let already_switched: IpAddr = "198.51.100.77".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let mut plan = RoutePlan::full_tunnel(initial_ip, gw4, tun4).unwrap();
        let ctrl = RecordingServerSyncController::default();
        let (tx, mut rx) = tokio::sync::watch::channel(Some(already_switched));
        drop(tx);

        sync_server_ip_loop(&mut plan, &ctrl, &mut rx).await;

        assert_eq!(plan.server_exception.dest.addr, already_switched);
        let updates = ctrl.server_updates.lock().unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0.as_ref().map(|e| e.dest.addr), Some(initial_ip));
        assert_eq!(updates[0].1.dest.addr, already_switched);
    }

    #[test]
    fn strict_kill_switch_skips_exclude_domain_resolver_spawning() {
        let (inc, exc) = effective_resolver_domains(
            KillSwitchMode::Strict,
            vec!["work.example".into()],
            vec!["bank.example".into(), "direct.example".into()],
        );
        assert_eq!(inc, vec!["work.example"]);
        assert!(
            exc.is_empty(),
            "Strict kill-switch must drop all exclude domains before resolver spawn"
        );

        let (inc_only_exc, exc_only_exc) = effective_resolver_domains(
            KillSwitchMode::Strict,
            Vec::new(),
            vec!["bank.example".into()],
        );
        assert!(inc_only_exc.is_empty() && exc_only_exc.is_empty());

        let (inc_ao, exc_ao) = effective_resolver_domains(
            KillSwitchMode::AlwaysOn,
            Vec::new(),
            vec!["lan.local".into(), "bank.example".into()],
        );
        assert!(inc_ao.is_empty());
        assert_eq!(exc_ao, vec!["lan.local", "bank.example"]);
    }

    #[test]
    fn tun_config_extra_server_ips_defaults_empty_and_builder_sets_backups() {
        let def = TunConfig::default();
        assert!(def.extra_server_ips.is_empty());
        let backup: IpAddr = "203.0.113.20".parse().unwrap();
        let cfg = TunConfig {
            server_ip: "198.51.100.10".parse().unwrap(),
            ..TunConfig::default()
        }
        .with_extra_server_ips(vec![backup]);
        assert_eq!(cfg.extra_server_ips, vec![backup]);
    }

    #[tokio::test]
    async fn server_ip_sync_preserves_preauthorized_failover_servers_and_handles_dns_rotation() {
        use leshiy_client::SplitMode;

        let server_a: IpAddr = "198.51.100.10".parse().unwrap();
        let server_b: IpAddr = "203.0.113.20".parse().unwrap();
        let rotated_c: IpAddr = "198.51.100.99".parse().unwrap();
        let rotated_d: IpAddr = "198.51.100.100".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let mut plan = RoutePlan::from_split_with_policy(
            SplitMode::Exclude,
            &[],
            &[],
            server_a,
            gw4,
            None,
            tun4,
            None,
            Ipv6Policy::Ipv4Only,
            KillSwitchMode::Strict,
        )
        .unwrap()
        .with_extra_server_ips(&[server_b]);

        let ctrl = RecordingServerSyncController::default();

        // 1. Failover to pre-authorized backup Server B: already bypassed & allowed in OS, so
        //    ZERO route/firewall churn; both A and B stay in plan.all_server_ips().
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, server_b)
                .await
                .unwrap()
        );
        assert_eq!(plan.server_exception.dest.addr, server_b);
        assert!(plan.all_server_ips().contains(&server_a));
        assert!(plan.all_server_ips().contains(&server_b));
        assert!(ctrl.server_updates.lock().unwrap().is_empty());
        assert!(ctrl.added_servers.lock().unwrap().is_empty());

        // 2. Failback to Server A: still already authorized -> zero route/firewall churn.
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, server_a)
                .await
                .unwrap()
        );
        assert_eq!(plan.server_exception.dest.addr, server_a);
        assert!(ctrl.server_updates.lock().unwrap().is_empty());
        assert!(ctrl.added_servers.lock().unwrap().is_empty());

        // 3. DNS rotates to brand-new Server C (not in all_server_ips): invokes
        //    add_server_exception(C) WITHOUT tearing down protected A or B.
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, rotated_c)
                .await
                .unwrap()
        );
        assert_eq!(plan.server_exception.dest.addr, rotated_c);
        assert!(plan.all_server_ips().contains(&server_a));
        assert!(plan.all_server_ips().contains(&server_b));
        assert!(plan.all_server_ips().contains(&rotated_c));
        assert_eq!(ctrl.added_servers.lock().unwrap().len(), 1);
        assert_eq!(ctrl.added_servers.lock().unwrap()[0].dest.addr, rotated_c);
        assert!(ctrl.server_updates.lock().unwrap().is_empty());

        // 4. DNS rotates again from non-extra C to brand-new Server D: invokes
        //    update_server_exception(Some(C), D) to replace stale C while keeping A & B intact.
        assert!(
            apply_server_ip_change(&mut plan, &ctrl, rotated_d)
                .await
                .unwrap()
        );
        assert_eq!(plan.server_exception.dest.addr, rotated_d);
        assert!(plan.all_server_ips().contains(&server_a));
        assert!(plan.all_server_ips().contains(&server_b));
        assert!(plan.all_server_ips().contains(&rotated_d));
        assert!(!plan.all_server_ips().contains(&rotated_c));
        let updates = ctrl.server_updates.lock().unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0.as_ref().map(|e| e.dest.addr), Some(rotated_c));
        assert_eq!(updates[0].1.dest.addr, rotated_d);
    }

    #[tokio::test]
    async fn server_ip_sync_dns_rotation_from_initial_primary_preserves_configured_backups() {
        let server_a: IpAddr = "198.51.100.10".parse().unwrap();
        let server_b: IpAddr = "203.0.113.20".parse().unwrap();
        let rotated_c: IpAddr = "198.51.100.99".parse().unwrap();
        let gw4: IpAddr = "192.168.1.1".parse().unwrap();
        let tun4: IpAddr = "10.71.0.2".parse().unwrap();

        let mut plan = RoutePlan::full_tunnel(server_a, gw4, tun4)
            .unwrap()
            .with_extra_server_ips(&[server_b]);
        let ctrl = RecordingServerSyncController::default();

        let (tx, mut rx) = tokio::sync::watch::channel(Some(server_a));
        tx.send(Some(rotated_c)).unwrap();
        drop(tx);

        sync_server_ip_loop(&mut plan, &ctrl, &mut rx).await;

        assert_eq!(plan.server_exception.dest.addr, rotated_c);
        assert_eq!(plan.all_server_ips(), vec![rotated_c, server_b]);
        let updates = ctrl.server_updates.lock().unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0.as_ref().map(|e| e.dest.addr), Some(server_a));
        assert_eq!(updates[0].1.dest.addr, rotated_c);
    }

    #[tokio::test]
    async fn relay_tcp_surfaces_close_error_and_timeout_when_primary_succeeded() {
        use std::sync::atomic::{AtomicBool, Ordering};
        enum CloseMode {
            ConnectFailed,
            IoBrokenPipe,
            PendingForever,
        }
        struct CleanupFaultStream {
            mode: CloseMode,
            reset_called: Arc<AtomicBool>,
        }
        #[async_trait]
        impl ProxyStream for CleanupFaultStream {
            async fn send(&self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&self) -> ClientResult<bytes::Bytes> {
                Ok(bytes::Bytes::new())
            }
            async fn shutdown_write(&self) -> ClientResult<()> {
                Ok(())
            }
            async fn close(&self) -> ClientResult<()> {
                match self.mode {
                    CloseMode::ConnectFailed => {
                        Err(leshiy_client::error::ClientError::ConnectFailed)
                    }
                    CloseMode::IoBrokenPipe => Err(leshiy_client::error::ClientError::Io(
                        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "close broken pipe"),
                    )),
                    CloseMode::PendingForever => {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                }
            }
            async fn reset(&self) -> ClientResult<()> {
                self.reset_called.store(true, Ordering::Release);
                Ok(())
            }
            fn supports_half_close(&self) -> bool {
                true
            }
        }

        // 1. Primary succeeded, close() returns Ok(Err(ConnectFailed)) -> surfaces Err + calls reset().
        {
            let (mut near, far) = tokio::io::duplex(64);
            near.shutdown().await.unwrap();
            let reset_called = Arc::new(AtomicBool::new(false));
            let res = relay_tcp_with_limits(
                far,
                Box::new(CleanupFaultStream {
                    mode: CloseMode::ConnectFailed,
                    reset_called: reset_called.clone(),
                }),
                &ByteCounters::new(),
                Duration::from_millis(50),
                Duration::from_millis(200),
            )
            .await;
            assert!(
                res.is_err(),
                "TUN relay must surface Ok(Err) from stream.close() when primary succeeded"
            );
            assert!(reset_called.load(Ordering::Acquire));
        }

        // 2. Primary succeeded, close() returns Ok(Err(Io(BrokenPipe))) -> preserves BrokenPipe.
        {
            let (mut near, far) = tokio::io::duplex(64);
            near.shutdown().await.unwrap();
            let reset_called = Arc::new(AtomicBool::new(false));
            let err = relay_tcp_with_limits(
                far,
                Box::new(CleanupFaultStream {
                    mode: CloseMode::IoBrokenPipe,
                    reset_called: reset_called.clone(),
                }),
                &ByteCounters::new(),
                Duration::from_millis(50),
                Duration::from_millis(200),
            )
            .await
            .expect_err("TUN relay must surface Io error from stream.close()");
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(reset_called.load(Ordering::Acquire));
        }

        // 3. Primary succeeded, close() times out -> surfaces TimedOut + calls reset().
        {
            let (mut near, far) = tokio::io::duplex(64);
            near.shutdown().await.unwrap();
            let reset_called = Arc::new(AtomicBool::new(false));
            let err = relay_tcp_with_limits(
                far,
                Box::new(CleanupFaultStream {
                    mode: CloseMode::PendingForever,
                    reset_called: reset_called.clone(),
                }),
                &ByteCounters::new(),
                Duration::from_millis(40),
                Duration::from_millis(200),
            )
            .await
            .expect_err("TUN relay must surface TimedOut when stream.close() times out");
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(reset_called.load(Ordering::Acquire));
        }
    }

    #[tokio::test]
    async fn r5_r405_relay_udp_preserves_zero_length_datagram_and_continues_until_eof() {
        use leshiy_client::adapter::dial::GoodputObservingTunnel;
        use leshiy_client::ladder::{AegisTier, NetworkProfileCache, PassiveGoodputTracker};
        use std::collections::VecDeque;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll};

        /// Mock TUN UDP flow modeling `ipstack::IpStackUdpStream` semantics where every
        /// `poll_write(buf)` (including `&[]`) emits a discrete datagram and returns
        /// `Ok(buf.len())`, while `poll_read` pends until dropped/closed.
        struct DatagramRecordingFlow {
            written: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl AsyncRead for DatagramRecordingFlow {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for DatagramRecordingFlow {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.written.lock().unwrap().push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct ScriptedTypedDatagramFlow {
            events: VecDeque<ClientResult<Option<bytes::Bytes>>>,
            delay: Duration,
            closed: Arc<AtomicBool>,
        }

        #[async_trait]
        impl leshiy_client::DatagramFlow for ScriptedTypedDatagramFlow {
            async fn send(&mut self, _data: bytes::Bytes) -> ClientResult<()> {
                Ok(())
            }
            async fn recv(&mut self) -> ClientResult<bytes::Bytes> {
                match self.recv_datagram().await {
                    Ok(Some(b)) => Ok(b),
                    Ok(None) => Ok(bytes::Bytes::new()),
                    Err(e) => Err(e),
                }
            }
            async fn recv_datagram(&mut self) -> ClientResult<Option<bytes::Bytes>> {
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                self.events.pop_front().unwrap_or(Ok(None))
            }
            async fn close(&mut self) -> ClientResult<()> {
                self.closed.store(true, Ordering::Release);
                Ok(())
            }
        }

        struct ScriptedTypedUdpTunnel {
            events: Mutex<VecDeque<ClientResult<Option<bytes::Bytes>>>>,
            delay: Duration,
            closed: Arc<AtomicBool>,
        }

        #[async_trait]
        impl Tunnel for ScriptedTypedUdpTunnel {
            async fn open(&self, _target: &str) -> ClientResult<Box<dyn ProxyStream>> {
                Err(leshiy_client::ClientError::ConnectFailed)
            }
            async fn open_datagram(
                &self,
                _target: &str,
            ) -> ClientResult<Box<dyn leshiy_client::DatagramFlow>> {
                let events = std::mem::take(&mut *self.events.lock().unwrap());
                Ok(Box::new(ScriptedTypedDatagramFlow {
                    events,
                    delay: self.delay,
                    closed: Arc::clone(&self.closed),
                }))
            }
            async fn closed(&self) {
                std::future::pending().await
            }
        }

        // Part 1: [empty, "hello", empty, "world", None (EOF)] through GoodputObservingDatagram
        // + relay_udp -> zero premature disconnect, every datagram (including both 0-byte packets)
        // delivered in order, relay terminates cleanly ONLY on Ok(None).
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let rk = cache.scoped_route_key("198.51.100.210:8443");
            let gen_id = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L1QuicV2, gen_id);
            let closed = Arc::new(AtomicBool::new(false));
            let events = VecDeque::from([
                Ok(Some(bytes::Bytes::new())),
                Ok(Some(bytes::Bytes::from_static(b"hello"))),
                Ok(Some(bytes::Bytes::new())),
                Ok(Some(bytes::Bytes::from_static(b"world"))),
                Ok(None),
            ]);
            let tunnel: Arc<dyn Tunnel> = Arc::new(GoodputObservingTunnel::new(
                Box::new(ScriptedTypedUdpTunnel {
                    events: Mutex::new(events),
                    delay: Duration::ZERO,
                    closed: Arc::clone(&closed),
                }),
                tracker,
            ));
            let written = Arc::new(Mutex::new(Vec::new()));
            let flow = DatagramRecordingFlow {
                written: Arc::clone(&written),
            };
            let counters = ByteCounters::new();
            let dst: SocketAddr = "203.0.113.53:5353".parse().unwrap();

            tokio::time::timeout(
                Duration::from_secs(2),
                relay_udp(tunnel, dst, flow, &counters, false),
            )
            .await
            .expect("relay_udp must terminate promptly on Ok(None) EOF")
            .expect("relay_udp must succeed cleanly on Ok(None) EOF");

            assert_eq!(
                *written.lock().unwrap(),
                vec![
                    Vec::<u8>::new(),
                    b"hello".to_vec(),
                    Vec::<u8>::new(),
                    b"world".to_vec(),
                ],
                "relay_udp must deliver both 0-byte UDP datagrams and all following payloads in order"
            );
            assert_eq!(counters.totals(), (0, 10));
            assert!(
                closed.load(Ordering::Acquire),
                "relay_udp must close the underlying datagram association on EOF"
            );
        }

        // Part 2: Qualified DL split across 0-byte UDP datagrams:
        // [empty, 5x32 KiB (160 KiB), empty, 5x32 KiB (160 KiB), empty, None (EOF)].
        // Neither half alone reaches 256 KiB -> ONLY continuing across empty packets commits ONE
        // combined 320 KiB DL goodput sample ONCE at EOF!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let rk = cache.scoped_route_key("198.51.100.211:8443");
            let gen_id = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L1QuicV2, gen_id);
            let closed = Arc::new(AtomicBool::new(false));
            let mut events = VecDeque::new();
            events.push_back(Ok(Some(bytes::Bytes::new())));
            for _ in 0..5 {
                events.push_back(Ok(Some(bytes::Bytes::from(vec![0x11; 32 * 1024]))));
            }
            events.push_back(Ok(Some(bytes::Bytes::new())));
            for _ in 0..5 {
                events.push_back(Ok(Some(bytes::Bytes::from(vec![0x22; 32 * 1024]))));
            }
            events.push_back(Ok(Some(bytes::Bytes::new())));
            events.push_back(Ok(None));

            let tunnel: Arc<dyn Tunnel> = Arc::new(GoodputObservingTunnel::new(
                Box::new(ScriptedTypedUdpTunnel {
                    events: Mutex::new(events),
                    delay: Duration::from_millis(2),
                    closed: Arc::clone(&closed),
                }),
                tracker,
            ));
            let written = Arc::new(Mutex::new(Vec::new()));
            let flow = DatagramRecordingFlow {
                written: Arc::clone(&written),
            };
            let counters = ByteCounters::new();
            let dst: SocketAddr = "203.0.113.54:5353".parse().unwrap();

            tokio::time::timeout(
                Duration::from_secs(2),
                relay_udp(tunnel, dst, flow, &counters, false),
            )
            .await
            .expect("relay_udp must terminate promptly on Ok(None)")
            .expect("relay_udp must succeed cleanly");

            let pkts = written.lock().unwrap();
            assert_eq!(pkts.len(), 13, "expected 3 empty + 10 payload datagrams");
            assert!(pkts[0].is_empty());
            assert!(pkts[6].is_empty());
            assert!(pkts[12].is_empty());
            assert_eq!(counters.totals(), (0, 320 * 1024));
            assert!(closed.load(Ordering::Acquire));

            let sum = cache
                .transport_history_summary(&rk, AegisTier::L1QuicV2)
                .expect("combined 320 KiB DL across empty datagrams must finalize ONCE");
            assert_eq!(sum.download_goodput_sample_count, 1);
            assert_eq!(sum.verified_streams, 1);
        }

        // Part 3: [empty, 10x32 KiB (320 KiB), empty, Err(ConnectFailed)] -> zero-length packets
        // must NOT prematurely finalize DL, so the subsequent error retracts 100% of samples!
        {
            let cache = Arc::new(NetworkProfileCache::new());
            let rk = cache.scoped_route_key("198.51.100.212:8443");
            let gen_id = cache.next_connection_generation();
            let tracker =
                PassiveGoodputTracker::bind(Arc::clone(&cache), &rk, AegisTier::L1QuicV2, gen_id);
            let closed = Arc::new(AtomicBool::new(false));
            let mut events = VecDeque::new();
            events.push_back(Ok(Some(bytes::Bytes::new())));
            for _ in 0..10 {
                events.push_back(Ok(Some(bytes::Bytes::from(vec![0x33; 32 * 1024]))));
            }
            events.push_back(Ok(Some(bytes::Bytes::new())));
            events.push_back(Err(leshiy_client::ClientError::ConnectFailed));

            let tunnel: Arc<dyn Tunnel> = Arc::new(GoodputObservingTunnel::new(
                Box::new(ScriptedTypedUdpTunnel {
                    events: Mutex::new(events),
                    delay: Duration::from_millis(2),
                    closed: Arc::clone(&closed),
                }),
                tracker,
            ));
            let written = Arc::new(Mutex::new(Vec::new()));
            let flow = DatagramRecordingFlow {
                written: Arc::clone(&written),
            };
            let counters = ByteCounters::new();
            let dst: SocketAddr = "203.0.113.55:5353".parse().unwrap();

            tokio::time::timeout(
                Duration::from_secs(2),
                relay_udp(tunnel, dst, flow, &counters, false),
            )
            .await
            .expect("relay_udp must exit promptly on Err")
            .expect("relay_udp exits cleanly on recv error");

            assert_eq!(written.lock().unwrap().len(), 12);
            let after_err = cache.transport_history_summary(&rk, AegisTier::L1QuicV2);
            assert!(
                after_err.as_ref().is_none_or(|s| {
                    s.download_goodput_sample_count == 0
                        && s.verified_streams == 0
                        && s.last_useful_data_at.is_none()
                }),
                "error after 0-byte UDP packet must retract all DL accounting: {after_err:?}"
            );
        }
    }
}
