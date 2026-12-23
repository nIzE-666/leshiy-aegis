//! GUI-extended AEGIS settings, apply-policy classification, applied-vs-pending diffing,
//! corrupt-file recovery, and URI error redaction.
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use leshiy_client::profile::redact_uri;
use leshiy_client::{
    CloseBehavior, Mode, PerAppRules, Profile, SelectorMode, SocksAuth, SplitPlan, SplitTunnel,
    Subscription, SubscriptionCache, TransportPref, UsageProfile,
};
use leshiy_tun::{clamp_tun_mtu, Ipv6Policy, KillSwitchMode, AEGIS_SAFE_MTU};
use serde::{Deserialize, Serialize};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn default_language() -> String {
    "en".to_string()
}

fn default_true() -> bool {
    true
}

fn default_socks_port() -> u16 {
    1080
}

fn default_vpn_mtu() -> u16 {
    AEGIS_SAFE_MTU
}

fn default_vpn_dns() -> String {
    "1.1.1.1".to_string()
}

fn default_selector_mode() -> String {
    "auto".to_string()
}

fn default_usage_profile() -> String {
    "auto".to_string()
}

/// Normalize a user-supplied failover selector mode into one of `"auto"`, `"manual"`, or
/// `"disabled"` (defaulting to `"auto"` on unknown values).
pub fn normalize_selector_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => "auto".to_string(),
        "manual" | "manual-pinned" | "manual_pinned" => "manual".to_string(),
        "disabled" | "off" => "disabled".to_string(),
        _ => default_selector_mode(),
    }
}

/// Normalize a user-supplied optimization usage profile into one of `"auto"`, `"gaming"`,
/// `"video"`, `"work"`, or `"battery-saver"` (defaulting to `"auto"` on unknown values).
pub fn normalize_usage_profile(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => "auto".to_string(),
        "gaming" => "gaming".to_string(),
        "video" => "video".to_string(),
        "work" => "work".to_string(),
        "battery-saver" | "battery_saver" | "batterysaver" => "battery-saver".to_string(),
        _ => default_usage_profile(),
    }
}

/// Parse normalized `selector_mode` string into [`leshiy_client::SelectorMode`].
pub fn parse_selector_mode(raw: &str, pinned_id: Option<&str>) -> SelectorMode {
    match normalize_selector_mode(raw).as_str() {
        "manual" => match pinned_id {
            Some(id) if !id.is_empty() => SelectorMode::ManualPinned(id.to_string()),
            _ => SelectorMode::Disabled,
        },
        "disabled" => SelectorMode::Disabled,
        _ => SelectorMode::Auto,
    }
}

/// Parse normalized `usage_profile` string into [`leshiy_client::UsageProfile`].
pub fn parse_usage_profile(raw: &str) -> UsageProfile {
    match normalize_usage_profile(raw).as_str() {
        "gaming" => UsageProfile::Gaming,
        "video" => UsageProfile::Video,
        "work" => UsageProfile::Work,
        "battery-saver" => UsageProfile::BatterySaver,
        _ => UsageProfile::Auto,
    }
}

/// Clamp a user-supplied TUN MTU into the AEGIS safe range (`1280..=1420`), falling back to
/// [`AEGIS_SAFE_MTU`] (`1340`) when unset (`0`).
pub fn effective_vpn_mtu(mtu: u16) -> u16 {
    if mtu == 0 {
        AEGIS_SAFE_MTU
    } else {
        clamp_tun_mtu(mtu)
    }
}

/// Persisted GUI settings extending `leshiy_client::Settings` with full AEGIS VPN policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "GuiSettingsWire")]
pub struct GuiSettings {
    pub language: String,
    /// Legacy boolean kill-switch mirror (`kill_switch_mode != KillSwitchMode::Off`) kept in sync
    /// for backward compatibility with older configs and the proxy supervisor.
    pub kill_switch: bool,
    /// AEGIS kill-switch mode (`off` | `session` | `always-on` | `strict`).
    pub kill_switch_mode: KillSwitchMode,
    pub transport: TransportPref,
    pub mode: Mode,
    /// Requested TUN MTU (defaults to [`AEGIS_SAFE_MTU`] == `1340`).
    pub vpn_mtu: u16,
    pub vpn_dns: String,
    /// Legacy dual-stack boolean mirror (`ipv6_policy == Ipv6Policy::DualStackVpn`).
    pub vpn_ipv6: bool,
    /// AEGIS IPv6 policy (`ipv4-only` | `auto` | `dual-stack-vpn` | `block-ipv6`).
    pub ipv6_policy: Ipv6Policy,
    /// Synthesize empty `NOERROR` responses for UDP/53 `AAAA` queries when IPv4-only.
    pub suppress_aaaa: bool,
    /// Server failover selector mode (`"auto"` | `"manual"` | `"disabled"`).
    #[serde(default = "default_selector_mode")]
    pub selector_mode: String,
    /// Optimization usage profile (`"auto"` | `"gaming"` | `"video"` | `"work"` | `"battery-saver"`).
    #[serde(default = "default_usage_profile")]
    pub usage_profile: String,
    pub socks_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_auth: Option<SocksAuth>,
    pub start_minimized: bool,
    pub close_behavior: CloseBehavior,
    pub split_tunnel: SplitTunnel,
    pub rule_subscriptions: Vec<Subscription>,
    pub per_app: PerAppRules,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            language: default_language(),
            kill_switch: true,
            kill_switch_mode: KillSwitchMode::Session,
            transport: TransportPref::Auto,
            mode: Mode::Proxy,
            vpn_mtu: default_vpn_mtu(),
            vpn_dns: default_vpn_dns(),
            vpn_ipv6: false,
            ipv6_policy: Ipv6Policy::Ipv4Only,
            suppress_aaaa: true,
            selector_mode: default_selector_mode(),
            usage_profile: default_usage_profile(),
            socks_port: default_socks_port(),
            socks_auth: None,
            start_minimized: false,
            close_behavior: CloseBehavior::Ask,
            split_tunnel: SplitTunnel::default(),
            rule_subscriptions: Vec::new(),
            per_app: PerAppRules::default(),
        }
    }
}

impl GuiSettings {
    /// Normalize user-submitted settings so mirrors (`kill_switch`, `vpn_ipv6`), MTU bounds,
    /// selector mode, usage profile, DNS default, and SOCKS port are always internally consistent.
    pub fn normalized(mut self) -> Self {
        self.kill_switch = self.kill_switch_mode != KillSwitchMode::Off;
        self.vpn_ipv6 = matches!(self.ipv6_policy, Ipv6Policy::DualStackVpn);
        self.vpn_mtu = effective_vpn_mtu(self.vpn_mtu);
        self.selector_mode = normalize_selector_mode(&self.selector_mode);
        self.usage_profile = normalize_usage_profile(&self.usage_profile);
        let trimmed_dns = self.vpn_dns.trim();
        self.vpn_dns = if trimmed_dns.is_empty() {
            default_vpn_dns()
        } else {
            trimmed_dns.to_string()
        };
        if self.socks_port == 0 {
            self.socks_port = default_socks_port();
        }
        if self.language.trim().is_empty() {
            self.language = default_language();
        }
        self
    }
}

/// Wire representation used during deserialization so legacy `settings.json` files (without
/// `kill_switch_mode`, `ipv6_policy`, `suppress_aaaa`, `selector_mode`, or `usage_profile`)
/// migrate cleanly without data loss.
#[derive(Deserialize)]
struct GuiSettingsWire {
    #[serde(default = "default_language")]
    language: String,
    #[serde(default = "default_true")]
    kill_switch: bool,
    #[serde(default)]
    kill_switch_mode: Option<KillSwitchMode>,
    #[serde(default)]
    transport: TransportPref,
    #[serde(default)]
    mode: Mode,
    #[serde(default = "default_vpn_mtu")]
    vpn_mtu: u16,
    #[serde(default = "default_vpn_dns")]
    vpn_dns: String,
    #[serde(default)]
    vpn_ipv6: bool,
    #[serde(default)]
    ipv6_policy: Option<Ipv6Policy>,
    #[serde(default = "default_true")]
    suppress_aaaa: bool,
    #[serde(default = "default_selector_mode")]
    selector_mode: String,
    #[serde(default = "default_usage_profile")]
    usage_profile: String,
    #[serde(default = "default_socks_port")]
    socks_port: u16,
    #[serde(default)]
    socks_auth: Option<SocksAuth>,
    #[serde(default)]
    start_minimized: bool,
    #[serde(default)]
    close_behavior: CloseBehavior,
    #[serde(default)]
    split_tunnel: SplitTunnel,
    #[serde(default)]
    rule_subscriptions: Vec<Subscription>,
    #[serde(default)]
    per_app: PerAppRules,
}

impl From<GuiSettingsWire> for GuiSettings {
    fn from(w: GuiSettingsWire) -> Self {
        let kill_switch_mode = w.kill_switch_mode.unwrap_or(if w.kill_switch {
            KillSwitchMode::Session
        } else {
            KillSwitchMode::Off
        });
        let ipv6_policy = w.ipv6_policy.unwrap_or(if w.vpn_ipv6 {
            Ipv6Policy::DualStackVpn
        } else {
            Ipv6Policy::Ipv4Only
        });
        GuiSettings {
            language: w.language,
            kill_switch: kill_switch_mode != KillSwitchMode::Off,
            kill_switch_mode,
            transport: w.transport,
            mode: w.mode,
            vpn_mtu: effective_vpn_mtu(w.vpn_mtu),
            vpn_dns: w.vpn_dns,
            vpn_ipv6: matches!(ipv6_policy, Ipv6Policy::DualStackVpn),
            ipv6_policy,
            suppress_aaaa: w.suppress_aaaa,
            selector_mode: w.selector_mode,
            usage_profile: w.usage_profile,
            socks_port: w.socks_port,
            socks_auth: w.socks_auth,
            start_minimized: w.start_minimized,
            close_behavior: w.close_behavior,
            split_tunnel: w.split_tunnel,
            rule_subscriptions: w.rule_subscriptions,
            per_app: w.per_app,
        }
        .normalized()
    }
}

/// Merge the manual split-tunnel rules with each enabled subscription's cached rules into the
/// two-directional `SplitPlan`.
pub fn build_split_plan(settings: &GuiSettings, cache: &SubscriptionCache) -> SplitPlan {
    let mut split = SplitPlan::from_manual(&settings.split_tunnel);
    for sub in &settings.rule_subscriptions {
        if sub.enabled {
            if let Some(entry) = cache.get(&sub.id) {
                split.merge(sub.mode, &entry.rules);
            }
        }
    }
    split
}

/// Build the privileged helper's wire [`leshiy_helper::StartParams`] with full AEGIS fields
/// (`AEGIS_SAFE_MTU` clamping, `kill_switch`, `ipv6_policy`, `suppress_aaaa`, `failover_uris`,
/// `selector_mode`, and `usage_profile`).
#[cfg(not(target_os = "android"))]
pub fn build_start_params(
    uri: String,
    profiles: &[Profile],
    settings: &GuiSettings,
    cache: &SubscriptionCache,
) -> leshiy_helper::StartParams {
    let ipv6_policy = settings.ipv6_policy;
    let selector_mode = normalize_selector_mode(&settings.selector_mode);
    let usage_profile = normalize_usage_profile(&settings.usage_profile);
    let failover_uris = if selector_mode == "disabled" {
        Vec::new()
    } else {
        let mut seen = std::collections::HashSet::new();
        seen.insert(uri.trim().to_string());
        profiles
            .iter()
            .map(|p| p.uri.trim())
            .filter(|u| !u.is_empty() && seen.insert((*u).to_string()))
            .map(ToOwned::to_owned)
            .collect()
    };
    leshiy_helper::StartParams {
        uri,
        transport: settings.transport,
        mtu: effective_vpn_mtu(settings.vpn_mtu),
        tun_name: "leshiy0".into(),
        dns: settings.vpn_dns.clone(),
        split_tunnel: build_split_plan(settings, cache),
        ipv6: matches!(ipv6_policy, Ipv6Policy::DualStackVpn),
        kill_switch: settings.kill_switch_mode,
        ipv6_policy,
        suppress_aaaa: settings.suppress_aaaa,
        failover_uris,
        selector_mode: Some(selector_mode),
        usage_profile: Some(usage_profile),
    }
}

/// How a changed GUI setting takes effect relative to a running connection/app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SettingApplyPolicy {
    /// Takes effect immediately with no tunnel interruption.
    #[default]
    Immediate,
    /// Takes effect on the next tunnel reconnect (1-click reconnect applies it).
    ReconnectRequired,
    /// Requires restarting the privileged helper service.
    ServiceRestartRequired,
    /// Requires restarting the desktop application (e.g. proxy supervisor bind config).
    AppRestartRequired,
}

/// Typed identifier for every GUI setting whose apply semantics are tracked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingKey {
    Language,
    CloseBehavior,
    StartMinimized,
    Mode,
    Transport,
    KillSwitchMode,
    VpnMtu,
    VpnDns,
    Ipv6Policy,
    SuppressAaaa,
    SelectorMode,
    UsageProfile,
    SplitTunnel,
    RuleSubscriptions,
    PerApp,
    SocksPort,
    SocksAuth,
    HelperService,
}

impl SettingKey {
    pub fn as_str(self) -> &'static str {
        match self {
            SettingKey::Language => "language",
            SettingKey::CloseBehavior => "close_behavior",
            SettingKey::StartMinimized => "start_minimized",
            SettingKey::Mode => "mode",
            SettingKey::Transport => "transport",
            SettingKey::KillSwitchMode => "kill_switch_mode",
            SettingKey::VpnMtu => "vpn_mtu",
            SettingKey::VpnDns => "vpn_dns",
            SettingKey::Ipv6Policy => "ipv6_policy",
            SettingKey::SuppressAaaa => "suppress_aaaa",
            SettingKey::SelectorMode => "selector_mode",
            SettingKey::UsageProfile => "usage_profile",
            SettingKey::SplitTunnel => "split_tunnel",
            SettingKey::RuleSubscriptions => "rule_subscriptions",
            SettingKey::PerApp => "per_app",
            SettingKey::SocksPort => "socks_port",
            SettingKey::SocksAuth => "socks_auth",
            SettingKey::HelperService => "helper_service",
        }
    }

    /// Classify how changing this setting takes effect under the given active `mode`.
    pub fn apply_policy(self, mode: Mode) -> SettingApplyPolicy {
        match self {
            SettingKey::Language | SettingKey::CloseBehavior | SettingKey::StartMinimized => {
                SettingApplyPolicy::Immediate
            }
            SettingKey::Mode
            | SettingKey::VpnMtu
            | SettingKey::VpnDns
            | SettingKey::Ipv6Policy
            | SettingKey::SuppressAaaa
            | SettingKey::SelectorMode
            | SettingKey::UsageProfile
            | SettingKey::SplitTunnel
            | SettingKey::RuleSubscriptions
            | SettingKey::PerApp => SettingApplyPolicy::ReconnectRequired,
            SettingKey::Transport | SettingKey::KillSwitchMode => match mode {
                Mode::Vpn => SettingApplyPolicy::ReconnectRequired,
                // The local SOCKS proxy supervisor reads `pref` and `kill_switch` once at launch.
                Mode::Proxy => SettingApplyPolicy::AppRestartRequired,
            },
            SettingKey::HelperService => SettingApplyPolicy::ServiceRestartRequired,
            SettingKey::SocksPort | SettingKey::SocksAuth => SettingApplyPolicy::AppRestartRequired,
        }
    }
}

/// One setting whose saved value differs from what the running session/app has applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSettingChange {
    pub key: String,
    pub policy: SettingApplyPolicy,
    pub applied_value: String,
    pub pending_value: String,
}

/// Aggregated diff between the running session/launch settings and the saved settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsApplyStatus {
    /// Highest-severity action needed to apply all pending changes (`Immediate` if none).
    pub required_action: SettingApplyPolicy,
    /// True when clicking "Reconnect" alone will apply all currently pending changes.
    pub can_apply_via_reconnect: bool,
    /// Per-field applied-vs-pending details.
    pub pending: Vec<PendingSettingChange>,
}

/// Snapshot of settings captured when a tunnel session is started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSessionSettings {
    pub mode: Mode,
    pub settings: GuiSettings,
}

fn format_mode(mode: Mode) -> &'static str {
    match mode {
        Mode::Proxy => "proxy",
        Mode::Vpn => "vpn",
    }
}

pub fn format_transport(pref: TransportPref) -> &'static str {
    match pref {
        TransportPref::Auto => "auto",
        TransportPref::Quic => "quic",
        TransportPref::Tcp => "tcp",
        TransportPref::MicroPool => "micropool",
        TransportPref::Dns => "dns",
    }
}

pub fn format_kill_switch(mode: KillSwitchMode) -> &'static str {
    match mode {
        KillSwitchMode::Off => "off",
        KillSwitchMode::Session => "session",
        KillSwitchMode::AlwaysOn => "always-on",
        KillSwitchMode::Strict => "strict",
    }
}

pub fn format_ipv6_policy(policy: Ipv6Policy) -> &'static str {
    match policy {
        Ipv6Policy::Ipv4Only => "ipv4-only",
        Ipv6Policy::Auto => "auto",
        Ipv6Policy::DualStackVpn => "dual-stack-vpn",
        Ipv6Policy::BlockIpv6 => "block-ipv6",
    }
}

fn format_split_summary(split: &SplitTunnel) -> String {
    let mode = match split.mode {
        leshiy_client::SplitMode::Exclude => "exclude",
        leshiy_client::SplitMode::Include => "include",
    };
    format!("{mode}:{}c/{}d", split.cidrs.len(), split.domains.len())
}

fn format_subs_summary(subs: &[Subscription]) -> String {
    let enabled = subs.iter().filter(|s| s.enabled).count();
    format!("{enabled}/{} enabled", subs.len())
}

fn format_per_app_summary(per_app: &PerAppRules) -> String {
    let mode = match per_app.mode {
        leshiy_client::PerAppMode::Off => "off",
        leshiy_client::PerAppMode::Include => "include",
        leshiy_client::PerAppMode::Exclude => "exclude",
    };
    format!("{mode}:{}", per_app.packages.len())
}

/// Compute the applied-vs-pending diff between the running app/session and `current` settings.
pub fn diff_settings(
    launch: &GuiSettings,
    applied_session: Option<&AppliedSessionSettings>,
    current: &GuiSettings,
) -> SettingsApplyStatus {
    let mut pending = Vec::new();
    let effective_mode = applied_session.map_or(current.mode, |s| s.mode);

    // 1. Session-scoped changes while connected (or connecting/reconnecting).
    if let Some(applied) = applied_session {
        let a = &applied.settings;
        if a.mode != current.mode {
            pending.push(PendingSettingChange {
                key: SettingKey::Mode.as_str().into(),
                policy: SettingKey::Mode.apply_policy(effective_mode),
                applied_value: format_mode(a.mode).into(),
                pending_value: format_mode(current.mode).into(),
            });
        }
        if a.selector_mode != current.selector_mode {
            pending.push(PendingSettingChange {
                key: SettingKey::SelectorMode.as_str().into(),
                policy: SettingKey::SelectorMode.apply_policy(effective_mode),
                applied_value: a.selector_mode.clone(),
                pending_value: current.selector_mode.clone(),
            });
        }
        if a.usage_profile != current.usage_profile {
            pending.push(PendingSettingChange {
                key: SettingKey::UsageProfile.as_str().into(),
                policy: SettingKey::UsageProfile.apply_policy(effective_mode),
                applied_value: a.usage_profile.clone(),
                pending_value: current.usage_profile.clone(),
            });
        }
        if applied.mode == Mode::Vpn {
            if a.transport != current.transport {
                pending.push(PendingSettingChange {
                    key: SettingKey::Transport.as_str().into(),
                    policy: SettingKey::Transport.apply_policy(Mode::Vpn),
                    applied_value: format_transport(a.transport).into(),
                    pending_value: format_transport(current.transport).into(),
                });
            }
            if a.kill_switch_mode != current.kill_switch_mode {
                pending.push(PendingSettingChange {
                    key: SettingKey::KillSwitchMode.as_str().into(),
                    policy: SettingKey::KillSwitchMode.apply_policy(Mode::Vpn),
                    applied_value: format_kill_switch(a.kill_switch_mode).into(),
                    pending_value: format_kill_switch(current.kill_switch_mode).into(),
                });
            }
            let a_mtu = effective_vpn_mtu(a.vpn_mtu);
            let c_mtu = effective_vpn_mtu(current.vpn_mtu);
            if a_mtu != c_mtu {
                pending.push(PendingSettingChange {
                    key: SettingKey::VpnMtu.as_str().into(),
                    policy: SettingKey::VpnMtu.apply_policy(Mode::Vpn),
                    applied_value: a_mtu.to_string(),
                    pending_value: c_mtu.to_string(),
                });
            }
            if a.vpn_dns != current.vpn_dns {
                pending.push(PendingSettingChange {
                    key: SettingKey::VpnDns.as_str().into(),
                    policy: SettingKey::VpnDns.apply_policy(Mode::Vpn),
                    applied_value: a.vpn_dns.clone(),
                    pending_value: current.vpn_dns.clone(),
                });
            }
            if a.ipv6_policy != current.ipv6_policy {
                pending.push(PendingSettingChange {
                    key: SettingKey::Ipv6Policy.as_str().into(),
                    policy: SettingKey::Ipv6Policy.apply_policy(Mode::Vpn),
                    applied_value: format_ipv6_policy(a.ipv6_policy).into(),
                    pending_value: format_ipv6_policy(current.ipv6_policy).into(),
                });
            }
            if a.suppress_aaaa != current.suppress_aaaa {
                pending.push(PendingSettingChange {
                    key: SettingKey::SuppressAaaa.as_str().into(),
                    policy: SettingKey::SuppressAaaa.apply_policy(Mode::Vpn),
                    applied_value: a.suppress_aaaa.to_string(),
                    pending_value: current.suppress_aaaa.to_string(),
                });
            }
            if a.split_tunnel != current.split_tunnel {
                pending.push(PendingSettingChange {
                    key: SettingKey::SplitTunnel.as_str().into(),
                    policy: SettingKey::SplitTunnel.apply_policy(Mode::Vpn),
                    applied_value: format_split_summary(&a.split_tunnel),
                    pending_value: format_split_summary(&current.split_tunnel),
                });
            }
            if a.rule_subscriptions != current.rule_subscriptions {
                pending.push(PendingSettingChange {
                    key: SettingKey::RuleSubscriptions.as_str().into(),
                    policy: SettingKey::RuleSubscriptions.apply_policy(Mode::Vpn),
                    applied_value: format_subs_summary(&a.rule_subscriptions),
                    pending_value: format_subs_summary(&current.rule_subscriptions),
                });
            }
            if a.per_app != current.per_app {
                pending.push(PendingSettingChange {
                    key: SettingKey::PerApp.as_str().into(),
                    policy: SettingKey::PerApp.apply_policy(Mode::Vpn),
                    applied_value: format_per_app_summary(&a.per_app),
                    pending_value: format_per_app_summary(&current.per_app),
                });
            }
        }
    }

    // 2. Proxy supervisor parameters are bound once at app startup.
    if effective_mode == Mode::Proxy || current.mode == Mode::Proxy {
        if launch.socks_port != current.socks_port {
            pending.push(PendingSettingChange {
                key: SettingKey::SocksPort.as_str().into(),
                policy: SettingKey::SocksPort.apply_policy(Mode::Proxy),
                applied_value: launch.socks_port.to_string(),
                pending_value: current.socks_port.to_string(),
            });
        }
        if launch.socks_auth != current.socks_auth {
            pending.push(PendingSettingChange {
                key: SettingKey::SocksAuth.as_str().into(),
                policy: SettingKey::SocksAuth.apply_policy(Mode::Proxy),
                applied_value: if launch.socks_auth.is_some() {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
                pending_value: if current.socks_auth.is_some() {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            });
        }
        if effective_mode == Mode::Proxy {
            if launch.transport != current.transport {
                pending.push(PendingSettingChange {
                    key: SettingKey::Transport.as_str().into(),
                    policy: SettingKey::Transport.apply_policy(Mode::Proxy),
                    applied_value: format_transport(launch.transport).into(),
                    pending_value: format_transport(current.transport).into(),
                });
            }
            if launch.kill_switch != current.kill_switch {
                pending.push(PendingSettingChange {
                    key: SettingKey::KillSwitchMode.as_str().into(),
                    policy: SettingKey::KillSwitchMode.apply_policy(Mode::Proxy),
                    applied_value: if launch.kill_switch { "on" } else { "off" }.into(),
                    pending_value: if current.kill_switch { "on" } else { "off" }.into(),
                });
            }
        }
    }

    let required_action = pending
        .iter()
        .map(|p| p.policy)
        .max()
        .unwrap_or(SettingApplyPolicy::Immediate);
    let can_apply_via_reconnect = !pending.is_empty()
        && pending
            .iter()
            .all(|p| p.policy == SettingApplyPolicy::ReconnectRequired);

    SettingsApplyStatus {
        required_action,
        can_apply_via_reconnect,
        pending,
    }
}

/// Errors encountered while loading `settings.json` from disk.
#[derive(Debug)]
pub enum SettingsLoadError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Corrupt {
        path: PathBuf,
        backup_path: PathBuf,
        detail: String,
    },
}

impl fmt::Display for SettingsLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsLoadError::Io { path, source } => {
                write!(f, "failed to read settings at {}: {source}", path.display())
            }
            SettingsLoadError::Corrupt {
                path,
                backup_path,
                detail,
            } => write!(
                f,
                "settings file {} was corrupt and backed up to {}; loaded safe defaults ({detail})",
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("settings.json"),
                backup_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("settings.json.corrupt")
            ),
        }
    }
}

impl std::error::Error for SettingsLoadError {}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn backup_corrupt_settings(path: &Path, raw_bytes: &[u8]) -> PathBuf {
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");
    let ts = epoch_secs();
    let mut backup = path.with_file_name(format!("{base_name}.corrupt.{ts}"));
    if backup.exists() {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        backup = path.with_file_name(format!("{base_name}.corrupt.{ts}.{seq}"));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut file) = opts.open(&backup) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
        }
        let _ = file.write_all(raw_bytes);
        let _ = file.sync_all();
    }
    // Remove the unreadable file only after the backup exists so subsequent launches do not
    // keep creating duplicate backups of the same corrupt payload.
    if backup.exists() {
        let _ = std::fs::remove_file(path);
    }
    backup
}

/// Load settings from `path`.
///
/// Missing files (`ErrorKind::NotFound`) return clean defaults (`Ok(GuiSettings::default())`).
/// Corrupt JSON is NEVER silently swallowed: the corrupt file is backed up to
/// `<filename>.corrupt.<epoch_secs>` and an explicit [`SettingsLoadError::Corrupt`] is returned.
pub fn load_settings(path: &Path) -> Result<GuiSettings, SettingsLoadError> {
    let raw = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(GuiSettings::default()),
        Err(source) => {
            return Err(SettingsLoadError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    match serde_json::from_slice::<GuiSettings>(&raw) {
        Ok(settings) => Ok(settings.normalized()),
        Err(err) => {
            let backup_path = backup_corrupt_settings(path, &raw);
            Err(SettingsLoadError::Corrupt {
                path: path.to_path_buf(),
                backup_path,
                detail: err.to_string(),
            })
        }
    }
}

/// Persist `settings` atomically with `0o600` permissions on Unix (`tmp` + `sync_all` + `rename`).
pub fn save_settings_atomic(path: &Path, settings: &GuiSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let data = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    let write_res: std::io::Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

/// Redact any `leshiy://` URI (or `known_uri`) inside an error/reason string using
/// [`leshiy_client::profile::redact_uri`], ensuring secrets (`pubkey`, `sid`, `dnsk`, etc.)
/// never leak to UI alerts, telemetry, or logs.
pub fn sanitize_error_with_uri(msg: &str, known_uri: Option<&str>) -> String {
    let mut out = msg.to_string();
    if let Some(uri) = known_uri {
        let trimmed = uri.trim();
        if !trimmed.is_empty() && out.contains(trimmed) {
            out = out.replace(trimmed, &redact_uri(trimmed));
        }
    }
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(idx) = rest.find("leshiy://") {
        result.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let end = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}' | ';')
            })
            .unwrap_or(after.len());
        let token = &after[..end];
        result.push_str(&redact_uri(token));
        rest = &after[end..];
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::{RuleSet, SplitCidr, SplitMode, SubFormat, SubscriptionCacheEntry};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "leshiy-gui-settings-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn default_settings_use_aegis_safe_mtu_and_policies() {
        let s = GuiSettings::default();
        assert_eq!(s.vpn_mtu, AEGIS_SAFE_MTU);
        assert_eq!(s.vpn_mtu, 1340);
        assert_eq!(s.kill_switch_mode, KillSwitchMode::Session);
        assert!(s.kill_switch);
        assert_eq!(s.ipv6_policy, Ipv6Policy::Ipv4Only);
        assert!(!s.vpn_ipv6);
        assert!(s.suppress_aaaa);
        assert_eq!(s.selector_mode, "auto");
        assert_eq!(s.usage_profile, "auto");
    }

    #[test]
    fn legacy_settings_json_migrates_cleanly() {
        // Legacy file: kill_switch=false, vpn_ipv6=true, no new AEGIS keys.
        let json = r#"{"language":"ru","kill_switch":false,"mode":"vpn","vpn_ipv6":true}"#;
        let parsed: GuiSettings = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.language, "ru");
        assert_eq!(parsed.kill_switch_mode, KillSwitchMode::Off);
        assert!(!parsed.kill_switch);
        assert_eq!(parsed.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert!(parsed.vpn_ipv6);
        assert_eq!(parsed.vpn_mtu, AEGIS_SAFE_MTU);
        assert!(parsed.suppress_aaaa);
        assert_eq!(parsed.selector_mode, "auto");
        assert_eq!(parsed.usage_profile, "auto");
    }

    #[test]
    fn selector_mode_and_usage_profile_normalize_invalid_values() {
        let s = GuiSettings {
            selector_mode: "  MANUAL ".into(),
            usage_profile: "Battery-Saver".into(),
            ..GuiSettings::default()
        }
        .normalized();
        assert_eq!(s.selector_mode, "manual");
        assert_eq!(s.usage_profile, "battery-saver");
        assert_eq!(
            parse_selector_mode(&s.selector_mode, Some("srv-1")),
            SelectorMode::ManualPinned("srv-1".into())
        );
        assert_eq!(
            parse_usage_profile(&s.usage_profile),
            UsageProfile::BatterySaver
        );

        let fallback = GuiSettings {
            selector_mode: "invalid-mode".into(),
            usage_profile: "unknown-profile".into(),
            ..GuiSettings::default()
        }
        .normalized();
        assert_eq!(fallback.selector_mode, "auto");
        assert_eq!(fallback.usage_profile, "auto");
        assert_eq!(
            parse_selector_mode(&fallback.selector_mode, Some("srv-1")),
            SelectorMode::Auto
        );
        assert_eq!(
            parse_usage_profile(&fallback.usage_profile),
            UsageProfile::Auto
        );
    }

    #[test]
    fn effective_vpn_mtu_clamps_to_safe_bounds() {
        assert_eq!(effective_vpn_mtu(0), AEGIS_SAFE_MTU);
        assert_eq!(effective_vpn_mtu(900), 1280);
        assert_eq!(effective_vpn_mtu(1340), 1340);
        assert_eq!(effective_vpn_mtu(1500), 1420);
    }

    #[cfg(not(target_os = "android"))]
    fn make_profile(id: &str, name: &str, uri: &str) -> Profile {
        Profile {
            id: id.into(),
            name: name.into(),
            uri: uri.into(),
            created_at: 1,
            last_latency_ms: None,
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn build_start_params_wires_all_aegis_fields_and_clamps_mtu() {
        let s = GuiSettings {
            transport: TransportPref::MicroPool,
            vpn_mtu: 1500, // should clamp to 1420
            vpn_dns: "9.9.9.9".into(),
            kill_switch_mode: KillSwitchMode::Strict,
            ipv6_policy: Ipv6Policy::BlockIpv6,
            suppress_aaaa: true,
            selector_mode: "auto".into(),
            usage_profile: "gaming".into(),
            split_tunnel: SplitTunnel::parse_lines(SplitMode::Include, "10.0.0.0/8\n").unwrap(),
            ..GuiSettings::default()
        };
        let profiles = vec![
            make_profile("p1", "Tokyo", "leshiy://a@198.51.100.1:443?sid=1111"),
            make_profile("p2", "Frankfurt", "leshiy://b@198.51.100.2:443?sid=2222"),
            make_profile("p3", "Dup", "leshiy://b@198.51.100.2:443?sid=2222"),
            make_profile("p4", "Amsterdam", "leshiy://c@198.51.100.3:443?sid=3333"),
        ];
        let cache = SubscriptionCache::default();
        let params = build_start_params(profiles[0].uri.clone(), &profiles, &s, &cache);
        assert_eq!(params.mtu, 1420);
        assert_eq!(params.transport, TransportPref::MicroPool);
        assert_eq!(params.dns, "9.9.9.9");
        assert_eq!(params.kill_switch, KillSwitchMode::Strict);
        assert_eq!(params.ipv6_policy, Ipv6Policy::BlockIpv6);
        assert!(!params.ipv6);
        assert!(params.suppress_aaaa);
        assert_eq!(params.split_tunnel.base_mode, SplitMode::Include);
        assert_eq!(params.split_tunnel.include.cidrs.len(), 1);
        assert_eq!(params.selector_mode.as_deref(), Some("auto"));
        assert_eq!(params.usage_profile.as_deref(), Some("gaming"));
        assert_eq!(
            params.failover_uris,
            vec![
                "leshiy://b@198.51.100.2:443?sid=2222".to_string(),
                "leshiy://c@198.51.100.3:443?sid=3333".to_string(),
            ]
        );
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn build_start_params_omits_failover_uris_when_selector_disabled() {
        let s = GuiSettings {
            selector_mode: "disabled".into(),
            usage_profile: "battery-saver".into(),
            ..GuiSettings::default()
        };
        let profiles = vec![
            make_profile("p1", "Tokyo", "leshiy://a@198.51.100.1:443?sid=1111"),
            make_profile("p2", "Frankfurt", "leshiy://b@198.51.100.2:443?sid=2222"),
        ];
        let params = build_start_params(
            profiles[0].uri.clone(),
            &profiles,
            &s,
            &SubscriptionCache::default(),
        );
        assert!(params.failover_uris.is_empty());
        assert_eq!(params.selector_mode.as_deref(), Some("disabled"));
        assert_eq!(params.usage_profile.as_deref(), Some("battery-saver"));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn build_start_params_sets_legacy_ipv6_flag_for_dual_stack_and_merges_subscriptions() {
        let sub = Subscription {
            id: "refilter".into(),
            name: "Re:filter".into(),
            url: "https://x/ipsum.lst".into(),
            format: SubFormat::Lines,
            mode: SplitMode::Include,
            enabled: true,
        };
        let s = GuiSettings {
            vpn_mtu: 0, // falls back to AEGIS_SAFE_MTU (1340)
            ipv6_policy: Ipv6Policy::DualStackVpn,
            suppress_aaaa: false,
            kill_switch_mode: KillSwitchMode::AlwaysOn,
            rule_subscriptions: vec![sub],
            ..GuiSettings::default()
        };
        let mut cache = SubscriptionCache::default();
        cache.insert(
            "refilter".into(),
            SubscriptionCacheEntry {
                rules: RuleSet {
                    cidrs: vec![SplitCidr {
                        addr: "1.2.3.0".parse().unwrap(),
                        prefix: 24,
                    }],
                    domains: vec!["blocked.example".into()],
                },
                ..Default::default()
            },
        );
        let params = build_start_params("leshiy://x".into(), &[], &s, &cache);
        assert_eq!(params.mtu, AEGIS_SAFE_MTU);
        assert!(params.ipv6);
        assert_eq!(params.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert_eq!(params.kill_switch, KillSwitchMode::AlwaysOn);
        assert!(!params.suppress_aaaa);
        assert_eq!(params.split_tunnel.include.cidrs.len(), 1);
        assert_eq!(params.split_tunnel.include.domains, vec!["blocked.example"]);
        assert!(params.failover_uris.is_empty());
        assert_eq!(params.selector_mode.as_deref(), Some("auto"));
        assert_eq!(params.usage_profile.as_deref(), Some("auto"));
    }

    #[test]
    fn setting_apply_policy_classifies_all_four_policies() {
        assert_eq!(
            SettingKey::Language.apply_policy(Mode::Vpn),
            SettingApplyPolicy::Immediate
        );
        assert_eq!(
            SettingKey::CloseBehavior.apply_policy(Mode::Proxy),
            SettingApplyPolicy::Immediate
        );
        assert_eq!(
            SettingKey::VpnMtu.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::KillSwitchMode.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::Ipv6Policy.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::SuppressAaaa.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::SelectorMode.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::SelectorMode.apply_policy(Mode::Proxy),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::UsageProfile.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::UsageProfile.apply_policy(Mode::Proxy),
            SettingApplyPolicy::ReconnectRequired
        );
        assert_eq!(
            SettingKey::HelperService.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ServiceRestartRequired
        );
        assert_eq!(
            SettingKey::SocksPort.apply_policy(Mode::Proxy),
            SettingApplyPolicy::AppRestartRequired
        );
        assert_eq!(
            SettingKey::Transport.apply_policy(Mode::Proxy),
            SettingApplyPolicy::AppRestartRequired
        );
        assert_eq!(
            SettingKey::Transport.apply_policy(Mode::Vpn),
            SettingApplyPolicy::ReconnectRequired
        );
    }

    #[test]
    fn diff_settings_distinguishes_immediate_vs_reconnect_vs_app_restart() {
        let launch = GuiSettings {
            mode: Mode::Vpn,
            ..GuiSettings::default()
        };
        let applied = AppliedSessionSettings {
            mode: Mode::Vpn,
            settings: launch.clone(),
        };

        // Changing language while connected applies immediately -> no pending changes.
        let mut current = launch.clone();
        current.language = "ru".into();
        let status = diff_settings(&launch, Some(&applied), &current);
        assert_eq!(status.required_action, SettingApplyPolicy::Immediate);
        assert!(!status.can_apply_via_reconnect);
        assert!(status.pending.is_empty());

        // Changing MTU, kill switch, and suppress_aaaa while connected -> ReconnectRequired.
        current.vpn_mtu = 1300;
        current.kill_switch_mode = KillSwitchMode::Strict;
        current.suppress_aaaa = false;
        let status = diff_settings(&launch, Some(&applied), &current);
        assert_eq!(
            status.required_action,
            SettingApplyPolicy::ReconnectRequired
        );
        assert!(status.can_apply_via_reconnect);
        assert_eq!(status.pending.len(), 3);
        assert!(status.pending.iter().any(|p| p.key == "vpn_mtu"));
        assert!(status.pending.iter().any(|p| p.key == "kill_switch_mode"));
        assert!(status.pending.iter().any(|p| p.key == "suppress_aaaa"));

        // When disconnected, VPN-only changes do not show as pending (next connect picks them up).
        let disconnected_status = diff_settings(&launch, None, &current);
        assert_eq!(
            disconnected_status.required_action,
            SettingApplyPolicy::Immediate
        );
        assert!(disconnected_status.pending.is_empty());

        // Changing socks_port in Proxy mode requires AppRestartRequired.
        let proxy_launch = GuiSettings {
            mode: Mode::Proxy,
            ..GuiSettings::default()
        };
        let mut proxy_current = proxy_launch.clone();
        proxy_current.socks_port = 1088;
        let proxy_status = diff_settings(&proxy_launch, None, &proxy_current);
        assert_eq!(
            proxy_status.required_action,
            SettingApplyPolicy::AppRestartRequired
        );
        assert!(!proxy_status.can_apply_via_reconnect);
        assert_eq!(proxy_status.pending.len(), 1);
        assert_eq!(proxy_status.pending[0].key, "socks_port");
    }

    #[test]
    fn corrupt_settings_json_is_backed_up_and_surfaces_error() {
        let dir = TestDir::new("corrupt");
        let path = dir.path().join("settings.json");
        let bad_payload = b"{not valid json!!!";
        std::fs::write(&path, bad_payload).unwrap();

        let err = load_settings(&path).expect_err("corrupt JSON must not be silently swallowed");
        match err {
            SettingsLoadError::Corrupt {
                backup_path,
                detail,
                ..
            } => {
                assert!(backup_path.exists(), "backup file must exist");
                assert_eq!(std::fs::read(&backup_path).unwrap(), bad_payload);
                assert!(!path.exists(), "corrupt original should be moved aside");
                assert!(!detail.is_empty());
            }
            other => panic!("expected Corrupt error, got {other:?}"),
        }

        // Next load sees no file and returns clean defaults without error.
        let fresh = load_settings(&path).unwrap();
        assert_eq!(fresh, GuiSettings::default());
    }

    #[test]
    fn save_settings_atomic_round_trips() {
        let dir = TestDir::new("atomic");
        let path = dir.path().join("settings.json");
        let s = GuiSettings {
            language: "ru".into(),
            mode: Mode::Vpn,
            vpn_mtu: 1320,
            kill_switch_mode: KillSwitchMode::AlwaysOn,
            ipv6_policy: Ipv6Policy::BlockIpv6,
            suppress_aaaa: false,
            ..GuiSettings::default()
        }
        .normalized();
        save_settings_atomic(&path, &s).unwrap();
        let loaded = load_settings(&path).unwrap();
        assert_eq!(loaded, s);
    }

    #[test]
    fn sanitize_error_with_uri_redacts_secrets() {
        let raw_uri = "leshiy://supersecretpubkey@198.51.100.4:443?sni=example.com&sid=01020304&dnsk=deadbeef";
        let err = format!("dial failed for {raw_uri}: connection refused");
        let sanitized = sanitize_error_with_uri(&err, Some(raw_uri));
        assert!(!sanitized.contains("supersecretpubkey"));
        assert!(!sanitized.contains("01020304"));
        assert!(!sanitized.contains("deadbeef"));
        assert!(sanitized.contains("198.51.100.4:443"));
        assert!(sanitized.contains("sni=example.com"));
    }
}
