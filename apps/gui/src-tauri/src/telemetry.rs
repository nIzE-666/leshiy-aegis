//! Unified live connection telemetry snapshots propagated from the privileged VPN helper
//! (`leshiy_helper::StatusTelemetry`) and the local proxy supervisor to the Tauri webview
//! (`status-update` event / `get_status` command) and system tray.
use leshiy_client::{Mode, Rates, SplitMode, SplitPlan, State, SubscriptionCache, TransportPref};
use leshiy_tun::{Ipv6Policy, KillSwitchMode};
use serde::{Deserialize, Serialize};

use crate::settings::{build_split_plan, format_transport, sanitize_error_with_uri, GuiSettings};

/// Zeroed rates used at rest (before connect / after disconnect).
pub fn zero_rates() -> Rates {
    Rates {
        up_bps: 0,
        down_bps: 0,
        total_up: 0,
        total_down: 0,
    }
}

fn initial_backup_state(pref: TransportPref) -> &'static str {
    if pref == TransportPref::Auto {
        "configured"
    } else {
        "manual"
    }
}

/// Cross-platform mirror of [`leshiy_helper::HelperPhase`] with identical `kebab-case` wire values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuiPhase {
    #[default]
    Disconnected,
    ValidatingConfig,
    ResolvingServer,
    Connecting,
    ConfiguringInterface,
    ConfiguringDns,
    VerifyingConnection,
    Connected,
    Degraded,
    Reconnecting,
    WaitingForNetwork,
    Error,
    RestoringNetwork,
}

impl GuiPhase {
    /// Human-readable phase label used in desktop tray tooltips and menu status lines.
    pub fn display_label(self) -> &'static str {
        match self {
            GuiPhase::Disconnected => "Disconnected",
            GuiPhase::ValidatingConfig => "Validating config",
            GuiPhase::ResolvingServer => "Resolving server",
            GuiPhase::Connecting => "Connecting",
            GuiPhase::ConfiguringInterface => "Configuring interface",
            GuiPhase::ConfiguringDns => "Configuring DNS",
            GuiPhase::VerifyingConnection => "Verifying connection",
            GuiPhase::Connected => "Connected",
            GuiPhase::Degraded => "Degraded",
            GuiPhase::Reconnecting => "Reconnecting",
            GuiPhase::WaitingForNetwork => "Waiting for network",
            GuiPhase::Error => "Error",
            GuiPhase::RestoringNetwork => "Restoring network",
        }
    }
}

#[cfg(not(target_os = "android"))]
impl From<leshiy_helper::HelperPhase> for GuiPhase {
    fn from(p: leshiy_helper::HelperPhase) -> Self {
        match p {
            leshiy_helper::HelperPhase::Disconnected => GuiPhase::Disconnected,
            leshiy_helper::HelperPhase::ValidatingConfig => GuiPhase::ValidatingConfig,
            leshiy_helper::HelperPhase::ResolvingServer => GuiPhase::ResolvingServer,
            leshiy_helper::HelperPhase::Connecting => GuiPhase::Connecting,
            leshiy_helper::HelperPhase::ConfiguringInterface => GuiPhase::ConfiguringInterface,
            leshiy_helper::HelperPhase::ConfiguringDns => GuiPhase::ConfiguringDns,
            leshiy_helper::HelperPhase::VerifyingConnection => GuiPhase::VerifyingConnection,
            leshiy_helper::HelperPhase::Connected => GuiPhase::Connected,
            leshiy_helper::HelperPhase::Degraded => GuiPhase::Degraded,
            leshiy_helper::HelperPhase::Reconnecting => GuiPhase::Reconnecting,
            leshiy_helper::HelperPhase::WaitingForNetwork => GuiPhase::WaitingForNetwork,
            leshiy_helper::HelperPhase::Error => GuiPhase::Error,
            leshiy_helper::HelperPhase::RestoringNetwork => GuiPhase::RestoringNetwork,
        }
    }
}

/// Cross-platform mirror of [`leshiy_helper::StatusTelemetry`]. Every field maps 1-to-1 to the
/// helper's wire telemetry so the frontend displays real engine state without fabrication.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiTelemetry {
    pub phase: GuiPhase,
    pub tun_ip: Option<String>,
    pub applied_mtu: Option<u16>,
    pub dns_servers: Vec<String>,
    pub ipv6_policy: Ipv6Policy,
    pub kill_switch: KillSwitchMode,
    pub suppress_aaaa: bool,
    pub active_server_ip: Option<String>,
    pub active_transport: Option<String>,
    pub rtt_ms: Option<u64>,
    pub reconnect_count: u32,
    pub last_reason: Option<String>,
    #[serde(default)]
    pub active_server_label: Option<String>,
    #[serde(default)]
    pub decision_log_tail: Vec<String>,
    #[serde(default)]
    pub requested_transport: Option<String>,
    #[serde(default)]
    pub transport_decision_reason: Option<String>,
    #[serde(default)]
    pub backup_state: Option<String>,
    #[serde(default)]
    pub udp_mark_kind: Option<String>,
    #[serde(default)]
    pub udp_mark_expires_in_secs: Option<u64>,
    #[serde(default)]
    pub active_transport_tier: Option<String>,
    #[serde(default)]
    pub dial_generation: Option<u64>,
    #[serde(default)]
    pub transport_history_samples: Option<u32>,
    #[serde(default)]
    pub transport_history_age_secs: Option<u64>,
}

#[cfg(not(target_os = "android"))]
impl From<leshiy_helper::StatusTelemetry> for GuiTelemetry {
    fn from(t: leshiy_helper::StatusTelemetry) -> Self {
        GuiTelemetry {
            phase: GuiPhase::from(t.phase),
            tun_ip: t.tun_ip,
            applied_mtu: t.applied_mtu,
            dns_servers: t.dns_servers,
            ipv6_policy: t.ipv6_policy,
            kill_switch: t.kill_switch,
            suppress_aaaa: t.suppress_aaaa,
            active_server_ip: t.active_server_ip,
            active_transport: t.active_transport,
            rtt_ms: t.rtt_ms,
            reconnect_count: t.reconnect_count,
            last_reason: t.last_reason.map(|r| sanitize_error_with_uri(&r, None)),
            active_server_label: t.active_server_label,
            decision_log_tail: t
                .decision_log_tail
                .into_iter()
                .map(|s| sanitize_error_with_uri(&s, None))
                .collect(),
            requested_transport: t.requested_transport,
            transport_decision_reason: t
                .transport_decision_reason
                .map(|r| sanitize_error_with_uri(&r, None)),
            backup_state: t.backup_state,
            udp_mark_kind: t.udp_mark_kind,
            udp_mark_expires_in_secs: t.udp_mark_expires_in_secs,
            active_transport_tier: t.active_transport_tier,
            dial_generation: t.dial_generation,
            transport_history_samples: t.transport_history_samples,
            transport_history_age_secs: t.transport_history_age_secs,
        }
    }
}

/// Truthful summary of how traffic is currently routed, derived from the applied split-tunnel plan
/// and kill-switch policy (never a hardcoded `"full tunnel"` string).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingModeSummary {
    #[default]
    Proxy,
    Full,
    SplitExclude,
    SplitInclude,
}

/// Derive the active routing mode summary matching `leshiy-tun::RoutePlan` semantics.
pub fn derive_routing_mode(
    mode: Mode,
    split: &SplitPlan,
    kill_switch: KillSwitchMode,
) -> RoutingModeSummary {
    if mode == Mode::Proxy {
        return RoutingModeSummary::Proxy;
    }
    // AlwaysOn and Strict kill-switch modes force full-tunnel routing (see `leshiy-tun`).
    if matches!(
        kill_switch,
        KillSwitchMode::AlwaysOn | KillSwitchMode::Strict
    ) {
        return RoutingModeSummary::Full;
    }
    let (_inc, exc) = split.effective();
    match split.base_mode {
        SplitMode::Include => RoutingModeSummary::SplitInclude,
        SplitMode::Exclude => {
            if exc.cidrs.is_empty() && exc.domains.is_empty() {
                RoutingModeSummary::Full
            } else {
                RoutingModeSummary::SplitExclude
            }
        }
    }
}

pub fn state_to_str(state: State) -> &'static str {
    match state {
        State::Disconnected => "Disconnected",
        State::Connecting => "Connecting",
        State::Connected => "Connected",
        State::Reconnecting => "Reconnecting",
        State::Error => "Error",
    }
}

/// Complete live status payload returned by `get_status` and emitted on `status-update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiStatusSnapshot {
    pub state: String,
    pub mode: Mode,
    pub routing_mode: RoutingModeSummary,
    pub rates: Rates,
    pub telemetry: GuiTelemetry,
    /// Source of `telemetry.rtt_ms`: `"tunnel"` (live transport RTT) or `"probe"` (synthetic TCP probe).
    #[serde(default)]
    pub rtt_source: Option<String>,
    /// Human-readable label of the currently active failover server, if known.
    #[serde(default)]
    pub active_server_label: Option<String>,
    /// Tail of recent automatic server/transport failover decisions.
    #[serde(default)]
    pub decision_log_tail: Vec<String>,
}

impl GuiStatusSnapshot {
    /// Clean resting snapshot when disconnected. Leaves `tun_ip`, `applied_mtu`, `dns_servers`,
    /// `active_server_ip`, and `rtt_ms` empty so the UI never fabricates live interface values.
    pub fn disconnected(settings: &GuiSettings, cache: &SubscriptionCache) -> Self {
        let split = build_split_plan(settings, cache);
        Self {
            state: "Disconnected".into(),
            mode: settings.mode,
            routing_mode: derive_routing_mode(settings.mode, &split, settings.kill_switch_mode),
            rates: zero_rates(),
            telemetry: GuiTelemetry {
                phase: GuiPhase::Disconnected,
                tun_ip: None,
                applied_mtu: None,
                dns_servers: Vec::new(),
                ipv6_policy: settings.ipv6_policy,
                kill_switch: settings.kill_switch_mode,
                suppress_aaaa: settings.suppress_aaaa,
                active_server_ip: None,
                active_transport: None,
                rtt_ms: None,
                reconnect_count: 0,
                last_reason: None,
                active_server_label: None,
                decision_log_tail: Vec::new(),
                requested_transport: None,
                transport_decision_reason: None,
                backup_state: None,
                udp_mark_kind: None,
                udp_mark_expires_in_secs: None,
                active_transport_tier: None,
                dial_generation: None,
                transport_history_samples: None,
                transport_history_age_secs: None,
            },
            rtt_source: None,
            active_server_label: None,
            decision_log_tail: Vec::new(),
        }
    }

    /// Update snapshot metadata when settings change while disconnected.
    pub fn sync_idle_settings(&mut self, settings: &GuiSettings, cache: &SubscriptionCache) {
        if self.state == "Disconnected" {
            let split = build_split_plan(settings, cache);
            self.mode = settings.mode;
            self.routing_mode =
                derive_routing_mode(settings.mode, &split, settings.kill_switch_mode);
            self.telemetry.ipv6_policy = settings.ipv6_policy;
            self.telemetry.kill_switch = settings.kill_switch_mode;
            self.telemetry.suppress_aaaa = settings.suppress_aaaa;
        }
    }

    /// Begin a VPN connection attempt (before the helper delivers its first snapshot).
    pub fn begin_vpn_connect(&mut self, settings: &GuiSettings, cache: &SubscriptionCache) {
        let split = build_split_plan(settings, cache);
        self.state = "Connecting".into();
        self.mode = Mode::Vpn;
        self.routing_mode = derive_routing_mode(Mode::Vpn, &split, settings.kill_switch_mode);
        self.rates = zero_rates();
        self.telemetry = GuiTelemetry {
            phase: GuiPhase::Connecting,
            tun_ip: None,
            applied_mtu: None,
            dns_servers: Vec::new(),
            ipv6_policy: settings.ipv6_policy,
            kill_switch: settings.kill_switch_mode,
            suppress_aaaa: settings.suppress_aaaa,
            active_server_ip: None,
            active_transport: Some(format_transport(settings.transport).into()),
            rtt_ms: None,
            reconnect_count: 0,
            last_reason: None,
            active_server_label: None,
            decision_log_tail: Vec::new(),
            requested_transport: Some(format_transport(settings.transport).into()),
            transport_decision_reason: None,
            backup_state: Some(initial_backup_state(settings.transport).into()),
            udp_mark_kind: None,
            udp_mark_expires_in_secs: None,
            active_transport_tier: None,
            dial_generation: None,
            transport_history_samples: None,
            transport_history_age_secs: None,
        };
        self.rtt_source = None;
        self.active_server_label = None;
        self.decision_log_tail.clear();
    }

    /// Reconcile the coarse `state` string with fine-grained `GuiPhase` telemetry.
    fn reconcile_state_from_phase(&mut self, incoming_state: Option<State>) {
        if let Some(s) = incoming_state {
            self.state = state_to_str(s).into();
        }
        match self.telemetry.phase {
            GuiPhase::Error => {
                // `EngineRunner` resets coarse `State` back to `Disconnected` on startup failure
                // while preserving `HelperPhase::Error` + `last_reason`. Keep UI state as `Error`
                // so the failure reason stays visible until retry or explicit disconnect.
                if self.state == "Disconnected" || self.state == "Connecting" {
                    self.state = "Error".into();
                }
            }
            GuiPhase::RestoringNetwork => {
                self.state = "Disconnecting".into();
            }
            GuiPhase::Reconnecting | GuiPhase::WaitingForNetwork => {
                if self.state != "Disconnecting" {
                    self.state = "Reconnecting".into();
                }
            }
            GuiPhase::ValidatingConfig
            | GuiPhase::ResolvingServer
            | GuiPhase::Connecting
            | GuiPhase::ConfiguringInterface
            | GuiPhase::ConfiguringDns
            | GuiPhase::VerifyingConnection => {
                if self.state == "Disconnected" {
                    self.state = "Connecting".into();
                }
            }
            GuiPhase::Connected | GuiPhase::Degraded => {
                self.state = "Connected".into();
            }
            GuiPhase::Disconnected => {
                if incoming_state == Some(State::Disconnected) {
                    self.state = "Disconnected".into();
                }
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    fn sync_helper_derived_fields(&mut self) {
        self.active_server_label = self.telemetry.active_server_label.clone();
        self.decision_log_tail = self.telemetry.decision_log_tail.clone();
        self.rtt_source = self.telemetry.rtt_ms.map(|_| "tunnel".to_string());
    }

    /// Merge a full [`leshiy_helper::Status`] snapshot from the privileged VPN helper.
    #[cfg(not(target_os = "android"))]
    pub fn apply_helper_status(&mut self, status: leshiy_helper::Status) {
        self.rates = status.rates;
        self.telemetry = GuiTelemetry::from(status.telemetry);
        self.sync_helper_derived_fields();
        self.reconcile_state_from_phase(Some(status.state));
    }

    /// Merge a streamed [`leshiy_helper::Event`] frame from the privileged VPN helper.
    #[cfg(not(target_os = "android"))]
    pub fn apply_helper_event(&mut self, ev: leshiy_helper::Event) {
        if let Some(rates) = ev.rates {
            self.rates = rates;
        }
        if let Some(telemetry) = ev.telemetry {
            self.telemetry = GuiTelemetry::from(telemetry);
            self.sync_helper_derived_fields();
        }
        self.reconcile_state_from_phase(ev.state);
    }

    /// Update snapshot from the local SOCKS proxy supervisor state transition.
    pub fn apply_proxy_state(&mut self, state: State, settings: &GuiSettings) {
        self.mode = Mode::Proxy;
        self.routing_mode = RoutingModeSummary::Proxy;
        self.state = state_to_str(state).into();
        self.telemetry.tun_ip = None;
        self.telemetry.applied_mtu = None;
        self.telemetry.dns_servers.clear();
        self.telemetry.ipv6_policy = settings.ipv6_policy;
        self.telemetry.kill_switch = settings.kill_switch_mode;
        self.telemetry.suppress_aaaa = settings.suppress_aaaa;
        match state {
            State::Disconnected => {
                self.rates = zero_rates();
                self.telemetry.phase = GuiPhase::Disconnected;
                self.telemetry.active_transport = None;
                self.telemetry.active_server_ip = None;
                self.telemetry.active_server_label = None;
                self.active_server_label = None;
                self.telemetry.rtt_ms = None;
                self.rtt_source = None;
                self.telemetry.last_reason = None;
                self.telemetry.requested_transport = None;
                self.telemetry.transport_decision_reason = None;
                self.telemetry.backup_state = None;
                self.telemetry.udp_mark_kind = None;
                self.telemetry.udp_mark_expires_in_secs = None;
                self.telemetry.active_transport_tier = None;
                self.telemetry.dial_generation = None;
                self.telemetry.transport_history_samples = None;
                self.telemetry.transport_history_age_secs = None;
            }
            State::Connecting => {
                self.telemetry.phase = GuiPhase::Connecting;
                self.telemetry.active_transport = Some(format_transport(settings.transport).into());
                self.telemetry.requested_transport =
                    Some(format_transport(settings.transport).into());
                self.telemetry.transport_decision_reason = None;
                self.telemetry.backup_state = Some(initial_backup_state(settings.transport).into());
                self.telemetry.udp_mark_kind = None;
                self.telemetry.udp_mark_expires_in_secs = None;
                self.telemetry.active_transport_tier = None;
                self.telemetry.dial_generation = None;
                self.telemetry.transport_history_samples = None;
                self.telemetry.transport_history_age_secs = None;
                self.telemetry.last_reason = None;
            }
            State::Connected => {
                self.telemetry.phase = GuiPhase::Connected;
                self.telemetry.active_transport = Some(format_transport(settings.transport).into());
                self.telemetry.requested_transport =
                    Some(format_transport(settings.transport).into());
                self.telemetry.backup_state = Some(initial_backup_state(settings.transport).into());
                self.telemetry.last_reason = None;
            }
            State::Reconnecting => {
                self.telemetry.phase = GuiPhase::Reconnecting;
                self.telemetry.reconnect_count = self.telemetry.reconnect_count.saturating_add(1);
                self.telemetry.rtt_ms = None;
                self.rtt_source = None;
            }
            State::Error => {
                self.telemetry.phase = GuiPhase::Error;
                self.telemetry.rtt_ms = None;
                self.rtt_source = None;
            }
        }
    }

    /// Merge live proxy supervisor tunnel metrics (real `rtt_micros`, `remote_addr`, active
    /// failover server label, and `DecisionLog` tail) without fabricating absent values.
    pub fn apply_proxy_live_telemetry(
        &mut self,
        rtt_micros: Option<u64>,
        remote_ip: Option<String>,
        server_label: Option<String>,
        decision_log_tail: Vec<String>,
    ) {
        let sanitized_tail: Vec<String> = decision_log_tail
            .into_iter()
            .map(|s| sanitize_error_with_uri(&s, None))
            .collect();
        self.telemetry.decision_log_tail = sanitized_tail.clone();
        self.decision_log_tail = sanitized_tail;

        if matches!(
            self.state.as_str(),
            "Connected" | "Connecting" | "Reconnecting"
        ) {
            if let Some(ip) = remote_ip {
                self.telemetry.active_server_ip = Some(ip);
            }
            if let Some(label) = server_label {
                self.telemetry.active_server_label = Some(label.clone());
                self.active_server_label = Some(label);
            }
            if self.state == "Connected" {
                if let Some(us) = rtt_micros {
                    let ms = us.saturating_add(500) / 1000;
                    self.telemetry.rtt_ms = Some(ms);
                    self.rtt_source = Some("tunnel".into());
                }
            }
        }
    }

    pub fn apply_rates(&mut self, rates: Rates) {
        self.rates = rates;
    }

    pub fn set_disconnecting(&mut self) {
        self.state = "Disconnecting".into();
        self.telemetry.phase = GuiPhase::RestoringNetwork;
    }

    pub fn set_error(&mut self, reason: String) {
        let sanitized = sanitize_error_with_uri(&reason, None);
        self.state = "Error".into();
        self.rates = zero_rates();
        self.telemetry.phase = GuiPhase::Error;
        self.telemetry.tun_ip = None;
        self.telemetry.rtt_ms = None;
        self.rtt_source = None;
        self.telemetry.last_reason = Some(sanitized);
    }

    pub fn set_rtt_with_source(&mut self, rtt_ms: u64, source: &str) {
        if self.state == "Connected" {
            self.telemetry.rtt_ms = Some(rtt_ms);
            self.rtt_source = Some(source.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::SplitTunnel;

    #[test]
    fn disconnected_snapshot_never_fabricates_tun_ip_or_mtu() {
        let settings = GuiSettings {
            mode: Mode::Vpn,
            ..GuiSettings::default()
        };
        let snap = GuiStatusSnapshot::disconnected(&settings, &SubscriptionCache::default());
        assert_eq!(snap.state, "Disconnected");
        assert_eq!(snap.telemetry.phase, GuiPhase::Disconnected);
        assert_eq!(snap.telemetry.tun_ip, None);
        assert_eq!(snap.telemetry.applied_mtu, None);
        assert!(snap.telemetry.dns_servers.is_empty());
        assert_eq!(snap.telemetry.rtt_ms, None);
        assert_eq!(snap.telemetry.requested_transport, None);
        assert_eq!(snap.telemetry.transport_decision_reason, None);
        assert_eq!(snap.telemetry.backup_state, None);
        assert_eq!(snap.telemetry.udp_mark_kind, None);
        assert_eq!(snap.telemetry.udp_mark_expires_in_secs, None);
    }

    #[test]
    fn derive_routing_mode_tracks_split_and_kill_switch_overrides() {
        let empty = SplitPlan::default();
        assert_eq!(
            derive_routing_mode(Mode::Proxy, &empty, KillSwitchMode::Session),
            RoutingModeSummary::Proxy
        );
        assert_eq!(
            derive_routing_mode(Mode::Vpn, &empty, KillSwitchMode::Session),
            RoutingModeSummary::Full
        );

        let exclude_rules =
            SplitTunnel::parse_lines(SplitMode::Exclude, "192.168.0.0/16\n").unwrap();
        let exclude_plan = SplitPlan::from_manual(&exclude_rules);
        assert_eq!(
            derive_routing_mode(Mode::Vpn, &exclude_plan, KillSwitchMode::Session),
            RoutingModeSummary::SplitExclude
        );
        // Strict / AlwaysOn kill-switch overrides split exclude into full tunnel.
        assert_eq!(
            derive_routing_mode(Mode::Vpn, &exclude_plan, KillSwitchMode::Strict),
            RoutingModeSummary::Full
        );
        assert_eq!(
            derive_routing_mode(Mode::Vpn, &exclude_plan, KillSwitchMode::AlwaysOn),
            RoutingModeSummary::Full
        );

        let include_rules = SplitTunnel::parse_lines(SplitMode::Include, "10.0.0.0/8\n").unwrap();
        let include_plan = SplitPlan::from_manual(&include_rules);
        assert_eq!(
            derive_routing_mode(Mode::Vpn, &include_plan, KillSwitchMode::Session),
            RoutingModeSummary::SplitInclude
        );
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn apply_helper_event_propagates_full_telemetry_and_redacts_uri() {
        let settings = GuiSettings {
            mode: Mode::Vpn,
            transport: TransportPref::Tcp,
            ..GuiSettings::default()
        };
        let mut snap = GuiStatusSnapshot::disconnected(&settings, &SubscriptionCache::default());
        snap.begin_vpn_connect(&settings, &SubscriptionCache::default());
        assert_eq!(snap.telemetry.requested_transport.as_deref(), Some("tcp"));
        assert_eq!(snap.telemetry.backup_state.as_deref(), Some("manual"));

        // Intermediate ConfiguringInterface event
        snap.apply_helper_event(leshiy_helper::Event {
            state: None,
            rates: None,
            telemetry: Some(leshiy_helper::StatusTelemetry {
                phase: leshiy_helper::HelperPhase::ConfiguringInterface,
                tun_ip: None,
                applied_mtu: Some(1340),
                dns_servers: vec!["1.1.1.1".into()],
                ipv6_policy: Ipv6Policy::BlockIpv6,
                kill_switch: KillSwitchMode::Strict,
                suppress_aaaa: true,
                active_server_ip: Some("203.0.113.9".into()),
                active_transport: Some("tcp".into()),
                rtt_ms: Some(38),
                reconnect_count: 0,
                last_reason: None,
                active_server_label: Some("Frankfurt".into()),
                decision_log_tail: vec!["Connected to Frankfurt (tcp): RTT 38 ms".into()],
                requested_transport: Some("tcp".into()),
                transport_decision_reason: Some("Manual TCP selected".into()),
                backup_state: Some("manual".into()),
                udp_mark_kind: None,
                udp_mark_expires_in_secs: None,
                active_transport_tier: Some("reality".into()),
                dial_generation: Some(1),
                transport_history_samples: None,
                transport_history_age_secs: None,
            }),
        });
        assert_eq!(snap.state, "Connecting");
        assert_eq!(snap.telemetry.phase, GuiPhase::ConfiguringInterface);
        assert_eq!(snap.telemetry.tun_ip, None);
        assert_eq!(snap.telemetry.applied_mtu, Some(1340));
        assert_eq!(snap.telemetry.rtt_ms, Some(38));
        assert_eq!(snap.rtt_source.as_deref(), Some("tunnel"));
        assert_eq!(snap.active_server_label.as_deref(), Some("Frankfurt"));
        assert_eq!(snap.decision_log_tail.len(), 1);
        assert_eq!(snap.telemetry.requested_transport.as_deref(), Some("tcp"));
        assert_eq!(
            snap.telemetry.transport_decision_reason.as_deref(),
            Some("Manual TCP selected")
        );
        assert_eq!(snap.telemetry.backup_state.as_deref(), Some("manual"));

        // Connected status with real TUN IP
        snap.apply_helper_status(leshiy_helper::Status {
            state: State::Connected,
            rates: Rates {
                up_bps: 100,
                down_bps: 200,
                total_up: 300,
                total_down: 400,
            },
            telemetry: leshiy_helper::StatusTelemetry {
                phase: leshiy_helper::HelperPhase::Connected,
                tun_ip: Some("10.71.0.5".into()),
                applied_mtu: Some(1340),
                dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
                ipv6_policy: Ipv6Policy::BlockIpv6,
                kill_switch: KillSwitchMode::Strict,
                suppress_aaaa: true,
                active_server_ip: Some("203.0.113.9".into()),
                active_transport: Some("tcp".into()),
                rtt_ms: Some(41),
                reconnect_count: 2,
                last_reason: None,
                active_server_label: Some("Tokyo".into()),
                decision_log_tail: vec!["Switched to Tokyo".into()],
                requested_transport: Some("auto".into()),
                transport_decision_reason: Some("L2 fallback after L1 deadline".into()),
                backup_state: Some("active".into()),
                udp_mark_kind: Some("uncertain".into()),
                udp_mark_expires_in_secs: Some(38),
                active_transport_tier: Some("reality".into()),
                dial_generation: Some(2),
                transport_history_samples: Some(3),
                transport_history_age_secs: Some(9),
            },
        });
        assert_eq!(snap.state, "Connected");
        assert_eq!(snap.telemetry.phase, GuiPhase::Connected);
        assert_eq!(snap.telemetry.tun_ip.as_deref(), Some("10.71.0.5"));
        assert_eq!(snap.telemetry.dns_servers, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(snap.telemetry.reconnect_count, 2);
        assert_eq!(snap.rtt_source.as_deref(), Some("tunnel"));
        assert_eq!(snap.active_server_label.as_deref(), Some("Tokyo"));
        assert_eq!(snap.decision_log_tail, vec!["Switched to Tokyo"]);
        assert_eq!(snap.telemetry.requested_transport.as_deref(), Some("auto"));
        assert_eq!(
            snap.telemetry.transport_decision_reason.as_deref(),
            Some("L2 fallback after L1 deadline")
        );
        assert_eq!(snap.telemetry.backup_state.as_deref(), Some("active"));
        assert_eq!(snap.telemetry.udp_mark_kind.as_deref(), Some("uncertain"));
        assert_eq!(snap.telemetry.udp_mark_expires_in_secs, Some(38));

        // Degraded event keeps Connected state while showing Degraded phase and redacted reason.
        snap.apply_helper_event(leshiy_helper::Event {
            state: None,
            rates: None,
            telemetry: Some(leshiy_helper::StatusTelemetry {
                phase: leshiy_helper::HelperPhase::Degraded,
                tun_ip: Some("10.71.0.5".into()),
                applied_mtu: Some(1340),
                dns_servers: vec!["1.1.1.1".into()],
                ipv6_policy: Ipv6Policy::BlockIpv6,
                kill_switch: KillSwitchMode::Strict,
                suppress_aaaa: true,
                active_server_ip: Some("203.0.113.9".into()),
                active_transport: Some("tcp".into()),
                rtt_ms: Some(250),
                reconnect_count: 3,
                last_reason: Some(
                    "probe slow for leshiy://secretkey@203.0.113.9:443?sid=aabbccdd".into(),
                ),
                active_server_label: Some("Tokyo".into()),
                decision_log_tail: vec![
                    "degraded leshiy://secretkey@203.0.113.9:443?sid=aabbccdd".into()
                ],
                requested_transport: Some("auto".into()),
                transport_decision_reason: Some(
                    "fallback for leshiy://secretkey@203.0.113.9:443?sid=aabbccdd".into(),
                ),
                backup_state: Some("active".into()),
                udp_mark_kind: Some("dead".into()),
                udp_mark_expires_in_secs: Some(540),
                active_transport_tier: Some("micropool".into()),
                dial_generation: Some(3),
                transport_history_samples: Some(4),
                transport_history_age_secs: Some(15),
            }),
        });
        assert_eq!(snap.state, "Connected");
        assert_eq!(snap.telemetry.phase, GuiPhase::Degraded);
        let reason = snap.telemetry.last_reason.as_deref().unwrap();
        assert!(!reason.contains("secretkey"));
        assert!(!reason.contains("aabbccdd"));
        assert!(reason.contains("203.0.113.9:443"));
        let tr_reason = snap.telemetry.transport_decision_reason.as_deref().unwrap();
        assert!(!tr_reason.contains("secretkey"));
        assert!(!tr_reason.contains("aabbccdd"));
        assert!(tr_reason.contains("203.0.113.9:443"));
        assert!(!snap.decision_log_tail[0].contains("secretkey"));
        assert!(!snap.decision_log_tail[0].contains("aabbccdd"));

        // Failure event: helper sends State::Disconnected + HelperPhase::Error -> UI sees Error.
        snap.apply_helper_event(leshiy_helper::Event {
            state: Some(State::Disconnected),
            rates: None,
            telemetry: Some(leshiy_helper::StatusTelemetry {
                phase: leshiy_helper::HelperPhase::Error,
                tun_ip: None,
                last_reason: Some("dial timed out".into()),
                ..leshiy_helper::StatusTelemetry::default()
            }),
        });
        assert_eq!(snap.state, "Error");
        assert_eq!(snap.telemetry.phase, GuiPhase::Error);
        assert_eq!(snap.telemetry.tun_ip, None);
        assert_eq!(snap.rtt_source, None);
        assert_eq!(
            snap.telemetry.last_reason.as_deref(),
            Some("dial timed out")
        );
    }

    #[test]
    fn gui_telemetry_roundtrip_and_backward_compat_deserialization() {
        let full = GuiTelemetry {
            phase: GuiPhase::Connected,
            tun_ip: Some("10.71.0.2".into()),
            applied_mtu: Some(1340),
            dns_servers: vec!["1.1.1.1".into()],
            ipv6_policy: Ipv6Policy::Ipv4Only,
            kill_switch: KillSwitchMode::Session,
            suppress_aaaa: true,
            active_server_ip: Some("198.51.100.7".into()),
            active_transport: Some("tcp".into()),
            rtt_ms: Some(42),
            reconnect_count: 1,
            last_reason: None,
            active_server_label: Some("Amsterdam".into()),
            decision_log_tail: vec!["L2 won race while L1 still handshaking".into()],
            requested_transport: Some("auto".into()),
            transport_decision_reason: Some("L2 won race; UDP marked uncertain".into()),
            backup_state: Some("active".into()),
            udp_mark_kind: Some("uncertain".into()),
            udp_mark_expires_in_secs: Some(38),
            active_transport_tier: Some("micropool".into()),
            dial_generation: Some(5),
            transport_history_samples: Some(4),
            transport_history_age_secs: Some(22),
        };
        let encoded = serde_json::to_string(&full).expect("serialize GuiTelemetry");
        let decoded: GuiTelemetry =
            serde_json::from_str(&encoded).expect("deserialize GuiTelemetry");
        assert_eq!(decoded, full);

        // Legacy payload missing all Phase 09 + M13 fields (and earlier optional fields) must still
        // deserialize cleanly with `#[serde(default)]`.
        let legacy_json = r#"{
            "phase": "connected",
            "tun_ip": "10.71.0.2",
            "applied_mtu": 1340,
            "dns_servers": ["1.1.1.1"],
            "ipv6_policy": "ipv4-only",
            "kill_switch": "session",
            "suppress_aaaa": true,
            "active_server_ip": "198.51.100.7",
            "active_transport": "quic",
            "rtt_ms": 21,
            "reconnect_count": 0,
            "last_reason": null
        }"#;
        let legacy: GuiTelemetry =
            serde_json::from_str(legacy_json).expect("deserialize legacy GuiTelemetry");
        assert_eq!(legacy.phase, GuiPhase::Connected);
        assert_eq!(legacy.active_transport.as_deref(), Some("quic"));
        assert_eq!(legacy.active_server_label, None);
        assert!(legacy.decision_log_tail.is_empty());
        assert_eq!(legacy.requested_transport, None);
        assert_eq!(legacy.transport_decision_reason, None);
        assert_eq!(legacy.backup_state, None);
        assert_eq!(legacy.udp_mark_kind, None);
        assert_eq!(legacy.udp_mark_expires_in_secs, None);
        assert_eq!(legacy.active_transport_tier, None);
        assert_eq!(legacy.dial_generation, None);
        assert_eq!(legacy.transport_history_samples, None);
        assert_eq!(legacy.transport_history_age_secs, None);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn from_helper_telemetry_maps_and_sanitizes_transport_decision_fields() {
        let helper = leshiy_helper::StatusTelemetry {
            phase: leshiy_helper::HelperPhase::Connected,
            active_transport: Some("tcp".into()),
            requested_transport: Some("auto".into()),
            transport_decision_reason: Some(
                "UDP blocked on leshiy://secretkey@198.51.100.7:443?sid=deadbeef".into(),
            ),
            backup_state: Some("verified".into()),
            udp_mark_kind: Some("dead".into()),
            udp_mark_expires_in_secs: Some(540),
            active_transport_tier: Some("micropool".into()),
            dial_generation: Some(4),
            transport_history_samples: Some(6),
            transport_history_age_secs: Some(30),
            ..leshiy_helper::StatusTelemetry::default()
        };
        let gui = GuiTelemetry::from(helper);
        assert_eq!(gui.active_transport.as_deref(), Some("tcp"));
        assert_eq!(gui.active_transport_tier.as_deref(), Some("micropool"));
        assert_eq!(gui.dial_generation, Some(4));
        assert_eq!(gui.transport_history_samples, Some(6));
        assert_eq!(gui.transport_history_age_secs, Some(30));
        assert_eq!(gui.requested_transport.as_deref(), Some("auto"));
        assert_eq!(gui.backup_state.as_deref(), Some("verified"));
        assert_eq!(gui.udp_mark_kind.as_deref(), Some("dead"));
        assert_eq!(gui.udp_mark_expires_in_secs, Some(540));
        let reason = gui.transport_decision_reason.as_deref().unwrap();
        assert!(!reason.contains("secretkey"));
        assert!(!reason.contains("deadbeef"));
        assert!(reason.contains("198.51.100.7:443"));
    }

    #[test]
    fn begin_vpn_connect_and_proxy_state_track_requested_transport_and_backup_state() {
        let auto_settings = GuiSettings {
            mode: Mode::Vpn,
            transport: TransportPref::Auto,
            ..GuiSettings::default()
        };
        let mut snap =
            GuiStatusSnapshot::disconnected(&auto_settings, &SubscriptionCache::default());
        snap.begin_vpn_connect(&auto_settings, &SubscriptionCache::default());
        assert_eq!(snap.telemetry.requested_transport.as_deref(), Some("auto"));
        assert_eq!(snap.telemetry.backup_state.as_deref(), Some("configured"));
        assert_eq!(snap.telemetry.transport_decision_reason, None);
        assert_eq!(snap.telemetry.udp_mark_kind, None);
        assert_eq!(snap.telemetry.udp_mark_expires_in_secs, None);

        let quic_settings = GuiSettings {
            mode: Mode::Proxy,
            transport: TransportPref::Quic,
            ..GuiSettings::default()
        };
        snap.apply_proxy_state(State::Connecting, &quic_settings);
        assert_eq!(snap.telemetry.requested_transport.as_deref(), Some("quic"));
        assert_eq!(snap.telemetry.backup_state.as_deref(), Some("manual"));

        snap.telemetry.transport_decision_reason = Some("QUIC connected".into());
        snap.telemetry.udp_mark_kind = Some("uncertain".into());
        snap.telemetry.udp_mark_expires_in_secs = Some(25);
        snap.apply_proxy_state(State::Connected, &quic_settings);
        assert_eq!(snap.telemetry.requested_transport.as_deref(), Some("quic"));
        assert_eq!(snap.telemetry.backup_state.as_deref(), Some("manual"));

        snap.apply_proxy_state(State::Disconnected, &quic_settings);
        assert_eq!(snap.telemetry.requested_transport, None);
        assert_eq!(snap.telemetry.transport_decision_reason, None);
        assert_eq!(snap.telemetry.backup_state, None);
        assert_eq!(snap.telemetry.udp_mark_kind, None);
        assert_eq!(snap.telemetry.udp_mark_expires_in_secs, None);
    }

    #[test]
    fn apply_proxy_live_telemetry_populates_tunnel_rtt_label_and_decisions() {
        let settings = GuiSettings {
            mode: Mode::Proxy,
            ..GuiSettings::default()
        };
        let mut snap = GuiStatusSnapshot::disconnected(&settings, &SubscriptionCache::default());
        snap.apply_proxy_state(State::Connected, &settings);
        snap.apply_proxy_live_telemetry(
            Some(27_600),
            Some("198.51.100.7".into()),
            Some("Amsterdam".into()),
            vec!["Connected to Amsterdam (quic): RTT 28 ms".into()],
        );
        assert_eq!(snap.telemetry.rtt_ms, Some(28));
        assert_eq!(snap.rtt_source.as_deref(), Some("tunnel"));
        assert_eq!(
            snap.telemetry.active_server_ip.as_deref(),
            Some("198.51.100.7")
        );
        assert_eq!(snap.active_server_label.as_deref(), Some("Amsterdam"));
        assert_eq!(
            snap.telemetry.active_server_label.as_deref(),
            Some("Amsterdam")
        );
        assert_eq!(
            snap.decision_log_tail,
            vec!["Connected to Amsterdam (quic): RTT 28 ms"]
        );
    }
}
