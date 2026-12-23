//! Control protocol: newline-delimited JSON over the helper's Unix socket. Mirrors
//! `leshiy-reality/src/control.rs` (tagged `Request` enum, struct `Response`). `State`
//! and `Rates` are reused from `leshiy-client` so callers (CLI + GUI) share one vocabulary.
use leshiy_client::settings::TransportPref;
use leshiy_client::{Rates, State};
use serde::{Deserialize, Serialize};

/// Parameters to start a full-tunnel VPN. Field-for-field the inputs `leshiy-tun`'s
/// engine needs; the helper resolves the server IP + gateway itself (privileged side).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartParams {
    /// The `leshiy://` server URI.
    pub uri: String,
    /// Preferred transport (VPN uses TCP/REALITY for UDP today).
    pub transport: TransportPref,
    /// TUN MTU.
    pub mtu: u16,
    /// TUN interface name.
    pub tun_name: String,
    /// DNS resolver forced through the tunnel.
    pub dns: String,
    /// Two-directional split-tunnel plan (manual rules + subscriptions, merged by the caller).
    /// Omitted by older callers → empty (plain full tunnel).
    #[serde(default)]
    pub split_tunnel: leshiy_client::SplitPlan,
    /// Carry IPv6 *through* the tunnel (dual-stack). Omitted by older callers → `false`, i.e.
    /// IPv4-only with the v6 kill-switch. Only enable when the server has working outbound v6;
    /// otherwise the client (which prefers IPv6) blackholes every v6-preferred flow.
    #[serde(default)]
    pub ipv6: bool,
    /// Kill-switch policy (`off`, `session`, `always-on`, `strict`). Omitted by older callers →
    /// `KillSwitchMode::Session`.
    #[serde(default)]
    pub kill_switch: leshiy_tun::KillSwitchMode,
    /// IPv6 handling policy (`ipv4-only`, `auto`, `dual-stack-vpn`, `block-ipv6`). Omitted by
    /// older callers → `Ipv6Policy::Ipv4Only` (or `DualStackVpn` when legacy `ipv6 == true`).
    #[serde(default)]
    pub ipv6_policy: leshiy_tun::Ipv6Policy,
    /// Synthesize local empty `NOERROR` responses for UDP/53 `AAAA` queries when IPv4-only.
    /// Omitted by older callers → `false`.
    #[serde(default)]
    pub suppress_aaaa: bool,
    /// Additional saved server URIs for automatic TiredVPN `EndpointSelector` failover.
    /// Omitted by older callers → empty (single-server mode).
    #[serde(default)]
    pub failover_uris: Vec<String>,
    /// Endpoint selector mode (`"auto"`, `"manual"`, `"disabled"`). Omitted by older callers →
    /// `None` (treated as `"auto"`).
    #[serde(default)]
    pub selector_mode: Option<String>,
    /// Optimization usage profile (`"auto"`, `"gaming"`, `"video"`, `"work"`, `"battery-saver"`).
    /// Omitted by older callers → `None` (treated as `"auto"`).
    #[serde(default)]
    pub usage_profile: Option<String>,
}

impl StartParams {
    /// Resolve the effective [`leshiy_tun::Ipv6Policy`], keeping legacy callers that send
    /// `ipv6: true` without an explicit `ipv6_policy` working as `DualStackVpn`.
    pub fn effective_ipv6_policy(&self) -> leshiy_tun::Ipv6Policy {
        if self.ipv6 && self.ipv6_policy == leshiy_tun::Ipv6Policy::Ipv4Only {
            leshiy_tun::Ipv6Policy::DualStackVpn
        } else {
            self.ipv6_policy
        }
    }
}

/// Detailed lifecycle phase of the privileged VPN helper.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelperPhase {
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

/// Runtime telemetry reported alongside [`Status`] snapshots and streamed [`Event`] frames.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusTelemetry {
    #[serde(default)]
    pub phase: HelperPhase,
    #[serde(default)]
    pub tun_ip: Option<String>,
    #[serde(default)]
    pub applied_mtu: Option<u16>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub ipv6_policy: leshiy_tun::Ipv6Policy,
    #[serde(default)]
    pub kill_switch: leshiy_tun::KillSwitchMode,
    #[serde(default)]
    pub suppress_aaaa: bool,
    #[serde(default)]
    pub active_server_ip: Option<String>,
    #[serde(default)]
    pub active_transport: Option<String>,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub reconnect_count: u32,
    #[serde(default)]
    pub last_reason: Option<String>,
    /// Human-readable label of the currently active failover server candidate, if known.
    #[serde(default)]
    pub active_server_label: Option<String>,
    /// Tail of up to 10 most recent human-readable automatic selection/failover decision
    /// summaries from `DecisionLog`.
    #[serde(default)]
    pub decision_log_tail: Vec<String>,
    /// User-requested transport mode (`"auto"`, `"quic"`, `"tcp"`, `"micropool"`, `"dns"`).
    #[serde(default)]
    pub requested_transport: Option<String>,
    /// Short human-readable summary explaining why the active transport was selected.
    #[serde(default)]
    pub transport_decision_reason: Option<String>,
    /// Automatic backup readiness state (`"configured"`, `"verified"`, `"active"`, `"manual"`,
    /// `"unavailable"`). Distinguishes a backup that is merely configured in the profile
    /// (`"configured"`) from one verified live on the current network (`"verified"`).
    #[serde(default)]
    pub backup_state: Option<String>,
    /// Active per-route UDP impairment mark (`"dead"` or `"uncertain"`), if any.
    #[serde(default)]
    pub udp_mark_kind: Option<String>,
    /// Seconds remaining until the active UDP mark expires, if any.
    #[serde(default)]
    pub udp_mark_expires_in_secs: Option<u64>,
    /// Exact active AEGIS transport tier (`"quic"`, `"reality"`, `"micropool"`, `"dns"`),
    /// disambiguating L1 vs L4 (both UDP) and L2 vs L3 (both TCP) alongside `active_transport`.
    #[serde(default)]
    pub active_transport_tier: Option<String>,
    /// Monotonic dial generation identifier for the active connection (scoping transport decision
    /// reasons strictly to the current connection).
    #[serde(default)]
    pub dial_generation: Option<u64>,
    /// Count of active passive goodput samples (`>= 256 KiB` each) recorded for the active route/tier.
    #[serde(default)]
    pub transport_history_samples: Option<u32>,
    /// Age in seconds since the last passive transport history update for the active route/tier.
    #[serde(default)]
    pub transport_history_age_secs: Option<u64>,
}

/// A request from the caller to the helper. One JSON object per line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
#[allow(clippy::large_enum_variant)]
pub enum Request {
    /// Build the tunnel + bring up the TUN device (idempotent guard: errors if running).
    StartVpn(StartParams),
    /// Tear down the active session (restores routes/DNS). No-op if idle. The helper stays
    /// alive and ready for a reconnect.
    Stop,
    /// Tear down the active session AND, for an ephemeral helper, exit the process. Sent by the
    /// GUI when it quits, so the on-demand helper doesn't linger.
    Shutdown,
    /// Return a one-shot `Status` snapshot.
    GetStatus,
    /// Stream `Event` frames (one JSON line each) as state/stats change, until the
    /// connection is closed by the caller.
    Subscribe,
    /// Notify the helper that the host network changed (using anonymized components only; never
    /// raw SSIDs). Updates per-network route/health caches and triggers a clean reconnect.
    NotifyNetworkChange {
        interface_type: String,
        gateway_hash: String,
        has_v4: bool,
        has_v6: bool,
    },
    /// Emergency recovery: clean up stale OS kill-switch firewall rules and policy routing.
    RestoreNetwork,
}

/// A one-shot status snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    pub rates: Rates,
    #[serde(default)]
    pub telemetry: StatusTelemetry,
}

/// A push notification on a `Subscribe` connection. Any field may be `None` when
/// only a subset of state/stats/telemetry changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub state: Option<State>,
    pub rates: Option<Rates>,
    #[serde(default)]
    pub telemetry: Option<StatusTelemetry>,
}

/// A response from the helper. One JSON object per line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "kebab-case")]
pub enum Response {
    /// Acknowledgement for `StartVpn` / `Stop` / `Shutdown` / `NotifyNetworkChange` /
    /// `RestoreNetwork`.
    Ok,
    /// Reply to `GetStatus`.
    Status { status: Status },
    /// A streamed push frame on a `Subscribe` connection.
    Event(Event),
    /// A failure (e.g. `"unauthorized"`, the engine error). Carries no oracle detail
    /// beyond the `HelperError` `Display` string.
    Err { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::settings::TransportPref;
    use leshiy_client::{Rates, State};
    use leshiy_tun::{AEGIS_SAFE_MTU, Ipv6Policy, KillSwitchMode};

    fn sample_params() -> StartParams {
        StartParams {
            uri: "leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000".into(),
            transport: TransportPref::Tcp,
            mtu: AEGIS_SAFE_MTU,
            tun_name: "leshiy0".into(),
            dns: "1.1.1.1".into(),
            split_tunnel: leshiy_client::SplitPlan::default(),
            ipv6: false,
            kill_switch: KillSwitchMode::default(),
            ipv6_policy: Ipv6Policy::default(),
            suppress_aaaa: false,
            failover_uris: Vec::new(),
            selector_mode: None,
            usage_profile: None,
        }
    }

    #[test]
    fn start_params_without_new_fields_defaults_backward_compatibly() {
        // An old caller's StartVpn (no split_tunnel, ipv6, kill_switch, ipv6_policy, suppress_aaaa,
        // failover_uris, selector_mode, usage_profile) deserializes cleanly with safe defaults.
        let line = r#"{"cmd":"start-vpn","uri":"leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000","transport":"tcp","mtu":1400,"tun_name":"leshiy0","dns":"1.1.1.1"}"#;
        let req: Request = serde_json::from_str(line).unwrap();
        let Request::StartVpn(p) = req else {
            panic!("expected StartVpn");
        };
        assert!(p.split_tunnel.is_empty());
        assert!(!p.ipv6);
        assert_eq!(p.kill_switch, KillSwitchMode::Session);
        assert_eq!(p.ipv6_policy, Ipv6Policy::Ipv4Only);
        assert_eq!(p.effective_ipv6_policy(), Ipv6Policy::Ipv4Only);
        assert!(!p.suppress_aaaa);
        assert!(p.failover_uris.is_empty());
        assert_eq!(p.selector_mode, None);
        assert_eq!(p.usage_profile, None);

        // Legacy ipv6=true without explicit ipv6_policy resolves to DualStackVpn.
        let legacy_v6 = r#"{"cmd":"start-vpn","uri":"leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000","transport":"tcp","mtu":1340,"tun_name":"leshiy0","dns":"1.1.1.1","ipv6":true}"#;
        let Request::StartVpn(p6) = serde_json::from_str(legacy_v6).unwrap() else {
            panic!("expected StartVpn");
        };
        assert!(p6.ipv6);
        assert_eq!(p6.effective_ipv6_policy(), Ipv6Policy::DualStackVpn);
        assert!(p6.failover_uris.is_empty());
        assert_eq!(p6.selector_mode, None);
        assert_eq!(p6.usage_profile, None);
    }

    #[test]
    fn start_params_round_trips_with_failover_and_selector_fields() {
        let mut p = sample_params();
        p.failover_uris = vec![
            "leshiy://def@5.6.7.8:443?sni=y&sid=0102030400000000#Frankfurt".into(),
            "leshiy://ghi@9.10.11.12:443?sni=z&sid=0102030400000000#Tokyo".into(),
        ];
        p.selector_mode = Some("auto".into());
        p.usage_profile = Some("gaming".into());

        let json = serde_json::to_string(&Request::StartVpn(p.clone())).unwrap();
        assert!(json.contains("\"failover_uris\""));
        assert!(json.contains("\"selector_mode\":\"auto\""));
        assert!(json.contains("\"usage_profile\":\"gaming\""));
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Request::StartVpn(p));
    }

    #[test]
    fn start_params_round_trips_with_aegis_policy_fields() {
        let mut p = sample_params();
        p.suppress_aaaa = true;
        p.kill_switch = KillSwitchMode::Strict;
        p.ipv6_policy = Ipv6Policy::BlockIpv6;
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"kill_switch\":\"strict\""));
        assert!(json.contains("\"ipv6_policy\":\"block-ipv6\""));
        assert!(json.contains("\"suppress_aaaa\":true"));
        let back: StartParams = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
        assert_eq!(back.effective_ipv6_policy(), Ipv6Policy::BlockIpv6);
    }

    #[test]
    fn start_params_round_trips_with_split() {
        use leshiy_client::{SplitMode, SplitTunnel};
        let mut p = sample_params();
        p.split_tunnel = leshiy_client::SplitPlan::from_manual(
            &SplitTunnel::parse_lines(SplitMode::Include, "10.0.0.0/8\nexample.com\n").unwrap(),
        );
        let back: StartParams = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn start_request_round_trips() {
        let req = Request::StartVpn(sample_params());
        let line = serde_json::to_string(&req).unwrap();
        // Tagged enum: the "cmd" discriminator must be present (mirrors control.rs).
        assert!(line.contains("\"cmd\":\"start-vpn\""));
        let back: Request = serde_json::from_str(&line).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn control_requests_round_trip() {
        for req in [
            Request::Stop,
            Request::Shutdown,
            Request::GetStatus,
            Request::Subscribe,
            Request::NotifyNetworkChange {
                interface_type: "wifi".into(),
                gateway_hash: "a1b2c3d4".into(),
                has_v4: true,
                has_v6: false,
            },
            Request::RestoreNetwork,
        ] {
            let line = serde_json::to_string(&req).unwrap();
            let back: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(back, req);
        }
    }

    #[test]
    fn notify_network_change_and_restore_network_wire_format() {
        let notify = Request::NotifyNetworkChange {
            interface_type: "cellular".into(),
            gateway_hash: "deadbeef".into(),
            has_v4: true,
            has_v6: true,
        };
        let notify_json = serde_json::to_string(&notify).unwrap();
        assert!(notify_json.contains("\"cmd\":\"notify-network-change\""));
        assert!(notify_json.contains("\"interface_type\":\"cellular\""));
        assert!(notify_json.contains("\"gateway_hash\":\"deadbeef\""));
        assert!(notify_json.contains("\"has_v4\":true"));
        assert!(notify_json.contains("\"has_v6\":true"));
        assert_eq!(
            serde_json::from_str::<Request>(&notify_json).unwrap(),
            notify
        );

        let restore_json = serde_json::to_string(&Request::RestoreNetwork).unwrap();
        assert_eq!(restore_json, r#"{"cmd":"restore-network"}"#);
        assert_eq!(
            serde_json::from_str::<Request>(&restore_json).unwrap(),
            Request::RestoreNetwork
        );
    }

    #[test]
    fn status_and_event_responses_round_trip_and_stay_backward_compatible() {
        let rates = Rates {
            up_bps: 1,
            down_bps: 2,
            total_up: 3,
            total_down: 4,
        };
        let telemetry = StatusTelemetry {
            phase: HelperPhase::Connected,
            tun_ip: Some("10.71.0.2".into()),
            applied_mtu: Some(AEGIS_SAFE_MTU),
            dns_servers: vec!["1.1.1.1".into()],
            ipv6_policy: Ipv6Policy::BlockIpv6,
            kill_switch: KillSwitchMode::Strict,
            suppress_aaaa: true,
            active_server_ip: Some("203.0.113.7".into()),
            active_transport: Some("tcp".into()),
            rtt_ms: Some(42),
            reconnect_count: 1,
            last_reason: None,
            active_server_label: Some("Tokyo".into()),
            decision_log_tail: vec!["Connected to Tokyo (tcp): RTT 42 ms".into()],
            requested_transport: Some("auto".into()),
            transport_decision_reason: Some("L1 QUICv2 отменён после победы l2_reality".into()),
            backup_state: Some("active".into()),
            udp_mark_kind: Some("uncertain".into()),
            udp_mark_expires_in_secs: Some(38),
            active_transport_tier: Some("reality".into()),
            dial_generation: Some(2),
            transport_history_samples: Some(4),
            transport_history_age_secs: Some(12),
        };
        let status = Response::Status {
            status: Status {
                state: State::Connected,
                rates,
                telemetry: telemetry.clone(),
            },
        };
        let line = serde_json::to_string(&status).unwrap();
        let back: Response = serde_json::from_str(&line).unwrap();
        assert_eq!(back, status);

        let evt = Response::Event(Event {
            state: Some(State::Reconnecting),
            rates: None,
            telemetry: Some(telemetry),
        });
        let back: Response = serde_json::from_str(&serde_json::to_string(&evt).unwrap()).unwrap();
        assert_eq!(back, evt);

        // Older JSON without `telemetry` still deserializes cleanly.
        let legacy_status = r#"{"resp":"status","status":{"state":"Connected","rates":{"up_bps":0,"down_bps":0,"total_up":0,"total_down":0}}}"#;
        let Response::Status { status: parsed } = serde_json::from_str(legacy_status).unwrap()
        else {
            panic!("expected Status");
        };
        assert_eq!(parsed.state, State::Connected);
        assert_eq!(parsed.telemetry, StatusTelemetry::default());
        assert_eq!(parsed.telemetry.phase, HelperPhase::Disconnected);
        assert_eq!(parsed.telemetry.active_server_label, None);
        assert!(parsed.telemetry.decision_log_tail.is_empty());
        assert_eq!(parsed.telemetry.requested_transport, None);
        assert_eq!(parsed.telemetry.transport_decision_reason, None);
        assert_eq!(parsed.telemetry.backup_state, None);
        assert_eq!(parsed.telemetry.udp_mark_kind, None);
        assert_eq!(parsed.telemetry.udp_mark_expires_in_secs, None);

        // Older StatusTelemetry JSON without `active_server_label`/`decision_log_tail` or Phase 09 fields still parses.
        let pre_wave4_telemetry =
            r#"{"phase":"connected","active_server_ip":"203.0.113.7","rtt_ms":30}"#;
        let parsed_t: StatusTelemetry = serde_json::from_str(pre_wave4_telemetry).unwrap();
        assert_eq!(parsed_t.phase, HelperPhase::Connected);
        assert_eq!(parsed_t.active_server_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(parsed_t.rtt_ms, Some(30));
        assert_eq!(parsed_t.active_server_label, None);
        assert!(parsed_t.decision_log_tail.is_empty());
        assert_eq!(parsed_t.requested_transport, None);
        assert_eq!(parsed_t.transport_decision_reason, None);
        assert_eq!(parsed_t.backup_state, None);
        assert_eq!(parsed_t.udp_mark_kind, None);
        assert_eq!(parsed_t.udp_mark_expires_in_secs, None);

        let legacy_event = r#"{"resp":"event","state":"Connecting","rates":null}"#;
        let Response::Event(parsed_evt) = serde_json::from_str(legacy_event).unwrap() else {
            panic!("expected Event");
        };
        assert_eq!(parsed_evt.state, Some(State::Connecting));
        assert_eq!(parsed_evt.telemetry, None);
    }

    #[test]
    fn phase09_transport_telemetry_fields_round_trip_and_stay_backward_compatible() {
        // Pre-Phase-09 JSON containing Wave-4 fields but none of the 5 Phase 09 fields must
        // deserialize cleanly with all 5 new fields defaulting to None.
        let pre_phase09_json = r#"{
            "phase": "connected",
            "tun_ip": "10.71.0.2",
            "applied_mtu": 1340,
            "dns_servers": ["1.1.1.1"],
            "ipv6_policy": "ipv4-only",
            "kill_switch": "session",
            "suppress_aaaa": false,
            "active_server_ip": "198.51.100.1",
            "active_transport": "udp",
            "rtt_ms": 22,
            "reconnect_count": 0,
            "last_reason": null,
            "active_server_label": "Amsterdam",
            "decision_log_tail": ["Транспорт l1_quic_v2 подключён за 22 мс"]
        }"#;
        let parsed: StatusTelemetry = serde_json::from_str(pre_phase09_json).unwrap();
        assert_eq!(parsed.phase, HelperPhase::Connected);
        assert_eq!(parsed.active_transport.as_deref(), Some("udp"));
        assert_eq!(parsed.active_server_label.as_deref(), Some("Amsterdam"));
        assert_eq!(parsed.requested_transport, None);
        assert_eq!(parsed.transport_decision_reason, None);
        assert_eq!(parsed.backup_state, None);
        assert_eq!(parsed.udp_mark_kind, None);
        assert_eq!(parsed.udp_mark_expires_in_secs, None);
        assert_eq!(parsed.active_transport_tier, None);
        assert_eq!(parsed.dial_generation, None);
        assert_eq!(parsed.transport_history_samples, None);
        assert_eq!(parsed.transport_history_age_secs, None);

        // Full roundtrip verifying exact wire names for Phase 09 + M13/Low 02 fields.
        let populated = StatusTelemetry {
            phase: HelperPhase::Connected,
            active_transport: Some("tcp".into()),
            requested_transport: Some("auto".into()),
            transport_decision_reason: Some("L1 QUICv2 не отвечает по UDP (timeout)".into()),
            backup_state: Some("active".into()),
            udp_mark_kind: Some("dead".into()),
            udp_mark_expires_in_secs: Some(590),
            active_transport_tier: Some("micropool".into()),
            dial_generation: Some(7),
            transport_history_samples: Some(5),
            transport_history_age_secs: Some(18),
            ..StatusTelemetry::default()
        };
        let wire = serde_json::to_string(&populated).unwrap();
        assert!(wire.contains("\"requested_transport\":\"auto\""));
        assert!(wire.contains("\"transport_decision_reason\":"));
        assert!(wire.contains("\"backup_state\":\"active\""));
        assert!(wire.contains("\"udp_mark_kind\":\"dead\""));
        assert!(wire.contains("\"udp_mark_expires_in_secs\":590"));
        assert!(wire.contains("\"active_transport_tier\":\"micropool\""));
        assert!(wire.contains("\"dial_generation\":7"));
        assert!(wire.contains("\"transport_history_samples\":5"));
        assert!(wire.contains("\"transport_history_age_secs\":18"));
        let round_tripped: StatusTelemetry = serde_json::from_str(&wire).unwrap();
        assert_eq!(round_tripped, populated);
    }

    #[test]
    fn ok_and_err_responses_round_trip() {
        let ok: Response =
            serde_json::from_str(&serde_json::to_string(&Response::Ok).unwrap()).unwrap();
        assert_eq!(ok, Response::Ok);
        let err = Response::Err {
            message: "unauthorized".into(),
        };
        let back: Response = serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
        assert_eq!(back, err);
    }
}
