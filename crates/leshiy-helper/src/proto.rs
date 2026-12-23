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
}

/// A request from the caller to the helper. One JSON object per line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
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
    /// Acknowledgement for `StartVpn` / `Stop`.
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
        }
    }

    #[test]
    fn start_params_without_new_fields_defaults_backward_compatibly() {
        // An old caller's StartVpn (no split_tunnel, ipv6, kill_switch, ipv6_policy, suppress_aaaa)
        // deserializes cleanly with safe defaults.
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

        // Legacy ipv6=true without explicit ipv6_policy resolves to DualStackVpn.
        let legacy_v6 = r#"{"cmd":"start-vpn","uri":"leshiy://abc@1.2.3.4:443?sni=x&sid=0102030400000000","transport":"tcp","mtu":1340,"tun_name":"leshiy0","dns":"1.1.1.1","ipv6":true}"#;
        let Request::StartVpn(p6) = serde_json::from_str(legacy_v6).unwrap() else {
            panic!("expected StartVpn");
        };
        assert!(p6.ipv6);
        assert_eq!(p6.effective_ipv6_policy(), Ipv6Policy::DualStackVpn);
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
        ] {
            let line = serde_json::to_string(&req).unwrap();
            let back: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(back, req);
        }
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

        let legacy_event = r#"{"resp":"event","state":"Connecting","rates":null}"#;
        let Response::Event(parsed_evt) = serde_json::from_str(legacy_event).unwrap() else {
            panic!("expected Event");
        };
        assert_eq!(parsed_evt.state, Some(State::Connecting));
        assert_eq!(parsed_evt.telemetry, None);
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
