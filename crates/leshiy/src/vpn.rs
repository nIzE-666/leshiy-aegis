#![forbid(unsafe_code)]
//! `leshiy vpn`: drive a full-tunnel VPN through the privileged `leshiy-helper` daemon.
//! This process stays unprivileged; the helper owns the TUN/routes/DNS. Ctrl-C (SIGINT) or
//! `systemctl stop` (SIGTERM) tears down.
//!
//! Also provides `leshiy vpn status` (displaying `StatusTelemetry`: phase, applied MTU,
//! TUN IP, kill-switch, IPv6 policy, active server label, recent decisions, last reason),
//! `leshiy vpn stop`, and `leshiy vpn restore-network`.

use crate::cli::{CliSelectorMode, CliUsageProfile, Transport};
use anyhow::{Context, Result};
use leshiy_helper::{HelperClient, HelperPhase, StartParams, Status, StatusTelemetry};
use leshiy_tun::{Ipv6Policy, KillSwitchMode};
use std::fmt::Write as _;
use std::future::Future;
use std::time::Duration;

/// Teardown must be bounded: `systemctl stop` allows only `TimeoutStopSec` before SIGKILL,
/// and a wedged helper must not burn that window. When the helper does not acknowledge, our
/// exit still tears the session down — it stops on the `Subscribe` stream dropping.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

async fn stop_bounded(client: &HelperClient) {
    crate::sdnotify::stopping();
    match tokio::time::timeout(STOP_TIMEOUT, client.stop()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(error = %e, "helper rejected stop"),
        Err(_) => tracing::warn!(?STOP_TIMEOUT, "helper did not acknowledge stop in time"),
    }
}

pub(crate) const fn phase_label(phase: HelperPhase) -> &'static str {
    match phase {
        HelperPhase::Disconnected => "disconnected",
        HelperPhase::ValidatingConfig => "validating-config",
        HelperPhase::ResolvingServer => "resolving-server",
        HelperPhase::Connecting => "connecting",
        HelperPhase::ConfiguringInterface => "configuring-interface",
        HelperPhase::ConfiguringDns => "configuring-dns",
        HelperPhase::VerifyingConnection => "verifying-connection",
        HelperPhase::Connected => "connected",
        HelperPhase::Degraded => "degraded",
        HelperPhase::Reconnecting => "reconnecting",
        HelperPhase::WaitingForNetwork => "waiting-for-network",
        HelperPhase::Error => "error",
        HelperPhase::RestoringNetwork => "restoring-network",
    }
}

pub(crate) const fn kill_switch_label(mode: KillSwitchMode) -> &'static str {
    match mode {
        KillSwitchMode::Off => "off",
        KillSwitchMode::Session => "session",
        KillSwitchMode::AlwaysOn => "always-on",
        KillSwitchMode::Strict => "strict",
    }
}

pub(crate) const fn ipv6_policy_label(policy: Ipv6Policy) -> &'static str {
    match policy {
        Ipv6Policy::Auto => "auto",
        Ipv6Policy::Ipv4Only => "ipv4-only",
        Ipv6Policy::DualStackVpn => "dual-stack-vpn",
        Ipv6Policy::BlockIpv6 => "block-ipv6",
    }
}

/// Build helper IPC [`StartParams`], clamping MTU via [`leshiy_tun::clamp_tun_mtu`] and
/// passing AEGIS policy & failover fields (`kill_switch`, `ipv6_policy`, `suppress_aaaa`,
/// `failover_uris`, `selector_mode`, `usage_profile`) directly over the protocol.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_start_params(
    uri: &str,
    transport: Transport,
    mtu: u16,
    tun_name: &str,
    dns: &str,
    ipv6: bool,
    kill_switch: KillSwitchMode,
    ipv6_policy: Ipv6Policy,
    suppress_aaaa: bool,
    failover_uris: &[String],
    selector_mode: Option<CliSelectorMode>,
    usage_profile: Option<CliUsageProfile>,
) -> StartParams {
    let clamped_mtu = leshiy_tun::clamp_tun_mtu(mtu);
    if clamped_mtu != mtu {
        tracing::warn!(
            requested_mtu = mtu,
            clamped_mtu,
            "TUN MTU clamped to safe range [{}..={}]",
            leshiy_tun::MIN_TUN_MTU,
            leshiy_tun::MAX_TUN_MTU,
        );
    }
    let effective_ipv6_policy = if ipv6 && ipv6_policy == Ipv6Policy::Ipv4Only {
        Ipv6Policy::DualStackVpn
    } else {
        ipv6_policy
    };
    let effective_ipv6 = ipv6 || effective_ipv6_policy == Ipv6Policy::DualStackVpn;
    let cleaned_failover_uris = failover_uris
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    StartParams {
        uri: uri.to_string(),
        transport: transport.to_pref(),
        mtu: clamped_mtu,
        tun_name: tun_name.to_string(),
        dns: dns.to_string(),
        // The CLI is full-tunnel for now; split-tunnel is configured via the desktop app.
        split_tunnel: Default::default(),
        ipv6: effective_ipv6,
        kill_switch,
        ipv6_policy: effective_ipv6_policy,
        suppress_aaaa,
        failover_uris: cleaned_failover_uris,
        selector_mode: selector_mode.map(|m| m.as_flag().to_string()),
        usage_profile: usage_profile.map(|p| p.as_flag().to_string()),
    }
}

/// Format a [`Status`] snapshot (including [`StatusTelemetry`]) for `leshiy vpn status`.
pub(crate) fn render_vpn_status(status: &Status) -> String {
    let t: &StatusTelemetry = &status.telemetry;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        crate::ui::field("state", &crate::ui::value(&format!("{:?}", status.state)))
    );
    let _ = writeln!(
        out,
        "{}",
        crate::ui::field("phase", &crate::ui::value(phase_label(t.phase)))
    );
    let tun_ip = t.tun_ip.as_deref().unwrap_or("-");
    let _ = writeln!(out, "{}", crate::ui::field("tun_ip", tun_ip));
    let mtu = t
        .applied_mtu
        .map(|m| m.to_string())
        .unwrap_or_else(|| "-".to_string());
    let _ = writeln!(out, "{}", crate::ui::field("mtu", &mtu));
    let _ = writeln!(
        out,
        "{}",
        crate::ui::field("kill_switch", kill_switch_label(t.kill_switch))
    );
    let _ = writeln!(
        out,
        "{}",
        crate::ui::field("ipv6_policy", ipv6_policy_label(t.ipv6_policy))
    );
    let _ = writeln!(
        out,
        "{}",
        crate::ui::field("suppress_aaaa", if t.suppress_aaaa { "yes" } else { "no" })
    );
    if !t.dns_servers.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            crate::ui::field("dns", &t.dns_servers.join(", "))
        );
    }
    if let Some(ref label) = t.active_server_label
        && !label.trim().is_empty()
    {
        let _ = writeln!(out, "{}", crate::ui::field("server_label", label));
    }
    if let Some(ref ip) = t.active_server_ip {
        let _ = writeln!(out, "{}", crate::ui::field("server_ip", ip));
    }
    if let Some(ref tr) = t.active_transport {
        let _ = writeln!(out, "{}", crate::ui::field("transport", tr));
    }
    if let Some(req) = t.requested_transport.as_deref() {
        let _ = writeln!(out, "{}", crate::ui::field("requested_transport", req));
    }
    if let Some(backup) = t.backup_state.as_deref() {
        let _ = writeln!(out, "{}", crate::ui::field("backup_state", backup));
    }
    if let Some(reason) = t.transport_decision_reason.as_deref() {
        let _ = writeln!(out, "{}", crate::ui::field("transport_reason", reason));
    }
    if let Some(kind) = t.udp_mark_kind.as_deref() {
        let mark_str = match t.udp_mark_expires_in_secs {
            Some(secs) => format!("{kind} ({secs}s remaining)"),
            None => kind.to_string(),
        };
        let _ = writeln!(out, "{}", crate::ui::field("udp_mark", &mark_str));
    }
    if let Some(rtt) = t.rtt_ms {
        let _ = writeln!(out, "{}", crate::ui::field("rtt", &format!("{rtt} ms")));
    }
    if t.reconnect_count > 0 {
        let _ = writeln!(
            out,
            "{}",
            crate::ui::field("reconnects", &t.reconnect_count.to_string())
        );
    }
    let last_reason = t.last_reason.as_deref().unwrap_or("-");
    let _ = writeln!(out, "{}", crate::ui::field("last_reason", last_reason));
    let _ = write!(
        out,
        "{}",
        crate::ui::field(
            "traffic",
            &format!(
                "up {} B/s ({} B) / down {} B/s ({} B)",
                status.rates.up_bps,
                status.rates.total_up,
                status.rates.down_bps,
                status.rates.total_down
            )
        )
    );
    if !t.decision_log_tail.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", crate::ui::label("recent_decisions:"));
        for (idx, entry) in t.decision_log_tail.iter().enumerate() {
            if idx + 1 < t.decision_log_tail.len() {
                let _ = writeln!(out, "  - {entry}");
            } else {
                let _ = write!(out, "  - {entry}");
            }
        }
    }
    out
}

/// Query and print the privileged helper's current status & telemetry (`leshiy vpn status`).
pub async fn status(socket: &str, json: bool) -> Result<()> {
    let client = HelperClient::connect_path(socket);
    let snapshot = client
        .get_status()
        .await
        .with_context(|| format!("query leshiy-helper status via {socket}"))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
    } else {
        println!("{}", render_vpn_status(&snapshot));
    }
    Ok(())
}

/// Request the privileged helper to stop the active VPN session (`leshiy vpn stop`).
pub async fn stop(socket: &str) -> Result<()> {
    let client = HelperClient::connect_path(socket);
    stop_bounded(&client).await;
    crate::ui::ok("VPN stop requested via leshiy-helper");
    Ok(())
}

/// Outcome of an emergency `restore-network` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RestoreOutcome {
    ViaHelper,
    DirectFallback { helper_error: String },
}

/// Try `try_helper` first; on any error fall back to `try_local` so users can always clear
/// stale kill-switch firewall rules / policy routes even after a helper crash.
pub(crate) async fn restore_network_with<H, HFut, L>(
    try_helper: H,
    try_local: L,
) -> Result<RestoreOutcome>
where
    H: FnOnce() -> HFut,
    HFut: Future<Output = std::result::Result<(), String>>,
    L: FnOnce() -> std::io::Result<()>,
{
    match try_helper().await {
        Ok(()) => Ok(RestoreOutcome::ViaHelper),
        Err(helper_error) => {
            tracing::warn!(
                error = %helper_error,
                "leshiy-helper restore-network failed; falling back to direct emergency cleanup"
            );
            match try_local() {
                Ok(()) => Ok(RestoreOutcome::DirectFallback { helper_error }),
                Err(local_err) => anyhow::bail!(
                    "restore-network failed: helper error ({helper_error}); direct local cleanup \
                     failed ({local_err}) — retry with elevated privileges (e.g. `sudo leshiy vpn restore-network`)"
                ),
            }
        }
    }
}

/// Emergency network recovery (`leshiy vpn restore-network`): tries `HelperClient::restore_network()`
/// first, falling back to direct `leshiy_tun::emergency_restore_network()` if the helper is down.
pub async fn restore_network(socket: &str) -> Result<()> {
    let client = HelperClient::connect_path(socket);
    let outcome = restore_network_with(
        || async move {
            match tokio::time::timeout(STOP_TIMEOUT, client.restore_network()).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err(format!(
                    "timed out waiting for leshiy-helper ({socket}) after {}s",
                    STOP_TIMEOUT.as_secs()
                )),
            }
        },
        leshiy_tun::emergency_restore_network,
    )
    .await?;

    match outcome {
        RestoreOutcome::ViaHelper => {
            crate::ui::ok("network restored via leshiy-helper");
        }
        RestoreOutcome::DirectFallback { helper_error } => {
            crate::ui::warn(&format!(
                "leshiy-helper unavailable ({helper_error}); ran direct local emergency restore"
            ));
            crate::ui::ok("network restored locally (stale kill-switch rules & routes cleared)");
        }
    }
    Ok(())
}

/// Bundled runtime options for `vpn::run`.
pub struct VpnRunOpts<'a> {
    pub uri: &'a str,
    pub transport: Transport,
    pub mtu: u16,
    pub tun_name: &'a str,
    pub dns: &'a str,
    pub socket: &'a str,
    pub ipv6: bool,
    pub kill_switch: KillSwitchMode,
    pub ipv6_policy: Ipv6Policy,
    pub suppress_aaaa: bool,
    pub failover_uris: &'a [String],
    pub selector_mode: Option<CliSelectorMode>,
    pub usage_profile: Option<CliUsageProfile>,
}

pub async fn run(opts: VpnRunOpts<'_>) -> Result<()> {
    let params = build_start_params(
        opts.uri,
        opts.transport,
        opts.mtu,
        opts.tun_name,
        opts.dns,
        opts.ipv6,
        opts.kill_switch,
        opts.ipv6_policy,
        opts.suppress_aaaa,
        opts.failover_uris,
        opts.selector_mode,
        opts.usage_profile,
    );

    // Installed before the VPN is started so a stop arriving during start-up still reaches
    // the `client.stop()` path below rather than killing us and leaving the helper running.
    let mut shutdown = crate::signals::install().context("install shutdown handlers")?;

    let client = HelperClient::connect_path(opts.socket);

    // Every await between here and the event loop must race the stop signal. Installing the
    // handler replaced SIGINT/SIGTERM's default "die now" disposition, so an un-raced await
    // would *swallow* Ctrl-C and leave the user unable to interrupt an unresponsive helper.
    tokio::select! {
        r = client.start_vpn(params) => r.context("start VPN via helper")?,
        sig = shutdown.recv() => {
            tracing::info!(signal = sig, "interrupted during start-up");
            // The request may already have reached the helper, so stop is best-effort
            // rather than skipped — otherwise an interrupt could strand a live tunnel.
            stop_bounded(&client).await;
            return Ok(());
        }
    }
    tracing::info!(
        mtu = leshiy_tun::clamp_tun_mtu(opts.mtu),
        kill_switch = kill_switch_label(opts.kill_switch),
        ipv6_policy = ipv6_policy_label(opts.ipv6_policy),
        suppress_aaaa = opts.suppress_aaaa,
        failover_count = opts.failover_uris.len(),
        selector_mode = opts.selector_mode.map(|m| m.as_flag()).unwrap_or("auto"),
        usage_profile = opts.usage_profile.map(|p| p.as_flag()).unwrap_or("auto"),
        "VPN started via helper; press Ctrl-C to disconnect"
    );

    let mut events = tokio::select! {
        r = client.subscribe() => r.context("subscribe to helper")?,
        sig = shutdown.recv() => {
            tracing::info!(signal = sig, "disconnecting");
            stop_bounded(&client).await;
            return Ok(());
        }
    };
    tokio::select! {
        sig = shutdown.recv() => {
            tracing::info!(signal = sig, "disconnecting");
        }
        _ = async {
            while let Some(evt) = events.recv().await {
                if let Some(state) = evt.state {
                    let extra = evt
                        .telemetry
                        .as_ref()
                        .map(|t| {
                            let server_s = t
                                .active_server_label
                                .as_deref()
                                .filter(|s| !s.trim().is_empty())
                                .map(|s| format!(", server={s}"))
                                .unwrap_or_default();
                            let mtu_s = t
                                .applied_mtu
                                .map(|m| format!(", mtu={m}"))
                                .unwrap_or_default();
                            let reason_s = t
                                .last_reason
                                .as_deref()
                                .map(|r| format!(", reason={r}"))
                                .unwrap_or_default();
                            format!(
                                " (phase={}{server_s}{mtu_s}{reason_s})",
                                phase_label(t.phase)
                            )
                        })
                        .unwrap_or_default();
                    crate::ui::eline(&format!(
                        "vpn: {}{extra}",
                        crate::ui::value(&format!("{state:?}"))
                    ));
                    tracing::info!(?state, "vpn state");
                } else if let Some(ref t) = evt.telemetry {
                    tracing::debug!(
                        phase = phase_label(t.phase),
                        active_server_label = ?t.active_server_label,
                        applied_mtu = ?t.applied_mtu,
                        tun_ip = ?t.tun_ip,
                        last_reason = ?t.last_reason,
                        "vpn telemetry"
                    );
                }
            }
        } => {
            tracing::warn!("helper closed the event stream");
        }
    }

    stop_bounded(&client).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use leshiy_client::settings::TransportPref;
    use leshiy_client::{Rates, State};

    #[test]
    fn build_start_params_maps_aegis_defaults_policies_failover_and_clamps_mtu() {
        // Default AEGIS safe MTU (1340) + Session kill-switch + Ipv4Only + suppress_aaaa + failover.
        let backups = vec![
            "  leshiy://b1@5.6.7.8:443?sni=y&sid=0102030405060708#Frankfurt  ".to_string(),
            "".to_string(),
            "leshiy://b2@9.10.11.12:443?sni=z&sid=0102030405060708#Tokyo".to_string(),
        ];
        let p = build_start_params(
            "leshiy://x",
            Transport::MicroPool,
            leshiy_tun::AEGIS_SAFE_MTU,
            "leshiy0",
            "1.1.1.1",
            false,
            KillSwitchMode::Session,
            Ipv6Policy::Ipv4Only,
            true,
            &backups,
            Some(CliSelectorMode::Auto),
            Some(CliUsageProfile::Gaming),
        );
        assert_eq!(p.transport, TransportPref::MicroPool);
        assert_eq!(p.mtu, 1340);
        assert_eq!(p.kill_switch, KillSwitchMode::Session);
        assert_eq!(p.ipv6_policy, Ipv6Policy::Ipv4Only);
        assert!(!p.ipv6);
        assert!(p.suppress_aaaa);
        assert_eq!(
            p.failover_uris,
            vec![
                "leshiy://b1@5.6.7.8:443?sni=y&sid=0102030405060708#Frankfurt".to_string(),
                "leshiy://b2@9.10.11.12:443?sni=z&sid=0102030405060708#Tokyo".to_string(),
            ]
        );
        assert_eq!(p.selector_mode.as_deref(), Some("auto"));
        assert_eq!(p.usage_profile.as_deref(), Some("gaming"));

        // Strict kill-switch + BlockIpv6 + high MTU clamped to MAX_TUN_MTU + battery-saver.
        let d = build_start_params(
            "leshiy://x",
            Transport::Dns,
            1500,
            "leshiy0",
            "1.1.1.1",
            false,
            KillSwitchMode::Strict,
            Ipv6Policy::BlockIpv6,
            true,
            &[],
            Some(CliSelectorMode::Manual),
            Some(CliUsageProfile::BatterySaver),
        );
        assert_eq!(d.transport, TransportPref::Dns);
        assert_eq!(d.mtu, leshiy_tun::MAX_TUN_MTU);
        assert_eq!(d.kill_switch, KillSwitchMode::Strict);
        assert_eq!(d.ipv6_policy, Ipv6Policy::BlockIpv6);
        assert!(!d.ipv6);
        assert!(d.suppress_aaaa);
        assert!(d.failover_uris.is_empty());
        assert_eq!(d.selector_mode.as_deref(), Some("manual"));
        assert_eq!(d.usage_profile.as_deref(), Some("battery-saver"));

        // Low MTU clamped to MIN_TUN_MTU + AlwaysOn + DualStackVpn promotes ipv6 = true.
        let low = build_start_params(
            "leshiy://x",
            Transport::Tcp,
            1000,
            "leshiy0",
            "1.1.1.1",
            false,
            KillSwitchMode::AlwaysOn,
            Ipv6Policy::DualStackVpn,
            false,
            &[],
            Some(CliSelectorMode::Disabled),
            None,
        );
        assert_eq!(low.mtu, leshiy_tun::MIN_TUN_MTU);
        assert_eq!(low.kill_switch, KillSwitchMode::AlwaysOn);
        assert_eq!(low.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert!(low.ipv6);
        assert_eq!(low.selector_mode.as_deref(), Some("disabled"));
        assert_eq!(low.usage_profile, None);

        // Legacy ipv6=true with default Ipv4Only promotes to DualStackVpn.
        let legacy = build_start_params(
            "leshiy://x",
            Transport::Tcp,
            leshiy_tun::AEGIS_SAFE_MTU,
            "leshiy0",
            "1.1.1.1",
            true,
            KillSwitchMode::Off,
            Ipv6Policy::Ipv4Only,
            false,
            &[],
            None,
            Some(CliUsageProfile::Work),
        );
        assert_eq!(legacy.kill_switch, KillSwitchMode::Off);
        assert_eq!(legacy.ipv6_policy, Ipv6Policy::DualStackVpn);
        assert!(legacy.ipv6);
        assert_eq!(legacy.selector_mode, None);
        assert_eq!(legacy.usage_profile.as_deref(), Some("work"));
    }

    #[test]
    fn render_vpn_status_displays_all_telemetry_fields_including_failover_and_decisions() {
        let status = Status {
            state: State::Connected,
            rates: Rates {
                up_bps: 1200,
                down_bps: 3400,
                total_up: 10_000,
                total_down: 50_000,
            },
            telemetry: StatusTelemetry {
                phase: HelperPhase::Connected,
                tun_ip: Some("10.71.0.2".into()),
                applied_mtu: Some(leshiy_tun::AEGIS_SAFE_MTU),
                dns_servers: vec!["1.1.1.1".into()],
                ipv6_policy: Ipv6Policy::BlockIpv6,
                kill_switch: KillSwitchMode::Strict,
                suppress_aaaa: true,
                active_server_ip: Some("203.0.113.7".into()),
                active_transport: Some("tcp".into()),
                rtt_ms: Some(38),
                reconnect_count: 2,
                last_reason: Some("recovered after roam".into()),
                active_server_label: Some("Frankfurt-Entry".into()),
                decision_log_tail: vec![
                    "failover: Primary -> Frankfurt-Entry (primary timed out)".into(),
                    "transport: selected tcp (rtt=38ms)".into(),
                ],
                requested_transport: Some("auto".into()),
                transport_decision_reason: Some("L2 won staggered race (L1 cancelled)".into()),
                backup_state: Some("active".into()),
                udp_mark_kind: Some("uncertain".into()),
                udp_mark_expires_in_secs: Some(38),
                active_transport_tier: Some("reality".into()),
                dial_generation: Some(2),
                transport_history_samples: Some(4),
                transport_history_age_secs: Some(12),
            },
        };
        let rendered = render_vpn_status(&status);
        for needle in [
            "Connected",
            "connected",
            "10.71.0.2",
            "1340",
            "strict",
            "block-ipv6",
            "suppress_aaaa",
            "yes",
            "1.1.1.1",
            "server_label",
            "Frankfurt-Entry",
            "203.0.113.7",
            "requested_transport",
            "auto",
            "backup_state",
            "active",
            "transport_reason",
            "L2 won staggered race",
            "udp_mark",
            "uncertain (38s remaining)",
            "38 ms",
            "recovered after roam",
            "recent_decisions:",
            "failover: Primary -> Frankfurt-Entry (primary timed out)",
            "transport: selected tcp (rtt=38ms)",
        ] {
            assert!(
                rendered.contains(needle),
                "expected {needle:?} in rendered VPN status:\n{rendered}"
            );
        }
    }

    #[tokio::test]
    async fn restore_network_tries_helper_first_then_falls_back_to_local_cleanup() {
        // 1. Helper succeeds -> local fallback is NOT called.
        let mut local_called = false;
        let out = restore_network_with(
            || async { Ok(()) },
            || {
                local_called = true;
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(out, RestoreOutcome::ViaHelper);
        assert!(!local_called);

        // 2. Helper unreachable -> falls back cleanly to local emergency restore.
        let mut fallback_called = false;
        let out2 = restore_network_with(
            || async { Err("No such file or directory".to_string()) },
            || {
                fallback_called = true;
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            out2,
            RestoreOutcome::DirectFallback {
                helper_error: "No such file or directory".to_string()
            }
        );
        assert!(fallback_called);

        // 3. Both helper and local fallback fail -> clear error with privilege hint.
        let err = restore_network_with(
            || async { Err("helper stopped".to_string()) },
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "operation not permitted",
                ))
            },
        )
        .await
        .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("helper stopped"), "got: {msg}");
        assert!(msg.contains("operation not permitted"), "got: {msg}");
        assert!(
            msg.contains("sudo leshiy vpn restore-network"),
            "got: {msg}"
        );
    }
}
