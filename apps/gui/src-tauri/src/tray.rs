//! System tray control, mode-aware unified dispatch planning, and live phase/RTT presentation.
use leshiy_client::Mode;

use crate::telemetry::{GuiPhase, GuiStatusSnapshot};

pub const MENU_STATUS_ID: &str = "status";
pub const MENU_CONNECT_ID: &str = "connect";
pub const MENU_RECONNECT_ID: &str = "reconnect";
pub const MENU_DISCONNECT_ID: &str = "disconnect";
pub const MENU_SHOW_ID: &str = "show";
pub const MENU_QUIT_ID: &str = "quit";

/// User action selected from the desktop system tray menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Connect,
    Reconnect,
    Disconnect,
    Show,
    Quit,
}

/// Parse a Tauri tray menu item ID into a typed [`TrayAction`].
pub fn parse_tray_menu_id(id: &str) -> Option<TrayAction> {
    match id {
        MENU_CONNECT_ID => Some(TrayAction::Connect),
        MENU_RECONNECT_ID => Some(TrayAction::Reconnect),
        MENU_DISCONNECT_ID => Some(TrayAction::Disconnect),
        MENU_SHOW_ID => Some(TrayAction::Show),
        MENU_QUIT_ID => Some(TrayAction::Quit),
        _ => None,
    }
}

/// Which backend owns connect/disconnect/reconnect operations for a given [`Mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchTarget {
    /// Privileged `leshiy-helper` (desktop) / `VpnService` (Android) in System VPN mode.
    VpnHelper,
    /// In-process local SOCKS5 supervisor in Proxy mode.
    ProxySupervisor,
}

/// Map a tunnel [`Mode`] to the backend that must execute lifecycle commands.
pub fn dispatch_target_for_mode(mode: Mode) -> DispatchTarget {
    match mode {
        Mode::Vpn => DispatchTarget::VpnHelper,
        Mode::Proxy => DispatchTarget::ProxySupervisor,
    }
}

/// Concrete lifecycle dispatch plan shared by tray actions and main UI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlDispatchPlan {
    Connect(DispatchTarget),
    Disconnect(DispatchTarget),
    Reconnect {
        stop: DispatchTarget,
        start: DispatchTarget,
    },
}

/// Resolve which backend(s) a Connect / Disconnect / Reconnect action must target given the
/// currently configured `configured_mode` and optional running `active_session_mode`.
pub fn plan_control_dispatch(
    action: TrayAction,
    configured_mode: Mode,
    active_session_mode: Option<Mode>,
) -> Option<ControlDispatchPlan> {
    match action {
        TrayAction::Connect => Some(ControlDispatchPlan::Connect(dispatch_target_for_mode(
            configured_mode,
        ))),
        TrayAction::Disconnect => Some(ControlDispatchPlan::Disconnect(dispatch_target_for_mode(
            active_session_mode.unwrap_or(configured_mode),
        ))),
        TrayAction::Reconnect => Some(ControlDispatchPlan::Reconnect {
            stop: dispatch_target_for_mode(active_session_mode.unwrap_or(configured_mode)),
            start: dispatch_target_for_mode(configured_mode),
        }),
        TrayAction::Show | TrayAction::Quit => None,
    }
}

/// Live tray tooltip, status header text, and action enablement derived from [`GuiStatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayPresentation {
    pub tooltip: String,
    pub status_label: String,
    pub connect_enabled: bool,
    pub reconnect_enabled: bool,
    pub disconnect_enabled: bool,
}

fn mode_badge(mode: Mode) -> &'static str {
    match mode {
        Mode::Vpn => "VPN",
        Mode::Proxy => "Proxy",
    }
}

/// Format live tray tooltip, status menu label, and action availability from real telemetry.
pub fn format_tray_presentation(
    snapshot: &GuiStatusSnapshot,
    has_active_profile: bool,
) -> TrayPresentation {
    let phase_label = if snapshot.state == "Disconnecting" {
        GuiPhase::RestoringNetwork.display_label()
    } else if snapshot.telemetry.phase == GuiPhase::Disconnected && snapshot.state != "Disconnected"
    {
        snapshot.state.as_str()
    } else {
        snapshot.telemetry.phase.display_label()
    };

    let mode_str = mode_badge(snapshot.mode);
    let detail = match snapshot.telemetry.rtt_ms {
        Some(rtt)
            if snapshot.state == "Connected" || snapshot.telemetry.phase == GuiPhase::Degraded =>
        {
            format!("{mode_str} · {rtt} ms")
        }
        _ => mode_str.to_string(),
    };

    let summary = format!("{phase_label} ({detail})");
    let tooltip = format!("Leshiy AEGIS — {summary}");
    let status_label = format!("Status: {summary}");

    let is_idle = matches!(snapshot.state.as_str(), "Disconnected" | "Error");
    let is_active = matches!(
        snapshot.state.as_str(),
        "Connected" | "Connecting" | "Reconnecting"
    );
    let is_disconnecting = snapshot.state == "Disconnecting";

    TrayPresentation {
        tooltip,
        status_label,
        connect_enabled: has_active_profile && is_idle,
        reconnect_enabled: has_active_profile
            && !is_disconnecting
            && (is_active || snapshot.state == "Error"),
        disconnect_enabled: is_active,
    }
}

/// Live desktop tray widget handles kept in `AppState` so telemetry updates refresh the tray.
#[cfg(not(target_os = "android"))]
pub struct TrayHandles {
    tray: tauri::tray::TrayIcon<tauri::Wry>,
    status_item: tauri::menu::MenuItem<tauri::Wry>,
    connect_item: tauri::menu::MenuItem<tauri::Wry>,
    reconnect_item: tauri::menu::MenuItem<tauri::Wry>,
    disconnect_item: tauri::menu::MenuItem<tauri::Wry>,
}

#[cfg(not(target_os = "android"))]
impl TrayHandles {
    pub fn apply(&self, pres: &TrayPresentation) {
        let _ = self.tray.set_tooltip(Some(pres.tooltip.as_str()));
        let _ = self.status_item.set_text(&pres.status_label);
        let _ = self.connect_item.set_enabled(pres.connect_enabled);
        let _ = self.reconnect_item.set_enabled(pres.reconnect_enabled);
        let _ = self.disconnect_item.set_enabled(pres.disconnect_enabled);
    }
}

/// Construct the desktop system tray and route Connect / Disconnect / Reconnect through the exact
/// same unified lifecycle dispatch path as the main UI.
#[cfg(not(target_os = "android"))]
pub fn build_tray(
    app: &tauri::App,
    initial_snapshot: &GuiStatusSnapshot,
    has_active_profile: bool,
) -> tauri::Result<TrayHandles> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem};
    use tauri::tray::TrayIconBuilder;
    use tauri::Manager;

    let pres = format_tray_presentation(initial_snapshot, has_active_profile);

    let status_item = MenuItemBuilder::with_id(MENU_STATUS_ID, &pres.status_label)
        .enabled(false)
        .build(app)?;
    let sep_top = PredefinedMenuItem::separator(app)?;
    let connect_item = MenuItemBuilder::with_id(MENU_CONNECT_ID, "Connect")
        .enabled(pres.connect_enabled)
        .build(app)?;
    let reconnect_item = MenuItemBuilder::with_id(MENU_RECONNECT_ID, "Reconnect")
        .enabled(pres.reconnect_enabled)
        .build(app)?;
    let disconnect_item = MenuItemBuilder::with_id(MENU_DISCONNECT_ID, "Disconnect")
        .enabled(pres.disconnect_enabled)
        .build(app)?;
    let sep_bottom = PredefinedMenuItem::separator(app)?;
    let show_item = MenuItemBuilder::with_id(MENU_SHOW_ID, "Show").build(app)?;
    let quit_item = MenuItemBuilder::with_id(MENU_QUIT_ID, "Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[
            &status_item,
            &sep_top,
            &connect_item,
            &reconnect_item,
            &disconnect_item,
            &sep_bottom,
            &show_item,
            &quit_item,
        ])
        .build()?;

    let icon = app.default_window_icon().unwrap().clone();
    let tray = TrayIconBuilder::new()
        .icon(icon)
        .tooltip(&pres.tooltip)
        .menu(&menu)
        .on_menu_event(|app, event| {
            let Some(action) = parse_tray_menu_id(event.id().as_ref()) else {
                return;
            };
            match action {
                TrayAction::Connect => {
                    let app2 = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(e) = crate::connect_active(&app2).await {
                            tracing::warn!("tray connect failed: {e}");
                        }
                    });
                }
                TrayAction::Reconnect => {
                    let app2 = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(e) = crate::reconnect_active(&app2).await {
                            tracing::warn!("tray reconnect failed: {e}");
                        }
                    });
                }
                TrayAction::Disconnect => {
                    let app2 = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(e) = crate::disconnect_active(&app2).await {
                            tracing::warn!("tray disconnect failed: {e}");
                        }
                    });
                }
                TrayAction::Show => {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.show();
                        let _ = w.set_focus();
                    }
                }
                TrayAction::Quit => {
                    let app2 = app.clone();
                    tauri::async_runtime::spawn(async move {
                        crate::shutdown_and_exit(app2).await;
                    });
                }
            }
        })
        .build(app)?;

    Ok(TrayHandles {
        tray,
        status_item,
        connect_item,
        reconnect_item,
        disconnect_item,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::GuiSettings;
    use leshiy_client::SubscriptionCache;

    #[test]
    fn parse_tray_menu_ids_including_reconnect() {
        assert_eq!(parse_tray_menu_id("connect"), Some(TrayAction::Connect));
        assert_eq!(parse_tray_menu_id("reconnect"), Some(TrayAction::Reconnect));
        assert_eq!(
            parse_tray_menu_id("disconnect"),
            Some(TrayAction::Disconnect)
        );
        assert_eq!(parse_tray_menu_id("show"), Some(TrayAction::Show));
        assert_eq!(parse_tray_menu_id("quit"), Some(TrayAction::Quit));
        assert_eq!(parse_tray_menu_id("status"), None);
        assert_eq!(parse_tray_menu_id("unknown"), None);
    }

    #[test]
    fn tray_dispatch_controls_vpn_helper_when_vpn_mode_enabled() {
        // Connect in VPN mode MUST target VpnHelper (never bypass to ProxySupervisor).
        assert_eq!(
            plan_control_dispatch(TrayAction::Connect, Mode::Vpn, None),
            Some(ControlDispatchPlan::Connect(DispatchTarget::VpnHelper))
        );
        assert_eq!(
            plan_control_dispatch(TrayAction::Disconnect, Mode::Vpn, Some(Mode::Vpn)),
            Some(ControlDispatchPlan::Disconnect(DispatchTarget::VpnHelper))
        );
        assert_eq!(
            plan_control_dispatch(TrayAction::Reconnect, Mode::Vpn, Some(Mode::Vpn)),
            Some(ControlDispatchPlan::Reconnect {
                stop: DispatchTarget::VpnHelper,
                start: DispatchTarget::VpnHelper,
            })
        );

        // Proxy mode targets ProxySupervisor.
        assert_eq!(
            plan_control_dispatch(TrayAction::Connect, Mode::Proxy, None),
            Some(ControlDispatchPlan::Connect(
                DispatchTarget::ProxySupervisor
            ))
        );
        assert_eq!(
            plan_control_dispatch(TrayAction::Disconnect, Mode::Proxy, Some(Mode::Proxy)),
            Some(ControlDispatchPlan::Disconnect(
                DispatchTarget::ProxySupervisor
            ))
        );

        // Switching mode from VPN -> Proxy while connected: Reconnect stops VPN helper and starts Proxy!
        assert_eq!(
            plan_control_dispatch(TrayAction::Reconnect, Mode::Proxy, Some(Mode::Vpn)),
            Some(ControlDispatchPlan::Reconnect {
                stop: DispatchTarget::VpnHelper,
                start: DispatchTarget::ProxySupervisor,
            })
        );
        // Disconnect while VPN session is active after toggling mode to Proxy still tears down VPN!
        assert_eq!(
            plan_control_dispatch(TrayAction::Disconnect, Mode::Proxy, Some(Mode::Vpn)),
            Some(ControlDispatchPlan::Disconnect(DispatchTarget::VpnHelper))
        );
    }

    #[test]
    fn tray_presentation_shows_live_phase_and_rtt() {
        let settings = GuiSettings {
            mode: Mode::Vpn,
            ..GuiSettings::default()
        };
        let mut snap = GuiStatusSnapshot::disconnected(&settings, &SubscriptionCache::default());

        let idle = format_tray_presentation(&snap, true);
        assert_eq!(idle.tooltip, "Leshiy AEGIS — Disconnected (VPN)");
        assert_eq!(idle.status_label, "Status: Disconnected (VPN)");
        assert!(idle.connect_enabled);
        assert!(!idle.reconnect_enabled);
        assert!(!idle.disconnect_enabled);

        // Without active profile, Connect and Reconnect stay disabled.
        let no_prof = format_tray_presentation(&snap, false);
        assert!(!no_prof.connect_enabled);
        assert!(!no_prof.reconnect_enabled);

        // ConfiguringInterface phase
        snap.state = "Connecting".into();
        snap.telemetry.phase = GuiPhase::ConfiguringInterface;
        let cfg = format_tray_presentation(&snap, true);
        assert_eq!(cfg.tooltip, "Leshiy AEGIS — Configuring interface (VPN)");
        assert!(!cfg.connect_enabled);
        assert!(cfg.reconnect_enabled);
        assert!(cfg.disconnect_enabled);

        // Connected with live RTT
        snap.state = "Connected".into();
        snap.telemetry.phase = GuiPhase::Connected;
        snap.telemetry.rtt_ms = Some(37);
        let live = format_tray_presentation(&snap, true);
        assert_eq!(live.tooltip, "Leshiy AEGIS — Connected (VPN · 37 ms)");
        assert_eq!(live.status_label, "Status: Connected (VPN · 37 ms)");
        assert!(!live.connect_enabled);
        assert!(live.reconnect_enabled);
        assert!(live.disconnect_enabled);

        // Degraded with RTT
        snap.telemetry.phase = GuiPhase::Degraded;
        snap.telemetry.rtt_ms = Some(215);
        let deg = format_tray_presentation(&snap, true);
        assert_eq!(deg.tooltip, "Leshiy AEGIS — Degraded (VPN · 215 ms)");

        // Disconnecting disables all actions until teardown completes
        snap.set_disconnecting();
        let disc = format_tray_presentation(&snap, true);
        assert_eq!(disc.tooltip, "Leshiy AEGIS — Restoring network (VPN)");
        assert!(!disc.connect_enabled);
        assert!(!disc.reconnect_enabled);
        assert!(!disc.disconnect_enabled);
    }
}
