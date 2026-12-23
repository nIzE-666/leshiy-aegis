//! Tauri shell: bridges the webview and system tray to the `leshiy-client` supervisor (proxy mode)
//! and to the privileged `leshiy-helper` daemon (VPN mode), propagating full AEGIS settings and
//! live engine telemetry (`StatusTelemetry`).
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use leshiy_client::adapter::RealTransport;
use leshiy_client::{
    spawn_supervisor, system_proxy, Mode, Profile, ProfileStore, SupervisorConfig, SupervisorHandle,
};
// Desktop VPN goes through the privileged `leshiy-helper` (elevation). On Android the VPN runs
// in-process via `VpnService` (see `mobile`), so the helper isn't compiled there.
#[cfg(not(target_os = "android"))]
use leshiy_helper::{is_installed, HelperClient, HelperPhase};
use tauri::{Emitter, Manager, State};

#[cfg(target_os = "android")]
mod mobile;
mod settings;
mod telemetry;
mod tray;

#[cfg(not(target_os = "android"))]
use crate::settings::build_start_params;
use crate::settings::{
    diff_settings, load_settings, sanitize_error_with_uri, save_settings_atomic,
    AppliedSessionSettings, GuiSettings, SettingsApplyStatus,
};
use crate::telemetry::GuiStatusSnapshot;
use crate::tray::{
    dispatch_target_for_mode, plan_control_dispatch, ControlDispatchPlan, DispatchTarget,
    TrayAction,
};

/// Foreground/visibility state for battery management. The webview reports it via the
/// `set_foreground` command (Page Visibility API; fires when the Android app is
/// backgrounded), and the ~1 Hz stats sampler parks on it instead of waking every
/// second while nobody is watching. Defaults to `true` (visible).
static FOREGROUND: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();

fn foreground_tx() -> &'static tokio::sync::watch::Sender<bool> {
    FOREGROUND.get_or_init(|| tokio::sync::watch::channel(true).0)
}

/// A receiver the stats sampler parks on (see [`leshiy_client::await_next_sample`]).
#[cfg(target_os = "android")]
pub(crate) fn foreground_rx() -> tokio::sync::watch::Receiver<bool> {
    foreground_tx().subscribe()
}

/// Webview-reported visibility. `visible = false` parks the stats sampler.
#[tauri::command]
fn set_foreground(visible: bool) {
    let _ = foreground_tx().send(visible);
}

/// Last-known network connectivity (default online). On Android the in-process VPN
/// engine's reconnect loop parks on this so it doesn't spin re-dials while offline,
/// and re-dials immediately when connectivity returns (e.g. Wi-Fi → LTE).
static ONLINE: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();

fn online_tx() -> &'static tokio::sync::watch::Sender<bool> {
    ONLINE.get_or_init(|| tokio::sync::watch::channel(true).0)
}

/// A receiver the Android VPN reconnect loop waits on.
#[cfg(target_os = "android")]
pub(crate) fn online_rx() -> tokio::sync::watch::Receiver<bool> {
    online_tx().subscribe()
}

/// Network connectivity change reported by the platform (Android `ConnectivityManager`
/// via the VPN plugin, or the webview `navigator.onLine`). Drives the proxy
/// supervisor's offline-aware backoff AND the Android VPN engine's reconnect loop.
#[tauri::command]
fn set_online(state: State<'_, AppState>, online: bool) {
    state.supervisor.set_online(online);
    let _ = online_tx().send(online);
}

/// Application state managed by Tauri.
pub(crate) struct AppState {
    supervisor: SupervisorHandle,
    profiles: Mutex<ProfileStore>,
    settings: Mutex<GuiSettings>,
    /// Settings captured when the app launched (proxy supervisor bind configuration).
    launch_settings: GuiSettings,
    /// Settings snapshot captured when the currently running tunnel session started.
    applied_session: Mutex<Option<AppliedSessionSettings>>,
    /// Authoritative live status + engine telemetry snapshot.
    live_status: Mutex<GuiStatusSnapshot>,
    /// Startup recovery warnings (e.g. corrupt `settings.json` / `profiles.json` backed up).
    startup_warnings: Mutex<Vec<String>>,
    profiles_path: PathBuf,
    settings_path: PathBuf,
    /// Lazily-connected privileged-helper client; `None` until VPN mode connects. Desktop-only.
    #[cfg(not(target_os = "android"))]
    helper: Mutex<Option<HelperClient>>,
    /// Desktop system tray handles, refreshed on every live telemetry/state change.
    #[cfg(not(target_os = "android"))]
    tray: Mutex<Option<tray::TrayHandles>>,
    /// Android in-process VPN session handle (cancel signal + engine task). `None` until connect.
    #[cfg(target_os = "android")]
    android_vpn: Mutex<Option<mobile::VpnSession>>,
    /// Cached rules fetched from rule subscriptions (separate from settings so a settings write
    /// never drops fetched data).
    sub_cache: Mutex<leshiy_client::SubscriptionCache>,
    sub_cache_path: PathBuf,
    /// App handle for emitting webview events from commands (set in `setup`).
    app_handle: OnceLock<tauri::AppHandle>,
    /// Owns the tokio runtime the supervisor's tasks run on; kept alive for the app's lifetime.
    _runtime: tokio::runtime::Runtime,
}

impl AppState {
    fn save_profiles(&self) -> Result<(), String> {
        self.profiles
            .lock()
            .unwrap()
            .save(&self.profiles_path)
            .map_err(|e| sanitize_error_with_uri(&e.to_string(), None))
    }
    fn save_settings(&self) -> Result<(), String> {
        let current = self.settings.lock().unwrap().clone();
        save_settings_atomic(&self.settings_path, &current)
    }
    fn save_sub_cache(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&*self.sub_cache.lock().unwrap())
            .map_err(|e| e.to_string())?;
        std::fs::write(&self.sub_cache_path, bytes).map_err(|e| e.to_string())
    }
}

/// Emit the authoritative status snapshot to the webview (`status-update` + legacy
/// `tunnel:state`/`tunnel:stats` events) and refresh the desktop system tray.
pub(crate) fn publish_snapshot(app: &tauri::AppHandle, snapshot: &GuiStatusSnapshot) {
    let _ = app.emit("status-update", snapshot);
    let _ = app.emit("tunnel:state", &snapshot.state);
    let _ = app.emit("tunnel:stats", snapshot.rates);
    #[cfg(not(target_os = "android"))]
    sync_tray_with_snapshot(app, snapshot);
}

#[cfg(not(target_os = "android"))]
fn sync_tray_with_snapshot(app: &tauri::AppHandle, snapshot: &GuiStatusSnapshot) {
    let st = app.state::<AppState>();
    let has_active = st.profiles.lock().unwrap().active().is_some();
    let pres = tray::format_tray_presentation(snapshot, has_active);
    if let Some(handles) = st.tray.lock().unwrap().as_ref() {
        handles.apply(&pres);
    };
}

#[cfg(not(target_os = "android"))]
fn sync_tray_from_state(app: &tauri::AppHandle) {
    let snap = app.state::<AppState>().live_status.lock().unwrap().clone();
    sync_tray_with_snapshot(app, &snap);
}

#[cfg(target_os = "android")]
fn sync_tray_from_state(_app: &tauri::AppHandle) {}

/// Compute and broadcast the current applied-vs-pending settings diff.
fn publish_apply_status(app: &tauri::AppHandle) -> SettingsApplyStatus {
    let st = app.state::<AppState>();
    let current = st.settings.lock().unwrap().clone();
    let applied = st.applied_session.lock().unwrap().clone();
    let status = diff_settings(&st.launch_settings, applied.as_ref(), &current);
    let _ = app.emit("settings:apply-status", &status);
    status
}

#[tauri::command]
fn list_profiles(state: State<AppState>) -> Vec<Profile> {
    state.profiles.lock().unwrap().list().to_vec()
}

#[tauri::command]
fn active_profile(state: State<AppState>) -> Option<Profile> {
    state.profiles.lock().unwrap().active().cloned()
}

#[tauri::command]
fn import_profile(
    app: tauri::AppHandle,
    state: State<AppState>,
    uri: String,
    name: String,
) -> Result<String, String> {
    let id = state
        .profiles
        .lock()
        .unwrap()
        .import(&uri, &name)
        .map_err(|e| sanitize_error_with_uri(&e.to_string(), Some(&uri)))?;
    state.save_profiles()?;
    sync_tray_from_state(&app);
    Ok(id)
}

#[tauri::command]
fn remove_profile(app: tauri::AppHandle, state: State<AppState>, id: String) -> Result<(), String> {
    state.profiles.lock().unwrap().remove(&id);
    state.save_profiles()?;
    sync_tray_from_state(&app);
    Ok(())
}

#[tauri::command]
fn rename_profile(state: State<AppState>, id: String, name: String) -> Result<(), String> {
    state.profiles.lock().unwrap().rename(&id, &name);
    state.save_profiles()
}

#[tauri::command]
fn set_active(app: tauri::AppHandle, state: State<AppState>, id: String) -> Result<(), String> {
    state.profiles.lock().unwrap().set_active(&id);
    state.save_profiles()?;
    sync_tray_from_state(&app);
    Ok(())
}

/// Whether the given mode routes connect/disconnect through the privileged helper
/// (VPN) rather than the in-process SOCKS supervisor (Proxy).
fn mode_uses_helper(mode: Mode) -> bool {
    matches!(dispatch_target_for_mode(mode), DispatchTarget::VpnHelper)
}

/// True while VPN mode owns the active tunnel — used to silence the always-on proxy-supervisor
/// relay so it doesn't race the VPN helper forwarder on status/stats events.
fn vpn_active(handle: &tauri::AppHandle) -> bool {
    let st = handle.state::<AppState>();
    let applied_vpn = st
        .applied_session
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|a| mode_uses_helper(a.mode));
    if applied_vpn {
        return true;
    }
    let mode = st.settings.lock().unwrap().mode;
    mode_uses_helper(mode)
}

/// Unified connect path shared by the main UI `connect` command and the system tray Connect item.
pub(crate) async fn connect_active(app: &tauri::AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    let (uri, settings, cache) = {
        let prof = st.profiles.lock().unwrap();
        let uri = prof
            .active()
            .map(|p| p.uri.clone())
            .ok_or_else(|| "no active profile".to_string())?;
        let settings = st.settings.lock().unwrap().clone();
        let cache = st.sub_cache.lock().unwrap().clone();
        (uri, settings, cache)
    };

    let target = match plan_control_dispatch(TrayAction::Connect, settings.mode, None) {
        Some(ControlDispatchPlan::Connect(target)) => target,
        _ => dispatch_target_for_mode(settings.mode),
    };
    match target {
        DispatchTarget::VpnHelper => {
            *st.applied_session.lock().unwrap() = Some(AppliedSessionSettings {
                mode: Mode::Vpn,
                settings: settings.clone(),
            });
            let snap = {
                let mut guard = st.live_status.lock().unwrap();
                guard.begin_vpn_connect(&settings, &cache);
                guard.clone()
            };
            publish_snapshot(app, &snap);
            let _ = publish_apply_status(app);

            #[cfg(not(target_os = "android"))]
            {
                let endpoint = leshiy_helper::default_endpoint();

                // On-demand model on all desktop platforms: if no helper is answering, launch an
                // elevated ephemeral one (pkexec / osascript / UAC) and wait for the endpoint.
                let bin = match helper_sidecar_path() {
                    Ok(b) => b,
                    Err(e) => {
                        let msg = sanitize_error_with_uri(&e, Some(&uri));
                        record_connect_error(app, msg.clone());
                        return Err(msg);
                    }
                };
                if let Err(e) = leshiy_helper::elevate::ensure_running(&bin).await {
                    let msg = sanitize_error_with_uri(&e.to_string(), Some(&uri));
                    record_connect_error(app, msg.clone());
                    return Err(msg);
                }

                let client = HelperClient::connect(endpoint);
                *st.helper.lock().unwrap() = Some(client.clone());

                // Subscribe BEFORE `start_vpn` so phase transitions (ValidatingConfig →
                // ResolvingServer → Connecting → ConfiguringInterface → Connected) stream live.
                // Guard the helper's initial pre-start idle snapshot with `start_in_flight` so
                // the UI doesn't flash `Disconnected` or clear `applied_session` before `start_vpn`.
                let mut rx = match client.subscribe().await {
                    Ok(rx) => rx,
                    Err(e) => {
                        *st.helper.lock().unwrap() = None;
                        let msg = sanitize_error_with_uri(&e.to_string(), Some(&uri));
                        record_connect_error(app, msg.clone());
                        return Err(msg);
                    }
                };
                let start_in_flight = Arc::new(AtomicBool::new(true));
                let flag_ev = start_in_flight.clone();
                let app_ev = app.clone();
                let known_uri = uri.clone();
                tauri::async_runtime::spawn(async move {
                    while let Some(ev) = rx.recv().await {
                        let is_pre_start_idle = flag_ev.load(Ordering::Acquire)
                            && ev.state == Some(leshiy_client::State::Disconnected)
                            && ev
                                .telemetry
                                .as_ref()
                                .is_none_or(|t| t.phase == HelperPhase::Disconnected);
                        if is_pre_start_idle {
                            continue;
                        }
                        flag_ev.store(false, Ordering::Release);

                        let snap = {
                            let state = app_ev.state::<AppState>();
                            let mut guard = state.live_status.lock().unwrap();
                            guard.apply_helper_event(ev);
                            if let Some(reason) = guard.telemetry.last_reason.take() {
                                guard.telemetry.last_reason =
                                    Some(sanitize_error_with_uri(&reason, Some(&known_uri)));
                            }
                            guard.clone()
                        };
                        if snap.state == "Disconnected" || snap.state == "Error" {
                            let state = app_ev.state::<AppState>();
                            *state.applied_session.lock().unwrap() = None;
                            let _ = publish_apply_status(&app_ev);
                        }
                        publish_snapshot(&app_ev, &snap);
                    }
                });

                let params = build_start_params(uri.clone(), &settings, &cache);
                // Single start. We deliberately do NOT retry with an in-process stop+start: on
                // Windows that creates a second Wintun session before the first is released.
                let start_res = client.start_vpn(params).await;
                start_in_flight.store(false, Ordering::Release);
                if let Err(e) = start_res {
                    let msg = sanitize_error_with_uri(&e.to_string(), Some(&uri));
                    record_connect_error(app, msg.clone());
                    return Err(msg);
                }

                // Pull a confirmed Status snapshot immediately after `start_vpn` returns so the UI
                // and tray always have the exact real `tun_ip`, `applied_mtu`, `dns_servers`, and `rtt_ms`.
                if let Ok(status) = client.get_status().await {
                    let snap = {
                        let mut guard = st.live_status.lock().unwrap();
                        guard.apply_helper_status(status);
                        if let Some(reason) = guard.telemetry.last_reason.take() {
                            guard.telemetry.last_reason =
                                Some(sanitize_error_with_uri(&reason, Some(&uri)));
                        }
                        guard.clone()
                    };
                    publish_snapshot(app, &snap);
                }
                let _ = publish_apply_status(app);
            }
            #[cfg(target_os = "android")]
            {
                if let Err(e) = mobile::connect(st.inner(), uri.clone(), settings).await {
                    let msg = sanitize_error_with_uri(&e, Some(&uri));
                    record_connect_error(app, msg.clone());
                    return Err(msg);
                }
            }
        }
        DispatchTarget::ProxySupervisor => {
            // L5: drop a marker so a crash that leaves the OS proxy set can be self-healed on
            // next launch. Removed again on clean disconnect.
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            {
                let _ = std::fs::write(st.settings_path.with_file_name(".proxy-active"), b"");
            }
            *st.applied_session.lock().unwrap() = Some(AppliedSessionSettings {
                mode: Mode::Proxy,
                settings: settings.clone(),
            });
            let snap = {
                let mut guard = st.live_status.lock().unwrap();
                guard.apply_proxy_state(leshiy_client::State::Connecting, &settings);
                guard.clone()
            };
            publish_snapshot(app, &snap);
            let _ = publish_apply_status(app);
            st.supervisor.connect(uri);
        }
    }
    Ok(())
}

fn record_connect_error(app: &tauri::AppHandle, reason: String) {
    let st = app.state::<AppState>();
    *st.applied_session.lock().unwrap() = None;
    let snap = {
        let mut guard = st.live_status.lock().unwrap();
        guard.set_error(reason);
        guard.clone()
    };
    publish_snapshot(app, &snap);
    let _ = publish_apply_status(app);
}

/// Unified disconnect path shared by the main UI `disconnect` command and the system tray
/// Disconnect item. Always tears down whichever backend is actually running, even if the user
/// switched modes while connected.
pub(crate) async fn disconnect_active(app: &tauri::AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    let applied_mode = st.applied_session.lock().unwrap().as_ref().map(|a| a.mode);
    let configured_mode = st.settings.lock().unwrap().mode;
    let target = match plan_control_dispatch(TrayAction::Disconnect, configured_mode, applied_mode)
    {
        Some(ControlDispatchPlan::Disconnect(target)) => target,
        _ => dispatch_target_for_mode(applied_mode.unwrap_or(configured_mode)),
    };

    #[cfg(not(target_os = "android"))]
    {
        let client = st.helper.lock().unwrap().take();
        if let Some(c) = client {
            let snap = {
                let mut guard = st.live_status.lock().unwrap();
                guard.set_disconnecting();
                guard.clone()
            };
            publish_snapshot(app, &snap);
            // Best-effort: tear down + exit the ephemeral helper. A wedged helper / broken pipe
            // must not block the UI reset below.
            let _ = c.shutdown().await;
        }
    }
    #[cfg(target_os = "android")]
    {
        if target == DispatchTarget::VpnHelper || st.android_vpn.lock().unwrap().is_some() {
            mobile::disconnect(st.inner()).await?;
        }
    }

    if target == DispatchTarget::ProxySupervisor
        || st.supervisor.state() != leshiy_client::State::Disconnected
    {
        st.supervisor.disconnect();
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let _ = std::fs::remove_file(st.settings_path.with_file_name(".proxy-active"));
        }
    }

    *st.applied_session.lock().unwrap() = None;
    let (settings, cache) = {
        let s = st.settings.lock().unwrap().clone();
        let c = st.sub_cache.lock().unwrap().clone();
        (s, c)
    };
    let snap = {
        let mut guard = st.live_status.lock().unwrap();
        *guard = GuiStatusSnapshot::disconnected(&settings, &cache);
        guard.clone()
    };
    publish_snapshot(app, &snap);
    let _ = publish_apply_status(app);
    Ok(())
}

/// Unified reconnect path shared by the 1-click "Reconnect to apply" UI button and the system
/// tray "Reconnect" menu item.
pub(crate) async fn reconnect_active(app: &tauri::AppHandle) -> Result<(), String> {
    let (configured_mode, applied_mode) = {
        let st = app.state::<AppState>();
        let configured = st.settings.lock().unwrap().mode;
        let applied = st.applied_session.lock().unwrap().as_ref().map(|a| a.mode);
        (configured, applied)
    };
    let plan = plan_control_dispatch(TrayAction::Reconnect, configured_mode, applied_mode);
    if let Some(ControlDispatchPlan::Reconnect { stop, start }) = plan {
        tracing::info!(?stop, ?start, "reconnecting active session");
    }

    disconnect_active(app).await?;
    // If proxy supervisor was active, give it a brief moment to settle to `Disconnected` before
    // issuing a fresh `connect` command so the state machine doesn't drop the dial.
    if matches!(
        plan,
        Some(ControlDispatchPlan::Reconnect {
            stop: DispatchTarget::ProxySupervisor,
            ..
        })
    ) {
        let mut state_rx = app.state::<AppState>().supervisor.subscribe_state();
        if *state_rx.borrow() != leshiy_client::State::Disconnected {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                state_rx.wait_for(|s| *s == leshiy_client::State::Disconnected),
            )
            .await;
        }
    }
    connect_active(app).await
}

#[tauri::command]
async fn connect(app: tauri::AppHandle) -> Result<(), String> {
    connect_active(&app).await
}

#[tauri::command]
async fn disconnect(app: tauri::AppHandle) -> Result<(), String> {
    disconnect_active(&app).await
}

#[tauri::command]
async fn reconnect(app: tauri::AppHandle) -> Result<(), String> {
    reconnect_active(&app).await
}

/// Return the authoritative live status + engine telemetry snapshot. When the desktop VPN helper
/// is running, refreshes directly from `HelperClient::get_status()` so late-mounted views never
/// observe stale or fabricated telemetry.
#[tauri::command]
async fn get_status(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<GuiStatusSnapshot, String> {
    #[cfg(not(target_os = "android"))]
    {
        let client = state.helper.lock().unwrap().clone();
        if let Some(c) = client {
            if let Ok(status) = c.get_status().await {
                let snap = {
                    let mut guard = state.live_status.lock().unwrap();
                    guard.apply_helper_status(status);
                    guard.clone()
                };
                sync_tray_with_snapshot(&app, &snap);
                return Ok(snap);
            }
        }
    }
    let _ = &app;
    Ok(state.live_status.lock().unwrap().clone())
}

/// True if the privileged VPN helper is already installed on this system (privilege-free).
#[cfg(not(target_os = "android"))]
#[tauri::command]
fn helper_installed() -> bool {
    is_installed()
}

/// Android has no privileged helper (the VPN runs in-process via VpnService).
#[cfg(target_os = "android")]
#[tauri::command]
fn helper_installed() -> bool {
    false
}

/// Host OS, so the GUI adapts the VPN flow: Linux uses an installed daemon (+ install dialog);
/// macOS/Windows use on-demand elevation during connect (no install step, no remove row).
#[tauri::command]
fn platform() -> String {
    std::env::consts::OS.to_string()
}

/// Install the privileged VPN helper. Runs OS elevation to invoke the helper's own
/// `install` subcommand — it does NOT call any install method on `HelperClient`. Idempotent.
#[cfg(not(target_os = "android"))]
#[tauri::command]
async fn install_helper() -> Result<(), String> {
    run_helper_subcommand("install")
}

/// Android has no privileged helper to install.
#[cfg(target_os = "android")]
#[tauri::command]
async fn install_helper() -> Result<(), String> {
    Err("the privileged helper is not used on Android".into())
}

/// Locate the bundled `leshiy-helper` binary (Tauri sidecar) and run `<bin> <sub>` with OS
/// elevation. Returns Err on a non-zero exit.
#[cfg(not(target_os = "android"))]
fn run_helper_subcommand(sub: &str) -> Result<(), String> {
    let bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("leshiy-helper")))
        .ok_or_else(|| "cannot locate bundled leshiy-helper binary".to_string())?;
    let bin = bin.to_string_lossy().to_string();

    #[cfg(target_os = "linux")]
    let status = std::process::Command::new("pkexec")
        .arg(&bin)
        .arg(sub)
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .status();

    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("osascript")
        .arg("-e")
        .arg(format!(
            "do shell script \"{} {}\" with administrator privileges",
            bin, sub
        ))
        .status();

    #[cfg(target_os = "windows")]
    let status = {
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "$p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                    bin, sub
                ),
            ])
            .status()
    };

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("leshiy-helper {sub} exited with {s}")),
        Err(e) => Err(format!("failed to elevate leshiy-helper {sub}: {e}")),
    }
}

/// Locate the bundled `leshiy-helper` sidecar next to the app executable (on-demand model).
/// Tauri places `externalBin` next to the main binary at runtime.
#[cfg(not(target_os = "android"))]
fn helper_sidecar_path() -> Result<std::path::PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe
        .parent()
        .ok_or_else(|| "cannot resolve the app directory".to_string())?;
    #[cfg(target_os = "windows")]
    let name = "leshiy-helper.exe";
    #[cfg(not(target_os = "windows"))]
    let name = "leshiy-helper";
    Ok(dir.join(name))
}

/// Extract the `host:port` from a `leshiy://…@host:port?…` URI (mirrors the JS `defaultConfigName`).
fn server_addr_from_uri(uri: &str) -> Option<String> {
    let after = uri.split_once('@')?.1;
    let host = after.split(['?', '#']).next()?.trim();
    (!host.is_empty()).then(|| host.to_string())
}

/// Measure round-trip latency to the active profile's server (a timed TCP connect to host:port).
/// Updates live telemetry RTT and desktop tray tooltip when connected.
#[tauri::command]
async fn measure_latency(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<u32, String> {
    let uri = {
        state
            .profiles
            .lock()
            .unwrap()
            .active()
            .map(|p| p.uri.clone())
    }
    .ok_or_else(|| "no active profile".to_string())?;
    let addr = server_addr_from_uri(&uri).ok_or_else(|| "no server in uri".to_string())?;
    let start = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| "timed out".to_string())?
    .map_err(|e| sanitize_error_with_uri(&e.to_string(), Some(&uri)))?;
    let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;

    let snap = {
        let mut guard = state.live_status.lock().unwrap();
        guard.set_rtt_ms(u64::from(ms));
        guard.clone()
    };
    if snap.state == "Connected" {
        publish_snapshot(&app, &snap);
    }
    Ok(ms)
}

/// An installed app, for the Android per-app split-tunnel picker.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct AppInfo {
    pub package: String,
    pub label: String,
}

/// List launchable installed apps (Android per-app picker). Empty on desktop (no per-app there).
#[tauri::command]
fn list_apps() -> Result<Vec<AppInfo>, String> {
    #[cfg(target_os = "android")]
    {
        mobile::list_apps()
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(Vec::new())
    }
}

/// Read the system clipboard as text. On Android this uses a native Kotlin read (the JS/plugin
/// clipboard read returns empty in the webview); on desktop it uses the clipboard-manager plugin.
#[cfg_attr(target_os = "android", allow(unused_variables))]
#[tauri::command]
fn read_clipboard(app: tauri::AppHandle) -> Result<String, String> {
    #[cfg(target_os = "android")]
    {
        mobile::read_clipboard()
    }
    #[cfg(not(target_os = "android"))]
    {
        use tauri_plugin_clipboard_manager::ClipboardExt;
        app.clipboard().read_text().map_err(|e| e.to_string())
    }
}

/// Remove the privileged VPN helper (stops it if running, then uninstalls).
#[cfg(not(target_os = "android"))]
#[tauri::command]
async fn remove_helper(state: State<'_, AppState>) -> Result<(), String> {
    {
        let client = state.helper.lock().unwrap().take();
        if let Some(c) = client {
            let _ = c.stop().await;
        }
    }
    run_helper_subcommand("uninstall")
}

/// Android has no privileged helper to remove.
#[cfg(target_os = "android")]
#[tauri::command]
async fn remove_helper(_state: State<'_, AppState>) -> Result<(), String> {
    Err("the privileged helper is not used on Android".into())
}

#[tauri::command]
fn get_settings(state: State<AppState>) -> GuiSettings {
    state.settings.lock().unwrap().clone()
}

#[tauri::command]
fn set_settings(
    app: tauri::AppHandle,
    state: State<AppState>,
    settings: GuiSettings,
) -> Result<SettingsApplyStatus, String> {
    let normalized = settings.normalized();
    *state.settings.lock().unwrap() = normalized.clone();
    state.save_settings()?;

    let cache = state.sub_cache.lock().unwrap().clone();
    let updated_idle = {
        let mut guard = state.live_status.lock().unwrap();
        let was_disconnected = guard.state == "Disconnected";
        guard.sync_idle_settings(&normalized, &cache);
        was_disconnected.then(|| guard.clone())
    };
    if let Some(snap) = updated_idle {
        publish_snapshot(&app, &snap);
    }
    Ok(publish_apply_status(&app))
}

#[tauri::command]
fn get_settings_apply_status(state: State<AppState>) -> SettingsApplyStatus {
    let current = state.settings.lock().unwrap().clone();
    let applied = state.applied_session.lock().unwrap().clone();
    diff_settings(&state.launch_settings, applied.as_ref(), &current)
}

#[tauri::command]
fn get_startup_warnings(state: State<AppState>) -> Vec<String> {
    state.startup_warnings.lock().unwrap().clone()
}

#[tauri::command]
fn dismiss_startup_warnings(state: State<AppState>) {
    state.startup_warnings.lock().unwrap().clear();
}

/// Stop any running VPN or proxy session, then quit. Stopping first makes the ephemeral helper
/// tear down (routes/DNS restored) and exit on its own.
#[cfg(not(target_os = "android"))]
pub(crate) async fn shutdown_and_exit(app: tauri::AppHandle) {
    let _ = disconnect_active(&app).await;
    app.exit(0);
}

/// Fully quit the application. Used by the close-window dialog ("Quit") and mirrors the tray
/// "Quit" item.
#[cfg(not(target_os = "android"))]
#[tauri::command]
async fn quit_app(app: tauri::AppHandle) {
    shutdown_and_exit(app).await;
}

/// Android apps don't programmatically exit (the OS manages lifecycle) — make this a no-op so the
/// shared frontend can call it unconditionally.
#[cfg(target_os = "android")]
#[tauri::command]
async fn quit_app(_app: tauri::AppHandle) {}

/// Hide the main window to the system tray.
#[cfg(not(target_os = "android"))]
#[tauri::command]
fn hide_window(app: tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

/// No system tray / window-hide on Android — no-op.
#[cfg(target_os = "android")]
#[tauri::command]
fn hide_window(_app: tauri::AppHandle) {}

/// Parse split-tunnel rule text in the given `format` ("lines" = native, "hosts" = hosts-file)
/// and `mode`. Reuses the `leshiy-client` parser; the error string is shown in the editor.
fn parse_split_text(
    mode: leshiy_client::SplitMode,
    format: &str,
    text: &str,
) -> Result<leshiy_client::SplitTunnel, String> {
    let r = match format {
        "hosts" => leshiy_client::SplitTunnel::parse_hosts(mode, text),
        _ => leshiy_client::SplitTunnel::parse_lines(mode, text),
    };
    r.map_err(|e| e.to_string())
}

#[tauri::command]
fn validate_split_rules(
    mode: leshiy_client::SplitMode,
    format: String,
    text: String,
) -> Result<leshiy_client::SplitTunnel, String> {
    parse_split_text(mode, &format, &text)
}

// ---- Rule subscriptions: fetch + cache ----

/// Refuse to ingest absurdly large lists (some RKN domain dumps are tens of MB).
const MAX_FETCH_BYTES: usize = 32 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Background re-fetch cadence for enabled subscriptions.
const SUB_REFRESH: Duration = Duration::from_secs(24 * 3600);

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn header_str(resp: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
}

/// Fetch one subscription with a conditional GET (ETag / Last-Modified). `Ok(None)` means the
/// server replied 304 Not Modified — keep the existing cache entry.
async fn fetch_one(
    client: &reqwest::Client,
    sub: &leshiy_client::Subscription,
    prev: Option<&leshiy_client::SubscriptionCacheEntry>,
) -> Result<Option<leshiy_client::SubscriptionCacheEntry>, String> {
    // M3: only fetch over HTTPS — a cleartext fetch lets an on-path adversary
    // inject malicious split-tunnel rules.
    leshiy_client::validate_subscription_url(&sub.url)?;
    let mut req = client.get(&sub.url);
    if let Some(p) = prev {
        if let Some(etag) = &p.etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        if let Some(lm) = &p.last_modified {
            req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
        }
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_FETCH_BYTES {
            return Err(format!("list too large ({len} bytes)"));
        }
    }
    let etag = header_str(&resp, reqwest::header::ETAG);
    let last_modified = header_str(&resp, reqwest::header::LAST_MODIFIED);
    let body = resp.text().await.map_err(|e| e.to_string())?;
    if body.len() > MAX_FETCH_BYTES {
        return Err("list too large".into());
    }
    let rules = leshiy_client::parse_subscription(sub.format, &body).map_err(|e| e.to_string())?;
    Ok(Some(leshiy_client::SubscriptionCacheEntry {
        rules,
        etag,
        last_modified,
        fetched_at: now_secs(),
    }))
}

/// Re-fetch enabled subscriptions (all, or only `only_id`) and persist the cache.
async fn refresh_subs(state: &AppState, only_id: Option<&str>) -> Result<(), String> {
    let (subs, mut cache) = {
        let s = state.settings.lock().unwrap();
        let c = state.sub_cache.lock().unwrap().clone();
        (s.rule_subscriptions.clone(), c)
    };
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    for sub in subs.iter().filter(|s| s.enabled) {
        if let Some(id) = only_id {
            if id != sub.id {
                continue;
            }
        }
        let prev = cache.get(&sub.id).cloned();
        match fetch_one(&client, sub, prev.as_ref()).await {
            Ok(Some(entry)) => {
                tracing::info!(
                    sub = %sub.id,
                    cidrs = entry.rules.cidrs.len(),
                    domains = entry.rules.domains.len(),
                    "subscription fetched"
                );
                cache.insert(sub.id.clone(), entry);
            }
            Ok(None) => tracing::info!(sub = %sub.id, "subscription not modified (304)"),
            Err(e) => tracing::warn!(sub = %sub.id, "subscription fetch failed: {e}"),
        }
    }
    *state.sub_cache.lock().unwrap() = cache;
    state.save_sub_cache()
}

#[tauri::command]
fn subscription_cache(state: State<AppState>) -> leshiy_client::SubscriptionCache {
    state.sub_cache.lock().unwrap().clone()
}

#[tauri::command]
async fn refresh_subscriptions(
    state: State<'_, AppState>,
) -> Result<leshiy_client::SubscriptionCache, String> {
    refresh_subs(&state, None).await?;
    Ok(state.sub_cache.lock().unwrap().clone())
}

#[tauri::command]
async fn refresh_subscription(
    state: State<'_, AppState>,
    id: String,
) -> Result<leshiy_client::SubscriptionCache, String> {
    refresh_subs(&state, Some(&id)).await?;
    Ok(state.sub_cache.lock().unwrap().clone())
}

/// Run an optional startup subsystem, catching both a returned error and a panic so its failure
/// can never abort launch. Returns whether `f` succeeded.
#[cfg(not(target_os = "android"))]
fn run_optional<E, F>(what: &str, f: F) -> bool
where
    E: std::fmt::Display,
    F: FnOnce() -> Result<(), E>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::warn!("{what} unavailable: {e}");
            false
        }
        Err(_) => {
            tracing::warn!("{what} unavailable (init panicked); continuing without it");
            false
        }
    }
}

/// Resolve the config directory. Desktop keeps its historical `directories` path so existing
/// users don't lose settings; Android uses Tauri's app-private `app_config_dir`.
#[cfg(not(target_os = "android"))]
fn config_dir(_app: &tauri::App) -> PathBuf {
    directories::ProjectDirs::from("app", "leshiy", "Leshiy")
        .expect("could not resolve a config directory")
        .config_dir()
        .to_path_buf()
}

#[cfg(target_os = "android")]
fn config_dir(app: &tauri::App) -> PathBuf {
    app.path()
        .app_config_dir()
        .expect("could not resolve the app config directory")
}

/// Build the managed application state: load persisted profiles/settings/subscription cache from
/// `cfg_dir`, capturing any corrupt-file recovery errors into `startup_warnings` instead of
/// silently swallowing them, and spawn the proxy supervisor on a fresh tokio runtime.
fn build_app_state(cfg_dir: PathBuf) -> AppState {
    std::fs::create_dir_all(&cfg_dir).ok();
    let profiles_path = cfg_dir.join("profiles.json");
    let settings_path = cfg_dir.join("settings.json");
    let sub_cache_path = cfg_dir.join("subscriptions_cache.json");

    let mut startup_warnings = Vec::new();

    let settings = match load_settings(&settings_path) {
        Ok(s) => s,
        Err(err) => {
            let msg = err.to_string();
            tracing::warn!("settings load recovered with defaults: {msg}");
            startup_warnings.push(msg);
            GuiSettings::default()
        }
    };

    let profiles = match ProfileStore::load(&profiles_path) {
        Ok(p) => p,
        Err(err) => {
            let msg = sanitize_error_with_uri(&err.to_string(), None);
            tracing::warn!("profiles load recovered with empty store: {msg}");
            startup_warnings.push(msg);
            ProfileStore::default()
        }
    };

    let sub_cache: leshiy_client::SubscriptionCache = match std::fs::read(&sub_cache_path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(cache) => cache,
            Err(err) => {
                tracing::warn!("subscription cache corrupt; resetting cache: {err}");
                leshiy_client::SubscriptionCache::default()
            }
        },
        Err(_) => leshiy_client::SubscriptionCache::default(),
    };

    // L5: self-heal a stale OS proxy left set by a previously crashed session.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let marker = cfg_dir.join(".proxy-active");
        if marker.exists() {
            let _ = system_proxy().clear();
            let _ = std::fs::remove_file(&marker);
        }
    }

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    #[cfg(target_os = "android")]
    rt_builder.worker_threads(1);
    let runtime = rt_builder
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");

    let supervisor = {
        let _guard = runtime.enter();
        let sup_cfg = SupervisorConfig {
            socks_addr: format!("127.0.0.1:{}", settings.socks_port)
                .parse()
                .expect("valid socks addr"),
            socks_auth: settings.socks_auth.clone(),
            pref: settings.transport,
            kill_switch: settings.kill_switch,
            ..SupervisorConfig::default()
        };
        spawn_supervisor(RealTransport, system_proxy(), sup_cfg)
    };

    let initial_status = GuiStatusSnapshot::disconnected(&settings, &sub_cache);
    let launch_settings = settings.clone();

    AppState {
        supervisor,
        profiles: Mutex::new(profiles),
        settings: Mutex::new(settings),
        launch_settings,
        applied_session: Mutex::new(None),
        live_status: Mutex::new(initial_status),
        startup_warnings: Mutex::new(startup_warnings),
        profiles_path,
        settings_path,
        #[cfg(not(target_os = "android"))]
        helper: Mutex::new(None),
        #[cfg(not(target_os = "android"))]
        tray: Mutex::new(None),
        #[cfg(target_os = "android")]
        android_vpn: Mutex::new(None),
        sub_cache: Mutex::new(sub_cache),
        sub_cache_path,
        app_handle: OnceLock::new(),
        _runtime: runtime,
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "android")]
    {
        use tracing_subscriber::prelude::*;
        let _ = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(paranoid_android::AndroidLogMakeWriter::new(
                        "leshiy".to_owned(),
                    )),
            )
            .try_init();
    }

    #[allow(unused_mut)]
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init());
    #[cfg(target_os = "android")]
    {
        builder = builder
            .plugin(mobile::init())
            .plugin(tauri_plugin_barcode_scanner::init());
    }
    builder
        .invoke_handler(tauri::generate_handler![
            list_profiles,
            active_profile,
            import_profile,
            remove_profile,
            rename_profile,
            set_active,
            connect,
            disconnect,
            reconnect,
            get_status,
            get_settings,
            set_settings,
            get_settings_apply_status,
            get_startup_warnings,
            dismiss_startup_warnings,
            read_clipboard,
            measure_latency,
            list_apps,
            validate_split_rules,
            subscription_cache,
            refresh_subscriptions,
            refresh_subscription,
            helper_installed,
            install_helper,
            remove_helper,
            platform,
            quit_app,
            hide_window,
            set_foreground,
            set_online
        ])
        .setup(|app| {
            let cfg_dir = config_dir(app);
            app.manage(build_app_state(cfg_dir));

            let handle = app.handle().clone();
            let _ = app.state::<AppState>().app_handle.set(handle.clone());
            let (mut state_rx, mut stats_rx) = {
                let st = app.state::<AppState>();
                (
                    st.supervisor.subscribe_state(),
                    st.supervisor.subscribe_stats(),
                )
            };
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        r = state_rx.changed() => {
                            if r.is_err() { break; }
                            let s = *state_rx.borrow();
                            // Quiet in VPN mode: the helper forwarder owns status events there.
                            if !vpn_active(&handle) {
                                let snap = {
                                    let st = handle.state::<AppState>();
                                    let current = st.settings.lock().unwrap().clone();
                                    let mut guard = st.live_status.lock().unwrap();
                                    guard.apply_proxy_state(s, &current);
                                    guard.clone()
                                };
                                if matches!(s, leshiy_client::State::Disconnected | leshiy_client::State::Error) {
                                    *handle.state::<AppState>().applied_session.lock().unwrap() = None;
                                    let _ = publish_apply_status(&handle);
                                }
                                publish_snapshot(&handle, &snap);
                            }
                        }
                        r = stats_rx.changed() => {
                            if r.is_err() { break; }
                            let rates = *stats_rx.borrow();
                            if !vpn_active(&handle) {
                                let snap = {
                                    let st = handle.state::<AppState>();
                                    let mut guard = st.live_status.lock().unwrap();
                                    guard.apply_rates(rates);
                                    guard.clone()
                                };
                                publish_snapshot(&handle, &snap);
                            }
                        }
                    }
                }
            });
            // Refresh rule subscriptions on launch and once a day.
            let sub_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let _ = refresh_subs(sub_handle.state::<AppState>().inner(), None).await;
                    tokio::time::sleep(SUB_REFRESH).await;
                }
            });
            // Best-effort: a missing/ABI-broken system tray (common on Linux/WSLg) must not
            // crash startup. Degrade to "no tray icon" and keep the window working.
            #[cfg(not(target_os = "android"))]
            run_optional("system tray", || {
                let st = app.state::<AppState>();
                let initial_snap = st.live_status.lock().unwrap().clone();
                let has_active = st.profiles.lock().unwrap().active().is_some();
                let handles = tray::build_tray(app, &initial_snap, has_active)?;
                *st.tray.lock().unwrap() = Some(handles);
                Ok::<(), tauri::Error>(())
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running leshiy desktop");
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn vpn_mode_branch_selects_helper() {
        use leshiy_client::Mode;
        assert!(super::mode_uses_helper(Mode::Vpn));
        assert!(!super::mode_uses_helper(Mode::Proxy));
    }

    #[test]
    fn parse_split_text_handles_lines_and_hosts_and_errors() {
        use leshiy_client::SplitMode;
        let lines =
            super::parse_split_text(SplitMode::Exclude, "lines", "10.0.0.0/8\nexample.com\n")
                .unwrap();
        assert_eq!(lines.cidrs.len(), 1);
        assert_eq!(lines.domains, vec!["example.com"]);
        let hosts =
            super::parse_split_text(SplitMode::Exclude, "hosts", "0.0.0.0 ads.example.com\n")
                .unwrap();
        assert_eq!(hosts.domains, vec!["ads.example.com"]);
        assert!(super::parse_split_text(SplitMode::Exclude, "lines", "10.0.0.0/40").is_err());
    }

    #[test]
    fn build_app_state_surfaces_corrupt_settings_warning_instead_of_swallowing() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir: PathBuf =
            std::env::temp_dir().join(format!("leshiy-gui-appstate-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("settings.json"), b"{corrupt").unwrap();

        let state = super::build_app_state(dir.clone());
        let warnings = state.startup_warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("corrupt"));
        assert_eq!(
            state.settings.lock().unwrap().vpn_mtu,
            leshiy_tun::AEGIS_SAFE_MTU
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn optional_init_is_non_fatal_on_error_and_panic() {
        assert!(super::run_optional("ok", || Ok::<(), String>(())));
        assert!(!super::run_optional("errs", || Err::<(), _>(
            "boom".to_string()
        )));
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let survived = super::run_optional("panics", || -> Result<(), String> {
            panic!("tray dlopen failed")
        });
        std::panic::set_hook(prev);
        assert!(
            !survived,
            "a panicking optional init must be caught, not propagated"
        );
    }
}
