//! Tauri shell: bridges the webview and system tray to the `leshiy-client` supervisor (proxy mode)
//! and to the privileged `leshiy-helper` daemon (VPN mode), propagating full AEGIS settings and
//! live engine telemetry (`StatusTelemetry`).
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use leshiy_client::adapter::RealTransport;
use leshiy_client::{
    spawn_supervisor_with_failover, system_proxy, FailoverCandidate, FailoverPool, Mode,
    NetworkProfileCache, Profile, ProfileStore, SupervisorConfig, SupervisorHandle,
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
    diff_settings, load_settings, normalize_selector_mode, parse_selector_mode,
    parse_usage_profile, sanitize_error_with_uri, save_settings_atomic, AppliedSessionSettings,
    GuiSettings, SettingsApplyStatus,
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
    /// Profile ID that initiated the currently running VPN or Proxy session.
    connected_profile_id: Mutex<Option<String>>,
    /// Shared per-network DPI/route observation cache for Proxy-mode [`FailoverPool`]s.
    network_cache: Arc<NetworkProfileCache>,
    /// Authoritative live status + engine telemetry snapshot.
    live_status: Mutex<GuiStatusSnapshot>,
    /// Startup recovery warnings (e.g. corrupt `settings.json` / profile store backed up).
    startup_warnings: Mutex<Vec<String>>,
    /// Config directory containing encrypted split profile files (`profiles.meta.json` +
    /// `profiles.secrets.enc` + `.aegis-profile.key`).
    profiles_dir: PathBuf,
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
            .save_split_default(&self.profiles_dir, None)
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

/// Build a [`FailoverPool`] for Proxy mode from saved profiles, placing the active profile first
/// and honoring `settings.selector_mode` (`"auto"` / `"manual"` / `"disabled"`) and
/// `settings.usage_profile`. Persists health history atomically to `<cfg_dir>/health.json`.
pub(crate) fn build_proxy_failover_pool(
    profiles: &ProfileStore,
    settings: &GuiSettings,
    cfg_dir: &Path,
    network_cache: &Arc<NetworkProfileCache>,
) -> Option<Arc<FailoverPool>> {
    let active = profiles.active()?;
    let mode_str = normalize_selector_mode(&settings.selector_mode);
    let label_for = |p: &Profile| {
        let trimmed = p.name.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            server_addr_from_uri(&p.uri).unwrap_or_else(|| p.id.clone())
        }
    };

    let mut seen_uris = HashSet::new();
    let mut candidates = Vec::new();
    let active_uri = active.uri.trim();
    if active_uri.is_empty() {
        return None;
    }
    seen_uris.insert(active_uri.to_string());
    candidates.push(FailoverCandidate::new(
        active.id.clone(),
        label_for(active),
        active_uri.to_string(),
    ));

    if mode_str != "disabled" {
        for p in profiles.list() {
            if p.id == active.id {
                continue;
            }
            let u = p.uri.trim();
            if !u.is_empty() && seen_uris.insert(u.to_string()) {
                candidates.push(FailoverCandidate::new(
                    p.id.clone(),
                    label_for(p),
                    u.to_string(),
                ));
            }
        }
    }

    let selector_mode = parse_selector_mode(&mode_str, Some(&active.id));
    let usage_profile = parse_usage_profile(&settings.usage_profile);
    let mut pool = FailoverPool::new(
        candidates,
        selector_mode,
        usage_profile,
        Arc::clone(network_cache),
    )
    .with_persistence(cfg_dir.join("health.json"));
    if mode_str == "auto" {
        pool = pool.with_preferred_server(Some(active.id.clone()));
    }
    Some(Arc::new(pool))
}

/// Sync live Proxy-mode metrics from [`SupervisorHandle`] (real tunnel `rtt_micros()`,
/// `remote_addr()`, active failover server label, and `DecisionLog` tail) into `snap`.
fn sync_proxy_live_telemetry(snap: &mut GuiStatusSnapshot, supervisor: &SupervisorHandle) {
    let rtt_micros = supervisor.rtt_micros();
    let remote_ip = supervisor.remote_addr().map(|a| a.ip().to_string());
    let (server_label, decision_log_tail) = if let Some(pool) = supervisor.failover_pool() {
        let label = supervisor
            .active_server_id()
            .and_then(|id| pool.candidate_by_id(&id))
            .or_else(|| pool.active_candidate())
            .map(|c| c.label);
        let tail = pool
            .decision_log_snapshot(10)
            .into_iter()
            .map(|ev| ev.summary)
            .collect();
        (label, tail)
    } else {
        (None, Vec::new())
    };
    snap.apply_proxy_live_telemetry(rtt_micros, remote_ip, server_label, decision_log_tail);
}

/// Unified connect path shared by the main UI `connect` command and the system tray Connect item.
pub(crate) async fn connect_active(app: &tauri::AppHandle) -> Result<(), String> {
    let st = app.state::<AppState>();
    let (active_id, uri, all_profiles, settings, cache) = {
        let prof = st.profiles.lock().unwrap();
        let active = prof
            .active()
            .ok_or_else(|| "no active profile".to_string())?;
        let active_id = active.id.clone();
        let uri = active.uri.clone();
        let all_profiles = prof.list().to_vec();
        let settings = st.settings.lock().unwrap().clone();
        let cache = st.sub_cache.lock().unwrap().clone();
        (active_id, uri, all_profiles, settings, cache)
    };
    #[cfg(target_os = "android")]
    let _ = &all_profiles;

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
            *st.connected_profile_id.lock().unwrap() = Some(active_id);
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
                            *state.connected_profile_id.lock().unwrap() = None;
                            let _ = publish_apply_status(&app_ev);
                        }
                        publish_snapshot(&app_ev, &snap);
                    }
                });

                let params = build_start_params(uri.clone(), &all_profiles, &settings, &cache);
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
            *st.connected_profile_id.lock().unwrap() = Some(active_id);
            let pool = {
                let profs = st.profiles.lock().unwrap();
                build_proxy_failover_pool(&profs, &settings, &st.profiles_dir, &st.network_cache)
            };
            let snap = {
                let mut guard = st.live_status.lock().unwrap();
                guard.apply_proxy_state(leshiy_client::State::Connecting, &settings);
                guard.clone()
            };
            publish_snapshot(app, &snap);
            let _ = publish_apply_status(app);
            if let Some(pool) = pool {
                st.supervisor.connect_failover(pool);
            } else {
                st.supervisor.connect(uri);
            }
        }
    }
    Ok(())
}

fn record_connect_error(app: &tauri::AppHandle, reason: String) {
    let st = app.state::<AppState>();
    *st.applied_session.lock().unwrap() = None;
    *st.connected_profile_id.lock().unwrap() = None;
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
    *st.connected_profile_id.lock().unwrap() = None;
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

/// Emergency 1-click network recovery: clears stale OS kill-switch firewall rules, policy routing,
/// and system proxy settings via `HelperClient::restore_network()` (or `leshiy_tun::emergency_restore_network()`
/// fallback) if a Strict Kill Switch session ever crashed.
#[tauri::command]
async fn restore_network(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    #[cfg(not(target_os = "android"))]
    {
        // 1. Prefer an active helper client or an already-running helper daemon.
        let active_client = state.helper.lock().unwrap().take();
        let helper_restored = if let Some(client) = active_client {
            let res = client.restore_network().await;
            let _ = client.shutdown().await;
            res.is_ok()
        } else {
            let probe = HelperClient::connect(leshiy_helper::default_endpoint());
            probe.restore_network().await.is_ok()
        };

        // 2. If no helper answered, try local `leshiy_tun::emergency_restore_network()`, and if
        //    that fails (e.g. unprivileged GUI cannot remove root firewall rules), launch an
        //    ephemeral elevated helper to perform the cleanup.
        if !helper_restored {
            let direct_res = tokio::task::spawn_blocking(leshiy_tun::emergency_restore_network)
                .await
                .map_err(|e| format!("restore network task failed: {e}"))?;
            if let Err(direct_err) = direct_res {
                let bin = helper_sidecar_path().map_err(|_| direct_err.to_string())?;
                leshiy_helper::elevate::ensure_running(&bin)
                    .await
                    .map_err(|e| {
                        format!("failed to restore network ({direct_err}; elevate: {e})")
                    })?;
                let client = HelperClient::connect(leshiy_helper::default_endpoint());
                let res = client.restore_network().await;
                let _ = client.shutdown().await;
                res.map_err(|e| sanitize_error_with_uri(&e.to_string(), None))?;
            }
        }
    }

    #[cfg(target_os = "android")]
    {
        if state.android_vpn.lock().unwrap().is_some() {
            mobile::disconnect(state.inner()).await?;
        }
        let _ = leshiy_tun::emergency_restore_network();
    }

    // Also clear any proxy state / stale proxy marker so OS network access is fully restored.
    if state.supervisor.state() != leshiy_client::State::Disconnected {
        state.supervisor.disconnect();
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let _ = system_proxy().clear();
        let _ = std::fs::remove_file(state.settings_path.with_file_name(".proxy-active"));
    }

    *state.applied_session.lock().unwrap() = None;
    *state.connected_profile_id.lock().unwrap() = None;
    let (settings, cache) = {
        let s = state.settings.lock().unwrap().clone();
        let c = state.sub_cache.lock().unwrap().clone();
        (s, c)
    };
    let snap = {
        let mut guard = state.live_status.lock().unwrap();
        *guard = GuiStatusSnapshot::disconnected(&settings, &cache);
        guard.clone()
    };
    publish_snapshot(&app, &snap);
    let _ = publish_apply_status(&app);
    Ok(())
}

/// Return the authoritative live status + engine telemetry snapshot. When the desktop VPN helper
/// is running, refreshes directly from `HelperClient::get_status()` so late-mounted views never
/// observe stale or fabricated telemetry. In Proxy mode, refreshes live tunnel RTT, peer IP,
/// active server label, and decision log tail directly from the proxy supervisor.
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
    if !vpn_active(&app) {
        let snap = {
            let mut guard = state.live_status.lock().unwrap();
            sync_proxy_live_telemetry(&mut guard, &state.supervisor);
            guard.clone()
        };
        #[cfg(not(target_os = "android"))]
        sync_tray_with_snapshot(&app, &snap);
        return Ok(snap);
    }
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

/// Decision for whether `measure_latency` can serve live active tunnel RTT directly or needs to
/// open a synthetic TCP probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LiveRttResolution {
    /// Active tunnel already reports live RTT (in ms) for the requested profile — no extra probe.
    Tunnel(u32),
    /// Requested profile is disconnected, not the active connected server, or has no live RTT yet.
    NeedsProbe,
}

/// Prefer live active tunnel RTT (`telemetry.rtt_ms` in VPN mode or `supervisor.rtt_micros()` in
/// Proxy mode) whenever measuring the currently connected profile instead of opening a synthetic
/// TCP socket.
pub(crate) fn resolve_live_tunnel_rtt(
    snapshot: &GuiStatusSnapshot,
    connected_profile_id: Option<&str>,
    requested_profile_id: &str,
    proxy_rtt_micros: Option<u64>,
    active_failover_server_id: Option<&str>,
) -> LiveRttResolution {
    if snapshot.state != "Connected" {
        return LiveRttResolution::NeedsProbe;
    }
    let is_connected_target = connected_profile_id == Some(requested_profile_id)
        || active_failover_server_id == Some(requested_profile_id);
    if !is_connected_target {
        return LiveRttResolution::NeedsProbe;
    }
    match snapshot.mode {
        Mode::Vpn => snapshot
            .telemetry
            .rtt_ms
            .map(|ms| LiveRttResolution::Tunnel(ms.min(u32::MAX as u64) as u32))
            .unwrap_or(LiveRttResolution::NeedsProbe),
        Mode::Proxy => {
            if let Some(us) = proxy_rtt_micros {
                let ms = (us.saturating_add(500) / 1000).min(u32::MAX as u64) as u32;
                return LiveRttResolution::Tunnel(ms);
            }
            if snapshot.rtt_source.as_deref() == Some("tunnel") {
                if let Some(ms) = snapshot.telemetry.rtt_ms {
                    return LiveRttResolution::Tunnel(ms.min(u32::MAX as u64) as u32);
                }
            }
            LiveRttResolution::NeedsProbe
        }
    }
}

/// Measure round-trip latency for the active (or specified) profile.
///
/// When measuring the currently connected profile, returns the live active tunnel RTT
/// (`telemetry.rtt_ms` in VPN mode or `supervisor.rtt_micros()` in Proxy mode) with
/// `rtt_source = "tunnel"` instead of opening a separate synthetic TCP probe. Falls back to a
/// timed TCP connect probe (`rtt_source = "probe"`) only when disconnected, probing a non-active
/// profile, or before live tunnel RTT is available.
#[tauri::command]
async fn measure_latency(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> Result<u32, String> {
    let target = {
        let profs = state.profiles.lock().unwrap();
        match profile_id.as_deref() {
            Some(id) => profs
                .list()
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .ok_or_else(|| "profile not found".to_string())?,
            None => profs
                .active()
                .cloned()
                .ok_or_else(|| "no active profile".to_string())?,
        }
    };

    // In VPN mode, refresh live status from the privileged helper first so we observe the latest
    // real tunnel RTT instead of falling back to a synthetic probe.
    #[cfg(not(target_os = "android"))]
    {
        let helper_client = state.helper.lock().unwrap().clone();
        let connected_id = state.connected_profile_id.lock().unwrap().clone();
        if connected_id.as_deref() == Some(target.id.as_str()) {
            if let Some(c) = helper_client {
                if let Ok(status) = c.get_status().await {
                    let mut guard = state.live_status.lock().unwrap();
                    guard.apply_helper_status(status);
                }
            }
        }
    }

    let live_resolution = {
        let snap = state.live_status.lock().unwrap();
        let connected_id = state.connected_profile_id.lock().unwrap();
        let proxy_rtt_us = state.supervisor.rtt_micros();
        let active_failover_id = state.supervisor.active_server_id();
        resolve_live_tunnel_rtt(
            &snap,
            connected_id.as_deref(),
            &target.id,
            proxy_rtt_us,
            active_failover_id.as_deref(),
        )
    };

    if let LiveRttResolution::Tunnel(ms) = live_resolution {
        let snap = {
            let mut guard = state.live_status.lock().unwrap();
            if guard.mode == Mode::Proxy {
                sync_proxy_live_telemetry(&mut guard, &state.supervisor);
            }
            guard.set_rtt_with_source(u64::from(ms), "tunnel");
            guard.clone()
        };
        publish_snapshot(&app, &snap);
        return Ok(ms);
    }

    let addr = server_addr_from_uri(&target.uri).ok_or_else(|| "no server in uri".to_string())?;
    let start = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| "timed out".to_string())?
    .map_err(|e| sanitize_error_with_uri(&e.to_string(), Some(&target.uri)))?;
    let ms = start.elapsed().as_millis().min(u32::MAX as u128) as u32;

    let maybe_snap = {
        let connected_id = state.connected_profile_id.lock().unwrap();
        let mut guard = state.live_status.lock().unwrap();
        let is_connected_target =
            guard.state == "Connected" && connected_id.as_deref() == Some(target.id.as_str());
        if is_connected_target && guard.rtt_source.as_deref() != Some("tunnel") {
            guard.set_rtt_with_source(u64::from(ms), "probe");
            Some(guard.clone())
        } else {
            None
        }
    };
    if let Some(snap) = maybe_snap {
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

/// One-time non-destructive migration from the legacy `Leshiy` desktop config directory to the
/// dedicated `Leshiy-AEGIS` config directory.
///
/// Only runs when `target_dir` does not yet exist and `legacy_dir` contains at least one legacy
/// file (`settings.json`, `profiles.json`, or `subscriptions_cache.json`). Copies files into
/// `target_dir` without modifying or deleting anything inside `legacy_dir`.
#[cfg(not(target_os = "android"))]
pub(crate) fn migrate_legacy_config_dir(legacy_dir: &Path, target_dir: &Path) -> bool {
    if target_dir.exists() || !legacy_dir.exists() {
        return false;
    }
    const LEGACY_FILES: &[&str] = &["settings.json", "profiles.json", "subscriptions_cache.json"];
    let present: Vec<&str> = LEGACY_FILES
        .iter()
        .copied()
        .filter(|name| legacy_dir.join(name).is_file())
        .collect();
    if present.is_empty() {
        return false;
    }
    if std::fs::create_dir_all(target_dir).is_err() {
        return false;
    }
    let mut copied_any = false;
    for name in present {
        let src = legacy_dir.join(name);
        let dst = target_dir.join(name);
        if std::fs::copy(&src, &dst).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o600));
            }
            copied_any = true;
        }
    }
    copied_any
}

/// Resolve the config directory. Desktop stores AEGIS config and encrypted split profiles in its
/// dedicated `Leshiy-AEGIS` directory, performing a one-time non-destructive migration from the
/// legacy `Leshiy` directory when `Leshiy-AEGIS` does not yet exist. Android uses Tauri's
/// app-private `app_config_dir`.
#[cfg(not(target_os = "android"))]
fn config_dir(_app: &tauri::App) -> PathBuf {
    let new_dir = directories::ProjectDirs::from("app", "leshiy", "Leshiy-AEGIS")
        .expect("could not resolve a config directory")
        .config_dir()
        .to_path_buf();
    if let Some(legacy_dirs) = directories::ProjectDirs::from("app", "leshiy", "Leshiy") {
        if migrate_legacy_config_dir(legacy_dirs.config_dir(), &new_dir) {
            tracing::info!(
                from = %legacy_dirs.config_dir().display(),
                to = %new_dir.display(),
                "migrated legacy Leshiy config to Leshiy-AEGIS"
            );
        }
    }
    new_dir
}

#[cfg(target_os = "android")]
fn config_dir(app: &tauri::App) -> PathBuf {
    app.path()
        .app_config_dir()
        .expect("could not resolve the app config directory")
}

/// Build the managed application state: load persisted encrypted split profiles, settings, and
/// subscription cache from `cfg_dir`, capturing any corrupt-file recovery errors into
/// `startup_warnings` instead of silently swallowing them, and spawn the failover-capable proxy
/// supervisor on a fresh tokio runtime.
fn build_app_state(cfg_dir: PathBuf) -> AppState {
    std::fs::create_dir_all(&cfg_dir).ok();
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

    let profiles = match ProfileStore::load_or_migrate_split(&cfg_dir, None) {
        Ok((p, migrated)) => {
            if migrated {
                tracing::info!(
                    dir = %cfg_dir.display(),
                    count = p.list().len(),
                    "migrated legacy plaintext profiles.json to encrypted split storage"
                );
            }
            p
        }
        Err(err) => {
            let msg = sanitize_error_with_uri(&err.to_string(), None);
            tracing::warn!("profiles load recovered with empty store: {msg}");
            startup_warnings.push(format!("Profile store error: {msg}"));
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

    let network_cache = Arc::new(NetworkProfileCache::new());
    let initial_pool = build_proxy_failover_pool(&profiles, &settings, &cfg_dir, &network_cache);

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
        spawn_supervisor_with_failover(RealTransport, system_proxy(), sup_cfg, initial_pool)
    };

    let initial_status = GuiStatusSnapshot::disconnected(&settings, &sub_cache);
    let launch_settings = settings.clone();

    AppState {
        supervisor,
        profiles: Mutex::new(profiles),
        settings: Mutex::new(settings),
        launch_settings,
        applied_session: Mutex::new(None),
        connected_profile_id: Mutex::new(None),
        network_cache,
        live_status: Mutex::new(initial_status),
        startup_warnings: Mutex::new(startup_warnings),
        profiles_dir: cfg_dir,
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
            restore_network,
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
            let (mut state_rx, mut stats_rx, mut server_ip_rx) = {
                let st = app.state::<AppState>();
                (
                    st.supervisor.subscribe_state(),
                    st.supervisor.subscribe_stats(),
                    st.supervisor.subscribe_server_ip(),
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
                                    sync_proxy_live_telemetry(&mut guard, &st.supervisor);
                                    guard.clone()
                                };
                                if matches!(s, leshiy_client::State::Disconnected | leshiy_client::State::Error) {
                                    let st = handle.state::<AppState>();
                                    *st.applied_session.lock().unwrap() = None;
                                    *st.connected_profile_id.lock().unwrap() = None;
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
                                    sync_proxy_live_telemetry(&mut guard, &st.supervisor);
                                    guard.clone()
                                };
                                publish_snapshot(&handle, &snap);
                            }
                        }
                        r = server_ip_rx.changed() => {
                            if r.is_err() { break; }
                            let _ = *server_ip_rx.borrow();
                            if !vpn_active(&handle) {
                                let snap = {
                                    let st = handle.state::<AppState>();
                                    let mut guard = st.live_status.lock().unwrap();
                                    sync_proxy_live_telemetry(&mut guard, &st.supervisor);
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
    use std::sync::Arc;

    use leshiy_client::{
        Mode, NetworkProfileCache, ProfileStore, SelectorMode, SubscriptionCache, UsageProfile,
        LEGACY_PROFILES_FILENAME, LOCAL_PROFILE_KEY_FILENAME, SPLIT_META_FILENAME,
        SPLIT_SECRETS_FILENAME,
    };

    use crate::settings::GuiSettings;
    use crate::telemetry::GuiStatusSnapshot;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("leshiy-gui-{label}-{}-{seq}", std::process::id()))
    }

    /// Valid AEGIS URI with embedded public key, short_id (`deadbeef11223344`), and DNS PSK.
    const SAMPLE_URI_1: &str = "leshiy://BwgHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc@198.51.100.11:443?sni=www.example.com&sid=deadbeef11223344&dns=t.example.org&dnsr=1.1.1.1:53&dnsk=abababababababababababababababababababababababababababababababab";
    const SAMPLE_URI_2: &str = "leshiy://CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg@198.51.100.22:443?sni=www.example.net&sid=1122334455667788";

    #[test]
    fn vpn_mode_branch_selects_helper() {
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
        let dir = temp_dir("appstate-settings");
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

    #[test]
    fn build_app_state_migrates_plaintext_profiles_to_encrypted_split_without_leaking_secrets() {
        let dir = temp_dir("split-migrate");
        std::fs::create_dir_all(&dir).unwrap();

        let mut legacy = ProfileStore::default();
        let id = legacy.import(SAMPLE_URI_1, "Frankfurt-AEGIS").unwrap();
        legacy.set_active(&id);
        let legacy_path = dir.join(LEGACY_PROFILES_FILENAME);
        legacy.save(&legacy_path).unwrap();
        assert!(legacy_path.exists());

        let state = super::build_app_state(dir.clone());
        assert!(state.startup_warnings.lock().unwrap().is_empty());
        {
            let profs = state.profiles.lock().unwrap();
            assert_eq!(profs.list().len(), 1);
            assert_eq!(profs.active().unwrap().id, id);
            assert_eq!(profs.active().unwrap().uri, SAMPLE_URI_1);
        }

        // Legacy plaintext profiles.json must be removed and replaced by encrypted split files.
        assert!(!legacy_path.exists());
        let meta_path = dir.join(SPLIT_META_FILENAME);
        let secrets_path = dir.join(SPLIT_SECRETS_FILENAME);
        let key_path = dir.join(LOCAL_PROFILE_KEY_FILENAME);
        assert!(meta_path.exists());
        assert!(secrets_path.exists());
        assert!(key_path.exists());

        // ZERO plaintext secrets anywhere on disk in profiles.meta.json or profiles.secrets.enc!
        let meta_text = std::fs::read_to_string(&meta_path).unwrap();
        let secrets_text = std::fs::read_to_string(&secrets_path).unwrap();
        assert!(meta_text.contains("Frankfurt-AEGIS"));
        assert!(meta_text.contains("198.51.100.11:443"));
        for secret in [
            "BwgHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "deadbeef11223344",
            "abababababababab",
            SAMPLE_URI_1,
        ] {
            assert!(
                !meta_text.contains(secret),
                "profiles.meta.json leaked secret {secret}"
            );
            assert!(
                !secrets_text.contains(secret),
                "profiles.secrets.enc leaked plaintext {secret}"
            );
        }
        assert!(!secrets_text.contains("198.51.100.11"));

        // Saving an additional profile writes back cleanly via `save_split_default` without recreating profiles.json.
        {
            let mut profs = state.profiles.lock().unwrap();
            profs.import(SAMPLE_URI_2, "Tokyo-AEGIS").unwrap();
        }
        state.save_profiles().unwrap();
        assert!(!legacy_path.exists());
        let (reloaded, migrated_again) = ProfileStore::load_or_migrate_split(&dir, None).unwrap();
        assert!(!migrated_again);
        assert_eq!(reloaded.list().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_app_state_surfaces_corrupt_profile_store_warning_instead_of_swallowing() {
        let dir = temp_dir("corrupt-profiles");
        std::fs::create_dir_all(&dir).unwrap();

        let mut store = ProfileStore::default();
        let id = store.import(SAMPLE_URI_1, "Zurich").unwrap();
        store.set_active(&id);
        store.save_split_default(&dir, None).unwrap();

        // Corrupt the encrypted secrets file on disk.
        let secrets_path = dir.join(SPLIT_SECRETS_FILENAME);
        std::fs::write(&secrets_path, b"{truncated corrupt secrets").unwrap();

        let state = super::build_app_state(dir.clone());
        let warnings = state.startup_warnings.lock().unwrap().clone();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("corrupt"));
        assert!(state.profiles.lock().unwrap().list().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn legacy_config_dir_migrates_non_destructively_once() {
        let root = temp_dir("legacy-dir");
        let legacy_dir = root.join("Leshiy");
        let target_dir = root.join("Leshiy-AEGIS");
        std::fs::create_dir_all(&legacy_dir).unwrap();

        let legacy_settings = br#"{"language":"ru","mode":"vpn","vpn_mtu":1320}"#;
        std::fs::write(legacy_dir.join("settings.json"), legacy_settings).unwrap();

        let mut legacy_store = ProfileStore::default();
        let id = legacy_store.import(SAMPLE_URI_1, "LegacyNode").unwrap();
        legacy_store.set_active(&id);
        legacy_store
            .save(&legacy_dir.join("profiles.json"))
            .unwrap();
        let original_profiles_bytes = std::fs::read(legacy_dir.join("profiles.json")).unwrap();

        // First migration copies files non-destructively into Leshiy-AEGIS.
        assert!(super::migrate_legacy_config_dir(&legacy_dir, &target_dir));
        assert!(target_dir.join("settings.json").exists());
        assert!(target_dir.join("profiles.json").exists());
        // Legacy directory remains completely untouched!
        assert_eq!(
            std::fs::read(legacy_dir.join("settings.json")).unwrap(),
            legacy_settings
        );
        assert_eq!(
            std::fs::read(legacy_dir.join("profiles.json")).unwrap(),
            original_profiles_bytes
        );

        // Launching AppState on `target_dir` loads migrated settings AND upgrades profiles to split encrypted store.
        let state = super::build_app_state(target_dir.clone());
        assert_eq!(state.settings.lock().unwrap().language, "ru");
        assert_eq!(state.settings.lock().unwrap().vpn_mtu, 1320);
        assert_eq!(
            state.profiles.lock().unwrap().active().unwrap().name,
            "LegacyNode"
        );
        assert!(target_dir.join(SPLIT_SECRETS_FILENAME).exists());
        assert!(!target_dir.join(LEGACY_PROFILES_FILENAME).exists());
        // Legacy `Leshiy/profiles.json` is STILL intact!
        assert!(legacy_dir.join(LEGACY_PROFILES_FILENAME).exists());

        // Subsequent migration calls are a no-op because `target_dir` already exists.
        std::fs::write(target_dir.join("settings.json"), br#"{"language":"en"}"#).unwrap();
        assert!(!super::migrate_legacy_config_dir(&legacy_dir, &target_dir));
        assert_eq!(
            std::fs::read_to_string(target_dir.join("settings.json")).unwrap(),
            r#"{"language":"en"}"#
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn live_tunnel_rtt_preferred_over_synthetic_probe_in_vpn_and_proxy_modes() {
        // 1. VPN mode connected with real helper RTT -> returns Tunnel(42) without probing.
        let vpn_settings = GuiSettings {
            mode: Mode::Vpn,
            ..GuiSettings::default()
        };
        let mut vpn_snap =
            GuiStatusSnapshot::disconnected(&vpn_settings, &SubscriptionCache::default());
        vpn_snap.state = "Connected".into();
        vpn_snap.telemetry.rtt_ms = Some(42);
        vpn_snap.rtt_source = Some("tunnel".into());

        assert_eq!(
            super::resolve_live_tunnel_rtt(&vpn_snap, Some("prof-1"), "prof-1", None, None),
            super::LiveRttResolution::Tunnel(42)
        );
        // Probing a DIFFERENT inactive profile still runs a synthetic TCP probe.
        assert_eq!(
            super::resolve_live_tunnel_rtt(&vpn_snap, Some("prof-1"), "prof-2", None, None),
            super::LiveRttResolution::NeedsProbe
        );

        // 2. Proxy mode connected with live supervisor `rtt_micros()` -> rounds to ms without probing.
        let proxy_settings = GuiSettings {
            mode: Mode::Proxy,
            ..GuiSettings::default()
        };
        let mut proxy_snap =
            GuiStatusSnapshot::disconnected(&proxy_settings, &SubscriptionCache::default());
        proxy_snap.state = "Connected".into();

        assert_eq!(
            super::resolve_live_tunnel_rtt(
                &proxy_snap,
                Some("prof-1"),
                "prof-1",
                Some(33_600),
                Some("prof-1"),
            ),
            super::LiveRttResolution::Tunnel(34)
        );
        // After automatic failover to prof-2, requesting prof-2 ALSO uses live tunnel RTT!
        assert_eq!(
            super::resolve_live_tunnel_rtt(
                &proxy_snap,
                Some("prof-1"),
                "prof-2",
                Some(18_200),
                Some("prof-2"),
            ),
            super::LiveRttResolution::Tunnel(18)
        );
        // When supervisor has no live RTT yet, falls back to synthetic probe.
        assert_eq!(
            super::resolve_live_tunnel_rtt(&proxy_snap, Some("prof-1"), "prof-1", None, None),
            super::LiveRttResolution::NeedsProbe
        );

        // 3. Disconnected always needs probe.
        proxy_snap.state = "Disconnected".into();
        assert_eq!(
            super::resolve_live_tunnel_rtt(
                &proxy_snap,
                Some("prof-1"),
                "prof-1",
                Some(12_000),
                Some("prof-1"),
            ),
            super::LiveRttResolution::NeedsProbe
        );
    }

    #[test]
    fn proxy_failover_pool_respects_selector_mode_and_usage_profile() {
        let dir = temp_dir("proxy-pool");
        std::fs::create_dir_all(&dir).unwrap();
        let cache = Arc::new(NetworkProfileCache::new());

        let mut store = ProfileStore::default();
        let id1 = store.import(SAMPLE_URI_1, "Primary").unwrap();
        let id2 = store.import(SAMPLE_URI_2, "Backup").unwrap();
        store.set_active(&id1);

        // Auto mode includes both active and backup profiles, preferring active.
        let auto_settings = GuiSettings {
            selector_mode: "auto".into(),
            usage_profile: "gaming".into(),
            ..GuiSettings::default()
        };
        let auto_pool =
            super::build_proxy_failover_pool(&store, &auto_settings, &dir, &cache).unwrap();
        assert_eq!(auto_pool.candidates().len(), 2);
        assert_eq!(auto_pool.candidates()[0].id, id1);
        assert_eq!(auto_pool.candidates()[1].id, id2);
        {
            let sel = auto_pool.selector();
            let guard = sel.lock().unwrap();
            assert_eq!(guard.mode(), &SelectorMode::Auto);
            assert_eq!(guard.profile(), UsageProfile::Gaming);
            assert_eq!(guard.preferred_server(), Some(id1.as_str()));
        }

        // Manual mode pins to the active profile.
        let manual_settings = GuiSettings {
            selector_mode: "manual".into(),
            usage_profile: "work".into(),
            ..GuiSettings::default()
        };
        let manual_pool =
            super::build_proxy_failover_pool(&store, &manual_settings, &dir, &cache).unwrap();
        assert_eq!(manual_pool.candidates().len(), 2);
        {
            let sel = manual_pool.selector();
            let guard = sel.lock().unwrap();
            assert_eq!(guard.mode(), &SelectorMode::ManualPinned(id1.clone()));
            assert_eq!(guard.profile(), UsageProfile::Work);
        }

        // Disabled mode keeps only the active profile with SelectorMode::Disabled.
        let disabled_settings = GuiSettings {
            selector_mode: "disabled".into(),
            usage_profile: "battery-saver".into(),
            ..GuiSettings::default()
        };
        let disabled_pool =
            super::build_proxy_failover_pool(&store, &disabled_settings, &dir, &cache).unwrap();
        assert_eq!(disabled_pool.candidates().len(), 1);
        assert_eq!(disabled_pool.candidates()[0].id, id1);
        {
            let sel = disabled_pool.selector();
            let guard = sel.lock().unwrap();
            assert_eq!(guard.mode(), &SelectorMode::Disabled);
            assert_eq!(guard.profile(), UsageProfile::BatterySaver);
        }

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
