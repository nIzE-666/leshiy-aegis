//! Android in-process VPN bridge.
//!
//! On Android there is no privileged helper: the app's own `VpnService` (Kotlin, in `gen/android`)
//! builds the tunnel interface and hands its TUN fd to the engine, which runs in-process here via
//! `TunEngine::run`. The Rust↔Kotlin calls go through Tauri's mobile-plugin channel
//! (`run_mobile_plugin`) — see `VpnPlugin.kt`:
//!   - `prepare`   → `VpnService.prepare` + consent activity → `{ granted }`
//!   - `establish` → start the foreground service, build the tunnel, return `{ fd }`
//!   - `stop`      → stop the foreground service
//!
//! Loop avoidance: the service calls `addDisallowedApplication(ourPackage)`, so our own outbound
//! socket (the tunnel dial) bypasses the VPN — no per-socket `protect()` needed.
use crate::settings::{
    build_split_plan, effective_vpn_mtu, format_transport, sanitize_error_with_uri, GuiSettings,
};
use crate::telemetry::{
    derive_routing_mode, zero_rates, GuiPhase, GuiStatusSnapshot, GuiTelemetry,
};
use crate::{publish_snapshot, AppState};
use leshiy_client::{
    ByteCounters, Mode, PerAppMode, RealTransport, SplitMode, SplitPlan, State, Throughput,
    Transport, TransportPref, Tunnel,
};
use leshiy_tun::{Ipv6Policy, TunConfig, TunEngine};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tauri::{Manager, Wry};
use tokio::sync::Notify;

/// Handle to the Kotlin `VpnPlugin`, set once during plugin setup.
static VPN_PLUGIN: OnceLock<tauri::plugin::PluginHandle<Wry>> = OnceLock::new();

/// Dedicated multi-thread runtime for the dial + engine. Created once and **never dropped**, so it
/// (and the tunnel/engine tasks on it) survive the Tauri Activity/app being destroyed when the user
/// closes the app — the foreground `VpnService` keeps the process alive, and the VPN keeps running.
static ENGINE_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn engine_runtime() -> &'static tokio::runtime::Runtime {
    ENGINE_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("failed to build the engine runtime")
    })
}

/// A running in-process VPN session: the cooperative-cancel signal for the engine (same graceful
/// teardown contract as desktop — never abort) plus its task handle (on [`engine_runtime`]).
pub struct VpnSession {
    /// User-stop signal; the reconnect loop distinguishes this from a transient drop.
    pub stop: tokio::sync::watch::Sender<bool>,
    pub task: tokio::task::JoinHandle<()>,
}

/// Register the Tauri mobile plugin that fronts the Kotlin `VpnPlugin`. Called from `run()`.
pub fn init() -> tauri::plugin::TauriPlugin<Wry> {
    tauri::plugin::Builder::new("leshiy-vpn")
        .setup(|_app, api| {
            let handle = api.register_android_plugin("app.leshiy.gui", "VpnPlugin")?;
            let _ = VPN_PLUGIN.set(handle);
            Ok(())
        })
        .build()
}

#[derive(Serialize)]
struct RouteArg {
    address: String,
    prefix: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EstablishArgs {
    address: String,
    prefix: u8,
    /// IPv6 TUN address (dual-stack). `None` = IPv4-only. Must be present whenever a `::/0` or
    /// other IPv6 route is in `routes`, or `VpnService.establish()` throws.
    address6: Option<String>,
    prefix6: u8,
    mtu: u16,
    dns: Vec<String>,
    routes: Vec<RouteArg>,
    exclude_routes: Vec<RouteArg>,
    /// Per-app routing: "off" | "include" | "exclude", with the package list.
    per_app_mode: String,
    per_app_packages: Vec<String>,
}

#[derive(Deserialize)]
struct PrepareResp {
    granted: bool,
}

#[derive(Deserialize)]
struct EstablishResp {
    fd: i32,
}

#[derive(Deserialize)]
struct ClipboardResp {
    text: String,
}

#[derive(Deserialize)]
struct AppsResp {
    apps: Vec<crate::AppInfo>,
}

/// List launchable installed apps via the native Kotlin plugin (for the per-app picker).
pub fn list_apps() -> Result<Vec<crate::AppInfo>, String> {
    let plugin = VPN_PLUGIN
        .get()
        .ok_or_else(|| "VPN plugin not registered".to_string())?;
    let resp: AppsResp = plugin
        .run_mobile_plugin("listApps", ())
        .map_err(|e| e.to_string())?;
    Ok(resp.apps)
}

/// Read the system clipboard via the native Kotlin plugin (the Tauri clipboard plugin returns
/// empty in the Android webview).
pub fn read_clipboard() -> Result<String, String> {
    let plugin = VPN_PLUGIN
        .get()
        .ok_or_else(|| "VPN plugin not registered".to_string())?;
    let resp: ClipboardResp = plugin
        .run_mobile_plugin("readClipboard", ())
        .map_err(|e| e.to_string())?;
    Ok(resp.text)
}

/// Map the merged split plan to VpnService routes.
fn routes_for_builder(split: &SplitPlan, carry_v6: bool) -> (Vec<RouteArg>, Vec<RouteArg>) {
    let (inc, exc) = split.effective();
    let to_arg = |c: &leshiy_client::SplitCidr| RouteArg {
        address: c.addr.to_string(),
        prefix: c.prefix,
    };
    match split.base_mode {
        SplitMode::Exclude => {
            let mut routes = vec![RouteArg {
                address: "0.0.0.0".into(),
                prefix: 0,
            }];
            if carry_v6 {
                routes.push(RouteArg {
                    address: "::".into(),
                    prefix: 0,
                });
            }
            (routes, exc.cidrs.iter().map(to_arg).collect())
        }
        SplitMode::Include => (inc.cidrs.iter().map(to_arg).collect(), Vec::new()),
    }
}

fn update_android_snapshot(app: &tauri::AppHandle, f: impl FnOnce(&mut GuiStatusSnapshot)) {
    let snap = {
        let st = app.state::<AppState>();
        let mut guard = st.live_status.lock().unwrap();
        f(&mut guard);
        guard.clone()
    };
    publish_snapshot(app, &snap);
}

/// Publish per-second throughput to the webview (~1 Hz) until aborted, mirroring the desktop
/// helper's sampler so the GUI shows live speed/totals in VPN mode.
async fn sample_throughput(app: tauri::AppHandle, counters: Arc<ByteCounters>) {
    let mut tput = Throughput::new();
    let mut last = std::time::Instant::now();
    let mut fg = crate::foreground_rx();
    while leshiy_client::await_next_sample(&mut fg, Duration::from_secs(1)).await {
        if !*fg.borrow() {
            last = std::time::Instant::now();
            continue;
        }
        let (up, down) = counters.totals();
        let now = std::time::Instant::now();
        let rates = tput.sample(up, down, now.duration_since(last));
        last = now;
        update_android_snapshot(&app, |snap| {
            snap.apply_rates(rates);
        });
    }
}

/// Start the Android VPN: consent → establish the tunnel interface → dial → run the engine.
pub async fn connect(state: &AppState, uri: String, settings: GuiSettings) -> Result<(), String> {
    let app = state
        .app_handle
        .get()
        .cloned()
        .ok_or_else(|| "app not ready".to_string())?;
    let plugin = VPN_PLUGIN
        .get()
        .ok_or_else(|| "VPN plugin not registered".to_string())?;

    let cache = state.sub_cache.lock().unwrap().clone();
    update_android_snapshot(&app, |snap| {
        snap.begin_vpn_connect(&settings, &cache);
    });
    tracing::info!("android connect: requesting consent + establishing tunnel");

    // 1. VPN consent (one-time system dialog).
    let prep: PrepareResp = plugin
        .run_mobile_plugin("prepare", ())
        .map_err(|e| e.to_string())?;
    if !prep.granted {
        update_android_snapshot(&app, |snap| {
            snap.set_error("VPN permission was denied".into());
        });
        return Err("VPN permission was denied".into());
    }

    // 2. Make sure enabled subscriptions (routing presets) are fetched.
    let missing: Vec<String> = {
        let s = state.settings.lock().unwrap();
        let c = state.sub_cache.lock().unwrap();
        s.rule_subscriptions
            .iter()
            .filter(|x| x.enabled && c.get(&x.id).is_none())
            .map(|x| x.id.clone())
            .collect()
    };
    if !missing.is_empty() {
        tracing::info!(
            count = missing.len(),
            "fetching uncached enabled subscriptions"
        );
        for id in &missing {
            if let Err(e) = crate::refresh_subs(state, Some(id)).await {
                tracing::warn!(sub = %id, "subscription refresh failed: {e}");
            }
        }
    }

    // 3. Build the tunnel interface (foreground service does establish()).
    let cache = state.sub_cache.lock().unwrap().clone();
    let split = build_split_plan(&settings, &cache);
    let carry_v6 = matches!(settings.ipv6_policy, Ipv6Policy::DualStackVpn);
    let (routes, exclude_routes) = routes_for_builder(&split, carry_v6);
    let mtu = effective_vpn_mtu(settings.vpn_mtu);
    let (per_app_mode, per_app_packages) = match settings.per_app.mode {
        PerAppMode::Off => ("off", Vec::new()),
        PerAppMode::Include => ("include", settings.per_app.packages.clone()),
        PerAppMode::Exclude => ("exclude", settings.per_app.packages.clone()),
    };
    let establish_args = EstablishArgs {
        address: "10.71.0.2".into(),
        prefix: 32,
        address6: carry_v6.then(|| "fd00:71::2".into()),
        prefix6: 64,
        mtu,
        dns: vec![settings.vpn_dns.clone()],
        routes,
        exclude_routes,
        per_app_mode: per_app_mode.into(),
        per_app_packages,
    };

    update_android_snapshot(&app, |snap| {
        snap.routing_mode = derive_routing_mode(Mode::Vpn, &split, settings.kill_switch_mode);
        snap.telemetry.phase = GuiPhase::ConfiguringInterface;
        snap.telemetry.applied_mtu = Some(mtu);
        snap.telemetry.dns_servers = vec![settings.vpn_dns.clone()];
    });

    let est: EstablishResp = plugin
        .run_mobile_plugin("establish", &establish_args)
        .map_err(|e| {
            let msg = sanitize_error_with_uri(&e.to_string(), Some(&uri));
            update_android_snapshot(&app, |snap| snap.set_error(msg.clone()));
            msg
        })?;

    let cfg = TunConfig {
        tun_name: "leshiy0".into(),
        mtu,
        dns: vec![settings
            .vpn_dns
            .parse()
            .unwrap_or_else(|_| "1.1.1.1".parse().unwrap())],
        split,
        tun_addr6: carry_v6.then(TunConfig::default_tun_addr6),
        suppress_aaaa_when_v4_only: settings.suppress_aaaa,
        kill_switch: settings.kill_switch_mode,
        ipv6_policy: settings.ipv6_policy,
        ..TunConfig::default()
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let app_task = app.clone();
    let first_fd = leshiy_tun::sys::PendingTunFd::new(est.fd);
    let transport_pref = settings.transport;
    let task = engine_runtime().spawn(async move {
        run_session_with_reconnect(
            app_task,
            uri,
            transport_pref,
            cfg,
            establish_args,
            first_fd,
            stop_rx,
        )
        .await;
    });

    *state.android_vpn.lock().unwrap() = Some(VpnSession {
        stop: stop_tx,
        task,
    });
    Ok(())
}

async fn run_session_with_reconnect(
    app: tauri::AppHandle,
    uri: String,
    transport_pref: TransportPref,
    cfg: TunConfig,
    establish_args: EstablishArgs,
    first_fd: leshiy_tun::sys::PendingTunFd,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    const BACKOFF_BASE: Duration = Duration::from_millis(500);
    const BACKOFF_MAX: Duration = Duration::from_secs(30);

    let mut online = crate::online_rx();
    let counters = Arc::new(ByteCounters::new());
    let sampler = tokio::spawn(sample_throughput(app.clone(), counters.clone()));
    let mut fd = Some(first_fd);
    let mut need_establish = false;
    let mut backoff = BACKOFF_BASE;
    let mut reconnect_count: u32 = 0;

    loop {
        if *stop_rx.borrow() {
            break;
        }
        if !*online.borrow_and_update() {
            update_android_snapshot(&app, |snap| {
                snap.state = "Reconnecting".into();
                snap.telemetry.phase = GuiPhase::WaitingForNetwork;
                snap.telemetry.reconnect_count = reconnect_count;
            });
            tokio::select! {
                _ = online.wait_for(|v| *v) => {}
                _ = stop_rx.wait_for(|v| *v) => break,
            }
        }
        if need_establish {
            match establish_tun(&establish_args) {
                Ok(new_fd) => {
                    fd = Some(leshiy_tun::sys::PendingTunFd::new(new_fd));
                    need_establish = false;
                }
                Err(e) => {
                    let msg = sanitize_error_with_uri(&e, Some(&uri));
                    tracing::warn!("android re-establish failed: {msg}");
                    update_android_snapshot(&app, |snap| {
                        snap.state = "Reconnecting".into();
                        snap.telemetry.phase = GuiPhase::Reconnecting;
                        snap.telemetry.reconnect_count = reconnect_count;
                        snap.telemetry.last_reason = Some(msg);
                    });
                    if backoff_or_stop(backoff, &mut stop_rx).await {
                        break;
                    }
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    continue;
                }
            }
        }

        let dial_start = std::time::Instant::now();
        let tunnel: Arc<dyn Tunnel> = match RealTransport.dial(&uri, transport_pref).await {
            Ok(t) => Arc::from(t),
            Err(e) => {
                let msg = sanitize_error_with_uri(&e.to_string(), Some(&uri));
                tracing::warn!("android dial failed: {msg}");
                update_android_snapshot(&app, |snap| {
                    snap.state = "Reconnecting".into();
                    snap.telemetry.phase = GuiPhase::Reconnecting;
                    snap.telemetry.reconnect_count = reconnect_count;
                    snap.telemetry.last_reason = Some(msg);
                });
                if backoff_or_stop(backoff, &mut stop_rx).await {
                    break;
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
        };
        let dial_rtt = dial_start.elapsed().as_millis().min(u64::MAX as u128) as u64;
        backoff = BACKOFF_BASE;
        let Some(pending) = fd.take() else {
            break;
        };
        leshiy_tun::sys::set_tun_fd(pending.into_raw());
        let actual_transport = if transport_pref == TransportPref::Auto {
            tunnel
                .transport_kind()
                .map(|k| k.as_str().to_string())
                .or_else(|| Some(format_transport(transport_pref).into()))
        } else {
            Some(format_transport(transport_pref).into())
        };
        let requested_transport = Some(format_transport(transport_pref).into());
        let backup_state = Some(
            if transport_pref == TransportPref::Auto {
                if actual_transport.as_deref() == Some("tcp") {
                    "active"
                } else {
                    "configured"
                }
            } else {
                "manual"
            }
            .into(),
        );
        update_android_snapshot(&app, |snap| {
            snap.state = "Connected".into();
            snap.rtt_source = Some("tunnel".into());
            snap.telemetry = GuiTelemetry {
                phase: GuiPhase::Connected,
                tun_ip: Some(establish_args.address.clone()),
                applied_mtu: Some(cfg.mtu),
                dns_servers: establish_args.dns.clone(),
                ipv6_policy: cfg.ipv6_policy,
                kill_switch: cfg.kill_switch,
                suppress_aaaa: cfg.suppress_aaaa_when_v4_only,
                active_server_ip: tunnel.remote_addr().map(|a| a.ip().to_string()),
                active_transport: actual_transport.clone(),
                rtt_ms: Some(dial_rtt),
                reconnect_count,
                last_reason: None,
                active_server_label: None,
                decision_log_tail: Vec::new(),
                requested_transport: requested_transport.clone(),
                transport_decision_reason: None,
                backup_state: backup_state.clone(),
                udp_mark_kind: None,
                udp_mark_expires_in_secs: None,
                active_transport_tier: None,
                dial_generation: None,
                transport_history_samples: None,
                transport_history_age_secs: None,
            };
        });

        let eng_stop = Arc::new(Notify::new());
        let bridge = {
            let es = eng_stop.clone();
            let t = tunnel.clone();
            let mut stop_b = stop_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = t.closed() => {}
                    _ = stop_b.wait_for(|v| *v) => {}
                }
                es.notify_one();
            })
        };
        if let Err(e) = TunEngine::run(tunnel, cfg.clone(), counters.clone(), eng_stop).await {
            tracing::warn!("android tun engine exited: {e}");
        }
        bridge.abort();
        leshiy_tun::sys::clear_tun_fd();

        if *stop_rx.borrow() {
            break;
        }
        reconnect_count = reconnect_count.saturating_add(1);
        tracing::info!("android tunnel dropped; reconnecting");
        update_android_snapshot(&app, |snap| {
            snap.state = "Reconnecting".into();
            snap.telemetry.phase = GuiPhase::Reconnecting;
            snap.telemetry.reconnect_count = reconnect_count;
            snap.telemetry.last_reason = Some("tunnel dropped; reconnecting".into());
        });
        need_establish = true;
    }

    sampler.abort();
    update_android_snapshot(&app, |snap| {
        snap.state = "Disconnected".into();
        snap.rates = zero_rates();
        snap.telemetry.phase = GuiPhase::Disconnected;
        snap.telemetry.tun_ip = None;
        snap.telemetry.applied_mtu = None;
        snap.telemetry.rtt_ms = None;
    });
}

async fn backoff_or_stop(d: Duration, stop_rx: &mut tokio::sync::watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(d) => false,
        _ = stop_rx.wait_for(|v| *v) => true,
    }
}

fn establish_tun(args: &EstablishArgs) -> Result<i32, String> {
    let plugin = VPN_PLUGIN
        .get()
        .ok_or_else(|| "VPN plugin not registered".to_string())?;
    let est: EstablishResp = plugin
        .run_mobile_plugin("establish", args)
        .map_err(|e| e.to_string())?;
    Ok(est.fd)
}

/// Stop the Android VPN: signal the engine to tear down gracefully, then stop the service.
pub async fn disconnect(state: &AppState) -> Result<(), String> {
    let app = state.app_handle.get().cloned();
    if let Some(app) = &app {
        update_android_snapshot(app, |snap| snap.set_disconnecting());
    }
    let session = state.android_vpn.lock().unwrap().take();
    if let Some(session) = session {
        let _ = session.stop.send(true);
        let _ = session.task.await;
    }
    if let Some(plugin) = VPN_PLUGIN.get() {
        let _: Result<serde_json::Value, _> = plugin.run_mobile_plugin("stop", ());
    }
    if let Some(app) = &app {
        let settings = state.settings.lock().unwrap().clone();
        let cache = state.sub_cache.lock().unwrap().clone();
        update_android_snapshot(app, |snap| {
            *snap = GuiStatusSnapshot::disconnected(&settings, &cache);
        });
    }
    Ok(())
}
