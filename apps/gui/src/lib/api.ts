import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppInfo,
  GuiStatusSnapshot,
  Profile,
  Rates,
  Settings,
  SettingsApplyStatus,
  SplitMode,
  SplitTunnel,
  SubscriptionCache,
  TunnelState,
} from "./types";

export const api = {
  listProfiles: () => invoke<Profile[]>("list_profiles"),
  activeProfile: () => invoke<Profile | null>("active_profile"),
  importProfile: (uri: string, name: string) => invoke<string>("import_profile", { uri, name }),
  removeProfile: (id: string) => invoke<void>("remove_profile", { id }),
  renameProfile: (id: string, name: string) => invoke<void>("rename_profile", { id, name }),
  setActive: (id: string) => invoke<void>("set_active", { id }),
  connect: () => invoke<void>("connect"),
  disconnect: () => invoke<void>("disconnect"),
  reconnect: () => invoke<void>("reconnect"),
  restoreNetwork: () => invoke<void>("restore_network"),
  getStatus: () => invoke<GuiStatusSnapshot>("get_status"),
  getSettings: () => invoke<Settings>("get_settings"),
  setSettings: (settings: Settings) => invoke<SettingsApplyStatus>("set_settings", { settings }),
  getSettingsApplyStatus: () => invoke<SettingsApplyStatus>("get_settings_apply_status"),
  getStartupWarnings: () => invoke<string[]>("get_startup_warnings"),
  dismissStartupWarnings: () => invoke<void>("dismiss_startup_warnings"),
  readClipboard: () => invoke<string>("read_clipboard"),
  measureLatency: (profileId?: string) =>
    profileId
      ? invoke<number>("measure_latency", { profileId })
      : invoke<number>("measure_latency"),
  listApps: () => invoke<AppInfo[]>("list_apps"),
  validateSplitRules: (mode: SplitMode, format: "lines" | "hosts", text: string) =>
    invoke<SplitTunnel>("validate_split_rules", { mode, format, text }),
  subscriptionCache: () => invoke<SubscriptionCache>("subscription_cache"),
  refreshSubscriptions: () => invoke<SubscriptionCache>("refresh_subscriptions"),
  refreshSubscription: (id: string) => invoke<SubscriptionCache>("refresh_subscription", { id }),
  helperInstalled: () => invoke<boolean>("helper_installed"),
  installHelper: () => invoke<void>("install_helper"),
  removeHelper: () => invoke<void>("remove_helper"),
  platform: () => invoke<string>("platform"),
  quit: () => invoke<void>("quit_app"),
  hideToTray: () => invoke<void>("hide_window"),
  // Report webview visibility so the backend can park the ~1 Hz stats sampler
  // when the app is backgrounded (battery). Fires on Android background/foreground.
  setForeground: (visible: boolean) => invoke<void>("set_foreground", { visible }),
  // Report network connectivity so the supervisor parks its reconnect backoff
  // while offline instead of spinning failing dials (battery).
  setOnline: (online: boolean) => invoke<void>("set_online", { online }),
};

export const onState = (cb: (s: TunnelState) => void): Promise<UnlistenFn> =>
  listen<TunnelState>("tunnel:state", (e) => cb(e.payload));

export const onStats = (cb: (r: Rates) => void): Promise<UnlistenFn> =>
  listen<Rates>("tunnel:stats", (e) => cb(e.payload));

export const onStatusUpdate = (cb: (s: GuiStatusSnapshot) => void): Promise<UnlistenFn> =>
  listen<GuiStatusSnapshot>("status-update", (e) => cb(e.payload));

export const onSettingsApplyStatus = (cb: (s: SettingsApplyStatus) => void): Promise<UnlistenFn> =>
  listen<SettingsApplyStatus>("settings:apply-status", (e) => cb(e.payload));
