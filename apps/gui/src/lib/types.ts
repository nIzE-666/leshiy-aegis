export type TunnelState =
  | "Disconnected"
  | "Connecting"
  | "Connected"
  | "Reconnecting"
  | "Disconnecting"
  | "Error";

export interface Rates {
  up_bps: number;
  down_bps: number;
  total_up: number;
  total_down: number;
}

export interface Profile {
  id: string;
  name: string;
  uri: string;
  created_at: number;
  last_latency_ms: number | null;
}

export type TransportPref = "auto" | "quic" | "tcp" | "micropool" | "dns";
export type Mode = "proxy" | "vpn";
export type CloseBehavior = "ask" | "quit" | "minimize";
export type SplitMode = "exclude" | "include";
export interface SplitCidr { addr: string; prefix: number; }
export interface SplitTunnel { mode: SplitMode; cidrs: SplitCidr[]; domains: string[]; }
export type SubFormat = "lines" | "hosts" | "domainlist";
export interface Subscription { id: string; name: string; url: string; format: SubFormat; mode: SplitMode; enabled: boolean; }
export interface SubRuleSet { cidrs: SplitCidr[]; domains: string[]; }
export interface SubscriptionCacheEntry { rules: SubRuleSet; etag: string | null; last_modified: string | null; fetched_at: number; }
export interface SubscriptionCache { entries: Record<string, SubscriptionCacheEntry>; }
export type PerAppMode = "off" | "include" | "exclude";
export interface PerAppRules { mode: PerAppMode; packages: string[]; }
export interface AppInfo { package: string; label: string; }

export type KillSwitchMode = "off" | "session" | "always-on" | "strict";
export type Ipv6Policy = "ipv4-only" | "auto" | "dual-stack-vpn" | "block-ipv6";
export type SelectorMode = "auto" | "manual" | "disabled";
export type UsageProfile = "auto" | "gaming" | "video" | "work" | "battery-saver";
export type RttSource = "tunnel" | "probe";

export type HelperPhase =
  | "disconnected"
  | "validating-config"
  | "resolving-server"
  | "connecting"
  | "configuring-interface"
  | "configuring-dns"
  | "verifying-connection"
  | "connected"
  | "degraded"
  | "reconnecting"
  | "waiting-for-network"
  | "error"
  | "restoring-network";

export type RoutingModeSummary = "proxy" | "full" | "split-exclude" | "split-include";

export interface StatusTelemetry {
  phase: HelperPhase;
  tun_ip: string | null;
  applied_mtu: number | null;
  dns_servers: string[];
  ipv6_policy: Ipv6Policy;
  kill_switch: KillSwitchMode;
  suppress_aaaa: boolean;
  active_server_ip: string | null;
  active_transport: string | null;
  rtt_ms: number | null;
  reconnect_count: number;
  last_reason: string | null;
  active_server_label?: string | null;
  decision_log_tail?: string[];
  requested_transport?: string | null;
  transport_decision_reason?: string | null;
  backup_state?: string | null;
  udp_mark_kind?: string | null;
  udp_mark_expires_in_secs?: number | null;
  active_transport_tier?: string | null;
  dial_generation?: number | null;
  transport_history_samples?: number | null;
  transport_history_age_secs?: number | null;
}

export interface GuiStatusSnapshot {
  state: TunnelState;
  mode: Mode;
  routing_mode: RoutingModeSummary;
  rates: Rates;
  telemetry: StatusTelemetry;
  rtt_source: RttSource | null;
  active_server_label: string | null;
  decision_log_tail: string[];
}

export type SettingApplyPolicy =
  | "immediate"
  | "reconnect-required"
  | "service-restart-required"
  | "app-restart-required";

export interface PendingSettingChange {
  key: string;
  policy: SettingApplyPolicy;
  applied_value: string;
  pending_value: string;
}

export interface SettingsApplyStatus {
  required_action: SettingApplyPolicy;
  can_apply_via_reconnect: boolean;
  pending: PendingSettingChange[];
}

export interface Settings {
  language: string;
  kill_switch: boolean;
  kill_switch_mode: KillSwitchMode;
  transport: TransportPref;
  mode: Mode;
  vpn_mtu: number;
  vpn_dns: string;
  vpn_ipv6: boolean;
  ipv6_policy: Ipv6Policy;
  suppress_aaaa: boolean;
  selector_mode: SelectorMode;
  usage_profile: UsageProfile;
  socks_port: number;
  start_minimized: boolean;
  close_behavior: CloseBehavior;
  split_tunnel: SplitTunnel;
  rule_subscriptions: Subscription[];
  per_app: PerAppRules;
}
