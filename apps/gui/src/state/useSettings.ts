import { useCallback, useEffect, useRef, useState } from "react";
import { api, onSettingsApplyStatus } from "@/lib/api";
import type { Settings, SettingsApplyStatus } from "@/lib/types";

const DEFAULTS: Settings = {
  language: "en",
  kill_switch: true,
  kill_switch_mode: "session",
  transport: "auto",
  mode: "proxy",
  vpn_mtu: 1340,
  vpn_dns: "1.1.1.1",
  vpn_ipv6: false,
  ipv6_policy: "ipv4-only",
  suppress_aaaa: true,
  selector_mode: "auto",
  usage_profile: "auto",
  socks_port: 1080,
  start_minimized: false,
  close_behavior: "ask",
  split_tunnel: { mode: "exclude", cidrs: [], domains: [] },
  rule_subscriptions: [],
  per_app: { mode: "off", packages: [] },
};

const EMPTY_APPLY_STATUS: SettingsApplyStatus = {
  required_action: "immediate",
  can_apply_via_reconnect: false,
  pending: [],
};

export function useSettings() {
  const [settings, setSettings] = useState<Settings>(DEFAULTS);
  const [applyStatus, setApplyStatus] = useState<SettingsApplyStatus>(EMPTY_APPLY_STATUS);
  const [justAppliedImmediate, setJustAppliedImmediate] = useState(false);
  const [startupWarnings, setStartupWarnings] = useState<string[]>([]);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;

  useEffect(() => {
    let active = true;
    void api.getSettings().then((s) => { if (active) setSettings(s); }).catch(() => {});
    void api.getSettingsApplyStatus().then((st) => { if (active) setApplyStatus(st); }).catch(() => {});
    void api.getStartupWarnings().then((w) => { if (active) setStartupWarnings(w); }).catch(() => {});
    const un = onSettingsApplyStatus((st) => {
      if (active) setApplyStatus(st);
    });
    return () => {
      active = false;
      void un.then((f) => f());
    };
  }, []);

  const update = useCallback(async (patch: Partial<Settings>) => {
    const prev = settingsRef.current;
    const next: Settings = { ...prev, ...patch };
    // Keep legacy mirrors synchronized when either field is edited.
    if (patch.kill_switch_mode !== undefined) {
      next.kill_switch = patch.kill_switch_mode !== "off";
    } else if (patch.kill_switch !== undefined) {
      next.kill_switch_mode = patch.kill_switch ? "session" : "off";
    }
    if (patch.ipv6_policy !== undefined) {
      next.vpn_ipv6 = patch.ipv6_policy === "dual-stack-vpn";
    } else if (patch.vpn_ipv6 !== undefined) {
      next.ipv6_policy = patch.vpn_ipv6 ? "dual-stack-vpn" : "ipv4-only";
    }

    settingsRef.current = next;
    setSettings(next);
    const status = await api.setSettings(next);
    setApplyStatus(status);
    setJustAppliedImmediate(status.pending.length === 0);
  }, []);

  const dismissWarnings = useCallback(async () => {
    setStartupWarnings([]);
    await api.dismissStartupWarnings().catch(() => {});
  }, []);

  return {
    settings,
    update,
    applyStatus,
    justAppliedImmediate,
    startupWarnings,
    dismissWarnings,
  };
}
