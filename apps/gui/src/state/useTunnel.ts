import { useEffect, useState } from "react";
import { api, onState, onStats, onStatusUpdate } from "@/lib/api";
import type {
  GuiStatusSnapshot,
  Mode,
  Rates,
  RoutingModeSummary,
  RttSource,
  StatusTelemetry,
  TunnelState,
} from "@/lib/types";

const ZERO: Rates = { up_bps: 0, down_bps: 0, total_up: 0, total_down: 0 };

const INITIAL_TELEMETRY: StatusTelemetry = {
  phase: "disconnected",
  tun_ip: null,
  applied_mtu: null,
  dns_servers: [],
  ipv6_policy: "ipv4-only",
  kill_switch: "session",
  suppress_aaaa: true,
  active_server_ip: null,
  active_transport: null,
  rtt_ms: null,
  reconnect_count: 0,
  last_reason: null,
  active_server_label: null,
  decision_log_tail: [],
  requested_transport: null,
  transport_decision_reason: null,
  backup_state: null,
  udp_mark_kind: null,
  udp_mark_expires_in_secs: null,
};

export function useTunnel() {
  const [state, setState] = useState<TunnelState>("Disconnected");
  const [rates, setRates] = useState<Rates>(ZERO);
  const [telemetry, setTelemetry] = useState<StatusTelemetry>(INITIAL_TELEMETRY);
  const [routingMode, setRoutingMode] = useState<RoutingModeSummary>("proxy");
  const [statusMode, setStatusMode] = useState<Mode>("proxy");
  const [rttSource, setRttSource] = useState<RttSource | null>(null);
  const [activeServerLabel, setActiveServerLabel] = useState<string | null>(null);
  const [decisionLogTail, setDecisionLogTail] = useState<string[]>([]);

  useEffect(() => {
    let active = true;
    const applySnapshot = (snap: GuiStatusSnapshot) => {
      if (!active) return;
      setState(snap.state);
      setRates(snap.rates);
      setTelemetry(snap.telemetry);
      setRoutingMode(snap.routing_mode);
      setStatusMode(snap.mode);
      setRttSource(snap.rtt_source ?? null);
      setActiveServerLabel(snap.active_server_label ?? snap.telemetry.active_server_label ?? null);
      setDecisionLogTail(snap.decision_log_tail ?? snap.telemetry.decision_log_tail ?? []);
    };

    void api.getStatus().then(applySnapshot).catch(() => {});

    const uns = [
      onStatusUpdate(applySnapshot),
      onState((s) => { if (active) setState(s); }),
      onStats((r) => { if (active) setRates(r); }),
    ];
    return () => {
      active = false;
      uns.forEach((p) => { void p.then((un) => un()); });
    };
  }, []);

  return {
    state,
    rates,
    telemetry,
    routingMode,
    statusMode,
    rttSource,
    activeServerLabel,
    decisionLogTail,
  };
}
