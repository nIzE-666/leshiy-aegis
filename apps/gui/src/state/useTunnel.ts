import { useEffect, useState } from "react";
import { api, onState, onStats, onStatusUpdate } from "@/lib/api";
import type {
  GuiStatusSnapshot,
  Mode,
  Rates,
  RoutingModeSummary,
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
};

export function useTunnel() {
  const [state, setState] = useState<TunnelState>("Disconnected");
  const [rates, setRates] = useState<Rates>(ZERO);
  const [telemetry, setTelemetry] = useState<StatusTelemetry>(INITIAL_TELEMETRY);
  const [routingMode, setRoutingMode] = useState<RoutingModeSummary>("proxy");
  const [statusMode, setStatusMode] = useState<Mode>("proxy");

  useEffect(() => {
    let active = true;
    const applySnapshot = (snap: GuiStatusSnapshot) => {
      if (!active) return;
      setState(snap.state);
      setRates(snap.rates);
      setTelemetry(snap.telemetry);
      setRoutingMode(snap.routing_mode);
      setStatusMode(snap.mode);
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

  return { state, rates, telemetry, routingMode, statusMode };
}
