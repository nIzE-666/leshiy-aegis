import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import type {
  HelperPhase,
  Mode,
  Rates,
  RoutingModeSummary,
  StatusTelemetry,
  TunnelState,
} from "@/lib/types";
import { formatBytes, formatSpeed } from "@/lib/format";
import { ArrowDown, ArrowUp, ChevronDown } from "./icons";
import { cn } from "@/lib/utils";

const STATE_COLOR: Record<TunnelState, string> = {
  Disconnected: "text-dim",
  Connecting: "text-wisp-bright",
  Connected: "text-wisp-bright",
  Reconnecting: "text-wisp-bright",
  Disconnecting: "text-dim",
  Error: "text-warn",
};

const PHASE_COLOR: Partial<Record<HelperPhase, string>> = {
  degraded: "text-warn-bright",
  error: "text-warn",
  disconnected: "text-dim",
  "restoring-network": "text-dim",
};

interface Props {
  state: TunnelState;
  rates: Rates;
  mode: Mode;
  routingMode: RoutingModeSummary;
  telemetry: StatusTelemetry;
}

export function StatusReadout({ state, rates, mode, routingMode, telemetry }: Props) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const live = state === "Connected";
  const degraded = telemetry.phase === "degraded";
  const busy = state === "Connecting" || state === "Reconnecting" || state === "Disconnecting";
  const vpnMode = mode === "vpn";
  const showDetailsToggle = vpnMode && (live || busy || state === "Error" || telemetry.phase !== "disconnected");

  // Periodic TCP RTT probe while connected (also updates backend live_status & tray tooltip).
  const [probedLatency, setProbedLatency] = useState<number | null>(null);
  useEffect(() => {
    if (!live) {
      setProbedLatency(null);
      return;
    }
    let active = true;
    let id: ReturnType<typeof setInterval> | undefined;
    const poll = () =>
      api
        .measureLatency()
        .then((ms) => active && setProbedLatency(ms))
        .catch(() => active && setProbedLatency(null));
    const start = () => {
      if (id !== undefined) return;
      void poll();
      id = setInterval(() => void poll(), 5000);
    };
    const stop = () => {
      if (id !== undefined) {
        clearInterval(id);
        id = undefined;
      }
    };
    const onVisibility = () => (document.hidden ? stop() : start());
    if (!document.hidden) start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active = false;
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [live]);

  const effectiveRtt = telemetry.rtt_ms ?? probedLatency;
  const phaseLabel =
    telemetry.phase !== "disconnected"
      ? t(`phase.${telemetry.phase}`)
      : t(`state.${state}`);
  const headerColor = PHASE_COLOR[telemetry.phase] ?? STATE_COLOR[state];

  const transportLabel = telemetry.active_transport
    ? t(`settings.tr_${telemetry.active_transport}`, {
        defaultValue: telemetry.active_transport.toUpperCase(),
      })
    : "—";

  const ipv6Label = `${t(`settings.ipv6_${telemetry.ipv6_policy}`)}${
    telemetry.suppress_aaaa ? ` · ${t("vpnStatus.aaaaGuard")}` : ""
  }`;

  const showReasonBanner =
    Boolean(telemetry.last_reason) &&
    (degraded || telemetry.phase === "error" || state === "Error" || state === "Reconnecting");

  const speeds = (
    <div className="flex min-h-4 flex-wrap items-center justify-center gap-x-[16px] gap-y-1 font-mono text-xs tabular-nums text-dim">
      <span className="inline-flex items-center gap-1">
        <ArrowDown className="h-2.5 w-2.5" /> {formatSpeed(rates.down_bps)}
      </span>
      <span className="inline-flex items-center gap-1">
        <ArrowUp className="h-2.5 w-2.5" /> {formatSpeed(rates.up_bps)}
      </span>
      {effectiveRtt != null && (
        <span className="inline-flex items-center gap-1">⚡ {effectiveRtt} ms</span>
      )}
    </div>
  );

  return (
    <div className="flex min-h-16 w-full max-w-[376px] flex-col items-center gap-2.5 px-3">
      {live && vpnMode && !degraded ? (
        <div className="flex items-center gap-1.5 font-mono text-[13px] font-medium tracking-wide text-wisp-bright">
          <span aria-hidden="true">●</span> {t("vpnStatus.protected")}
        </div>
      ) : (
        <div className={cn("flex items-center gap-1.5 font-mono text-[13px] font-medium tracking-wide", headerColor)}>
          {degraded && <span aria-hidden="true">▲</span>}
          <span>{phaseLabel}</span>
        </div>
      )}

      {showReasonBanner && telemetry.last_reason && (
        <div
          role="alert"
          title={telemetry.last_reason}
          className="line-clamp-2 max-w-[348px] rounded-md border border-warn/40 bg-warn/10 px-2.5 py-1 text-center font-mono text-[10.5px] leading-snug text-warn-bright"
        >
          {telemetry.last_reason}
        </div>
      )}

      {live ? (
        speeds
      ) : busy ? (
        <div className="min-h-4 font-mono text-[10.5px] tracking-wide text-dim/80">
          {telemetry.active_transport ? `${t("vpnStatus.transport")}: ${transportLabel}` : ""}
        </div>
      ) : (
        <div className="flex min-h-4 gap-[18px] font-mono text-xs tabular-nums text-dim">
          <span>{state === "Error" ? t("tapToRetry") : t("tapToConnect")}</span>
        </div>
      )}

      {live && !vpnMode && (
        <div className="font-mono text-[10px] uppercase tracking-widest text-dim/70">
          {t("total")} <ArrowDown className="inline h-2 w-2" /> {formatBytes(rates.total_down)} ·{" "}
          <ArrowUp className="inline h-2 w-2" /> {formatBytes(rates.total_up)}
        </div>
      )}

      {showDetailsToggle && (
        <div className="flex w-full flex-col items-center gap-2">
          <button
            type="button"
            onClick={() => setOpen((o) => !o)}
            aria-expanded={open}
            className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-widest text-moss"
          >
            {t("vpnStatus.details")}{" "}
            <ChevronDown className={cn("h-3 w-3 transition-transform", open && "rotate-180")} />
          </button>

          {open && (
            <dl className="grid max-h-[168px] w-full max-w-[356px] grid-cols-[auto_1fr] gap-x-3 gap-y-1 overflow-y-auto rounded-lg border border-border/60 bg-bg1 px-3.5 py-2.5 font-mono text-[10.5px] leading-snug tabular-nums text-dim">
              <dt className="text-dim/70">{t("vpnStatus.phase")}</dt>
              <dd className={cn("truncate text-right", headerColor)}>{phaseLabel}</dd>

              <dt className="text-dim/70">{t("vpnStatus.ip")}</dt>
              <dd className="truncate text-right text-foreground">{telemetry.tun_ip ?? "—"}</dd>

              <dt className="text-dim/70">{t("vpnStatus.route")}</dt>
              <dd className="truncate text-right text-foreground">
                {t(`vpnStatus.route_${routingMode}`)}
              </dd>

              <dt className="text-dim/70">{t("vpnStatus.mtu")}</dt>
              <dd className="text-right text-foreground">
                {telemetry.applied_mtu != null ? telemetry.applied_mtu : "—"}
              </dd>

              <dt className="text-dim/70">{t("vpnStatus.transport")}</dt>
              <dd className="truncate text-right text-foreground">{transportLabel}</dd>

              <dt className="text-dim/70">{t("vpnStatus.rtt")}</dt>
              <dd className="text-right text-foreground">
                {effectiveRtt != null ? `${effectiveRtt} ms` : "—"}
              </dd>

              <dt className="text-dim/70">{t("vpnStatus.killSwitch")}</dt>
              <dd className="truncate text-right text-foreground">
                {t(`settings.ks_${telemetry.kill_switch}`)}
              </dd>

              <dt className="text-dim/70">{t("vpnStatus.ipv6")}</dt>
              <dd className="truncate text-right text-foreground" title={ipv6Label}>
                {ipv6Label}
              </dd>

              <dt className="text-dim/70">{t("vpnStatus.dns")}</dt>
              <dd
                className="truncate text-right text-foreground"
                title={telemetry.dns_servers.join(", ")}
              >
                {telemetry.dns_servers.length > 0 ? telemetry.dns_servers.join(", ") : "—"}
              </dd>

              {telemetry.active_server_ip && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.server")}</dt>
                  <dd className="truncate text-right text-foreground">
                    {telemetry.active_server_ip}
                  </dd>
                </>
              )}

              <dt className="text-dim/70">{t("vpnStatus.reconnects")}</dt>
              <dd className="text-right text-foreground">{telemetry.reconnect_count}</dd>

              {telemetry.last_reason && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.reason")}</dt>
                  <dd className="break-words text-right text-warn-bright">
                    {telemetry.last_reason}
                  </dd>
                </>
              )}
            </dl>
          )}

          {live && (
            <div className="font-mono text-[10px] uppercase tracking-widest text-dim/70">
              {t("total")} <ArrowDown className="inline h-2 w-2" /> {formatBytes(rates.total_down)}{" "}
              · <ArrowUp className="inline h-2 w-2" /> {formatBytes(rates.total_up)}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
