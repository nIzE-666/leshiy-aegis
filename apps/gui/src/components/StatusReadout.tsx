import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import type {
  HelperPhase,
  Mode,
  Rates,
  RoutingModeSummary,
  RttSource,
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

const BACKUP_STATE_COLOR: Record<string, string> = {
  verified: "text-wisp-bright",
  ready: "text-wisp-bright",
  configured: "text-dim",
  active: "text-warn-bright",
  manual: "text-dim",
  unavailable: "text-warn",
};

const UDP_MARK_COLOR: Record<string, string> = {
  dead: "text-warn",
  uncertain: "text-warn-bright",
};

type ExtendedStatusTelemetry = StatusTelemetry & {
  active_transport_tier?: string | null;
  dial_generation?: number | null;
  transport_history_samples?: number | null;
  transport_history_age_secs?: number | null;
};

function normalizeTransportKey(raw: string): string {
  const lower = raw.trim().toLowerCase();
  if (lower === "l1" || lower === "l1_quic_v2" || lower === "quic-v2" || lower === "quic") {
    return "quic";
  }
  if (lower === "l2" || lower === "l2_reality" || lower === "reality") {
    return "tcp";
  }
  if (
    lower === "l3" ||
    lower === "l3_micro_pool" ||
    lower === "micro_pool" ||
    lower === "micro-pool" ||
    lower === "micropool"
  ) {
    return "micropool";
  }
  if (lower === "l4" || lower === "l4_dns_emergency" || lower === "dns") {
    return "dns";
  }
  return lower;
}

interface Props {
  state: TunnelState;
  rates: Rates;
  mode: Mode;
  routingMode: RoutingModeSummary;
  telemetry: StatusTelemetry;
  rttSource: RttSource | null;
  activeServerLabel: string | null;
  decisionLogTail: string[];
}

export function StatusReadout({
  state,
  rates,
  mode,
  routingMode,
  telemetry,
  rttSource,
  activeServerLabel,
  decisionLogTail,
}: Props) {
  const { t, i18n } = useTranslation();
  const extTelemetry = telemetry as ExtendedStatusTelemetry;
  const isRu = (i18n.language ?? "").toLowerCase().startsWith("ru");
  const [open, setOpen] = useState(false);
  const [decisionsOpen, setDecisionsOpen] = useState(false);
  const live = state === "Connected";
  const degraded = telemetry.phase === "degraded";
  const busy = state === "Connecting" || state === "Reconnecting" || state === "Disconnecting";
  const vpnMode = mode === "vpn";
  const showDetailsToggle = vpnMode && (live || busy || state === "Error" || telemetry.phase !== "disconnected");

  // Periodic RTT refresh while connected: backend prefers live tunnel RTT (no synthetic TCP probe
  // when active tunnel reports RTT) and tags `rtt_source` as "tunnel" vs "probe".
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
  const effectiveRttSource: RttSource | null =
    effectiveRtt != null
      ? (rttSource ?? (telemetry.rtt_ms != null ? "tunnel" : "probe"))
      : null;
  const effectiveServerLabel = activeServerLabel ?? telemetry.active_server_label ?? null;
  const effectiveDecisions =
    decisionLogTail.length > 0 ? decisionLogTail : (telemetry.decision_log_tail ?? []);

  const phaseLabel =
    telemetry.phase !== "disconnected"
      ? t(`phase.${telemetry.phase}`)
      : t(`state.${state}`);
  const headerColor = PHASE_COLOR[telemetry.phase] ?? STATE_COLOR[state];

  const formatTransportLabel = (raw: string | null | undefined): string => {
    if (!raw) return "—";
    const key = normalizeTransportKey(raw);
    return t(`settings.tr_${key}`, { defaultValue: raw.toUpperCase() });
  };

  const requestedTransport = telemetry.requested_transport?.trim() || null;
  const activeTransportTier = extTelemetry.active_transport_tier?.trim() || null;
  const activeTransport = activeTransportTier ?? (telemetry.active_transport?.trim() || null);
  const transportLabel = formatTransportLabel(activeTransport);
  const requestedTransportLabel = requestedTransport
    ? formatTransportLabel(requestedTransport)
    : null;
  const busyTransportSummary =
    requestedTransport &&
    activeTransport &&
    normalizeTransportKey(requestedTransport) !== normalizeTransportKey(activeTransport)
      ? `${requestedTransportLabel} → ${transportLabel}`
      : activeTransport
        ? transportLabel
        : requestedTransportLabel;

  const transportDecisionReason = telemetry.transport_decision_reason?.trim() || null;

  const backupStateRaw = telemetry.backup_state?.trim() || null;
  const backupStateKey = backupStateRaw ? backupStateRaw.toLowerCase() : null;
  const backupFallbackLabel = (key: string, raw: string): string => {
    if (key === "configured") return isRu ? "Настроен" : "Configured";
    if (key === "verified") return isRu ? "Проверен" : "Verified";
    return raw;
  };
  const backupStateLabel =
    backupStateRaw && backupStateKey
      ? t(`vpnStatus.backup_${backupStateKey}`, {
          defaultValue: backupFallbackLabel(backupStateKey, backupStateRaw),
        })
      : null;
  const backupStateColor = backupStateKey
    ? (BACKUP_STATE_COLOR[backupStateKey] ?? "text-foreground")
    : "text-foreground";

  const dialGeneration = extTelemetry.dial_generation ?? null;
  const historySamples = extTelemetry.transport_history_samples ?? null;
  const historyAgeSecs = extTelemetry.transport_history_age_secs ?? null;
  const historyDebugSummary = (() => {
    const parts: string[] = [];
    if (dialGeneration != null) {
      parts.push(`#${dialGeneration}`);
    }
    if (historySamples != null) {
      parts.push(isRu ? `${historySamples} изм.` : `${historySamples} samples`);
    }
    if (historyAgeSecs != null) {
      parts.push(t("vpnStatus.secondsShort", { secs: historyAgeSecs }));
    }
    return parts.length > 0 ? parts.join(" · ") : null;
  })();

  const udpMarkKindRaw = telemetry.udp_mark_kind?.trim() || null;
  const udpMarkKey = udpMarkKindRaw ? udpMarkKindRaw.toLowerCase() : null;
  const udpMarkKindLabel = udpMarkKindRaw
    ? t(`vpnStatus.udpMark_${udpMarkKey}`, { defaultValue: udpMarkKindRaw })
    : null;
  const udpMarkExpiryLabel =
    telemetry.udp_mark_expires_in_secs != null
      ? t("vpnStatus.secondsShort", { secs: telemetry.udp_mark_expires_in_secs })
      : null;
  const udpMarkSummary =
    udpMarkKindLabel && udpMarkExpiryLabel
      ? `${udpMarkKindLabel} · ${udpMarkExpiryLabel}`
      : (udpMarkKindLabel ?? udpMarkExpiryLabel);
  const udpMarkColor = udpMarkKey
    ? (UDP_MARK_COLOR[udpMarkKey] ?? "text-foreground")
    : "text-foreground";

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
        <span className="inline-flex items-center gap-1">
          ⚡ {effectiveRtt} ms
          {effectiveRttSource && (
            <span
              className={cn(
                "rounded px-1 py-[1px] text-[9px] uppercase tracking-wider",
                effectiveRttSource === "tunnel"
                  ? "bg-moss/25 text-wisp-bright"
                  : "bg-bg1 text-dim",
              )}
            >
              {t(`vpnStatus.rttSource_${effectiveRttSource}`)}
            </span>
          )}
        </span>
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

      {(live || busy) && effectiveServerLabel && (
        <div
          className="max-w-[348px] truncate font-mono text-[10.5px] tracking-wide text-dim"
          title={effectiveServerLabel}
        >
          {t("vpnStatus.activeServer")}:{" "}
          <span className="text-foreground">{effectiveServerLabel}</span>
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
          {busyTransportSummary ? `${t("vpnStatus.transport")}: ${busyTransportSummary}` : ""}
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

              {effectiveServerLabel && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.activeServer")}</dt>
                  <dd className="truncate text-right text-foreground" title={effectiveServerLabel}>
                    {effectiveServerLabel}
                  </dd>
                </>
              )}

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

              {requestedTransportLabel && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.requestedTransport")}</dt>
                  <dd
                    className="truncate text-right text-foreground"
                    title={requestedTransportLabel}
                  >
                    {requestedTransportLabel}
                  </dd>
                </>
              )}

              <dt className="text-dim/70">
                {requestedTransportLabel
                  ? t("vpnStatus.activeTransport")
                  : t("vpnStatus.transport")}
              </dt>
              <dd className="truncate text-right text-foreground" title={transportLabel}>
                {transportLabel}
              </dd>

              {transportDecisionReason && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.transportReason")}</dt>
                  <dd
                    className="break-words text-right text-foreground"
                    title={transportDecisionReason}
                  >
                    {transportDecisionReason}
                  </dd>
                </>
              )}

              {backupStateLabel && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.backupState")}</dt>
                  <dd className={cn("truncate text-right", backupStateColor)} title={backupStateLabel}>
                    {backupStateLabel}
                  </dd>
                </>
              )}

              {udpMarkSummary && (
                <>
                  <dt className="text-dim/70">{t("vpnStatus.udpMark")}</dt>
                  <dd className={cn("truncate text-right", udpMarkColor)} title={udpMarkSummary}>
                    {udpMarkSummary}
                  </dd>
                </>
              )}

              {historyDebugSummary && (
                <>
                  <dt className="text-dim/70">
                    {t("vpnStatus.transportHistory", {
                      defaultValue: isRu ? "История" : "History",
                    })}
                  </dt>
                  <dd
                    className="truncate text-right text-foreground"
                    title={historyDebugSummary}
                  >
                    {historyDebugSummary}
                  </dd>
                </>
              )}

              <dt className="text-dim/70">{t("vpnStatus.rtt")}</dt>
              <dd className="text-right text-foreground">
                {effectiveRtt != null
                  ? `${effectiveRtt} ms${effectiveRttSource ? ` (${t(`vpnStatus.rttSource_${effectiveRttSource}`)})` : ""}`
                  : "—"}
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

      {effectiveDecisions.length > 0 && (
        <div className="flex w-full flex-col items-center gap-1.5">
          <button
            type="button"
            onClick={() => setDecisionsOpen((o) => !o)}
            aria-expanded={decisionsOpen}
            className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-widest text-dim hover:text-foreground"
          >
            {t("vpnStatus.decisions")} ({effectiveDecisions.length}){" "}
            <ChevronDown
              className={cn("h-3 w-3 transition-transform", decisionsOpen && "rotate-180")}
            />
          </button>

          {decisionsOpen && (
            <ul className="max-h-[116px] w-full max-w-[356px] space-y-1 overflow-y-auto rounded-lg border border-border/60 bg-bg1 px-3 py-2 font-mono text-[10px] leading-snug text-dim">
              {effectiveDecisions.map((entry, idx) => (
                <li
                  key={`${idx}-${entry}`}
                  className="break-words border-b border-border/30 pb-1 last:border-b-0 last:pb-0"
                >
                  {entry}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
