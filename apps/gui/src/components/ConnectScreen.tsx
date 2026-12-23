import { motion } from "motion/react";
import { useTranslation } from "react-i18next";
import type {
  Mode,
  Profile,
  Rates,
  RoutingModeSummary,
  RttSource,
  SettingsApplyStatus,
  StatusTelemetry,
  TunnelState,
} from "@/lib/types";
import { idleHintKey } from "@/lib/mode";
import { ConnectButton } from "./ConnectButton";
import { StatusReadout } from "./StatusReadout";
import { ConfigChip } from "./ConfigChip";
import { TopBar } from "./TopBar";

interface Props {
  state: TunnelState;
  rates: Rates;
  telemetry: StatusTelemetry;
  routingMode: RoutingModeSummary;
  rttSource: RttSource | null;
  activeServerLabel: string | null;
  decisionLogTail: string[];
  active: Profile | null;
  mode: Mode;
  applyStatus: SettingsApplyStatus;
  reconnecting: boolean;
  startupWarnings: string[];
  onToggle: () => void;
  onReconnect: () => void;
  onDismissWarnings: () => void;
  onModeChange: (m: Mode) => void;
  onOpenConfigs: () => void;
  onOpenSettings: () => void;
  onOpenLanguage: () => void;
}

export function ConnectScreen(p: Props) {
  const { t } = useTranslation();
  const reveal = (delay: number) => ({
    initial: { opacity: 0, y: 12 },
    animate: { opacity: 1, y: 0 },
    transition: { delay, duration: 0.5, ease: "easeOut" as const },
  });
  const idle = p.state === "Disconnected" || p.state === "Error";
  return (
    <div
      className="relative z-10 flex h-full flex-col"
      style={{ paddingTop: "env(safe-area-inset-top)", paddingBottom: "env(safe-area-inset-bottom)" }}
    >
      <motion.div {...reveal(0.05)}>
        <TopBar
          mode={p.mode}
          onModeChange={p.onModeChange}
          onLanguage={p.onOpenLanguage}
          onSettings={p.onOpenSettings}
        />
      </motion.div>

      {p.startupWarnings.length > 0 && (
        <div
          role="alert"
          className="mx-4 mt-1 flex items-start justify-between gap-2 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 font-mono text-[10.5px] leading-snug text-warn-bright"
        >
          <span className="line-clamp-2" title={p.startupWarnings.join("\n")}>
            {p.startupWarnings[0]}
          </span>
          <button
            type="button"
            onClick={p.onDismissWarnings}
            className="shrink-0 uppercase tracking-wider text-dim hover:text-foreground"
          >
            {t("startupWarning.dismiss")}
          </button>
        </div>
      )}

      {p.applyStatus.pending.length > 0 && (
        <div
          role="status"
          className="mx-4 mt-1.5 flex items-center justify-between gap-2 rounded-lg border border-wisp/35 bg-bg1/90 px-3 py-1.5 font-mono text-[10px] text-wisp-bright"
        >
          <span className="truncate">
            {p.applyStatus.can_apply_via_reconnect
              ? t("settings.applyReconnect")
              : p.applyStatus.required_action === "app-restart-required"
                ? t("settings.applyAppRestart")
                : t("settings.applyServiceRestart")}
          </span>
          {p.applyStatus.can_apply_via_reconnect && (
            <button
              type="button"
              disabled={p.reconnecting}
              onClick={p.onReconnect}
              className="shrink-0 rounded bg-moss px-2 py-0.5 uppercase tracking-wider text-foreground hover:bg-moss/80 disabled:opacity-50"
            >
              {p.reconnecting ? t("settings.reconnecting") : t("settings.reconnectToApply")}
            </button>
          )}
        </div>
      )}

      <main className="flex flex-1 flex-col items-center justify-center gap-[22px] overflow-hidden">
        <motion.div {...reveal(0.18)}>
          <ConnectButton state={p.state} onToggle={p.onToggle} disabled={!p.active} />
        </motion.div>
        <motion.div {...reveal(0.3)} className="flex w-full justify-center">
          <StatusReadout
            state={p.state}
            rates={p.rates}
            mode={p.mode}
            routingMode={p.routingMode}
            telemetry={p.telemetry}
            rttSource={p.rttSource}
            activeServerLabel={p.activeServerLabel}
            decisionLogTail={p.decisionLogTail}
          />
        </motion.div>
        {idle && (
          <motion.div
            {...reveal(0.36)}
            className="font-mono text-[10px] uppercase tracking-widest text-dim/70"
          >
            {t(idleHintKey(p.mode))}
          </motion.div>
        )}
        <motion.div {...reveal(0.42)} className="flex flex-col items-center gap-2.5">
          <ConfigChip active={p.active} onClick={p.onOpenConfigs} />
          <button
            onClick={p.onOpenConfigs}
            className="font-mono text-[10px] uppercase tracking-widest text-moss"
          >
            {t("manageConfigs")} ›
          </button>
        </motion.div>
      </main>
    </div>
  );
}
