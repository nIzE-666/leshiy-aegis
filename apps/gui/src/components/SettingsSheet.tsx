import { useTranslation } from "react-i18next";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { isVpn } from "@/lib/mode";
import type {
  CloseBehavior,
  Ipv6Policy,
  KillSwitchMode,
  SelectorMode,
  Settings,
  SettingsApplyStatus,
  TransportPref,
  UsageProfile,
} from "@/lib/types";

interface Props {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  settings: Settings;
  onChange: (patch: Partial<Settings>) => void;
  onLanguageChange: (lng: string) => void;
  helperInstalled: boolean;
  onRemoveHelper: () => void;
  onOpenSplit: () => void;
  applyStatus: SettingsApplyStatus;
  justAppliedImmediate: boolean;
  isConnected: boolean;
  reconnecting: boolean;
  onReconnect: () => void;
  restoringNetwork: boolean;
  restoreFeedback: { ok: boolean; text: string } | null;
  onRestoreNetwork: () => void;
  /** Android: hide desktop-only rows (window-close behavior — Android has no window). */
  isAndroid?: boolean;
  /** Android: open the per-app split-tunnel picker. */
  onOpenPerApp?: () => void;
}

export function SettingsSheet(p: Props) {
  const { t, i18n } = useTranslation();
  const transports: TransportPref[] = ["auto", "quic", "tcp", "micropool", "dns"];
  const closeBehaviors: CloseBehavior[] = ["ask", "quit", "minimize"];
  const killSwitchModes: KillSwitchMode[] = ["off", "session", "always-on", "strict"];
  const ipv6Policies: Ipv6Policy[] = ["ipv4-only", "auto", "dual-stack-vpn", "block-ipv6"];
  const selectorModes: SelectorMode[] = ["auto", "manual", "disabled"];
  const usageProfiles: UsageProfile[] = ["auto", "gaming", "video", "work", "battery-saver"];
  const vpn = isVpn(p.settings.mode);
  const row = "flex items-center justify-between gap-2 border-b border-border py-3";

  const pendingFieldLabels = p.applyStatus.pending
    .map((item) => t(`settings.field_${item.key}`, { defaultValue: item.key }))
    .join(", ");

  const policyBannerKey =
    p.applyStatus.required_action === "reconnect-required"
      ? "settings.applyReconnect"
      : p.applyStatus.required_action === "service-restart-required"
        ? "settings.applyServiceRestart"
        : p.applyStatus.required_action === "app-restart-required"
          ? "settings.applyAppRestart"
          : "settings.applyImmediate";

  return (
    <Sheet open={p.open} onOpenChange={p.onOpenChange}>
      <SheetContent side="bottom" className="bg-panel border-border max-h-[82%] overflow-y-auto rounded-t-2xl">
        <SheetHeader><SheetTitle>{t("settings.title")}</SheetTitle></SheetHeader>
        <div className="px-4 pb-6">
          {p.applyStatus.pending.length > 0 ? (
            <div
              role="status"
              className="mb-3 flex flex-col gap-2 rounded-lg border border-wisp/40 bg-bg1 px-3 py-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10.5px] uppercase tracking-wider text-wisp-bright">
                  {t(policyBannerKey)}
                </span>
                {p.applyStatus.can_apply_via_reconnect && (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={p.reconnecting}
                    onClick={p.onReconnect}
                    className="h-7 bg-moss px-2.5 font-mono text-[10px] uppercase tracking-widest text-foreground hover:bg-moss/80"
                  >
                    {p.reconnecting ? t("settings.reconnecting") : t("settings.reconnectToApply")}
                  </Button>
                )}
              </div>
              <p className="font-mono text-[10px] leading-snug text-dim">
                {t("settings.pendingChanges")}: {pendingFieldLabels}
              </p>
            </div>
          ) : p.isConnected && p.justAppliedImmediate ? (
            <div
              role="status"
              className="mb-2 rounded-md border border-border/70 bg-bg1/70 px-3 py-1.5 font-mono text-[10px] uppercase tracking-widest text-wisp"
            >
              {t("settings.applyImmediate")}
            </div>
          ) : null}

          <div className={row}>
            <Label className="text-[13px]">{t("settings.language")}</Label>
            <Select value={i18n.language} onValueChange={(v) => { if (v) p.onLanguageChange(v); }}>
              <SelectTrigger className="w-36 bg-bg1"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="en">English</SelectItem>
                <SelectItem value="ru">Русский</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {vpn ? (
            <div className={row}>
              <Label className="text-[13px]">{t("settings.killSwitchMode")}</Label>
              <Select
                value={p.settings.kill_switch_mode}
                onValueChange={(v) => {
                  if (v) p.onChange({ kill_switch_mode: v as KillSwitchMode });
                }}
              >
                <SelectTrigger className="w-40 bg-bg1 font-mono text-xs"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {killSwitchModes.map((ks) => (
                    <SelectItem key={ks} value={ks}>
                      {t(`settings.ks_${ks}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : (
            <div className={row}>
              <Label className="text-[13px]">{t("settings.killSwitch")}</Label>
              <Switch
                checked={p.settings.kill_switch}
                onCheckedChange={(v) => p.onChange({ kill_switch: v })}
              />
            </div>
          )}

          <div className={row}>
            <Label className="text-[13px]">{t("settings.transport")}</Label>
            <Select
              value={p.settings.transport}
              onValueChange={(v) => {
                if (v) p.onChange({ transport: v as TransportPref });
              }}
            >
              <SelectTrigger className="w-40 bg-bg1 font-mono text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                {transports.map((tr) => (
                  <SelectItem key={tr} value={tr}>
                    {t(`settings.tr_${tr}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className={row}>
            <Label className="text-[13px]">{t("settings.selectorMode")}</Label>
            <Select
              value={p.settings.selector_mode}
              onValueChange={(v) => {
                if (v) p.onChange({ selector_mode: v as SelectorMode });
              }}
            >
              <SelectTrigger className="w-40 bg-bg1 font-mono text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                {selectorModes.map((sm) => (
                  <SelectItem key={sm} value={sm}>
                    {t(`settings.sel_${sm}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className={row}>
            <Label className="text-[13px]">{t("settings.usageProfile")}</Label>
            <Select
              value={p.settings.usage_profile}
              onValueChange={(v) => {
                if (v) p.onChange({ usage_profile: v as UsageProfile });
              }}
            >
              <SelectTrigger className="w-40 bg-bg1 font-mono text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                {usageProfiles.map((up) => (
                  <SelectItem key={up} value={up}>
                    {t(`settings.profile_${up}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {!p.isAndroid && (
            <div className={row}>
              <Label className="text-[13px]">{t("settings.closeBehavior")}</Label>
              <div className="flex gap-1">
                {closeBehaviors.map((cb) => (
                  <Button
                    key={cb}
                    size="sm"
                    variant={p.settings.close_behavior === cb ? "secondary" : "ghost"}
                    onClick={() => p.onChange({ close_behavior: cb })}
                    className={cn(
                      "font-mono text-[10px] uppercase tracking-widest",
                      p.settings.close_behavior === cb ? "bg-moss text-foreground" : "text-dim",
                    )}
                  >
                    {t(`settings.close_${cb}`)}
                  </Button>
                ))}
              </div>
            </div>
          )}

          {vpn ? (
            <>
              <div className={row}>
                <div className="flex flex-col">
                  <Label className="text-[13px]">{t("settings.vpnMtu")}</Label>
                  <span className="font-mono text-[10px] text-dim/70">{t("settings.mtuHint")}</span>
                </div>
                <Input
                  type="number"
                  min={1280}
                  max={1420}
                  className="font-mono w-24 bg-bg1 text-right"
                  value={p.settings.vpn_mtu}
                  onChange={(e) => {
                    const parsed = Number(e.target.value);
                    if (Number.isFinite(parsed)) p.onChange({ vpn_mtu: parsed });
                  }}
                  onBlur={() => {
                    const raw = p.settings.vpn_mtu;
                    const clamped = raw <= 0 ? 1340 : Math.min(1420, Math.max(1280, Math.round(raw)));
                    if (clamped !== raw) p.onChange({ vpn_mtu: clamped });
                  }}
                />
              </div>

              <div className={row}>
                <Label className="text-[13px]">{t("settings.vpnDns")}</Label>
                <Input
                  className="font-mono w-32 bg-bg1 text-right"
                  value={p.settings.vpn_dns}
                  onChange={(e) => p.onChange({ vpn_dns: e.target.value })}
                />
              </div>

              <div className={row}>
                <Label className="text-[13px]">{t("settings.ipv6Policy")}</Label>
                <Select
                  value={p.settings.ipv6_policy}
                  onValueChange={(v) => {
                    if (v) p.onChange({ ipv6_policy: v as Ipv6Policy });
                  }}
                >
                  <SelectTrigger className="w-40 bg-bg1 font-mono text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {ipv6Policies.map((pol) => (
                      <SelectItem key={pol} value={pol}>
                        {t(`settings.ipv6_${pol}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className={row}>
                <Label className="text-[13px]">{t("settings.suppressAaaa")}</Label>
                <Switch
                  checked={p.settings.suppress_aaaa}
                  onCheckedChange={(v) => p.onChange({ suppress_aaaa: v })}
                />
              </div>

              <div className={row}>
                <Label className="text-[13px]">{t("settings.splitTunnel")}</Label>
                <Button
                  size="sm"
                  variant="ghost"
                  className="font-mono text-[10px] uppercase tracking-widest text-wisp"
                  onClick={p.onOpenSplit}
                >
                  {p.settings.split_tunnel.cidrs.length +
                    p.settings.split_tunnel.domains.length +
                    p.settings.rule_subscriptions.filter((s) => s.enabled).length ||
                    t("splitTunnel.none")}
                </Button>
              </div>

              {p.isAndroid && (
                <div className={row}>
                  <Label className="text-[13px]">{t("perApp.title")}</Label>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="font-mono text-[10px] uppercase tracking-widest text-wisp"
                    onClick={p.onOpenPerApp}
                  >
                    {p.settings.per_app.mode === "off"
                      ? t("perApp.off")
                      : `${t(`perApp.${p.settings.per_app.mode}`)} · ${p.settings.per_app.packages.length}`}
                  </Button>
                </div>
              )}

              {p.helperInstalled && (
                <div className={row}>
                  <Label className="text-[13px]">{t("settings.removeHelper")}</Label>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="font-mono text-[10px] uppercase tracking-widest text-warn"
                    onClick={p.onRemoveHelper}
                  >
                    {t("settings.remove")}
                  </Button>
                </div>
              )}
            </>
          ) : (
            <div className={row}>
              <Label className="text-[13px]">{t("settings.socksPort")}</Label>
              <Input
                type="number"
                className="font-mono w-24 bg-bg1 text-right"
                value={p.settings.socks_port}
                onChange={(e) => {
                  const parsed = Number(e.target.value);
                  if (Number.isFinite(parsed)) p.onChange({ socks_port: parsed });
                }}
              />
            </div>
          )}

          <div className={row}>
            <div className="flex flex-col">
              <Label className="text-[13px]">{t("settings.restoreNetwork")}</Label>
              <span className="font-mono text-[10px] text-dim/70">
                {t("settings.restoreNetworkHint")}
              </span>
            </div>
            <Button
              size="sm"
              variant="ghost"
              disabled={p.restoringNetwork}
              className="font-mono text-[10px] uppercase tracking-widest text-warn hover:text-warn-bright"
              onClick={p.onRestoreNetwork}
            >
              {p.restoringNetwork
                ? t("settings.restoringNetwork")
                : t("settings.restoreNetworkAction")}
            </Button>
          </div>

          {p.restoreFeedback && (
            <div
              role={p.restoreFeedback.ok ? "status" : "alert"}
              className={cn(
                "mt-2 rounded-md border px-2.5 py-1.5 font-mono text-[10px] leading-snug",
                p.restoreFeedback.ok
                  ? "border-wisp/35 bg-bg1 text-wisp-bright"
                  : "border-warn/40 bg-warn/10 text-warn-bright",
              )}
            >
              {p.restoreFeedback.text}
            </div>
          )}

          <p className="mt-3.5 font-mono text-[10px] uppercase leading-relaxed tracking-widest text-dim/70">
            {vpn ? t("settings.vpnApplyNote") : t("settings.restartNote")}
          </p>
        </div>
      </SheetContent>
    </Sheet>
  );
}
