import {
  Activity,
  Archive,
  ArrowRight,
  Eye,
  Globe,
  Loader2,
  Lock,
  Monitor,
  PowerOff,
  Shield,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { RegionBadge } from "../components/RegionBadge";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { formatRevision, getProtocolMeta } from "../lib/region";
import { DeviceItem, NodeItem } from "../types/api";

interface NodeDrawerProps {
  node: NodeItem | null;
  devices: DeviceItem[];
  isProbing: boolean;
  gateBlocked: boolean;
  lang: Locale;
  onClose: () => void;
  onObserve: (id: string) => void;
  onProbe: (id: string) => void;
  onOpenLogs: (id: string) => void;
  onDelete: (id: string) => void;
  onCreatePlan: (id: string) => void;
  onUninstallPlan: (id: string) => void;
}

export function NodeDrawer({
  node,
  devices,
  isProbing,
  gateBlocked,
  lang,
  onClose,
  onObserve,
  onProbe,
  onOpenLogs,
  onDelete,
  onCreatePlan,
  onUninstallPlan,
}: NodeDrawerProps) {
  if (!node) return null;

  const boundDevices = devices.filter(
    (d) =>
      d.status !== "revoked" &&
      (Array.isArray(d.nodeIds) ? d.nodeIds.includes(node.id) : d.nodeId === node.id)
  ).length;
  const statusLabel =
    node.status === "ok"
      ? translate(lang, "drawer.healthy")
      : node.status === "blocked"
        ? translate(lang, "drawer.blocked")
        : translate(lang, "drawer.partial");
  const statusColor =
    node.status === "ok" ? "var(--ok)" : node.status === "blocked" ? "var(--warn)" : "var(--muted-foreground)";
  const sshAuthLabel =
    node.sshAuthMode === "password"
      ? translate(lang, "drawer.sshAuthPassword")
      : node.sshAuthMode === "custom-key"
        ? node.sshKeyPath || translate(lang, "drawer.sshAuthCustomKey")
        : translate(lang, "drawer.sshAuthManaged");
  const pMeta = getProtocolMeta(node.protocol);

  return (
    <aside
      className="w-[332px] shrink-0 border-l glass-overlay flex flex-col drawer-enter overflow-y-auto"
      style={{ borderColor: "var(--border)" }}
    >
      <div
        className="px-5 py-4 border-b flex items-center justify-between gap-2 shrink-0"
        style={{ borderColor: "var(--border)" }}
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <StatusBadge status={node.status} isProbing={isProbing} lang={lang} />
            <span className="text-[14px] font-semibold tracking-[-0.015em] truncate">{node.name}</span>
          </div>
          <div className="mt-0.5 text-[11.5px] font-medium" style={{ color: statusColor }}>
            {statusLabel} · {formatRevision(node.revision)}
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          title={translate(lang, "drawer.close")}
          aria-label={translate(lang, "drawer.close")}
          className="icon-btn-sm rounded-full btn-spring"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>

      <div className="p-5 space-y-5 flex-1 overflow-y-auto">
        <div className="grid grid-cols-2 gap-3 pb-4 border-b" style={{ borderColor: "var(--border)" }}>
          <div>
            <div className="text-[11px]" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "drawer.latency")}
            </div>
            <div className="mt-0.5 text-[22px] font-semibold tracking-[-0.02em] tabular-nums">
              {node.latencyMs !== null ? (
                <>
                  {node.latencyMs}
                  <span className="text-[12px] font-normal ml-1" style={{ color: "var(--muted-foreground)" }}>
                    ms
                  </span>
                </>
              ) : (
                "--"
              )}
            </div>
          </div>
          <div>
            <div className="text-[11px]" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "drawer.bandwidth")}
            </div>
            <div className="mt-0.5 text-[22px] font-semibold tracking-[-0.02em] tabular-nums">
              {node.bandwidthMbps !== null ? (
                <>
                  {node.bandwidthMbps.toFixed(1)}
                  <span className="text-[12px] font-normal ml-1" style={{ color: "var(--muted-foreground)" }}>
                    Mbps
                  </span>
                </>
              ) : (
                "--"
              )}
            </div>
          </div>
        </div>

        <div className="space-y-3 text-[12px]">
          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Shield className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.protocol")}</span>
            </span>
            <span
              className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
              style={{ background: pMeta.bg, color: pMeta.color }}
            >
              {pMeta.full} · {node.port || 51820}
            </span>
          </div>

          {node.sni ? (
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
                <Lock className="w-3.5 h-3.5" />
                <span>{translate(lang, "drawer.sni")}</span>
              </span>
              <span className="mono font-medium truncate">{node.sni}</span>
            </div>
          ) : null}

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Globe className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.region")}</span>
            </span>
            <span className="font-medium">
              <RegionBadge region={node.region} codeHint={node.countryCode} lang={lang} />
            </span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Activity className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.egress")}</span>
            </span>
            <span className="mono font-medium">{node.exitIp}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Shield className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.source")}</span>
            </span>
            <span className="mono">{node.sourceCidr}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Terminal className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.ssh")}</span>
            </span>
            <span className="mono">
              {node.sshUser || (node.sshAuthMode === "managed-key" ? "pvm" : "root")}@{node.ip}:{node.sshPort || 22}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 shrink-0" style={{ color: "var(--muted-foreground)" }}>
              <Lock className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.sshAuth")}</span>
            </span>
            <span className="mono truncate text-right" title={sshAuthLabel}>
              {sshAuthLabel}
            </span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <ArrowRight className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.snat")}</span>
            </span>
            <span>{translate(lang, node.snat ? "drawer.snatEnabled" : "drawer.snatDisabled")}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Eye className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.observed")}</span>
            </span>
            <span className="tabular-nums">{node.lastObserved}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Monitor className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.devices")}</span>
            </span>
            <span className="tabular-nums">{translate(lang, "drawer.devicesCount", { count: boundDevices })}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
              <Archive className="w-3.5 h-3.5" />
              <span>{translate(lang, "drawer.group")}</span>
            </span>
            <span
              className="px-2 py-0.5 rounded-full text-[11px] font-medium"
              style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
            >
              {(node.group || "").trim() || translate(lang, "common.ungrouped")}
            </span>
          </div>
        </div>

        <div
          className="pt-3 border-t text-[11px] space-y-1"
          style={{ borderColor: "var(--border)", color: "var(--tertiary-foreground)" }}
        >
          <div>{translate(lang, "drawer.hostFp")}</div>
          <div className="mono break-all text-[10.5px] leading-snug" title={node.hostFp} style={{ color: "var(--body-foreground)" }}>
            {node.hostFp}
          </div>
        </div>

        {node.probeError && node.latencyMs === null ? (
          <div className="p-2.5 rounded-xl text-[11px] leading-relaxed" style={{ background: "var(--warn-bg)", color: "var(--warn)" }}>
            {translate(lang, "drawer.probeError", { error: node.probeError })}
          </div>
        ) : null}
      </div>

      <div
        className="px-5 py-3.5 border-t flex items-center justify-between gap-2 shrink-0"
        style={{ borderColor: "var(--border)", background: "var(--surface-footer)" }}
      >
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => onObserve(node.id)}
            title={translate(lang, "drawer.observeBtn")}
            aria-label={translate(lang, "drawer.observeBtn")}
            className="icon-btn btn-spring"
          >
            <Eye className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onProbe(node.id)}
            title={translate(lang, "nodes.action.probe")}
            aria-label={translate(lang, "nodes.action.probe")}
            className="icon-btn btn-spring"
            style={{ color: "var(--accent)" }}
          >
            {isProbing ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <Activity className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={() => onOpenLogs(node.id)}
            title={translate(lang, "drawer.logsBtn")}
            aria-label={translate(lang, "drawer.logsBtn")}
            className="icon-btn btn-spring"
          >
            <Terminal className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            disabled={gateBlocked}
            onClick={() => onUninstallPlan(node.id)}
            title={translate(lang, "drawer.uninstallBtn")}
            aria-label={translate(lang, "drawer.uninstallBtn")}
            className="icon-btn btn-spring disabled:opacity-40 disabled:cursor-not-allowed"
            style={{ color: "var(--warn)" }}
          >
            <PowerOff className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onDelete(node.id)}
            title={translate(lang, "drawer.removeBtn")}
            aria-label={translate(lang, "drawer.removeBtn")}
            className="icon-btn btn-spring"
            style={{ color: "var(--danger)" }}
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        </div>
        <button
          type="button"
          disabled={gateBlocked}
          onClick={() => onCreatePlan(node.id)}
          className="btn-spring px-3.5 h-8 rounded-full text-[12px] font-semibold text-white disabled:opacity-45 disabled:cursor-not-allowed"
          style={{ background: "var(--accent)" }}
        >
          {translate(lang, gateBlocked ? "drawer.gateLocked" : "drawer.planDeploy")}
        </button>
      </div>
    </aside>
  );
}
