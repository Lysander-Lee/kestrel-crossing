import {
  Activity,
  AlertCircle,
  Check,
  Copy,
  Edit3,
  Eye,
  KeyRound,
  Loader2,
  MoreHorizontal,
  PowerOff,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { RegionBadge } from "../components/RegionBadge";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import {
  formatGroupLabel,
  formatObservedTime,
  formatRelativeTimeLabel,
  formatRevision,
  getProtocolMeta,
} from "../lib/region";
import { DeviceItem, NodeItem, ToastTone } from "../types/api";

interface NodeDrawerProps {
  node: NodeItem | null;
  devices: DeviceItem[];
  isProbing: boolean;
  gateBlocked: boolean;
  lang: Locale;
  onClose: () => void;
  onEdit: (id: string) => void;
  onObserve: (id: string) => void;
  onProbe: (id: string) => void;
  onOpenLogs: (id: string) => void;
  onDelete: (id: string) => void;
  onCreatePlan: (id: string) => void;
  onUninstallPlan: (id: string) => void;
  onRotateServerKey?: (id: string) => void;
  onSyncRemote?: (id: string, acceptServerKeyChange: boolean) => Promise<void> | void;
  onRevokeRemote?: (
    id: string,
    target: { controllerId?: string; credentialId?: string; label: string }
  ) => void;
  onToast?: (msg: string, tone?: ToastTone) => void;
}

function parseProbeError(raw: string): { summary: string; hasDetails: boolean } {
  const trimmed = raw.trim();
  const cutTime = trimmed.indexOf(" (time=");
  const cutLine = trimmed.indexOf("\n");
  let cutIdx = -1;
  if (cutTime > 0 && cutLine > 0) cutIdx = Math.min(cutTime, cutLine);
  else if (cutTime > 0) cutIdx = cutTime;
  else if (cutLine > 0) cutIdx = cutLine;

  const summary = (cutIdx > 0 ? trimmed.slice(0, cutIdx) : trimmed).trim();
  const hasDetails = summary !== trimmed || trimmed.length > 68;
  return { summary, hasDetails };
}

export function NodeDrawer({
  node,
  devices,
  isProbing,
  gateBlocked,
  lang,
  onClose,
  onEdit,
  onObserve,
  onProbe,
  onOpenLogs,
  onDelete,
  onCreatePlan,
  onUninstallPlan,
  onRotateServerKey,
  onSyncRemote,
  onRevokeRemote,
  onToast,
}: NodeDrawerProps) {
  const [moreOpen, setMoreOpen] = useState(false);
  const [errorExpanded, setErrorExpanded] = useState(false);
  const [copiedField, setCopiedField] = useState<"ssh" | "fp" | null>(null);
  const [acceptKeyChange, setAcceptKeyChange] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const moreWrapRef = useRef<HTMLDivElement>(null);
  const copyTimerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    setMoreOpen(false);
    setErrorExpanded(false);
    setCopiedField(null);
    setAcceptKeyChange(false);
    setSyncing(false);
  }, [node?.id]);

  useEffect(() => {
    if (!moreOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (moreWrapRef.current && !moreWrapRef.current.contains(e.target as Node)) {
        setMoreOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMoreOpen(false);
    };
    document.addEventListener("click", onDocClick);
    document.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("click", onDocClick);
      document.removeEventListener("keydown", onEsc);
    };
  }, [moreOpen]);

  useEffect(() => {
    return () => {
      window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!node) return null;

  const copyText = (field: "ssh" | "fp", text: string, toastKey: string) => {
    if (!text) return;
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedField(field);
    window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedField((prev) => (prev === field ? null : prev));
    }, 1500);
    onToast?.(translate(lang, toastKey), "ok");
  };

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
  const subtitleColor = node.status === "blocked" ? "var(--warn)" : "var(--muted-foreground)";

  const sshAuthLabel =
    node.sshAuthMode === "password"
      ? translate(lang, "drawer.sshAuthPassword")
      : node.sshAuthMode === "custom-key"
        ? node.sshKeyPath || translate(lang, "drawer.sshAuthCustomKey")
        : translate(lang, "drawer.sshAuthManaged");

  const sshTarget = `${node.sshUser || (node.sshAuthMode === "managed-key" ? "pvm" : "root")}@${node.ip}:${node.sshPort || 22}`;
  const pMeta = getProtocolMeta(node.protocol);

  const rawExit = (node.exitIp || "").trim();
  const isExitIp = Boolean(
    rawExit &&
      rawExit !== "未测速" &&
      rawExit !== "Not probed" &&
      /^[0-9a-fA-F.:-]+$/.test(rawExit)
  );
  const observed = formatObservedTime(node.lastObserved, lang);
  const probeErr =
    node.probeError && node.latencyMs === null ? parseProbeError(node.probeError) : null;

  return (
    <aside className="w-[360px] shrink-0 py-6 pr-6 flex flex-col min-h-0 drawer-enter">
      <div className="panel-surface rounded-2xl flex-1 min-h-0 flex flex-col overflow-hidden">
        <div
          className="px-5 py-4 border-b flex items-start justify-between gap-2 shrink-0"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 min-w-0">
              <StatusBadge status={node.status} isProbing={isProbing} lang={lang} />
              <span className="text-[14px] font-semibold tracking-[-0.015em] truncate">
                {node.name}
              </span>
            </div>
            <div
              className="pl-7 mt-0.5 text-[11.5px] flex items-center gap-1.5 truncate"
              style={{ color: subtitleColor }}
            >
              <span className="truncate">{statusLabel}</span>
              <span aria-hidden="true">·</span>
              <span className="mono">{formatRevision(node.revision)}</span>
            </div>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => onEdit(node.id)}
              title={translate(lang, "nodes.action.edit")}
              aria-label={translate(lang, "nodes.action.edit")}
              className="icon-btn-sm btn-spring"
            >
              <Edit3 className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={onClose}
              title={translate(lang, "drawer.close")}
              aria-label={translate(lang, "drawer.close")}
              className="icon-btn-sm btn-spring"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div
          className="grid grid-cols-2 divide-x border-b shrink-0"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="px-5 py-3.5">
            <div className="text-[11px] font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "drawer.latency")}
            </div>
            <div className="mt-1 text-[20px] font-semibold tracking-[-0.02em] tabular-nums leading-none">
              {node.latencyMs !== null ? (
                <>
                  {node.latencyMs}
                  <span
                    className="text-[11.5px] font-normal ml-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    ms
                  </span>
                </>
              ) : (
                <span style={{ color: "var(--tertiary-foreground)" }}>--</span>
              )}
            </div>
          </div>
          <div className="px-5 py-3.5">
            <div className="text-[11px] font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "drawer.bandwidth")}
            </div>
            <div className="mt-1 text-[20px] font-semibold tracking-[-0.02em] tabular-nums leading-none">
              {node.bandwidthMbps !== null ? (
                <>
                  {node.bandwidthMbps.toFixed(1)}
                  <span
                    className="text-[11.5px] font-normal ml-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    Mbps
                  </span>
                </>
              ) : (
                <span style={{ color: "var(--tertiary-foreground)" }}>--</span>
              )}
            </div>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
          {node.remoteDrift?.hasDrift ? (
            <div
              className="rounded-xl border px-3.5 py-3 space-y-2 text-[11.5px]"
              style={{
                background: node.remoteDrift.serverKeyChanged
                  ? "color-mix(in srgb, var(--danger) 10%, var(--card))"
                  : "var(--warn-bg)",
                borderColor: node.remoteDrift.serverKeyChanged
                  ? "color-mix(in srgb, var(--danger) 32%, transparent)"
                  : "color-mix(in srgb, var(--warn) 28%, transparent)",
              }}
            >
              <div
                className="flex items-start gap-2 font-semibold leading-snug"
                style={{ color: node.remoteDrift.serverKeyChanged ? "var(--danger)" : "var(--warn)" }}
              >
                <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>
                  {translate(
                    lang,
                    node.remoteDrift.serverKeyChanged ? "drawer.driftKeyTitle" : "drawer.driftTitle"
                  )}
                </span>
              </div>
              <div className="space-y-1 pl-5 text-[11px] leading-relaxed" style={{ color: "var(--body-foreground)" }}>
                {node.remoteDrift.changes.map((c) => (
                  <div key={c.field} className="flex flex-wrap items-baseline gap-x-1.5 min-w-0">
                    <span className="mono text-[10.5px] font-medium shrink-0">{c.field}:</span>
                    <span className="mono text-[10.5px] break-all" style={{ color: "var(--muted-foreground)" }}>{c.local}</span>
                    <span style={{ color: "var(--tertiary-foreground)" }}>→</span>
                    <span className="mono text-[10.5px] font-semibold break-all">{c.remote}</span>
                  </div>
                ))}
              </div>
              {node.remoteDrift.serverKeyChanged ? (
                <label className="flex items-start gap-2 pl-5 pt-0.5 cursor-pointer select-none text-[11px]">
                  <input
                    type="checkbox"
                    checked={acceptKeyChange}
                    onChange={(e) => setAcceptKeyChange(e.target.checked)}
                    className="mt-0.5 accent-[#e5484d]"
                  />
                  <span style={{ color: "var(--body-foreground)" }}>
                    {translate(lang, "drawer.driftAcceptKey")}
                  </span>
                </label>
              ) : null}
              {onSyncRemote ? (
                <div className="pl-5 pt-0.5">
                  <button
                    type="button"
                    disabled={syncing || (node.remoteDrift.serverKeyChanged && !acceptKeyChange)}
                    onClick={async () => {
                      setSyncing(true);
                      try {
                        await onSyncRemote(node.id, acceptKeyChange);
                      } finally {
                        setSyncing(false);
                      }
                    }}
                    className="btn-spring px-3 py-1 rounded-full text-[11px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-45 disabled:cursor-not-allowed"
                    style={{
                      background: node.remoteDrift.serverKeyChanged ? "var(--danger)" : "var(--accent)",
                    }}
                  >
                    <RefreshCw className={`w-3 h-3 ${syncing ? "spin-slow" : ""}`} />
                    <span>{translate(lang, syncing ? "drawer.syncing" : "drawer.syncRemoteBtn")}</span>
                  </button>
                </div>
              ) : null}
            </div>
          ) : null}

          {probeErr ? (
            <div
              className="rounded-xl border px-3 py-2.5 text-[11.5px]"
              style={{
                background: "var(--warn-bg)",
                borderColor: "color-mix(in srgb, var(--warn) 24%, transparent)",
              }}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2 min-w-0" style={{ color: "var(--warn)" }}>
                  <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <div className="min-w-0 leading-snug">
                    <span className="font-medium">{translate(lang, "drawer.probeFailedTitle")}：</span>
                    <span className="break-words">{probeErr.summary}</span>
                  </div>
                </div>
                {probeErr.hasDetails ? (
                  <button
                    type="button"
                    onClick={() => setErrorExpanded((v) => !v)}
                    className="text-[11px] font-medium shrink-0 hover:underline"
                    style={{ color: "var(--warn)" }}
                  >
                    {translate(lang, errorExpanded ? "drawer.hideDetail" : "drawer.showDetail")}
                  </button>
                ) : null}
              </div>
              <div className="mt-2 pl-5 flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onObserve(node.id)}
                  className="btn-spring px-2.5 py-0.5 rounded-md border text-[10.5px] font-medium"
                  style={{
                    background: "var(--card)",
                    borderColor: "color-mix(in srgb, var(--warn) 28%, transparent)",
                    color: "var(--warn)",
                  }}
                >
                  {translate(lang, "drawer.probeObserveHint")}
                </button>
              </div>
              {errorExpanded && node.probeError ? (
                <div
                  className="mt-2 pt-2 border-t mono text-[10.5px] leading-relaxed break-all"
                  style={{
                    color: "var(--body-foreground)",
                    borderColor: "color-mix(in srgb, var(--warn) 20%, transparent)",
                  }}
                >
                  {node.probeError}
                </div>
              ) : null}
            </div>
          ) : null}

          <section>
            <div
              className="text-[11px] font-medium mb-1"
              style={{ color: "var(--tertiary-foreground)" }}
            >
              {translate(lang, "drawer.sectionNetwork")}
            </div>
            <div className="divide-y text-[12px]" style={{ borderColor: "var(--divider)" }}>
              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.protocol")}
                </span>
                <span
                  className="px-2 py-0.5 rounded-md text-[11px] font-semibold"
                  style={{ background: pMeta.bg, color: pMeta.color }}
                >
                  {pMeta.full} · {node.port || 51820}
                </span>
              </div>

              {node.sni ? (
                <div className="py-2 flex items-center justify-between gap-3">
                  <span style={{ color: "var(--muted-foreground)" }}>
                    {translate(lang, "drawer.sni")}
                  </span>
                  <span className="mono text-[11.5px] font-medium truncate">{node.sni}</span>
                </div>
              ) : null}

              <div className="py-2 flex items-center justify-between gap-3">
                <span className="shrink-0" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.region")}
                </span>
                <span className="font-medium min-w-0">
                  <RegionBadge region={node.region} codeHint={node.countryCode} lang={lang} />
                </span>
              </div>

              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.egress")}
                </span>
                {isExitIp ? (
                  <span className="mono text-[11.5px] font-medium">{rawExit}</span>
                ) : (
                  <span style={{ color: "var(--tertiary-foreground)" }}>
                    {formatRelativeTimeLabel(rawExit || "未测速", lang)}
                  </span>
                )}
              </div>

              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.source")}
                </span>
                <span className="mono text-[11.5px]">{node.sourceCidr}</span>
              </div>

              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.snat")}
                </span>
                <span>{translate(lang, node.snat ? "drawer.snatEnabled" : "drawer.snatDisabled")}</span>
              </div>
            </div>
          </section>

          <section>
            <div
              className="text-[11px] font-medium mb-1"
              style={{ color: "var(--tertiary-foreground)" }}
            >
              {translate(lang, "drawer.sectionSsh")}
            </div>
            <div className="divide-y text-[12px]" style={{ borderColor: "var(--divider)" }}>
              <div className="py-2 flex items-center justify-between gap-3">
                <span className="shrink-0" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.ssh")}
                </span>
                <button
                  type="button"
                  onClick={() => copyText("ssh", sshTarget, "drawer.copiedSsh")}
                  title={translate(lang, "drawer.copySsh")}
                  className="inline-flex items-center gap-1.5 min-w-0 hover:opacity-80 transition-opacity"
                >
                  <span className="mono text-[11.5px] truncate">{sshTarget}</span>
                  {copiedField === "ssh" ? (
                    <Check className="w-3 h-3 shrink-0" style={{ color: "var(--ok)" }} />
                  ) : (
                    <Copy
                      className="w-3 h-3 shrink-0"
                      style={{ color: "var(--tertiary-foreground)" }}
                    />
                  )}
                </button>
              </div>

              <div className="py-2 flex items-center justify-between gap-3">
                <span className="shrink-0" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.sshAuth")}
                </span>
                <span
                  className={`truncate text-right ${node.sshAuthMode === "custom-key" ? "mono text-[11.5px]" : ""}`}
                  title={sshAuthLabel}
                >
                  {sshAuthLabel}
                </span>
              </div>

              <div className="py-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span style={{ color: "var(--muted-foreground)" }}>
                    {translate(lang, "drawer.hostFp")}
                  </span>
                  {node.hostFp ? (
                    <button
                      type="button"
                      onClick={() => copyText("fp", node.hostFp, "drawer.copiedHostFp")}
                      title={translate(lang, "drawer.copyHostFp")}
                      aria-label={translate(lang, "drawer.copyHostFp")}
                      className="inline-flex items-center gap-1 hover:opacity-80 transition-opacity"
                      style={{
                        color: copiedField === "fp" ? "var(--ok)" : "var(--tertiary-foreground)",
                      }}
                    >
                      {copiedField === "fp" ? (
                        <Check className="w-3 h-3" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                    </button>
                  ) : null}
                </div>
                <div
                  className="mono break-all text-[10.5px] leading-relaxed"
                  title={node.hostFp}
                  style={{ color: "var(--body-foreground)" }}
                >
                  {node.hostFp || "--"}
                </div>
              </div>
            </div>
          </section>

          <section>
            <div
              className="text-[11px] font-medium mb-1"
              style={{ color: "var(--tertiary-foreground)" }}
            >
              {translate(lang, "drawer.sectionMeta")}
            </div>
            <div className="divide-y text-[12px]" style={{ borderColor: "var(--divider)" }}>
              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.observed")}
                </span>
                <span className="tabular-nums" title={observed.title}>
                  {observed.label}
                </span>
              </div>

              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.devices")}
                </span>
                <span className="tabular-nums">
                  {translate(lang, "drawer.devicesCount", { count: boundDevices })}
                </span>
              </div>

              <div className="py-2 flex items-center justify-between gap-3">
                <span style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "drawer.group")}
                </span>
                <span
                  className="px-2 py-0.5 rounded-md text-[11px] font-medium"
                  style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                >
                  {formatGroupLabel(node.group, lang)}
                </span>
              </div>
            </div>
          </section>

          {node.remoteControllers && node.remoteControllers.length > 0 ? (
            <section>
              <div
                className="text-[11px] font-medium mb-1.5"
                style={{ color: "var(--tertiary-foreground)" }}
              >
                {translate(lang, "drawer.sectionControllers")} ({node.remoteControllers.length})
              </div>
              <div className="space-y-2">
                {node.remoteControllers.map((ctrl) => (
                  <div
                    key={ctrl.id}
                    className="rounded-xl border px-3 py-2 text-[11.5px] space-y-1.5"
                    style={{ background: "var(--hover)", borderColor: "var(--border)" }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="font-semibold truncate">{ctrl.label}</span>
                        {ctrl.isSelf ? (
                          <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            {translate(lang, "drawer.selfBadge")}
                          </span>
                        ) : null}
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {(ctrl.credentialCount ?? ctrl.credentials.length) > 0 ? (
                          <span
                            className="text-[10.5px] tabular-nums px-1.5 py-0.5 rounded"
                            style={{ background: "var(--badge-bg)", color: "var(--muted-foreground)" }}
                          >
                            {ctrl.credentialCount ?? ctrl.credentials.length}
                          </span>
                        ) : null}
                        {!ctrl.isSelf && onRevokeRemote ? (
                          <button
                            type="button"
                            disabled={gateBlocked}
                            onClick={() =>
                              onRevokeRemote(node.id, { controllerId: ctrl.id, label: ctrl.label })
                            }
                            className="btn-spring text-[10.5px] font-medium px-1.5 py-0.5 rounded hover:underline disabled:opacity-40"
                            style={{ color: "var(--danger)" }}
                          >
                            {translate(lang, "drawer.revokeControllerBtn")}
                          </button>
                        ) : null}
                      </div>
                    </div>
                    {ctrl.credentials.length > 0 ? (
                      <div className="space-y-1 pt-1 border-t" style={{ borderColor: "var(--divider)" }}>
                        {ctrl.credentials.map((cred) => (
                          <div key={cred.id} className="flex items-center justify-between gap-2 text-[11px]">
                            <div className="min-w-0 truncate" style={{ color: "var(--body-foreground)" }}>
                              <span>{cred.name}</span>
                              {cred.allowedIps ? (
                                <span className="ml-1.5 mono text-[10px]" style={{ color: "var(--tertiary-foreground)" }}>
                                  {cred.allowedIps}
                                </span>
                              ) : null}
                            </div>
                            {!ctrl.isSelf && onRevokeRemote ? (
                              <button
                                type="button"
                                disabled={gateBlocked}
                                onClick={() =>
                                  onRevokeRemote(node.id, { credentialId: cred.id, label: cred.name })
                                }
                                className="btn-spring shrink-0 text-[10px] hover:underline disabled:opacity-40"
                                style={{ color: "var(--warn)" }}
                              >
                                {translate(lang, "drawer.revokeCredBtn")}
                              </button>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            </section>
          ) : null}
        </div>

        <div
          className="relative px-4 py-3 border-t flex items-center justify-between gap-2 shrink-0"
          style={{ borderColor: "var(--border)", background: "var(--hover)" }}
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
              {isProbing ? (
                <Loader2 className="w-3.5 h-3.5 spin-slow" />
              ) : (
                <Activity className="w-3.5 h-3.5" />
              )}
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

            <span
              className="w-px h-4 mx-0.5"
              style={{ background: "var(--border-strong)" }}
              aria-hidden="true"
            />

            <div ref={moreWrapRef} className="relative inline-flex">
              <button
                type="button"
                onClick={() => setMoreOpen((v) => !v)}
                aria-expanded={moreOpen}
                aria-haspopup="menu"
                title={translate(lang, "drawer.moreActions")}
                aria-label={translate(lang, "drawer.moreActions")}
                className="icon-btn btn-spring"
              >
                <MoreHorizontal className="w-3.5 h-3.5" />
              </button>

              {moreOpen ? (
                <div
                  role="menu"
                  className="absolute left-0 bottom-[calc(100%+8px)] w-[212px] rounded-xl sheet-glass p-1.5 z-30 sheet-enter space-y-0.5"
                >
                  {onRotateServerKey ? (
                    <button
                      type="button"
                      role="menuitem"
                      disabled={gateBlocked}
                      onClick={() => {
                        setMoreOpen(false);
                        onRotateServerKey(node.id);
                      }}
                      className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-[12px] font-medium text-left btn-spring hover:bg-[var(--surface-subtle)] disabled:opacity-40 disabled:cursor-not-allowed"
                      style={{ color: "var(--body-foreground)" }}
                    >
                      <KeyRound className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{translate(lang, "drawer.rotateServerKeyBtn")}</span>
                    </button>
                  ) : null}
                  <button
                    type="button"
                    role="menuitem"
                    disabled={gateBlocked}
                    onClick={() => {
                      setMoreOpen(false);
                      onUninstallPlan(node.id);
                    }}
                    className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-[12px] font-medium text-left btn-spring hover:bg-[var(--surface-subtle)] disabled:opacity-40 disabled:cursor-not-allowed"
                    style={{ color: "var(--warn)" }}
                  >
                    <PowerOff className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{translate(lang, "drawer.uninstallBtn")}</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setMoreOpen(false);
                      onDelete(node.id);
                    }}
                    className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-[12px] font-medium text-left btn-spring hover:bg-[var(--surface-subtle)]"
                    style={{ color: "var(--danger)" }}
                  >
                    <Trash2 className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{translate(lang, "drawer.removeBtn")}</span>
                  </button>
                </div>
              ) : null}
            </div>
          </div>

          <button
            type="button"
            disabled={gateBlocked}
            onClick={() => onCreatePlan(node.id)}
            className="btn-spring px-4 h-8 rounded-full text-[12px] font-semibold text-white whitespace-nowrap disabled:opacity-45 disabled:cursor-not-allowed"
            style={{ background: "var(--accent)" }}
          >
            {translate(lang, gateBlocked ? "drawer.gateLocked" : "drawer.planDeploy")}
          </button>
        </div>
      </div>
    </aside>
  );
}
