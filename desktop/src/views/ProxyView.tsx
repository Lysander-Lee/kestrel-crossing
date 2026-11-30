import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRightLeft,
  ArrowUp,
  Check,
  ChevronDown,
  Cpu,
  Download,
  Gauge,
  Globe,
  Layers,
  Loader2,
  Power,
  RefreshCw,
  Search,
  Settings,
  Shield,
  Terminal,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { FlagIcon } from "../components/RegionBadge";
import { Locale, translate } from "../i18n";
import { getProtocolMeta, resolveRegionMeta } from "../lib/region";
import {
  DeviceItem,
  NodeItem,
  ProxyConnectionItem,
  ProxyStatusSnapshot,
} from "../types/api";

interface ProxyViewProps {
  proxy: ProxyStatusSnapshot | null;
  nodes: NodeItem[];
  devices: DeviceItem[];
  busy: boolean;
  installingCore: boolean;
  probingAll: boolean;
  probingNodes: Record<string, boolean>;
  connections: ProxyConnectionItem[];
  connectionsLoading: boolean;
  isMac: boolean;
  lang: Locale;
  onStart: () => void;
  onStop: () => void;
  onReload: () => void;
  onUpdateSettings: (patch: Record<string, unknown>) => Promise<void>;
  onSetTakeover: (target: "sysproxy" | "tun", enabled: boolean) => Promise<void>;
  onRelaunchElevated: () => Promise<void>;
  onSelectProxy: (group: string, name: string) => void;
  onTestDelay: (group: string) => Promise<void>;
  onProbeAll: () => void;
  onProbeNode: (nodeId: string, speedTest?: boolean) => void;
  onRefreshConnections: () => void;
  onCloseConnections: (id?: string) => void;
  onInstallCore: () => void;
  onCopyTerminalCommand: () => void;
  onOpenRouting: () => void;
  onOpenProxySettings: () => void;
}

type ProxySubTab = "outbounds" | "connections";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatRate(bps: number): string {
  if (bps < 1024) return `${bps} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function delayTone(ms: number | null): string {
  if (ms === null || ms <= 0) return "var(--tertiary-foreground)";
  if (ms < 160) return "var(--ok)";
  if (ms < 360) return "var(--warn)";
  return "var(--danger)";
}

export function ProxyView({
  proxy,
  nodes,
  devices,
  busy,
  installingCore,
  probingAll,
  probingNodes,
  connections,
  connectionsLoading,
  isMac,
  lang,
  onStart,
  onStop,
  onReload,
  onUpdateSettings,
  onSetTakeover,
  onRelaunchElevated,
  onSelectProxy,
  onTestDelay,
  onProbeAll,
  onProbeNode,
  onRefreshConnections,
  onCloseConnections,
  onInstallCore,
  onCopyTerminalCommand,
  onOpenRouting,
  onOpenProxySettings,
}: ProxyViewProps) {
  const [subTab, setSubTab] = useState<ProxySubTab>("outbounds");
  const [testingGroup, setTestingGroup] = useState<string | null>(null);
  const [connFilter, setConnFilter] = useState("");
  const [identityMenuOpen, setIdentityMenuOpen] = useState(false);
  const [elevatePromptOpen, setElevatePromptOpen] = useState(false);
  const [relaunching, setRelaunching] = useState(false);
  const identityMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (subTab === "connections" && proxy?.running) {
      onRefreshConnections();
    }
  }, [subTab, proxy?.running]);

  useEffect(() => {
    if (!identityMenuOpen) return;
    const onClick = (e: MouseEvent) => {
      if (identityMenuRef.current && !identityMenuRef.current.contains(e.target as Node)) {
        setIdentityMenuOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setIdentityMenuOpen(false);
    };
    document.addEventListener("click", onClick);
    document.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("click", onClick);
      document.removeEventListener("keydown", onEsc);
    };
  }, [identityMenuOpen]);

  const running = Boolean(proxy?.running);
  const sysProxyLive = running && Boolean(proxy?.system_proxy_active);
  const tunLive = running && Boolean(proxy?.tun_active);
  const isElevated = Boolean(proxy?.is_elevated ?? proxy?.core.is_elevated);
  const mode = proxy?.mode ?? "rule";
  const activeDevices = useMemo(
    () => devices.filter((d) => d.status !== "revoked"),
    [devices]
  );

  // Map Mihomo proxy name (which matches node.id or node.name) -> NodeItem for country flag / region / protocol / speed
  const nodeLookup = useMemo(() => {
    const map = new Map<string, NodeItem>();
    for (const n of nodes) {
      map.set(n.id, n);
      map.set(n.name, n);
    }
    return map;
  }, [nodes]);

  const mainGroup = useMemo(
    () => proxy?.groups.find((g) => g.name === "Personal VPN") ?? null,
    [proxy?.groups]
  );

  // Only show extra user-selectable scenario/service groups (hide internal "自动测速" / "分组 ·" duplicates)
  const extraGroups = useMemo(
    () =>
      (proxy?.groups ?? []).filter(
        (g) =>
          g.selectable &&
          g.name !== "Personal VPN" &&
          g.name !== "自动测速" &&
          !g.name.startsWith("分组 ·")
      ),
    [proxy?.groups]
  );

  // Unified live delay lookup from Mihomo runtime so Hero and Cards always agree
  const liveDelayMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const grp of proxy?.groups ?? []) {
      for (const mem of grp.members) {
        if (mem.delay_ms && mem.delay_ms > 0) {
          map.set(mem.name, mem.delay_ms);
        }
      }
    }
    return map;
  }, [proxy?.groups]);

  const activeNodeRecord = useMemo(() => {
    if (proxy?.active_node) {
      const hit = nodeLookup.get(proxy.active_node);
      if (hit) return hit;
    }
    const saved = proxy?.settings.selected_choices?.["Personal VPN"];
    if (saved) {
      const hit = nodeLookup.get(saved);
      if (hit) return hit;
    }
    return nodes[0] || null;
  }, [proxy?.active_node, proxy?.settings.selected_choices, nodeLookup, nodes]);

  const activeSelectionName = useMemo(() => {
    if (running && mainGroup?.now) return mainGroup.now;
    const saved = proxy?.settings.selected_choices?.["Personal VPN"];
    if (saved) return saved;
    return nodes.length > 1 ? "自动测速" : activeNodeRecord?.id ?? "";
  }, [running, mainGroup?.now, proxy?.settings.selected_choices, nodes.length, activeNodeRecord?.id]);

  const activeLatencyMs = useMemo(() => {
    if (activeNodeRecord) {
      const live = liveDelayMap.get(activeNodeRecord.id) ?? liveDelayMap.get(activeNodeRecord.name);
      if (live) return live;
      if (activeNodeRecord.latencyMs) return activeNodeRecord.latencyMs;
    }
    return null;
  }, [activeNodeRecord, liveDelayMap]);

  const activeRegion = activeNodeRecord
    ? resolveRegionMeta(activeNodeRecord.region, activeNodeRecord.countryCode, lang)
    : null;
  const activeProto = activeNodeRecord ? getProtocolMeta(activeNodeRecord.protocol) : null;
  const activeNodeProbing = activeNodeRecord ? Boolean(probingNodes[activeNodeRecord.id]) : false;

  const selectedIdentityLabel = useMemo(() => {
    const devId = proxy?.settings.identity_device_id;
    if (!devId) return translate(lang, "proxy.identity.default");
    const found = activeDevices.find((d) => d.id === devId);
    return found ? found.name : devId;
  }, [proxy?.settings.identity_device_id, activeDevices, lang]);

  const filteredConnections = useMemo(() => {
    const q = connFilter.trim().toLowerCase();
    if (!q) return connections;
    return connections.filter(
      (c) =>
        c.target.toLowerCase().includes(q) ||
        c.rule.toLowerCase().includes(q) ||
        c.rule_payload.toLowerCase().includes(q) ||
        c.chains.some((ch) => ch.toLowerCase().includes(q))
    );
  }, [connections, connFilter]);

  const handleTestDelay = async (group: string) => {
    setTestingGroup(group);
    try {
      await onTestDelay(group);
    } finally {
      setTestingGroup(null);
    }
  };

  const modes: Array<{ key: "rule" | "global" | "direct"; label: string }> = [
    { key: "rule", label: translate(lang, "proxy.mode.rule") },
    { key: "global", label: translate(lang, "proxy.mode.global") },
    { key: "direct", label: translate(lang, "proxy.mode.direct") },
  ];

  const renderOutboundCard = (opts: {
    key: string;
    name: string;
    selected: boolean;
    selectable: boolean;
    delayMs: number | null;
    node?: NodeItem;
    onClick?: () => void;
  }) => {
    const { key, name, selected, selectable, delayMs, node, onClick } = opts;
    const reg = node ? resolveRegionMeta(node.region, node.countryCode, lang) : null;
    const proto = node ? getProtocolMeta(node.protocol) : null;
    const effectiveDelay = delayMs ?? node?.latencyMs ?? null;
    const isDirect = name === "DIRECT";
    const isAuto = name === "自动测速" || name.startsWith("分组 ·");

    return (
      <button
        key={key}
        type="button"
        disabled={!selectable}
        onClick={onClick}
        className="rounded-xl border px-3 py-2.5 text-left transition-all disabled:cursor-default space-y-1.5"
        style={{
          background: selected ? "var(--accent-soft)" : "var(--background)",
          borderColor: selected ? "rgba(0, 113, 227, 0.38)" : "var(--border)",
        }}
      >
        <div className="flex items-center justify-between gap-1.5">
          <div className="flex items-center gap-1.5 min-w-0">
            {reg ? (
              <FlagIcon code={reg.code} />
            ) : isDirect ? (
              <ArrowRightLeft className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted-foreground)" }} />
            ) : isAuto ? (
              <Zap className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
            ) : (
              <Globe className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted-foreground)" }} />
            )}
            <span
              className="text-[12.5px] font-semibold truncate"
              style={{ color: selected ? "var(--accent)" : "var(--foreground)" }}
            >
              {node?.name || name}
            </span>
          </div>
          {selected ? (
            <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
          ) : null}
        </div>

        <div className="flex items-center justify-between gap-2 text-[11px]">
          <div className="flex items-center gap-1.5 min-w-0">
            <span className="truncate" style={{ color: "var(--muted-foreground)" }}>
              {reg
                ? reg.label
                : isDirect
                  ? translate(lang, "proxy.card.direct")
                  : isAuto
                    ? translate(lang, "proxy.card.auto")
                    : "Proxy"}
            </span>
            {proto ? (
              <span
                className="text-[9.5px] px-1 py-0.2 rounded font-semibold shrink-0"
                style={{ background: proto.bg, color: proto.color }}
              >
                {proto.short}
              </span>
            ) : null}
          </div>

          <div className="flex items-center gap-1.5 font-mono tabular-nums shrink-0">
            {node?.bandwidthMbps ? (
              <span style={{ color: "var(--muted-foreground)" }}>
                {node.bandwidthMbps.toFixed(1)}M
              </span>
            ) : null}
            <span style={{ color: delayTone(effectiveDelay) }}>
              {effectiveDelay ? `${effectiveDelay}ms` : "—"}
            </span>
          </div>
        </div>
      </button>
    );
  };

  return (
    <div className="space-y-4">
      {/* Unified Proxy Control Deck (Row 1: Active Exit & Mode | Row 2: Takeover Strip ready for TUN + Speed) */}
      <section className="panel-surface rounded-2xl overflow-hidden divide-y" style={{ borderColor: "var(--border)" }}>
        {/* Row 1: Primary Connection & Current Exit Identity */}
        <div className="px-4 py-3.5 flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              disabled={busy || (!running && !proxy?.core.available)}
              onClick={running ? onStop : onStart}
              className="btn-spring w-10 h-10 rounded-xl flex items-center justify-center shrink-0 transition-colors disabled:opacity-45"
              style={{
                background: running ? "var(--ok)" : "var(--accent)",
                color: "#fff",
              }}
              title={running ? translate(lang, "proxy.action.stop") : translate(lang, "proxy.action.start")}
            >
              {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Power className="w-4 h-4" />}
            </button>

            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                {activeRegion ? <FlagIcon code={activeRegion.code} /> : null}
                <span className="text-[14px] font-semibold tracking-[-0.015em] truncate">
                  {activeNodeRecord
                    ? activeNodeRecord.name
                    : running
                      ? proxy?.active_node || translate(lang, "proxy.hero.running")
                      : translate(lang, "proxy.hero.stopped")}
                </span>
                {activeRegion ? (
                  <span className="text-[12px] font-medium" style={{ color: "var(--muted-foreground)" }}>
                    {activeRegion.label}
                  </span>
                ) : null}
                {activeProto ? (
                  <span
                    className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                    style={{ background: activeProto.bg, color: activeProto.color }}
                  >
                    {activeProto.short}
                  </span>
                ) : null}
                <span
                  className="text-[11px] font-semibold px-2 py-0.5 rounded-full shrink-0"
                  style={{
                    background: running ? "var(--ok-bg)" : "var(--background)",
                    color: running ? "var(--ok)" : "var(--muted-foreground)",
                  }}
                >
                  {running ? translate(lang, "proxy.hero.running") : translate(lang, "proxy.hero.stopped")}
                </span>
              </div>

              <div
                className="mt-1 text-[11.5px] font-mono tabular-nums flex items-center gap-2 flex-wrap"
                style={{ color: "var(--muted-foreground)" }}
              >
                <span>127.0.0.1:{proxy?.mixed_port ?? 7897}</span>
                {activeLatencyMs ? (
                  <>
                    <span>·</span>
                    <span style={{ color: delayTone(activeLatencyMs) }}>
                      {activeLatencyMs}ms
                    </span>
                  </>
                ) : null}
                {activeNodeRecord?.bandwidthMbps ? (
                  <>
                    <span>·</span>
                    <span>{activeNodeRecord.bandwidthMbps.toFixed(1)} Mbps</span>
                  </>
                ) : null}
                {activeNodeRecord?.exitIp ? (
                  <>
                    <span>·</span>
                    <span>{activeNodeRecord.exitIp}</span>
                  </>
                ) : null}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 ml-auto">
            <div className="seg-group">
              {modes.map((m) => (
                <button
                  key={m.key}
                  type="button"
                  disabled={busy}
                  onClick={() => onUpdateSettings({ mode: m.key })}
                  className={`seg-btn btn-spring ${mode === m.key ? "active" : ""}`}
                >
                  {m.label}
                </button>
              ))}
            </div>

            {activeNodeRecord ? (
              <button
                type="button"
                disabled={activeNodeProbing || probingAll}
                onClick={() => onProbeNode(activeNodeRecord.id, true)}
                className="btn-spring h-8 px-2.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-1.5 disabled:opacity-50"
                style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
                title={translate(lang, "proxy.action.speedTestTitle")}
              >
                {activeNodeProbing ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Activity className="w-3.5 h-3.5" style={{ color: "var(--accent)" }} />
                )}
                <span>{translate(lang, "proxy.action.speedTest")}</span>
              </button>
            ) : null}

            <button
              type="button"
              onClick={onCopyTerminalCommand}
              className="icon-btn btn-spring"
              title={
                isMac
                  ? `${translate(lang, "proxy.action.copyTerminal")} (Bash/Zsh)`
                  : `${translate(lang, "proxy.action.copyTerminal")} (PowerShell)`
              }
              aria-label={translate(lang, "proxy.action.copyTerminal")}
            >
              <Terminal className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              onClick={onOpenProxySettings}
              className="icon-btn btn-spring"
              title={translate(lang, "settings.tab.proxy")}
              aria-label={translate(lang, "settings.tab.proxy")}
            >
              <Settings className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Row 2: Sleek Control-Center Takeover Pills (System Proxy + TUN Mode) & Live Throughput */}
        <div
          className="px-4 py-2.5 flex items-center justify-between gap-3 flex-wrap"
          style={{ background: "var(--surface-subtle)" }}
        >
          <div className="flex items-center gap-2 flex-wrap">
            {/* System Proxy Control Pill */}
            <button
              type="button"
              role="switch"
              aria-label={translate(lang, "proxy.sysproxy.active")}
              aria-checked={sysProxyLive}
              disabled={busy || (!running && !proxy?.core.available)}
              onClick={() => void onSetTakeover("sysproxy", !sysProxyLive)}
              className="btn-spring h-7 px-2.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-2 transition-all disabled:opacity-45"
              style={
                sysProxyLive
                  ? {
                      background: "var(--ok-bg)",
                      borderColor: "rgba(36, 138, 61, 0.34)",
                      color: "var(--ok)",
                    }
                  : {
                      background: "var(--card)",
                      borderColor: "var(--border)",
                      color: "var(--muted-foreground)",
                    }
              }
            >
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{ background: sysProxyLive ? "var(--ok-dot)" : "var(--tertiary-foreground)" }}
              />
              <Globe className="w-3.5 h-3.5 shrink-0" />
              <span>{translate(lang, "proxy.sysproxy.active")}</span>
            </button>

            {/* TUN Virtual NIC Control Pill */}
            <button
              type="button"
              role="switch"
              aria-label={translate(lang, "proxy.tun.label")}
              aria-checked={tunLive}
              disabled={busy || (!running && !proxy?.core.available)}
              onClick={() => {
                if (tunLive) {
                  void onSetTakeover("tun", false);
                } else if (isElevated) {
                  void onSetTakeover("tun", true);
                } else {
                  setElevatePromptOpen(true);
                }
              }}
              className="btn-spring h-7 px-2.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-2 transition-all disabled:opacity-45"
              style={
                tunLive
                  ? {
                      background: "var(--ok-bg)",
                      borderColor: "rgba(36, 138, 61, 0.34)",
                      color: "var(--ok)",
                    }
                  : {
                      background: "var(--card)",
                      borderColor: "var(--border)",
                      color: "var(--muted-foreground)",
                    }
              }
            >
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{ background: tunLive ? "var(--ok-dot)" : "var(--tertiary-foreground)" }}
              />
              <Layers className="w-3.5 h-3.5 shrink-0" />
              <span>{translate(lang, "proxy.tun.label")}</span>
              {!isElevated ? (
                <span
                  className="text-[10px] px-1.5 py-0.2 rounded font-medium"
                  style={{
                    background: "var(--background)",
                    color: "var(--tertiary-foreground)",
                  }}
                >
                  {translate(lang, "proxy.tun.needAdmin")}
                </span>
              ) : null}
            </button>
          </div>

          {/* Live Throughput (always visible across window widths) */}
          <div
            className="flex items-center gap-3 text-[11.5px] font-mono tabular-nums ml-auto"
            style={{ color: "var(--muted-foreground)" }}
          >
            <span className="inline-flex items-center gap-1">
              <ArrowUp className="w-3 h-3" style={{ color: "var(--accent)" }} />
              {formatRate(proxy?.up_bps ?? 0)}
            </span>
            <span className="inline-flex items-center gap-1">
              <ArrowDown className="w-3 h-3" style={{ color: "var(--ok)" }} />
              {formatRate(proxy?.down_bps ?? 0)}
            </span>
          </div>
        </div>
      </section>

      {/* Actionable Alerts */}
      {proxy && !proxy.core.available ? (
        <div
          className="rounded-xl border px-4 py-2.5 flex items-center justify-between gap-3"
          style={{ background: "var(--accent-soft)", borderColor: "rgba(0, 113, 227, 0.22)" }}
        >
          <div className="flex items-center gap-2 text-[12.5px] font-medium">
            <Cpu className="w-4 h-4 shrink-0" style={{ color: "var(--accent)" }} />
            <span>{translate(lang, "proxy.core.notFoundTitle")}</span>
          </div>
          <button
            type="button"
            disabled={installingCore}
            onClick={onInstallCore}
            className="btn-spring shrink-0 px-3 py-1 rounded-full text-[11.5px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-60"
            style={{ background: "var(--accent)" }}
          >
            {installingCore ? <Loader2 className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3" />}
            <span>
              {installingCore ? translate(lang, "proxy.core.installing") : translate(lang, "proxy.core.installNow")}
            </span>
          </button>
        </div>
      ) : null}

      {proxy?.foreign_proxy_warning ? (
        <div
          className="rounded-xl border px-4 py-2 flex items-center gap-2 text-[12px]"
          style={{ background: "var(--warn-bg)", borderColor: "rgba(201, 52, 0, 0.2)", color: "var(--warn)" }}
        >
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          <span className="truncate">{proxy.foreign_proxy_warning}</span>
        </div>
      ) : null}

      {proxy?.last_error ? (
        <div
          className="rounded-xl border px-4 py-2 flex items-center gap-2 text-[12px]"
          style={{ background: "var(--danger-bg)", borderColor: "rgba(215, 0, 21, 0.22)", color: "var(--danger)" }}
        >
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          <span className="truncate">{proxy.last_error}</span>
        </div>
      ) : null}

      {/* Clean Secondary Bar */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="seg-group">
          <button
            type="button"
            onClick={() => setSubTab("outbounds")}
            className={`seg-btn btn-spring ${subTab === "outbounds" ? "active" : ""}`}
          >
            {translate(lang, "proxy.tab.outbounds")}
          </button>
          <button
            type="button"
            onClick={() => setSubTab("connections")}
            className={`seg-btn btn-spring ${subTab === "connections" ? "active" : ""}`}
          >
            <span>{translate(lang, "proxy.tab.connections")}</span>
            {running ? (
              <span className="text-[10.5px] font-mono tabular-nums opacity-70">
                {proxy?.active_connections ?? 0}
              </span>
            ) : null}
          </button>
        </div>

        <div className="flex items-center gap-2">
          {activeDevices.length > 0 ? (
            <div ref={identityMenuRef} className="relative">
              <button
                type="button"
                onClick={() => setIdentityMenuOpen((v) => !v)}
                className="btn-spring h-8 px-2.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-1.5"
                style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
              >
                <Shield className="w-3.5 h-3.5" style={{ color: "var(--accent)" }} />
                <span className="max-w-[120px] truncate">{selectedIdentityLabel}</span>
                <ChevronDown className="w-3 h-3 opacity-60" />
              </button>
              {identityMenuOpen ? (
                <div className="sheet-glass absolute right-0 mt-1.5 w-52 rounded-xl p-1 z-30">
                  <button
                    type="button"
                    onClick={() => {
                      setIdentityMenuOpen(false);
                      onUpdateSettings({ identity_device_id: null });
                    }}
                    className="w-full px-2.5 py-1.5 rounded-lg text-left text-[12px] flex items-center justify-between row-hover"
                  >
                    <span>{translate(lang, "proxy.identity.default")}</span>
                    {!proxy?.settings.identity_device_id ? (
                      <Check className="w-3.5 h-3.5" style={{ color: "var(--accent)" }} />
                    ) : null}
                  </button>
                  {activeDevices.map((dev) => {
                    const chosen = proxy?.settings.identity_device_id === dev.id;
                    return (
                      <button
                        key={dev.id}
                        type="button"
                        onClick={() => {
                          setIdentityMenuOpen(false);
                          onUpdateSettings({ identity_device_id: dev.id });
                        }}
                        className="w-full px-2.5 py-1.5 rounded-lg text-left text-[12px] flex items-center justify-between row-hover"
                      >
                        <span className="truncate">{dev.name}</span>
                        {chosen ? (
                          <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
                        ) : null}
                      </button>
                    );
                  })}
                </div>
              ) : null}
            </div>
          ) : null}

          {running ? (
            <button
              type="button"
              onClick={onReload}
              disabled={busy}
              className="icon-btn btn-spring"
              title={translate(lang, "proxy.action.reload")}
              aria-label={translate(lang, "proxy.action.reload")}
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          ) : null}

          <button
            type="button"
            onClick={onOpenRouting}
            className="btn-spring h-8 px-3 rounded-lg border text-[12px] font-medium inline-flex items-center gap-1.5"
            style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
          >
            <Globe className="w-3.5 h-3.5" style={{ color: "var(--accent)" }} />
            <span>{translate(lang, "proxy.action.editRouting")}</span>
          </button>
        </div>
      </div>

      {/* TAB 1: Outbounds — Identical structure in both Stopped & Running states */}
      {subTab === "outbounds" ? (
        <div className="space-y-3">
          <section className="panel-surface rounded-2xl overflow-hidden">
            <div
              className="px-4 py-2.5 flex items-center justify-between border-b"
              style={{ borderColor: "var(--border)" }}
            >
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[13px] font-semibold truncate">
                  {translate(lang, "proxy.group.main")}
                </span>
                {activeNodeRecord ? (
                  <span
                    className="inline-flex items-center gap-1.5 text-[11.5px] truncate"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    <span>·</span>
                    {activeRegion ? <FlagIcon code={activeRegion.code} /> : null}
                    <span className="truncate">
                      {activeSelectionName === "自动测速" && nodes.length > 1
                        ? `${translate(lang, "proxy.card.auto")} → ${activeNodeRecord.name}`
                        : activeNodeRecord.name}
                    </span>
                  </span>
                ) : null}
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                {running ? (
                  <button
                    type="button"
                    disabled={testingGroup === "Personal VPN"}
                    onClick={() => handleTestDelay("Personal VPN")}
                    className="btn-spring h-7 px-2.5 rounded-lg border text-[11.5px] font-medium inline-flex items-center gap-1"
                    style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
                  >
                    {testingGroup === "Personal VPN" ? (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    ) : (
                      <Gauge className="w-3 h-3" />
                    )}
                    <span>{translate(lang, "proxy.action.testDelay")}</span>
                  </button>
                ) : null}
                {nodes.length > 0 ? (
                  <button
                    type="button"
                    disabled={probingAll}
                    onClick={onProbeAll}
                    className="btn-spring h-7 px-2.5 rounded-lg border text-[11.5px] font-medium inline-flex items-center gap-1 disabled:opacity-50"
                    style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
                    title={translate(lang, "toolbar.probeAll")}
                  >
                    {probingAll ? <Loader2 className="w-3 h-3 animate-spin" /> : <Activity className="w-3 h-3" />}
                    <span>{translate(lang, "proxy.action.probeAll")}</span>
                  </button>
                ) : null}
              </div>
            </div>

            {nodes.length === 0 ? (
              <div className="px-4 py-8 text-center text-[12.5px]" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "proxy.empty.noNodes")}
              </div>
            ) : (
              <div className="p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {nodes.length > 1
                  ? renderOutboundCard({
                      key: "自动测速",
                      name: "自动测速",
                      selected: activeSelectionName === "自动测速",
                      selectable: true,
                      delayMs: liveDelayMap.get("自动测速") ?? null,
                      onClick: () => onSelectProxy("Personal VPN", "自动测速"),
                    })
                  : null}
                {nodes.map((n) => {
                  const isSelected =
                    activeSelectionName === n.id ||
                    activeSelectionName === n.name ||
                    (nodes.length === 1 && activeNodeRecord?.id === n.id);
                  const cardDelay = liveDelayMap.get(n.id) ?? liveDelayMap.get(n.name) ?? n.latencyMs;
                  return renderOutboundCard({
                    key: n.id,
                    name: n.name,
                    selected: isSelected,
                    selectable: true,
                    delayMs: cardDelay,
                    node: n,
                    onClick: () => onSelectProxy("Personal VPN", n.id),
                  });
                })}
              </div>
            )}
          </section>

          {/* Optional extra scenario groups (only shown when user enabled custom service groups in Routing) */}
          {running && extraGroups.length > 0
            ? extraGroups.map((grp) => {
                const chosenNode = grp.now ? nodeLookup.get(grp.now) : undefined;
                const chosenReg = chosenNode
                  ? resolveRegionMeta(chosenNode.region, chosenNode.countryCode, lang)
                  : null;
                return (
                  <section key={grp.name} className="panel-surface rounded-2xl overflow-hidden">
                    <div
                      className="px-4 py-2.5 flex items-center justify-between border-b"
                      style={{ borderColor: "var(--border)" }}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="text-[13px] font-semibold truncate">{grp.name}</span>
                        {grp.now ? (
                          <span
                            className="inline-flex items-center gap-1.5 text-[11.5px] truncate"
                            style={{ color: "var(--muted-foreground)" }}
                          >
                            <span>·</span>
                            {chosenReg ? <FlagIcon code={chosenReg.code} /> : null}
                            <span className="truncate">{chosenNode?.name || grp.now}</span>
                          </span>
                        ) : null}
                      </div>
                      <button
                        type="button"
                        disabled={testingGroup === grp.name}
                        onClick={() => handleTestDelay(grp.name)}
                        className="btn-spring h-7 px-2.5 rounded-lg border text-[11.5px] font-medium inline-flex items-center gap-1"
                        style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
                      >
                        {testingGroup === grp.name ? (
                          <Loader2 className="w-3 h-3 animate-spin" />
                        ) : (
                          <Gauge className="w-3 h-3" />
                        )}
                        <span>{translate(lang, "proxy.action.testDelay")}</span>
                      </button>
                    </div>

                    <div className="p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                      {grp.members.map((mem) =>
                        renderOutboundCard({
                          key: mem.name,
                          name: mem.name,
                          selected: grp.now === mem.name,
                          selectable: grp.selectable,
                          delayMs: mem.delay_ms,
                          node: nodeLookup.get(mem.name),
                          onClick: () => grp.selectable && onSelectProxy(grp.name, mem.name),
                        })
                      )}
                    </div>
                  </section>
                );
              })
            : null}
        </div>
      ) : null}

      {/* TAB 2: Connections */}
      {subTab === "connections" ? (
        <section className="panel-surface rounded-2xl overflow-hidden">
          <div
            className="px-3.5 py-2.5 flex items-center justify-between gap-2 border-b"
            style={{ borderColor: "var(--border)" }}
          >
            <div className="relative flex-1 max-w-xs">
              <Search
                className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2"
                style={{ color: "var(--tertiary-foreground)" }}
              />
              <input
                type="text"
                value={connFilter}
                onChange={(e) => setConnFilter(e.target.value)}
                placeholder={translate(lang, "proxy.conns.filterPlaceholder")}
                className="field-input w-full pl-8"
              />
            </div>

            <div className="flex items-center gap-2 text-[11.5px] font-mono tabular-nums" style={{ color: "var(--muted-foreground)" }}>
              <span>
                ↑{formatBytes(proxy?.upload_total ?? 0)} · ↓{formatBytes(proxy?.download_total ?? 0)}
              </span>
              <button
                type="button"
                disabled={!running || connectionsLoading}
                onClick={onRefreshConnections}
                className="icon-btn-sm btn-spring"
                title={translate(lang, "common.refresh")}
              >
                <RefreshCw className={`w-3.5 h-3.5 ${connectionsLoading ? "animate-spin" : ""}`} />
              </button>
              <button
                type="button"
                disabled={!running || connections.length === 0}
                onClick={() => onCloseConnections()}
                className="icon-btn-sm btn-spring"
                style={{ color: "var(--danger)" }}
                title={translate(lang, "proxy.conns.closeAll")}
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {!running || filteredConnections.length === 0 ? (
            <div className="px-4 py-8 text-center text-[12px]" style={{ color: "var(--muted-foreground)" }}>
              {!running ? translate(lang, "proxy.hero.stopped") : translate(lang, "proxy.conns.empty")}
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[420px]">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead>
                  <tr
                    className="border-b text-[11px]"
                    style={{ borderColor: "var(--border)", color: "var(--muted-foreground)" }}
                  >
                    <th className="py-2 px-4 font-medium">{translate(lang, "proxy.conns.colTarget")}</th>
                    <th className="py-2 px-3 font-medium">{translate(lang, "proxy.conns.colRule")}</th>
                    <th className="py-2 px-3 font-medium">{translate(lang, "proxy.conns.colChain")}</th>
                    <th className="py-2 px-3 font-medium text-right">{translate(lang, "proxy.conns.colTraffic")}</th>
                    <th className="py-2 px-2 w-8" />
                  </tr>
                </thead>
                <tbody className="divide-y" style={{ borderColor: "var(--border)" }}>
                  {filteredConnections.map((c) => {
                    const outbound = c.chains[0] ?? "DIRECT";
                    const isDirect = outbound === "DIRECT";
                    const outNode = nodeLookup.get(outbound);
                    const outReg = outNode ? resolveRegionMeta(outNode.region, outNode.countryCode, lang) : null;
                    return (
                      <tr key={c.id} className="row-hover">
                        <td className="py-2 px-4 font-mono text-[11.5px] max-w-[260px] truncate" title={c.target}>
                          <span className="uppercase text-[10px] mr-1.5 opacity-55">{c.network}</span>
                          {c.target}
                        </td>
                        <td className="py-2 px-3 text-[11.5px] max-w-[180px] truncate" style={{ color: "var(--muted-foreground)" }}>
                          {c.rule}
                          {c.rule_payload ? `(${c.rule_payload})` : ""}
                        </td>
                        <td className="py-2 px-3">
                          <span
                            className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium"
                            style={{
                              background: isDirect ? "var(--background)" : "var(--accent-soft)",
                              color: isDirect ? "var(--body-foreground)" : "var(--accent)",
                            }}
                          >
                            {outReg ? <FlagIcon code={outReg.code} /> : null}
                            <span>{outNode?.name || outbound}</span>
                          </span>
                        </td>
                        <td className="py-2 px-3 text-right font-mono text-[11px] tabular-nums" style={{ color: "var(--muted-foreground)" }}>
                          ↑{formatBytes(c.upload)} / ↓{formatBytes(c.download)}
                        </td>
                        <td className="py-2 px-2 text-right">
                          <button
                            type="button"
                            onClick={() => onCloseConnections(c.id)}
                            className="p-1 rounded row-hover"
                            title={translate(lang, "proxy.conns.closeOne")}
                          >
                            <X className="w-3.5 h-3.5 opacity-60" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {/* Elevation Confirmation Sheet for TUN Mode */}
      {elevatePromptOpen ? (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget && !relaunching) setElevatePromptOpen(false);
          }}
          className="modal-mask fixed inset-0 z-50 flex items-center justify-center p-4"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={translate(lang, "proxy.tun.elevateTitle")}
            className="sheet-glass w-full max-w-[420px] rounded-2xl overflow-hidden sheet-enter p-5 space-y-4"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <span
                  className="w-8 h-8 rounded-xl flex items-center justify-center shrink-0"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  <Shield className="w-4 h-4" />
                </span>
                <h4 className="text-[14px] font-semibold tracking-[-0.015em]">
                  {translate(lang, "proxy.tun.elevateTitle")}
                </h4>
              </div>
              <button
                type="button"
                disabled={relaunching}
                onClick={() => setElevatePromptOpen(false)}
                aria-label={translate(lang, "common.close")}
                title={translate(lang, "common.close")}
                className="icon-btn-sm rounded-full btn-spring"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <p className="text-[12.5px] leading-relaxed" style={{ color: "var(--body-foreground)" }}>
              {translate(lang, "proxy.tun.elevateDesc")}
            </p>

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={relaunching}
                onClick={() => setElevatePromptOpen(false)}
                className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium"
                style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
              >
                {translate(lang, "common.cancel")}
              </button>
              <button
                type="button"
                disabled={relaunching}
                onClick={async () => {
                  setRelaunching(true);
                  try {
                    await onRelaunchElevated();
                    setElevatePromptOpen(false);
                  } finally {
                    setRelaunching(false);
                  }
                }}
                className="btn-spring px-3.5 py-1.5 rounded-lg text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-60"
                style={{ background: "var(--accent)" }}
              >
                {relaunching ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Shield className="w-3.5 h-3.5" />}
                <span>{translate(lang, "proxy.tun.elevateConfirm")}</span>
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
