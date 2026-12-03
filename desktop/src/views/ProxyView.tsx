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
import { formatGroupLabel, getNodeGroups, getProtocolMeta, resolveRegionMeta } from "../lib/region";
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
  const [expandedGroup, setExpandedGroup] = useState<string | null>("Personal VPN");
  const [groupFilter, setGroupFilter] = useState<string>("all");
  const [nodeQuery, setNodeQuery] = useState("");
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

  const nodeGroups = useMemo(() => getNodeGroups(nodes), [nodes]);
  const activeGroupFilter =
    groupFilter !== "all" && !nodeGroups.some((g) => g.name === groupFilter) ? "all" : groupFilter;
  const toggleGroupExpand = (groupName: string) => {
    setExpandedGroup((prev) => (prev === groupName ? null : groupName));
    setGroupFilter("all");
    setNodeQuery("");
  };

  const filterNodesForDisplay = (nodeList: NodeItem[]) => {
    const q = nodeQuery.trim().toLowerCase();
    return nodeList.filter((n) => {
      const grp = (n.group || "").trim() || "未分组";
      if (activeGroupFilter !== "all" && grp !== activeGroupFilter) return false;
      if (!q) return true;
      const regLabel = resolveRegionMeta(n.region, n.countryCode, lang).label.toLowerCase();
      return (
        n.name.toLowerCase().includes(q) ||
        n.region.toLowerCase().includes(q) ||
        regLabel.includes(q) ||
        n.protocol.toLowerCase().includes(q) ||
        grp.toLowerCase().includes(q) ||
        n.ip.toLowerCase().includes(q)
      );
    });
  };

  const visibleNodes = useMemo(
    () => filterNodesForDisplay(nodes),
    [nodes, activeGroupFilter, nodeQuery, lang]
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

  const scenarioDisplayName = (raw: string): string => {
    const map: Record<string, string> = {
      "AI 服务": "routing.service.ai",
      流媒体: "routing.service.streaming",
      开发者服务: "routing.service.dev",
      广告与追踪拦截: "routing.service.ads",
      国内高频直连: "routing.service.cn-direct",
    };
    const key = map[raw];
    return key ? translate(lang, key) : raw;
  };

  // Unified live delay lookup from Mihomo runtime so Hero and Cards always agree (0 = timed out)
  const liveDelayMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const grp of proxy?.groups ?? []) {
      for (const mem of grp.members) {
        if (typeof mem.delay_ms === "number" && mem.delay_ms >= 0) {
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
      if (live !== undefined) return live;
      if (activeNodeRecord.latencyMs !== null && activeNodeRecord.latencyMs !== undefined) {
        return activeNodeRecord.latencyMs;
      }
    }
    return null;
  }, [activeNodeRecord, liveDelayMap]);

  const activeIsTimeout = Boolean(
    activeNodeRecord &&
      (activeLatencyMs === 0 ||
        (Boolean(activeNodeRecord.probeError) && (activeLatencyMs === null || activeLatencyMs <= 0)))
  );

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
    const effectiveDelay = delayMs !== null ? delayMs : (node?.latencyMs ?? null);
    const isDirect = name === "DIRECT";
    const isMain = name === "Personal VPN";
    const isAuto = name === "自动测速" || name.startsWith("分组 ·");
    const isTimeout =
      Boolean(node) && (effectiveDelay === 0 || (Boolean(node?.probeError) && (effectiveDelay === null || effectiveDelay <= 0)));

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
              <ArrowRightLeft className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--ok)" }} />
            ) : isAuto ? (
              <Zap className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
            ) : (
              <Globe className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted-foreground)" }} />
            )}
            <span
              className="text-[12.5px] font-semibold truncate"
              style={{ color: selected ? "var(--accent)" : "var(--foreground)" }}
            >
              {isAuto
                ? translate(lang, "proxy.card.auto")
                : isMain
                  ? translate(lang, "proxy.group.main")
                  : isDirect
                    ? translate(lang, "proxy.card.direct")
                    : node?.name || name}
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
                  ? lang === "en-US"
                    ? "Bypass proxy"
                    : "不经代理直连"
                  : isMain
                    ? activeNodeRecord
                      ? lang === "en-US"
                        ? `Follows ${activeNodeRecord.name}`
                        : `跟随 ${activeNodeRecord.name}`
                      : translate(lang, "proxy.group.main")
                    : isAuto
                      ? lang === "en-US"
                        ? "Lowest latency"
                        : "最低延迟优先"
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
            {node ? (
              isTimeout ? (
                <span className="font-sans font-semibold" style={{ color: "var(--danger)" }}>
                  {translate(lang, "proxy.delay.timeout")}
                </span>
              ) : effectiveDelay && effectiveDelay > 0 ? (
                <span style={{ color: delayTone(effectiveDelay) }}>{effectiveDelay}ms</span>
              ) : (
                <span style={{ color: "var(--tertiary-foreground)" }}>—</span>
              )
            ) : null}
          </div>
        </div>
      </button>
    );
  };

  const renderFilterBar = (
    totalCount: number,
    groupList: Array<{ name: string; count: number }>,
    showSearchInput: boolean
  ) => {
    if (groupList.length <= 1 && !showSearchInput) return null;
    return (
      <div
        className="px-4 py-2 border-b flex flex-wrap items-center justify-between gap-2"
        style={{ borderColor: "var(--border)", background: "var(--surface-subtle)" }}
      >
        <div className="flex flex-wrap items-center gap-1.5">
          {groupList.length > 1 ? (
            <>
              <button
                type="button"
                onClick={() => setGroupFilter("all")}
                className="btn-spring px-2.5 py-0.5 rounded-full text-[11px] font-medium border inline-flex items-center gap-1"
                style={{
                  background: activeGroupFilter === "all" ? "var(--foreground)" : "var(--card)",
                  color: activeGroupFilter === "all" ? "var(--background)" : "var(--body-foreground)",
                  borderColor: activeGroupFilter === "all" ? "var(--foreground)" : "var(--border)",
                }}
              >
                <span>{translate(lang, "nodes.filterAll")}</span>
                <span className="tabular-nums text-[10px] opacity-75">{totalCount}</span>
              </button>
              {groupList.map((g) => {
                const active = activeGroupFilter === g.name;
                return (
                  <button
                    key={g.name}
                    type="button"
                    onClick={() => setGroupFilter(g.name)}
                    className="btn-spring px-2.5 py-0.5 rounded-full text-[11px] font-medium border inline-flex items-center gap-1"
                    style={{
                      background: active ? "var(--foreground)" : "var(--card)",
                      color: active ? "var(--background)" : "var(--body-foreground)",
                      borderColor: active ? "var(--foreground)" : "var(--border)",
                    }}
                  >
                    <span>{formatGroupLabel(g.name, lang)}</span>
                    <span className="tabular-nums text-[10px] opacity-75">{g.count}</span>
                  </button>
                );
              })}
            </>
          ) : null}
        </div>

        {showSearchInput ? (
          <div className="relative w-[190px] ml-auto">
            <Search
              className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--tertiary-foreground)" }}
            />
            <input
              type="search"
              value={nodeQuery}
              onChange={(e) => setNodeQuery(e.target.value)}
              placeholder={translate(lang, "nodes.searchPlaceholder")}
              className="field-input pl-8 !py-1 text-[11.5px]"
            />
          </div>
        ) : null}
      </div>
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
                {activeIsTimeout ? (
                  <>
                    <span>·</span>
                    <span className="font-sans font-semibold" style={{ color: "var(--danger)" }}>
                      {translate(lang, "proxy.delay.timeout")}
                    </span>
                  </>
                ) : activeLatencyMs && activeLatencyMs > 0 ? (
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
                {(() => {
                  const rawExit = (activeNodeRecord?.exitIp || "").trim();
                  const isRealExitIp = Boolean(
                    rawExit &&
                      rawExit !== "未测速" &&
                      rawExit !== "Not probed" &&
                      /^[0-9a-fA-F.:-]+$/.test(rawExit)
                  );
                  return isRealExitIp ? (
                    <>
                      <span>·</span>
                      <span>{rawExit}</span>
                    </>
                  ) : null;
                })()}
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
                className="icon-btn btn-spring disabled:opacity-50"
                style={{ color: "var(--accent)" }}
                title={translate(lang, "proxy.action.speedTestTitle")}
                aria-label={translate(lang, "proxy.action.speedTest")}
              >
                {activeNodeProbing ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Activity className="w-3.5 h-3.5" />
                )}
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
                      background: "var(--tun-bg)",
                      borderColor: "var(--tun-border)",
                      color: "var(--tun)",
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
                style={{ background: tunLive ? "var(--tun-dot)" : "var(--tertiary-foreground)" }}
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

      {/* TAB 1: Outbounds — Unified Accordion Collapsible Sections */}
      {subTab === "outbounds" ? (
        <div className="space-y-3">
          {(() => {
            const mainExpanded = expandedGroup === "Personal VPN";
            return (
              <section className="panel-surface rounded-2xl overflow-hidden">
                <div
                  className={`px-4 py-2.5 flex items-center justify-between gap-3 ${mainExpanded ? "border-b" : ""}`}
                  style={{ borderColor: "var(--border)" }}
                >
                  <button
                    type="button"
                    aria-expanded={mainExpanded}
                    onClick={() => toggleGroupExpand("Personal VPN")}
                    className="flex-1 flex items-center gap-2 min-w-0 text-left"
                  >
                    <ChevronDown
                      className={`w-4 h-4 shrink-0 transition-transform ${mainExpanded ? "" : "-rotate-90"}`}
                      style={{ color: "var(--muted-foreground)" }}
                    />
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
                        {activeIsTimeout ? (
                          <span className="font-sans font-semibold" style={{ color: "var(--danger)" }}>
                            {translate(lang, "proxy.delay.timeout")}
                          </span>
                        ) : activeLatencyMs && activeLatencyMs > 0 ? (
                          <span className="font-mono tabular-nums" style={{ color: delayTone(activeLatencyMs) }}>
                            {activeLatencyMs}ms
                          </span>
                        ) : null}
                      </span>
                    ) : null}
                  </button>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {running ? (
                      <button
                        type="button"
                        disabled={testingGroup === "Personal VPN"}
                        onClick={() => handleTestDelay("Personal VPN")}
                        title={translate(lang, "proxy.action.testDelay")}
                        aria-label={translate(lang, "proxy.action.testDelay")}
                        className="icon-btn-sm btn-spring"
                      >
                        {testingGroup === "Personal VPN" ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Gauge className="w-3.5 h-3.5" />
                        )}
                      </button>
                    ) : null}
                    {nodes.length > 0 ? (
                      <button
                        type="button"
                        disabled={probingAll}
                        onClick={onProbeAll}
                        className="icon-btn-sm btn-spring disabled:opacity-50"
                        style={{ color: "var(--accent)" }}
                        title={translate(lang, "toolbar.probeAll")}
                        aria-label={translate(lang, "proxy.action.probeAll")}
                      >
                        {probingAll ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Activity className="w-3.5 h-3.5" />}
                      </button>
                    ) : null}
                  </div>
                </div>

                {mainExpanded ? (
                  nodes.length === 0 ? (
                    <div className="px-4 py-8 text-center text-[12.5px]" style={{ color: "var(--muted-foreground)" }}>
                      {translate(lang, "proxy.empty.noNodes")}
                    </div>
                  ) : (
                    <>
                      {renderFilterBar(nodes.length, nodeGroups, nodes.length > 6)}

                      <div className="p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                        {nodes.length > 1 && activeGroupFilter === "all" && !nodeQuery.trim()
                          ? renderOutboundCard({
                              key: "自动测速",
                              name: "自动测速",
                              selected: activeSelectionName === "自动测速",
                              selectable: true,
                              delayMs: liveDelayMap.get("自动测速") ?? null,
                              onClick: () => onSelectProxy("Personal VPN", "自动测速"),
                            })
                          : null}
                        {visibleNodes.length === 0 ? (
                          <div
                            className="col-span-full py-6 text-center text-[12px]"
                            style={{ color: "var(--muted-foreground)" }}
                          >
                            {translate(lang, "nodes.noMatch")}
                          </div>
                        ) : (
                          visibleNodes.map((n) => {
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
                          })
                        )}
                      </div>
                    </>
                  )
                ) : null}
              </section>
            );
          })()}

          {/* Unified Accordion Cards for enabled scenario groups */}
          {running && extraGroups.length > 0
            ? extraGroups.map((grp) => {
                const isExpanded = expandedGroup === grp.name;
                const chosenMem = grp.members.find((m) => m.name === grp.now);
                const chosenNode = grp.now ? nodeLookup.get(grp.now) : undefined;
                const chosenReg = chosenNode
                  ? resolveRegionMeta(chosenNode.region, chosenNode.countryCode, lang)
                  : null;
                const chosenDelay =
                  chosenMem?.delay_ms !== undefined && chosenMem?.delay_ms !== null
                    ? chosenMem.delay_ms
                    : ((grp.now ? liveDelayMap.get(grp.now) : undefined) ?? chosenNode?.latencyMs ?? null);
                const chosenTimeout =
                  Boolean(chosenNode) &&
                  (chosenDelay === 0 || (Boolean(chosenNode?.probeError) && (chosenDelay === null || chosenDelay <= 0)));
                const chosenLabel =
                  grp.now === "自动测速"
                    ? translate(lang, "proxy.card.auto")
                    : grp.now === "Personal VPN"
                      ? translate(lang, "proxy.group.main")
                      : grp.now === "DIRECT"
                        ? translate(lang, "proxy.card.direct")
                        : chosenNode?.name || grp.now;

                const specialMembers = grp.members.filter((m) => !nodeLookup.has(m.name));
                const memberNodes = grp.members
                  .map((m) => ({ mem: m, node: nodeLookup.get(m.name) }))
                  .filter((x): x is { mem: (typeof grp.members)[number]; node: NodeItem } => Boolean(x.node));
                const memberGroups = getNodeGroups(memberNodes.map((x) => x.node));
                const filteredNodeSet = new Set(filterNodesForDisplay(memberNodes.map((x) => x.node)).map((n) => n.id));
                const filteredMemberNodes = memberNodes.filter((x) => filteredNodeSet.has(x.node.id));
                const showSpecialCards = activeGroupFilter === "all" && !nodeQuery.trim();

                return (
                  <section key={grp.name} className="panel-surface rounded-2xl overflow-hidden">
                    <div
                      className={`px-4 py-2.5 flex items-center justify-between gap-3 ${isExpanded ? "border-b" : ""}`}
                      style={{ borderColor: "var(--border)" }}
                    >
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        onClick={() => toggleGroupExpand(grp.name)}
                        className="flex-1 flex items-center gap-2 min-w-0 text-left"
                      >
                        <ChevronDown
                          className={`w-4 h-4 shrink-0 transition-transform ${isExpanded ? "" : "-rotate-90"}`}
                          style={{ color: "var(--muted-foreground)" }}
                        />
                        <span className="text-[13px] font-semibold truncate">
                          {scenarioDisplayName(grp.name)}
                        </span>
                        {grp.now ? (
                          <span
                            className="inline-flex items-center gap-1.5 text-[11.5px] truncate"
                            style={{ color: "var(--muted-foreground)" }}
                          >
                            <span>·</span>
                            {chosenReg ? <FlagIcon code={chosenReg.code} /> : null}
                            <span className="truncate">{chosenLabel}</span>
                            {chosenNode ? (
                              chosenTimeout ? (
                                <span className="font-semibold" style={{ color: "var(--danger)" }}>
                                  {translate(lang, "proxy.delay.timeout")}
                                </span>
                              ) : chosenDelay && chosenDelay > 0 ? (
                                <span className="font-mono tabular-nums" style={{ color: delayTone(chosenDelay) }}>
                                  {chosenDelay}ms
                                </span>
                              ) : null
                            ) : null}
                          </span>
                        ) : null}
                      </button>

                      <button
                        type="button"
                        disabled={testingGroup === grp.name}
                        onClick={() => handleTestDelay(grp.name)}
                        title={translate(lang, "proxy.action.testDelay")}
                        aria-label={translate(lang, "proxy.action.testDelay")}
                        className="icon-btn-sm btn-spring shrink-0"
                      >
                        {testingGroup === grp.name ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Gauge className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>

                    {isExpanded ? (
                      <>
                        {renderFilterBar(memberNodes.length, memberGroups, memberNodes.length > 6)}

                        <div className="p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                          {showSpecialCards
                            ? specialMembers.map((mem) =>
                                renderOutboundCard({
                                  key: mem.name,
                                  name: mem.name,
                                  selected: grp.now === mem.name,
                                  selectable: grp.selectable,
                                  delayMs: mem.delay_ms,
                                  onClick: () => grp.selectable && onSelectProxy(grp.name, mem.name),
                                })
                              )
                            : null}
                          {filteredMemberNodes.length === 0 && !showSpecialCards ? (
                            <div
                              className="col-span-full py-6 text-center text-[12px]"
                              style={{ color: "var(--muted-foreground)" }}
                            >
                              {translate(lang, "nodes.noMatch")}
                            </div>
                          ) : (
                            filteredMemberNodes.map(({ mem, node }) =>
                              renderOutboundCard({
                                key: mem.name,
                                name: mem.name,
                                selected: grp.now === mem.name,
                                selectable: grp.selectable,
                                delayMs: mem.delay_ms,
                                node,
                                onClick: () => grp.selectable && onSelectProxy(grp.name, mem.name),
                              })
                            )
                          )}
                        </div>
                      </>
                    ) : null}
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
                aria-label={translate(lang, "proxy.conns.closeAll")}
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
