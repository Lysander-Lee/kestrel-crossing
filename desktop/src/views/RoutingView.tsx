import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Ban,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  Code2,
  Compass,
  Copy,
  Download,
  Film,
  Globe,
  Home,
  Loader2,
  Plus,
  RefreshCw,
  Save,
  Search,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Locale, translate } from "../i18n";
import { getNodeGroups } from "../lib/region";
import {
  CustomRuleEntry,
  NodeItem,
  RoutingConfig,
  RoutingPreviewResult,
} from "../types/api";

interface RoutingViewProps {
  routing: RoutingConfig;
  nodes: NodeItem[];
  apiMode: boolean;
  lang: Locale;
  onSaveRouting: (cfg: RoutingConfig) => Promise<void>;
  onPreviewRouting: (cfg: RoutingConfig) => Promise<RoutingPreviewResult | null>;
  onToast: (msg: string, tone?: "ok" | "warn" | "danger" | "accent") => void;
}

const RULE_TYPES = [
  "DOMAIN-SUFFIX",
  "DOMAIN",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "IP-CIDR6",
  "GEOIP",
] as const;

export function createDefaultRoutingConfig(preset: string = "bypass-cn-lan"): RoutingConfig {
  const norm =
    preset === "global" || preset === "ai-streaming" || preset === "custom" ? preset : "bypass-cn-lan";
  return {
    preset: norm,
    finalAction: "Personal VPN",
    bypassLan: norm !== "global",
    bypassCn: norm !== "global",
    dnsMode: "fake-ip",
    serviceGroups: [
      {
        id: "ai",
        name: "AI 服务",
        enabled: norm === "ai-streaming",
        target: "AUTO",
        domains: [
          "openai.com",
          "chatgpt.com",
          "anthropic.com",
          "claude.ai",
          "gemini.google.com",
          "perplexity.ai",
          "cursor.com",
        ],
        keywords: [],
        ipCidrs: [],
      },
      {
        id: "streaming",
        name: "流媒体",
        enabled: norm === "ai-streaming",
        target: "AUTO",
        domains: ["youtube.com", "googlevideo.com", "netflix.com", "disneyplus.com", "spotify.com", "twitch.tv"],
        keywords: [],
        ipCidrs: [],
      },
      {
        id: "dev",
        name: "开发者服务",
        enabled: norm === "ai-streaming",
        target: "AUTO",
        domains: ["github.com", "githubusercontent.com", "docker.io", "npmjs.org", "pypi.org", "crates.io"],
        keywords: [],
        ipCidrs: [],
      },
      {
        id: "ads",
        name: "广告与追踪拦截",
        enabled: norm !== "global",
        target: "REJECT",
        domains: ["doubleclick.net", "googlesyndication.com", "googleadservices.com", "app-measurement.com"],
        keywords: [],
        ipCidrs: [],
      },
      {
        id: "cn-direct",
        name: "国内高频直连",
        enabled: norm !== "global",
        target: "DIRECT",
        domains: [
          "qq.com",
          "weixin.qq.com",
          "baidu.com",
          "taobao.com",
          "aliyun.com",
          "jd.com",
          "bilibili.com",
          "zhihu.com",
        ],
        keywords: [],
        ipCidrs: [],
      },
    ],
    customRules: [],
  };
}

type OutboundKind = "proxy" | "direct" | "reject";

interface RouteSimulation {
  stage: "custom" | "lan" | "service" | "cn" | "final";
  stageLabel: string;
  matchedRule: string;
  target: string;
  kind: OutboundKind;
}

function classifyTarget(target: string): OutboundKind {
  if (target === "DIRECT") return "direct";
  if (target === "REJECT") return "reject";
  return "proxy";
}

function isPrivateIpv4(host: string): boolean {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return (
    a === 10 ||
    a === 127 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function matchDomainSuffix(host: string, suffix: string): boolean {
  const h = host.toLowerCase();
  const s = suffix.toLowerCase().replace(/^\.+/, "");
  return h === s || h.endsWith(`.${s}`);
}

function simulateRoute(rawInput: string, cfg: RoutingConfig): RouteSimulation | null {
  const cleaned = rawInput
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0];
  if (!cleaned) return null;

  for (const r of cfg.customRules) {
    if (!r.enabled) continue;
    const v = r.value.trim().toLowerCase();
    let hit = false;
    if (r.ruleType === "DOMAIN") hit = cleaned === v;
    else if (r.ruleType === "DOMAIN-SUFFIX") hit = matchDomainSuffix(cleaned, v);
    else if (r.ruleType === "DOMAIN-KEYWORD") hit = cleaned.includes(v);
    else if (r.ruleType === "IP-CIDR" || r.ruleType === "IP-CIDR6") {
      hit = cleaned === v.split("/")[0] || (v.endsWith("/24") && cleaned.startsWith(v.split(".").slice(0, 3).join(".") + "."));
    } else if (r.ruleType === "GEOIP" && v === "cn") {
      hit = cleaned.endsWith(".cn");
    }
    if (hit) {
      return {
        stage: "custom",
        stageLabel: "自定义高优规则",
        matchedRule: `${r.ruleType}, ${r.value}`,
        target: r.target,
        kind: classifyTarget(r.target),
      };
    }
  }

  if (cfg.bypassLan && (isPrivateIpv4(cleaned) || cleaned === "localhost" || cleaned.endsWith(".local"))) {
    return {
      stage: "lan",
      stageLabel: "局域网直连",
      matchedRule: isPrivateIpv4(cleaned) ? "私有 IPv4 网段" : "*.local / localhost",
      target: "DIRECT",
      kind: "direct",
    };
  }

  for (const sg of cfg.serviceGroups) {
    if (!sg.enabled) continue;
    const matchedDomain = sg.domains.find((d) => matchDomainSuffix(cleaned, d));
    const matchedKw = !matchedDomain ? sg.keywords.find((kw) => cleaned.includes(kw.toLowerCase())) : undefined;
    if (matchedDomain || matchedKw) {
      return {
        stage: "service",
        stageLabel: `场景组 · ${sg.name}`,
        matchedRule: matchedDomain ? `*.${matchedDomain}` : `关键词 ${matchedKw}`,
        target: sg.target,
        kind: classifyTarget(sg.target),
      };
    }
  }

  if (cfg.bypassCn && matchDomainSuffix(cleaned, "cn")) {
    return {
      stage: "cn",
      stageLabel: "大陆直连",
      matchedRule: "*.cn / GEOIP CN",
      target: "DIRECT",
      kind: "direct",
    };
  }

  return {
    stage: "final",
    stageLabel: "默认兜底",
    matchedRule: `MATCH`,
    target: cfg.finalAction,
    kind: classifyTarget(cfg.finalAction),
  };
}

function serviceIcon(id: string) {
  switch (id) {
    case "ai":
      return <Bot className="w-4 h-4" />;
    case "streaming":
      return <Film className="w-4 h-4" />;
    case "dev":
      return <Terminal className="w-4 h-4" />;
    case "ads":
      return <Ban className="w-4 h-4" />;
    case "cn-direct":
      return <Home className="w-4 h-4" />;
    default:
      return <Globe className="w-4 h-4" />;
  }
}

function kindDotColor(target: string): string {
  const k = classifyTarget(target);
  if (k === "direct") return "var(--ok)";
  if (k === "reject") return "var(--danger)";
  return "var(--accent)";
}

interface PillSelectProps {
  value: string;
  options: Array<{ value: string; label: string }>;
  disabled?: boolean;
  showDot?: boolean;
  alignRight?: boolean;
  minWidth?: string;
  onChange: (val: string) => void;
}

function PillSelect({
  value,
  options,
  disabled,
  showDot = false,
  alignRight = true,
  minWidth = "144px",
  onChange,
}: PillSelectProps) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const currentLabel = options.find((o) => o.value === value)?.label || value;

  return (
    <div ref={wrapRef} className="relative" style={{ minWidth }}>
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen((v) => !v)}
        className="w-full h-8 px-2.5 rounded-lg border text-[12px] font-medium inline-flex items-center justify-between gap-2 btn-spring disabled:opacity-40 disabled:cursor-not-allowed"
        style={{
          background: "var(--card)",
          borderColor: open ? "var(--accent)" : "var(--border-strong)",
          color: "var(--foreground)",
        }}
      >
        <span className="inline-flex items-center gap-1.5 min-w-0">
          {showDot ? (
            <span
              className="w-1.5 h-1.5 rounded-full shrink-0"
              style={{ background: kindDotColor(value) }}
            />
          ) : null}
          <span className="truncate">{currentLabel}</span>
        </span>
        <ChevronDown
          className="w-3.5 h-3.5 shrink-0 transition-transform"
          style={{
            color: "var(--muted-foreground)",
            transform: open ? "rotate(180deg)" : "none",
          }}
        />
      </button>

      {open && !disabled ? (
        <div
          className={`absolute ${alignRight ? "right-0" : "left-0"} top-[calc(100%+6px)] min-w-full w-[196px] rounded-xl sheet-glass p-1.5 z-50 sheet-enter max-h-[220px] overflow-y-auto space-y-0.5`}
        >
          {options.map((o) => {
            const selected = o.value === value;
            return (
              <button
                key={o.value}
                type="button"
                onClick={() => {
                  onChange(o.value);
                  setOpen(false);
                }}
                className="dropdown-option btn-spring"
              >
                <span className="inline-flex items-center gap-2 min-w-0">
                  {showDot ? (
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ background: kindDotColor(o.value) }}
                    />
                  ) : null}
                  <span className="truncate">{o.label}</span>
                </span>
                {selected ? <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} /> : null}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

export function RoutingView({
  routing,
  nodes,
  apiMode,
  lang,
  onSaveRouting,
  onPreviewRouting,
  onToast,
}: RoutingViewProps) {
  const [draft, setDraft] = useState<RoutingConfig>(routing);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);

  const [testInput, setTestInput] = useState("claude.ai");
  const [activeTab, setActiveTab] = useState<"scenes" | "custom">("scenes");
  const [expandedGroupId, setExpandedGroupId] = useState<string | null>(null);
  const [groupDomainInput, setGroupDomainInput] = useState("");

  const [newRuleType, setNewRuleType] = useState<string>("DOMAIN-SUFFIX");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleTarget, setNewRuleTarget] = useState("DIRECT");
  const [batchOpen, setBatchOpen] = useState(false);
  const [batchText, setBatchText] = useState("");

  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewTab, setPreviewTab] = useState<"clash" | "singbox" | "shadowrocket">("clash");
  const [previewBusy, setPreviewBusy] = useState(false);
  const [preview, setPreview] = useState<RoutingPreviewResult | null>(null);

  useEffect(() => {
    setDraft(routing);
    setDirty(false);
  }, [routing]);

  const groups = useMemo(() => getNodeGroups(nodes), [nodes]);
  const targetOptions = useMemo(() => {
    const opts: Array<{ value: string; label: string }> = [
      { value: "AUTO", label: translate(lang, "routing.target.auto") },
      { value: "Personal VPN", label: "Personal VPN" },
      { value: "DIRECT", label: translate(lang, "routing.target.direct") },
      { value: "REJECT", label: translate(lang, "routing.target.reject") },
    ];
    for (const g of groups) {
      opts.push({ value: `group:${g.name}`, label: `${translate(lang, "routing.target.groupPrefix")}${g.name}` });
    }
    for (const n of nodes) {
      opts.push({ value: `node:${n.id}`, label: `${translate(lang, "routing.target.nodePrefix")}${n.name}` });
    }
    return opts;
  }, [groups, lang, nodes]);

  const formatTargetLabel = (val: string) =>
    targetOptions.find((o) => o.value === val)?.label || val;

  const sim = useMemo(() => simulateRoute(testInput, draft), [testInput, draft]);

  const flowStats = useMemo(() => {
    const enabledServices = draft.serviceGroups.filter((g) => g.enabled);
    const enabledCustom = draft.customRules.filter((r) => r.enabled);
    const proxyCount =
      enabledServices.filter((g) => classifyTarget(g.target) === "proxy").length +
      enabledCustom.filter((r) => classifyTarget(r.target) === "proxy").length;
    const directCount =
      (draft.bypassLan ? 1 : 0) +
      (draft.bypassCn ? 1 : 0) +
      enabledServices.filter((g) => classifyTarget(g.target) === "direct").length +
      enabledCustom.filter((r) => classifyTarget(r.target) === "direct").length;
    const rejectCount =
      enabledServices.filter((g) => classifyTarget(g.target) === "reject").length +
      enabledCustom.filter((r) => classifyTarget(r.target) === "reject").length;
    return {
      enabledServices: enabledServices.length,
      enabledCustom: enabledCustom.length,
      proxyCount,
      directCount,
      rejectCount,
    };
  }, [draft]);

  const mutateDraft = (updater: (prev: RoutingConfig) => RoutingConfig) => {
    setDraft((prev) => updater(prev));
    setDirty(true);
  };

  const applyPreset = (presetKey: string) => {
    const base = createDefaultRoutingConfig(presetKey);
    base.customRules = draft.customRules;
    setDraft(base);
    setDirty(true);
  };

  const handleAddGroupDomain = (groupId: string) => {
    const cleaned = groupDomainInput
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .split("/")[0]
      .split(":")[0]
      .replace(/^\.+/, "");
    if (!cleaned || !cleaned.includes(".") || /\s|,/.test(cleaned)) {
      onToast(lang === "en-US" ? "Enter a valid domain (e.g. grok.com)" : "请输入合法域名（如 grok.com）", "warn");
      return;
    }
    mutateDraft((prev) => ({
      ...prev,
      preset: "custom",
      serviceGroups: prev.serviceGroups.map((g) => {
        if (g.id !== groupId) return g;
        if (g.domains.some((d) => d.toLowerCase() === cleaned)) return g;
        return { ...g, domains: [...g.domains, cleaned] };
      }),
    }));
    setGroupDomainInput("");
    setTestInput(cleaned);
  };

  const handleRemoveGroupDomain = (groupId: string, domain: string) => {
    mutateDraft((prev) => ({
      ...prev,
      preset: "custom",
      serviceGroups: prev.serviceGroups.map((g) =>
        g.id === groupId ? { ...g, domains: g.domains.filter((d) => d !== domain) } : g
      ),
    }));
  };

  const handleAddRule = () => {
    const val = newRuleValue.trim();
    if (!val) {
      onToast(translate(lang, "routing.emptyValueWarn"), "warn");
      return;
    }
    const entry: CustomRuleEntry = {
      id: `cr-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      ruleType: newRuleType,
      value: val,
      target: newRuleTarget,
      enabled: true,
      note: "",
    };
    mutateDraft((prev) => ({
      ...prev,
      preset: "custom",
      customRules: [entry, ...prev.customRules],
    }));
    setNewRuleValue("");
    setTestInput(val);
  };

  const handleBatchImport = () => {
    const added: CustomRuleEntry[] = [];
    for (const rawLine of batchText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const parts = line.split(",").map((s) => s.trim());
      if (parts.length < 2) continue;
      const rType = parts[0].toUpperCase();
      if (!RULE_TYPES.includes(rType as (typeof RULE_TYPES)[number])) continue;
      added.push({
        id: `cr-${Date.now().toString(36)}-${added.length}`,
        ruleType: rType,
        value: parts[1],
        target: parts[2] || "DIRECT",
        enabled: true,
        note: "",
      });
    }
    if (!added.length) {
      onToast(translate(lang, "routing.batchEmpty"), "warn");
      return;
    }
    mutateDraft((prev) => ({
      ...prev,
      preset: "custom",
      customRules: [...added, ...prev.customRules],
    }));
    setBatchText("");
    setBatchOpen(false);
    onToast(translate(lang, "routing.batchImported", { count: added.length }), "ok");
  };

  const moveRule = (idx: number, delta: number) => {
    const nextIdx = idx + delta;
    if (nextIdx < 0 || nextIdx >= draft.customRules.length) return;
    mutateDraft((prev) => {
      const copy = [...prev.customRules];
      const [item] = copy.splice(idx, 1);
      copy.splice(nextIdx, 0, item);
      return { ...prev, customRules: copy };
    });
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      await onSaveRouting(draft);
      setDirty(false);
    } finally {
      setSaving(false);
    }
  };

  const openAndRefreshPreview = async () => {
    setPreviewOpen(true);
    setPreviewBusy(true);
    try {
      const res = await onPreviewRouting(draft);
      if (res) setPreview(res);
    } finally {
      setPreviewBusy(false);
    }
  };

  const activePreviewText = useMemo(() => {
    if (!preview) return "";
    if (previewTab === "clash") return preview.clash_yaml;
    if (previewTab === "singbox") return preview.singbox_json;
    return preview.shadowrocket_conf;
  }, [preview, previewTab]);

  const handleDownloadPreview = () => {
    if (!activePreviewText) return;
    const fileMap = {
      clash: { name: "kestrel-mihomo.yaml", mime: "text/yaml;charset=utf-8" },
      singbox: { name: "kestrel-singbox.json", mime: "application/json;charset=utf-8" },
      shadowrocket: { name: "kestrel-shadowrocket.conf", mime: "text/plain;charset=utf-8" },
    }[previewTab];
    const blob = new Blob([activePreviewText], { type: fileMap.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fileMap.name;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1500);
    onToast(translate(lang, "routing.downloaded", { file: fileMap.name }), "ok");
  };

  const kindColor = (k: OutboundKind) =>
    k === "proxy" ? "var(--accent)" : k === "direct" ? "var(--ok)" : "var(--danger)";
  const kindBg = (k: OutboundKind) =>
    k === "proxy" ? "var(--accent-soft)" : k === "direct" ? "var(--ok-bg)" : "var(--danger-bg)";

  const pipelineNodes: Array<{
    key: RouteSimulation["stage"];
    step: string;
    title: string;
    count: string;
    active: boolean;
  }> = [
    {
      key: "custom",
      step: "01",
      title: lang === "en-US" ? "Custom Rules" : "自定义优先",
      count: `${flowStats.enabledCustom}`,
      active: flowStats.enabledCustom > 0,
    },
    {
      key: "lan",
      step: "02",
      title: lang === "en-US" ? "LAN Direct" : "局域网直连",
      count: draft.bypassLan ? "ON" : "OFF",
      active: draft.bypassLan,
    },
    {
      key: "service",
      step: "03",
      title: lang === "en-US" ? "Service Groups" : "场景分流",
      count: `${flowStats.enabledServices}`,
      active: flowStats.enabledServices > 0,
    },
    {
      key: "cn",
      step: "04",
      title: lang === "en-US" ? "Mainland CN" : "大陆直连",
      count: draft.bypassCn ? "ON" : "OFF",
      active: draft.bypassCn,
    },
    {
      key: "final",
      step: "05",
      title: lang === "en-US" ? "Fallback" : "默认兜底",
      count: draft.finalAction === "DIRECT" ? "DIRECT" : "VPN",
      active: true,
    },
  ];

  const outboundBuckets: Array<{
    kind: OutboundKind;
    title: string;
    subtitle: string;
    badge: string;
  }> = [
    {
      kind: "proxy",
      title: lang === "en-US" ? "Proxy Tunnel" : "代理隧道",
      subtitle:
        draft.finalAction === "Personal VPN"
          ? lang === "en-US"
            ? `${flowStats.proxyCount} rules + default`
            : `${flowStats.proxyCount} 组规则 + 兜底`
          : `${flowStats.proxyCount} ${lang === "en-US" ? "rules" : "条命中"}`,
      badge: "VPN",
    },
    {
      kind: "direct",
      title: lang === "en-US" ? "Direct Connect" : "本地直连",
      subtitle:
        draft.finalAction === "DIRECT"
          ? lang === "en-US"
            ? `${flowStats.directCount} rules + default`
            : `${flowStats.directCount} 组规则 + 兜底`
          : `${flowStats.directCount} ${lang === "en-US" ? "rules" : "项直连"}`,
      badge: "DIRECT",
    },
    {
      kind: "reject",
      title: lang === "en-US" ? "Block / Reject" : "广告拦截",
      subtitle: `${flowStats.rejectCount} ${lang === "en-US" ? "rules" : "项拦截"}`,
      badge: "REJECT",
    },
  ];

  return (
    <div className="max-w-[1040px] mx-auto space-y-3.5">
      {/* Top Action Strip: Segmented Preset Bar + Preview Drawer Trigger + Save */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="seg-group">
          {(
            [
              { key: "bypass-cn-lan", label: "routing.preset.bypassCn" },
              { key: "ai-streaming", label: "routing.preset.aiStreaming" },
              { key: "global", label: "routing.preset.global" },
              { key: "custom", label: "routing.preset.custom" },
            ] as const
          ).map((p) => (
            <button
              key={p.key}
              type="button"
              onClick={() => applyPreset(p.key)}
              className={`seg-btn btn-spring ${draft.preset === p.key ? "active" : ""}`}
            >
              {translate(lang, p.label)}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void openAndRefreshPreview()}
            className="btn-spring px-3.5 h-8 rounded-full border text-[12px] font-medium inline-flex items-center gap-1.5"
            style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
          >
            <Code2 className="w-3.5 h-3.5" />
            <span>{lang === "en-US" ? "Export & Preview" : "三端预览 / 导出"}</span>
          </button>
          <button
            type="button"
            disabled={saving}
            onClick={() => void handleSave()}
            className="btn-spring px-4 h-8 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-45"
            style={{ background: "var(--accent)" }}
          >
            {saving ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <Save className="w-3.5 h-3.5" />}
            <span>{dirty ? translate(lang, "routing.saveDirty") : translate(lang, "common.save")}</span>
          </button>
        </div>
      </div>

      {/* Hero Visual Panel: Interactive Traffic Flow Pipeline + Instant Route Simulator */}
      <div className="panel-surface rounded-2xl overflow-hidden">
        {/* Simulator Bar */}
        <div
          className="px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2.5"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="flex items-center gap-2.5 flex-1 min-w-[240px]">
            <Search className="w-4 h-4 shrink-0" style={{ color: "var(--muted-foreground)" }} />
            <input
              type="text"
              value={testInput}
              onChange={(e) => setTestInput(e.target.value)}
              placeholder={
                lang === "en-US"
                  ? "Simulate any domain or IP (e.g. claude.ai, qq.com, 192.168.1.1)..."
                  : "输入任意域名或 IP 实时测试流向（如 claude.ai、qq.com、192.168.1.1）..."
              }
              className="w-full bg-transparent outline-none text-[13px] mono"
              style={{ color: "var(--foreground)" }}
            />
          </div>

          <div className="flex items-center gap-1.5 flex-wrap">
            {["claude.ai", "youtube.com", "qq.com", "192.168.1.1"].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => setTestInput(sample)}
                className="px-2 py-0.5 rounded-full text-[11px] mono transition-colors"
                style={{
                  background: testInput.trim().toLowerCase() === sample ? "var(--accent-soft)" : "var(--hover)",
                  color: testInput.trim().toLowerCase() === sample ? "var(--accent)" : "var(--muted-foreground)",
                }}
              >
                {sample}
              </button>
            ))}
          </div>
        </div>

        {/* Visual Flow Canvas */}
        <div className="px-4 py-3">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 items-center">
            {/* Step Pipeline (Left 8 cols) */}
            <div className="lg:col-span-8">
              <div className="text-[11px] font-medium mb-2 flex items-center justify-between" style={{ color: "var(--muted-foreground)" }}>
                <span>{lang === "en-US" ? "MATCHING PIPELINE (TOP TO BOTTOM)" : "流量匹配管线（按优先级从左到右）"}</span>
                {sim ? (
                  <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: kindColor(sim.kind) }}>
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>
                      {sim.stageLabel} ({sim.matchedRule}) → {formatTargetLabel(sim.target)}
                    </span>
                  </span>
                ) : null}
              </div>

              <div className="grid grid-cols-5 gap-2">
                {pipelineNodes.map((node, i) => {
                  const isHit = sim?.stage === node.key;
                  const hitColor = sim ? kindColor(sim.kind) : "var(--accent)";
                  const hitBg = sim ? kindBg(sim.kind) : "var(--accent-soft)";
                  return (
                    <div key={node.key} className="relative flex items-center">
                      <button
                        type="button"
                        onClick={() => setActiveTab(node.key === "custom" ? "custom" : "scenes")}
                        className="w-full rounded-xl px-2.5 py-2 text-left transition-all border btn-spring"
                        style={{
                          background: isHit ? hitBg : "var(--hover)",
                          borderColor: isHit ? hitColor : "var(--border)",
                          opacity: node.active ? 1 : 0.45,
                        }}
                      >
                        <div className="flex items-center justify-between text-[10px] mono">
                          <span style={{ color: isHit ? hitColor : "var(--tertiary-foreground)" }}>{node.step}</span>
                          <span
                            className="font-semibold tabular-nums"
                            style={{ color: isHit ? hitColor : "var(--muted-foreground)" }}
                          >
                            {node.count}
                          </span>
                        </div>
                        <div
                          className="mt-0.5 text-[12px] font-semibold truncate"
                          style={{ color: isHit ? hitColor : "var(--foreground)" }}
                        >
                          {node.title}
                        </div>
                      </button>
                      {i < pipelineNodes.length - 1 ? (
                        <ArrowRight
                          className="w-3 h-3 shrink-0 -mx-1 z-10 hidden sm:block"
                          style={{ color: "var(--tertiary-foreground)" }}
                        />
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Outbound Destinations (Right 4 cols) */}
            <div className="lg:col-span-4 lg:border-l lg:pl-3.5 space-y-1.5" style={{ borderColor: "var(--border)" }}>
              <div className="text-[10.5px] font-medium" style={{ color: "var(--muted-foreground)" }}>
                {lang === "en-US" ? "OUTBOUND DESTINATIONS" : "实际出站去向"}
              </div>
              <div className="space-y-1">
                {outboundBuckets.map((b) => {
                  const isHit = sim?.kind === b.kind;
                  const c = kindColor(b.kind);
                  return (
                    <div
                      key={b.kind}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-xl border transition-all"
                      style={{
                        background: isHit ? kindBg(b.kind) : "transparent",
                        borderColor: isHit ? c : "var(--border)",
                      }}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-2 h-2 rounded-full shrink-0"
                          style={{ background: c, opacity: isHit ? 1 : 0.55 }}
                        />
                        <div className="min-w-0 flex items-baseline gap-1.5">
                          <span className="text-[12px] font-semibold truncate" style={{ color: isHit ? c : "var(--foreground)" }}>
                            {b.title}
                          </span>
                          <span className="text-[10.5px] truncate" style={{ color: "var(--muted-foreground)" }}>
                            {b.subtitle}
                          </span>
                        </div>
                      </div>
                      <span
                        className="text-[10px] mono font-semibold px-1.5 py-0.5 rounded-md shrink-0"
                        style={{
                          background: isHit ? c : "var(--hover)",
                          color: isHit ? "#fff" : "var(--muted-foreground)",
                        }}
                      >
                        {b.badge}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Clean Sub-Navigation Tabs: Keep Only One Focused Surface Visible */}
      <div className="flex items-center justify-between gap-3">
        <div className="seg-group">
          <button
            type="button"
            onClick={() => setActiveTab("scenes")}
            className={`seg-btn btn-spring ${activeTab === "scenes" ? "active" : ""}`}
          >
            <Compass className="w-3.5 h-3.5" />
            <span>{lang === "en-US" ? "Smart Split Policies" : "场景分流策略"}</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("custom")}
            className={`seg-btn btn-spring ${activeTab === "custom" ? "active" : ""}`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>
              {lang === "en-US" ? "Custom Rules" : "自定义优先规则"}
              {draft.customRules.length > 0 ? ` (${draft.customRules.length})` : ""}
            </span>
          </button>
        </div>

        <div className="hidden sm:flex items-center gap-4 text-[11.5px]" style={{ color: "var(--muted-foreground)" }}>
          <span>Mihomo · sing-box 1.14.5 · Shadowrocket</span>
        </div>
      </div>

      {/* Unified Apple Settings-style Panel (Zero nested bordered cards!) */}
      {activeTab === "scenes" ? (
        <div className="panel-surface rounded-2xl divide-y" style={{ borderColor: "var(--border)" }}>
          {/* Base Direct Switches */}
          <div className="px-4 py-2.5 flex items-center justify-between gap-4 row-hover transition-colors">
            <div className="flex items-center gap-3 min-w-0">
              <span
                className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                style={{ background: "var(--hover)", color: "var(--body-foreground)" }}
              >
                <Home className="w-3.5 h-3.5" />
              </span>
              <div className="min-w-0 flex flex-wrap items-baseline gap-x-2.5">
                <span className="text-[13px] font-semibold">{translate(lang, "routing.bypassLan")}</span>
                <span className="text-[11px] mono truncate" style={{ color: "var(--tertiary-foreground)" }}>
                  10.0.0.0/8 · 192.168.0.0/16 · *.local
                </span>
              </div>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <span
                className="text-[11px] font-medium px-2 py-0.5 rounded-full"
                style={{ background: "var(--ok-bg)", color: "var(--ok)" }}
              >
                DIRECT
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={draft.bypassLan}
                onClick={() => mutateDraft((prev) => ({ ...prev, preset: "custom", bypassLan: !prev.bypassLan }))}
                className={`toggle-switch ${draft.bypassLan ? "on" : ""}`}
              >
                <span className="toggle-switch-knob" />
              </button>
            </div>
          </div>

          <div className="px-4 py-2.5 flex items-center justify-between gap-4 row-hover transition-colors">
            <div className="flex items-center gap-3 min-w-0">
              <span
                className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                style={{ background: "var(--hover)", color: "var(--body-foreground)" }}
              >
                <Globe className="w-3.5 h-3.5" />
              </span>
              <div className="min-w-0 flex flex-wrap items-baseline gap-x-2.5">
                <span className="text-[13px] font-semibold">{translate(lang, "routing.bypassCn")}</span>
                <span className="text-[11px] mono truncate" style={{ color: "var(--tertiary-foreground)" }}>
                  *.cn · GEOIP,CN → DIRECT
                </span>
              </div>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <span
                className="text-[11px] font-medium px-2 py-0.5 rounded-full"
                style={{ background: "var(--ok-bg)", color: "var(--ok)" }}
              >
                DIRECT
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={draft.bypassCn}
                onClick={() => mutateDraft((prev) => ({ ...prev, preset: "custom", bypassCn: !prev.bypassCn }))}
                className={`toggle-switch ${draft.bypassCn ? "on" : ""}`}
              >
                <span className="toggle-switch-knob" />
              </button>
            </div>
          </div>

          {/* Service Group Rows (Click row info to expand inline domain chip editor) */}
          {draft.serviceGroups.map((sg) => {
            const k = classifyTarget(sg.target);
            const expanded = expandedGroupId === sg.id;
            const previewDomains = sg.domains.slice(0, 4).join(" · ");
            return (
              <div key={sg.id} className="transition-colors" style={{ opacity: sg.enabled ? 1 : 0.62 }}>
                <div className="px-4 py-2.5 flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 row-hover">
                  <button
                    type="button"
                    onClick={() => {
                      setExpandedGroupId((prev) => (prev === sg.id ? null : sg.id));
                      setGroupDomainInput("");
                    }}
                    className="flex items-center gap-3 min-w-0 flex-1 text-left"
                    title={lang === "en-US" ? "Click to edit domains in this group" : "点击展开编辑本场景域名列表"}
                  >
                    <span
                      className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                      style={{
                        background: sg.enabled ? kindBg(k) : "var(--hover)",
                        color: sg.enabled ? kindColor(k) : "var(--muted-foreground)",
                      }}
                    >
                      {serviceIcon(sg.id)}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="text-[13px] font-semibold flex items-center gap-2">
                        <span>{sg.name}</span>
                        <span
                          className="inline-flex items-center gap-1 text-[10.5px] font-medium tabular-nums px-1.5 py-0.5 rounded-full"
                          style={{
                            background: expanded ? "var(--accent-soft)" : "var(--hover)",
                            color: expanded ? "var(--accent)" : "var(--tertiary-foreground)",
                          }}
                        >
                          <span>
                            {sg.domains.length} {lang === "en-US" ? "domains" : "域名"}
                          </span>
                          <ChevronDown
                            className="w-3 h-3 transition-transform"
                            style={{ transform: expanded ? "rotate(180deg)" : "none" }}
                          />
                        </span>
                      </div>
                      <div className="text-[11px] mono truncate" style={{ color: "var(--tertiary-foreground)" }}>
                        {previewDomains}
                        {sg.domains.length > 4 ? " …" : ""}
                      </div>
                    </div>
                  </button>

                  <div className="flex items-center gap-3 shrink-0">
                    <PillSelect
                      disabled={!sg.enabled}
                      value={sg.target}
                      options={targetOptions}
                      showDot
                      minWidth="152px"
                      onChange={(nextTarget) =>
                        mutateDraft((prev) => ({
                          ...prev,
                          preset: "custom",
                          serviceGroups: prev.serviceGroups.map((item) =>
                            item.id === sg.id ? { ...item, target: nextTarget } : item
                          ),
                        }))
                      }
                    />
                    <button
                      type="button"
                      role="switch"
                      aria-checked={sg.enabled}
                      onClick={() =>
                        mutateDraft((prev) => ({
                          ...prev,
                          preset: "custom",
                          serviceGroups: prev.serviceGroups.map((item) =>
                            item.id === sg.id ? { ...item, enabled: !item.enabled } : item
                          ),
                        }))
                      }
                      className={`toggle-switch ${sg.enabled ? "on" : ""}`}
                    >
                      <span className="toggle-switch-knob" />
                    </button>
                  </div>
                </div>

                {expanded ? (
                  <div
                    className="px-4 py-3 border-t space-y-2.5"
                    style={{ borderColor: "var(--divider)", background: "var(--hover)" }}
                  >
                    <div className="flex flex-wrap gap-1.5">
                      {sg.domains.map((dom) => (
                        <span
                          key={dom}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border text-[11.5px] mono"
                          style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
                        >
                          <span>{dom}</span>
                          <button
                            type="button"
                            onClick={() => handleRemoveGroupDomain(sg.id, dom)}
                            aria-label={`Remove ${dom}`}
                            className="hover:opacity-75"
                            style={{ color: "var(--tertiary-foreground)" }}
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                    <div className="flex items-center gap-2 max-w-md">
                      <input
                        type="text"
                        value={groupDomainInput}
                        onChange={(e) => setGroupDomainInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") handleAddGroupDomain(sg.id);
                        }}
                        placeholder={
                          lang === "en-US"
                            ? "Add domain (e.g. grok.com) and press Enter..."
                            : "输入域名回车添加（如 grok.com / deepseek.com）..."
                        }
                        className="field-input mono !py-1 text-[11.5px]"
                      />
                      <button
                        type="button"
                        onClick={() => handleAddGroupDomain(sg.id)}
                        className="btn-spring px-3 h-7 rounded-lg text-[11.5px] font-semibold text-white inline-flex items-center gap-1 shrink-0"
                        style={{ background: "var(--accent)" }}
                      >
                        <Plus className="w-3 h-3" />
                        <span>{translate(lang, "common.add")}</span>
                      </button>
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })}

          {/* Footer Settings Row: Fallback + DNS Mode */}
          <div
            className="px-4 py-2.5 rounded-b-2xl flex flex-wrap items-center justify-between gap-3"
            style={{ background: "var(--hover)" }}
          >
            <div className="flex items-center gap-2.5 text-[12px]">
              <span className="font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "routing.finalLabel")}
              </span>
              <div className="seg-group">
                {(["Personal VPN", "DIRECT"] as const).map((act) => (
                  <button
                    key={act}
                    type="button"
                    onClick={() => mutateDraft((prev) => ({ ...prev, finalAction: act }))}
                    className={`seg-btn ${draft.finalAction === act ? "active" : ""}`}
                  >
                    {act === "DIRECT" ? translate(lang, "routing.target.direct") : "Personal VPN"}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-2.5 text-[12px]">
              <span className="font-medium" style={{ color: "var(--muted-foreground)" }}>
                DNS
              </span>
              <div className="seg-group">
                {(["fake-ip", "redir-host"] as const).map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => mutateDraft((prev) => ({ ...prev, dnsMode: m }))}
                    className={`seg-btn mono ${draft.dnsMode === m ? "active" : ""}`}
                  >
                    {m}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* Unified Custom Rules Panel */
        <div className="panel-surface rounded-2xl divide-y" style={{ borderColor: "var(--border)" }}>
          <div className="px-5 py-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[12px]" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "routing.customRulesDesc")}
              </div>
              <button
                type="button"
                onClick={() => setBatchOpen((v) => !v)}
                className="btn-spring px-3 py-1 rounded-full border text-[11.5px] font-medium inline-flex items-center gap-1.5"
                style={{ background: "var(--card)", borderColor: "var(--border)" }}
              >
                <Upload className="w-3 h-3" />
                <span>{translate(lang, "routing.batchBtn")}</span>
              </button>
            </div>

            <div className="grid grid-cols-12 gap-2 text-[12px] items-center">
              <div className="col-span-12 sm:col-span-3">
                <PillSelect
                  value={newRuleType}
                  options={RULE_TYPES.map((t) => ({ value: t, label: t }))}
                  alignRight={false}
                  minWidth="100%"
                  onChange={setNewRuleType}
                />
              </div>
              <input
                type="text"
                value={newRuleValue}
                onChange={(e) => setNewRuleValue(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleAddRule();
                }}
                placeholder="example.com / 10.20.0.0/16 / CN"
                className="col-span-12 sm:col-span-4 field-input mono h-8"
              />
              <div className="col-span-8 sm:col-span-3">
                <PillSelect
                  value={newRuleTarget}
                  options={targetOptions}
                  showDot
                  minWidth="100%"
                  onChange={setNewRuleTarget}
                />
              </div>
              <button
                type="button"
                onClick={handleAddRule}
                className="col-span-4 sm:col-span-2 h-8 btn-spring rounded-lg text-[12px] font-semibold text-white inline-flex items-center justify-center gap-1"
                style={{ background: "var(--accent)" }}
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{translate(lang, "common.add")}</span>
              </button>
            </div>

            {batchOpen ? (
              <div className="space-y-2 pt-2">
                <textarea
                  rows={4}
                  value={batchText}
                  onChange={(e) => setBatchText(e.target.value)}
                  placeholder={"DOMAIN-SUFFIX,internal.corp,DIRECT\nIP-CIDR,172.20.0.0/16,DIRECT\nDOMAIN-KEYWORD,openai,AUTO"}
                  className="field-input mono text-[11.5px] w-full"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setBatchOpen(false)}
                    className="px-3 py-1 rounded-lg border text-[11.5px]"
                    style={{ borderColor: "var(--border)" }}
                  >
                    {translate(lang, "common.cancel")}
                  </button>
                  <button
                    type="button"
                    onClick={handleBatchImport}
                    className="px-3.5 py-1 rounded-full text-[11.5px] font-semibold text-white"
                    style={{ background: "var(--accent)" }}
                  >
                    {translate(lang, "routing.batchApply")}
                  </button>
                </div>
              </div>
            ) : null}
          </div>

          {!draft.customRules.length ? (
            <div className="px-5 py-10 text-center text-[12.5px]" style={{ color: "var(--muted-foreground)" }}>
              {lang === "en-US"
                ? "No custom rules yet. Add a domain, keyword, or CIDR above to override default policies."
                : "暂无自定义规则。在上方输入域名、关键词或网段即可置顶覆盖默认分流策略。"}
            </div>
          ) : (
            <div className="divide-y" style={{ borderColor: "var(--border)" }}>
              {draft.customRules.map((r, idx) => (
                <div
                  key={r.id}
                  className="px-5 py-3 flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 row-hover transition-colors"
                  style={{ opacity: r.enabled ? 1 : 0.52 }}
                >
                  <div className="flex items-center gap-3 min-w-0 flex-1">
                    <span className="text-[11px] mono tabular-nums w-5" style={{ color: "var(--tertiary-foreground)" }}>
                      #{idx + 1}
                    </span>
                    <span
                      className="text-[10.5px] mono font-medium px-2 py-0.5 rounded-md shrink-0"
                      style={{ background: "var(--hover)", color: "var(--muted-foreground)" }}
                    >
                      {r.ruleType}
                    </span>
                    <span className="mono text-[12.5px] font-medium truncate">{r.value}</span>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <PillSelect
                      value={r.target}
                      options={targetOptions}
                      showDot
                      minWidth="140px"
                      onChange={(nextTarget) =>
                        mutateDraft((prev) => ({
                          ...prev,
                          customRules: prev.customRules.map((item) =>
                            item.id === r.id ? { ...item, target: nextTarget } : item
                          ),
                        }))
                      }
                    />
                    <button
                      type="button"
                      disabled={idx === 0}
                      onClick={() => moveRule(idx, -1)}
                      className="icon-btn-sm disabled:opacity-30"
                      title={lang === "en-US" ? "Move up" : "上移优先级"}
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === draft.customRules.length - 1}
                      onClick={() => moveRule(idx, 1)}
                      className="icon-btn-sm disabled:opacity-30"
                      title={lang === "en-US" ? "Move down" : "下移优先级"}
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={r.enabled}
                      onClick={() =>
                        mutateDraft((prev) => ({
                          ...prev,
                          customRules: prev.customRules.map((item) =>
                            item.id === r.id ? { ...item, enabled: !item.enabled } : item
                          ),
                        }))
                      }
                      className={`toggle-switch ${r.enabled ? "on" : ""}`}
                    >
                      <span className="toggle-switch-knob" />
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        mutateDraft((prev) => ({
                          ...prev,
                          customRules: prev.customRules.filter((item) => item.id !== r.id),
                        }))
                      }
                      className="icon-btn-sm"
                      style={{ color: "var(--danger)" }}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Frosted Liquid Glass Overlay Sheet for Compiled 3-Client Config Preview */}
      {previewOpen ? (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setPreviewOpen(false);
          }}
          className="modal-mask absolute inset-0 z-40 flex items-center justify-center p-4"
        >
          <div className="sheet-glass w-full max-w-[760px] rounded-2xl overflow-hidden sheet-enter flex flex-col max-h-[82vh]">
            <div
              className="px-5 py-3.5 border-b flex flex-wrap items-center justify-between gap-3 shrink-0"
              style={{ borderColor: "var(--border)" }}
            >
              <div className="seg-group">
                {(
                  [
                    { k: "clash", label: "Mihomo / Clash (.yaml)" },
                    { k: "singbox", label: "sing-box 1.14.5 (.json)" },
                    { k: "shadowrocket", label: "Shadowrocket (.conf)" },
                  ] as const
                ).map((t) => (
                  <button
                    key={t.k}
                    type="button"
                    onClick={() => setPreviewTab(t.k)}
                    className={`seg-btn btn-spring ${previewTab === t.k ? "active" : ""}`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={previewBusy}
                  onClick={() => void openAndRefreshPreview()}
                  className="icon-btn-sm btn-spring"
                  title={translate(lang, "routing.refreshPreview")}
                >
                  {previewBusy ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <RefreshCw className="w-3.5 h-3.5" />}
                </button>
                <button
                  type="button"
                  disabled={!activePreviewText}
                  onClick={() => {
                    navigator.clipboard?.writeText(activePreviewText).catch(() => {});
                    onToast(translate(lang, "routing.copied"), "ok");
                  }}
                  className="icon-btn-sm btn-spring disabled:opacity-40"
                  title={translate(lang, "routing.copyPreview")}
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  disabled={!activePreviewText}
                  onClick={handleDownloadPreview}
                  className="btn-spring px-3 h-7 rounded-full text-[11.5px] font-semibold text-white inline-flex items-center gap-1 disabled:opacity-40"
                  style={{ background: "var(--accent)" }}
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{translate(lang, "routing.downloadBtn")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPreviewOpen(false)}
                  className="icon-btn-sm rounded-full btn-spring ml-1"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <pre
              className="p-5 mono text-[12px] leading-relaxed overflow-auto flex-1"
              style={{ color: "var(--body-foreground)" }}
            >
              {previewBusy
                ? translate(lang, "common.processing")
                : activePreviewText ||
                  (apiMode
                    ? translate(lang, "routing.previewPlaceholder")
                    : translate(lang, "routing.previewDemoHint"))}
            </pre>
          </div>
        </div>
      ) : null}
    </div>
  );
}
