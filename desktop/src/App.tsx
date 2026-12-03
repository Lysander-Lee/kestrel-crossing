import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LogDrawer } from "./components/LogDrawer";
import { Sidebar } from "./components/Sidebar";
import { WorkspaceSkeleton } from "./components/Skeleton";
import { SubBanner } from "./components/SubBanner";
import { ToastHost } from "./components/ToastHost";
import { Toolbar } from "./components/Toolbar";
import { useTheme } from "./hooks/useTheme";
import { normalizeLocale, translate } from "./i18n";
import { apiJson, getWindowBridge, isTauriRuntime } from "./lib/api";
import { createDemoSnapshot, nowTimeStr } from "./lib/demoData";
import { isMacOS } from "./lib/platform";
import { formatRevision, getNodeGroups, getProtocolMeta } from "./lib/region";
import {
  AppSettings,
  AuthorityPublic,
  BackupItem,
  DeviceItem,
  LogEntry,
  NodeClassifyBy,
  NodeItem,
  NodeShareUri,
  PlanItem,
  ProbeNodeResult,
  ProxyConnectionItem,
  ProxyGroupInfo,
  ProxyStatusSnapshot,
  RestorePreview,
  RoutingConfig,
  RoutingPreviewResult,
  SettingsTab,
  SubscriptionStatus,
  ToastMessage,
  ToastTone,
  UpdateCheckResult,
  ViewKey,
  WorkspaceSnapshot,
} from "./types/api";
import { BackupsView } from "./views/BackupsView";
import { ChangesView } from "./views/ChangesView";
import { DeviceFormSubmit, DeviceModal } from "./views/DeviceModal";
import { DevicesView } from "./views/DevicesView";
import { NodeDrawer } from "./views/NodeDrawer";
import { NodeFormSubmit, NodeModal } from "./views/NodeModal";
import { NodesView } from "./views/NodesView";
import { ProxyView } from "./views/ProxyView";
import { QrModal, QrModalData } from "./views/QrModal";
import { createDefaultRoutingConfig, RoutingView } from "./views/RoutingView";
import { SettingsModal, UpdatePanelState } from "./views/SettingsModal";
import { WorkspaceView } from "./views/WorkspaceView";

const CLIENT_SCHEMES: Record<string, { label: string; scheme: (url: string) => string }> = {
  "clash-verge": {
    label: "Clash Verge",
    scheme: (url) => `clash://install-config?url=${encodeURIComponent(url)}&name=PersonalVPN`,
  },
  flclash: {
    label: "FlClash",
    scheme: (url) => `flclash://install-config?url=${encodeURIComponent(url)}&name=PersonalVPN`,
  },
  "clash-mi": {
    label: "Clash Mi",
    scheme: (url) => `clashmi://install-config?url=${encodeURIComponent(url)}&name=PersonalVPN`,
  },
  hiddify: {
    label: "Hiddify",
    scheme: (url) => `hiddify://import/${encodeURIComponent(url)}#PersonalVPN`,
  },
  "sing-box": {
    label: "Sing-box",
    scheme: (url) => `sing-box://import-remote-profile?url=${encodeURIComponent(url)}#PersonalVPN`,
  },
};

function getInitialSettings(): AppSettings {
  let theme: AppSettings["theme"] = "system";
  let language = "zh-CN";
  try {
    const cachedTheme = localStorage.getItem("pvm_theme");
    if (cachedTheme === "light" || cachedTheme === "dark" || cachedTheme === "system") {
      theme = cachedTheme;
    }
    const cachedLang = localStorage.getItem("pvm_lang");
    if (cachedLang === "zh-CN" || cachedLang === "en-US") {
      language = cachedLang;
    }
  } catch {
    // ignore
  }
  return {
    wsDir: "~/.pvm-workspace",
    sshKeyPath: "~/.ssh/id_ed25519",
    subPort: 54312,
    subTtl: 180,
    clashMode: "url-test",
    theme,
    language,
    autoCheckUpdates: true,
    updateRepo: "Lysander-Lee/kestrel-crossing",
    appVersion: "0.2.2",
  };
}

export function App() {
  const isMac = useMemo(() => isMacOS(), []);
  const windowBridge = useMemo(() => getWindowBridge(), []);
  const showWindowControls = Boolean(windowBridge) && !isMac;

  const [hydrated, setHydrated] = useState(false);
  const [apiMode, setApiMode] = useState(false);
  const [demoMode, setDemoMode] = useState(true);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem("pvm_sidebar_collapsed") === "1";
    } catch {
      return false;
    }
  });
  const [isMaximized, setIsMaximized] = useState(false);

  const [view, setView] = useState<ViewKey>("proxy");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedPlanId, setSelectedPlanId] = useState<string | null>(null);

  const [nodeQuery, setNodeQuery] = useState("");
  const [nodeClassifyBy, setNodeClassifyBy] = useState<NodeClassifyBy>("group");
  const [nodeGroupFilter, setNodeGroupFilter] = useState("all");
  const [nodeRegionFilter, setNodeRegionFilter] = useState("all");
  const [customGroups, setCustomGroups] = useState<string[]>([]);
  const [importScope, setImportScope] = useState("all");

  const [gateBlocked, setGateBlocked] = useState(false);
  const [blockedNodeId, setBlockedNodeId] = useState<string | null>(null);
  const [generation, setGeneration] = useState(14);
  const [convergedCount, setConvergedCount] = useState(19);
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [plans, setPlans] = useState<PlanItem[]>([]);
  const [backups, setBackups] = useState<BackupItem[]>([]);
  const [authority, setAuthority] = useState<AuthorityPublic | undefined>(undefined);
  const [backupBusy, setBackupBusy] = useState(false);
  const [routing, setRouting] = useState<RoutingConfig>(() => createDefaultRoutingConfig("bypass-cn-lan"));
  const [proxyStatus, setProxyStatus] = useState<ProxyStatusSnapshot | null>(null);
  const [proxyBusy, setProxyBusy] = useState(false);
  const [installingCore, setInstallingCore] = useState(false);
  const [proxyConnections, setProxyConnections] = useState<ProxyConnectionItem[]>([]);
  const [proxyConnectionsLoading, setProxyConnectionsLoading] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [settings, setSettings] = useState<AppSettings>(getInitialSettings);

  const [probingAll, setProbingAll] = useState(false);
  const [probingNodes, setProbingNodes] = useState<Record<string, boolean>>({});
  const [applyingPlanId, setApplyingPlanId] = useState<string | null>(null);
  const [cachedAuthCommand, setCachedAuthCommand] = useState("");

  const [logOpen, setLogOpen] = useState(false);
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [nodeModalOpen, setNodeModalOpen] = useState(false);
  const [editingNodeId, setEditingNodeId] = useState<string | null>(null);
  const [deviceModalOpen, setDeviceModalOpen] = useState(false);
  const [editingDeviceId, setEditingDeviceId] = useState<string | null>(null);
  const [qrModalData, setQrModalData] = useState<QrModalData | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [updateState, setUpdateState] = useState<UpdatePanelState>({
    checking: false,
    downloading: false,
    result: null,
    downloaded: null,
    error: null,
  });

  const [subActive, setSubActive] = useState(false);
  const [subOpen, setSubOpen] = useState(false);
  const [subClientKey, setSubClientKey] = useState<string | null>(null);
  const [subClientLabel, setSubClientLabel] = useState("通用订阅");
  const [subUrl, setSubUrl] = useState<string | null>(null);
  const [subClientLinks, setSubClientLinks] = useState<Record<string, string> | null>(null);
  const [subScopeKey, setSubScopeKey] = useState<string | null>(null);
  const [subCountdown, setSubCountdown] = useState(180);
  const [subRemainingHits, setSubRemainingHits] = useState(5);

  const toastTimerRef = useRef<number | undefined>(undefined);
  const subTimerRef = useRef<number | undefined>(undefined);
  const launchTimerRef = useRef<number | undefined>(undefined);
  const fallbackTimerRef = useRef<number | undefined>(undefined);
  const launchingClientRef = useRef(false);
  const subPrewarmRef = useRef<{ key: string; promise: Promise<unknown> } | null>(null);
  const autoUpdateCheckedRef = useRef(false);
  const startupObserveRef = useRef(false);

  const lang = normalizeLocale(settings.language);
  useTheme(settings.theme);

  useEffect(() => {
    document.documentElement.lang = lang;
    try {
      localStorage.setItem("pvm_lang", lang);
    } catch {
      // ignore
    }
  }, [lang]);

  const showToast = useCallback((msg: string, tone: ToastTone = "ok") => {
    setToast({ id: Date.now(), msg, tone });
    window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 2800);
  }, []);

  const appendLog = useCallback((level: string, source: string, msg: string) => {
    setLogs((prev) => [{ ts: nowTimeStr(), level, source, msg }, ...prev].slice(0, 80));
  }, []);

  const applyWorkspaceSnapshot = useCallback((snap: WorkspaceSnapshot) => {
    if (!snap || !Array.isArray(snap.nodes)) return;
    setDemoMode(snap.demo_mode !== false);
    setGateBlocked(Boolean(snap.gate_blocked));
    setBlockedNodeId(snap.blocked_node_id || null);
    if (snap.generation !== undefined) setGeneration(snap.generation);
    if (snap.converged_count !== undefined) setConvergedCount(snap.converged_count);
    setNodes(snap.nodes);
    setDevices(snap.devices || []);
    setPlans(snap.plans || []);
    setBackups(snap.backups || []);
    setAuthority(snap.authority);
    if (snap.routing) setRouting(snap.routing);
    if (Array.isArray(snap.logs)) setLogs(snap.logs);
    if (snap.settings) {
      setSettings((prev) => ({ ...prev, ...snap.settings }));
    }
    if (snap.subscription?.active) {
      setSubActive(true);
      if (snap.subscription.url) setSubUrl(snap.subscription.url);
      if (snap.subscription.remaining_seconds) setSubCountdown(snap.subscription.remaining_seconds);
      if (snap.subscription.remaining_hits !== undefined) setSubRemainingHits(snap.subscription.remaining_hits);
    }
    document.title = snap.workspace_path ? `Kestrel Crossing · ${snap.workspace_path}` : "Kestrel Crossing";
    setSelectedPlanId((prev) => prev || snap.plans?.[0]?.id || null);
  }, []);

  const checkForUpdates = useCallback(
    async (silent: boolean) => {
      if (updateState.checking) return;
      const repo = settings.updateRepo || "Lysander-Lee/kestrel-crossing";
      setUpdateState((prev) => ({ ...prev, checking: true, error: null, downloaded: null }));
      try {
        let res: UpdateCheckResult;
        if (apiMode) {
          const qs = repo ? `?repo=${encodeURIComponent(repo)}` : "";
          res = await apiJson<UpdateCheckResult>(`/api/v1/updates/check${qs}`);
        } else {
          res = {
            ok: true,
            status: "up_to_date",
            current_version: settings.appVersion || "0.2.2",
            latest_version: settings.appVersion || "0.2.2",
            has_update: false,
            repo,
            release_url: `https://github.com/${repo}/releases`,
            notes: "",
          };
        }
        setUpdateState((prev) => ({ ...prev, checking: false, result: res }));
        if (!silent) {
          if (res.has_update) {
            showToast(translate(lang, "toast.updateAvailable", { version: res.latest_version }), "accent");
          } else if (res.status === "no_release") {
            showToast(translate(lang, "toast.noRelease"), "warn");
          } else {
            showToast(
              translate(lang, "toast.upToDate", {
                version: res.latest_version || settings.appVersion || "0.2.2",
              }),
              "ok"
            );
          }
        } else if (res.has_update) {
          const msg = translate(lang, "toast.updateAvailable", { version: res.latest_version });
          appendLog("INFO", "updater", msg);
          showToast(msg, "accent");
        }
      } catch (err) {
        const msg = (err as Error)?.message || translate(lang, "toast.checkUpdateFailed");
        setUpdateState((prev) => ({ ...prev, checking: false, error: msg }));
        if (!silent) showToast(msg, "danger");
      }
    },
    [apiMode, appendLog, lang, settings.appVersion, settings.updateRepo, showToast, updateState.checking]
  );

  // Initial hydration
  useEffect(() => {
    let cancelled = false;
    async function hydrate() {
      try {
        if (isTauriRuntime()) {
          try {
            const snap = await apiJson<WorkspaceSnapshot>("/api/v1/workspace");
            if (!cancelled) {
              setApiMode(true);
              applyWorkspaceSnapshot(snap);
              setHydrated(true);
              document.documentElement.dataset.ready = "1";
              return;
            }
          } catch {
            // fallback to demo snapshot if backend unavailable
          }
        }
        if (!cancelled) {
          setApiMode(false);
          applyWorkspaceSnapshot(createDemoSnapshot("normal"));
          setHydrated(true);
          document.documentElement.dataset.ready = "1";
        }
      } finally {
        if (!cancelled) {
          document.documentElement.dataset.ready = "1";
        }
      }
    }
    void hydrate();
    return () => {
      cancelled = true;
    };
  }, [applyWorkspaceSnapshot]);

  // Auto update check after API hydration
  useEffect(() => {
    if (!hydrated || !apiMode || autoUpdateCheckedRef.current) return;
    if (settings.autoCheckUpdates === false) return;
    autoUpdateCheckedRef.current = true;
    const timer = window.setTimeout(() => {
      void checkForUpdates(true);
    }, 2000);
    return () => window.clearTimeout(timer);
  }, [apiMode, checkForUpdates, hydrated, settings.autoCheckUpdates]);

  // One-time startup read-only observation to detect remote drift across controllers
  useEffect(() => {
    if (!hydrated || !apiMode || startupObserveRef.current) return;
    startupObserveRef.current = true;
    const timer = window.setTimeout(() => {
      apiJson<{
        observed_count?: number;
        drifted_nodes?: string[];
        workspace?: WorkspaceSnapshot;
      }>("/api/v1/nodes/observe-all", { method: "POST", body: {} })
        .then((res) => {
          if (res.workspace) applyWorkspaceSnapshot(res.workspace);
          if (res.drifted_nodes && res.drifted_nodes.length > 0) {
            showToast(
              `启动同步检查：发现 ${res.drifted_nodes.length} 个节点远端配置已变更（${res.drifted_nodes.join("、")}），请在节点详情中同步`,
              "warn"
            );
          }
        })
        .catch(() => {});
    }, 1200);
    return () => window.clearTimeout(timer);
  }, [apiMode, applyWorkspaceSnapshot, hydrated, showToast]);

  const refreshProxyStatus = useCallback(async () => {
    if (!apiMode) {
      setProxyStatus((prev) => {
        if (prev) return prev;
        return {
          ok: true,
          running: false,
          lifecycle: "stopped",
          mixed_port: 7897,
          mode: "rule",
          system_proxy_active: false,
          tun_active: false,
          is_elevated: false,
          started_at: null,
          core_version: "v1.19 (demo)",
          core: {
            available: true,
            path: "resources/mihomo",
            source: "bundled",
            version: "v1.19 (demo)",
            mmdb_path: "resources/Country.mmdb",
            wintun_path: "resources/wintun.dll",
            is_elevated: false,
            managed_dir: "~/.cache/kestrel-crossing/bin",
          },
          settings: {
            mixed_port: 7897,
            allow_lan: false,
            mode: "rule",
            system_proxy: true,
            tun_enabled: false,
            tun_stack: "mixed",
            identity_device_id: null,
            selected_choices: {},
            bypass_domains: [],
          },
          foreign_proxy_warning: null,
          last_error: null,
          groups: [],
          active_node: null,
          upload_total: 0,
          download_total: 0,
          up_bps: 0,
          down_bps: 0,
          active_connections: 0,
          terminal_commands: {
            powershell: '$env:HTTP_PROXY="http://127.0.0.1:7897"; $env:HTTPS_PROXY="http://127.0.0.1:7897"; $env:ALL_PROXY="socks5://127.0.0.1:7897"',
            bash: "export http_proxy=http://127.0.0.1:7897 https_proxy=http://127.0.0.1:7897 all_proxy=socks5://127.0.0.1:7897",
            cmd: "set HTTP_PROXY=http://127.0.0.1:7897 && set HTTPS_PROXY=http://127.0.0.1:7897",
          },
        };
      });
      return;
    }
    try {
      const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/status");
      setProxyStatus(snap);
    } catch {
      // ignore transient status poll failures
    }
  }, [apiMode]);

  useEffect(() => {
    if (!hydrated) return;
    void refreshProxyStatus();
  }, [hydrated, refreshProxyStatus]);

  useEffect(() => {
    if (!apiMode || !proxyStatus?.running) return;
    const id = window.setInterval(() => {
      if (!document.hidden) {
        void refreshProxyStatus();
      }
    }, 2000);
    return () => window.clearInterval(id);
  }, [apiMode, proxyStatus?.running, refreshProxyStatus]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    let unlistenNav: (() => void) | undefined;
    listen<ProxyStatusSnapshot>("proxy-state-changed", (ev) => {
      if (ev.payload) setProxyStatus(ev.payload);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    listen<string>("tray-navigate", (ev) => {
      if (ev.payload === "nodes" || ev.payload === "proxy") {
        setView(ev.payload);
      }
    })
      .then((fn) => {
        unlistenNav = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
      unlistenNav?.();
    };
  }, []);

  const proxyChoiceToRoutingTarget = (choice: string): string => {
    const trimmed = choice.trim();
    if (trimmed === "自动测速") return "AUTO";
    if (trimmed === "Personal VPN" || trimmed === "DIRECT" || trimmed === "REJECT") return trimmed;
    if (trimmed.startsWith("分组 · ")) return `group:${trimmed.slice(5)}`;
    return `node:${trimmed}`;
  };

  const buildDemoProxyGroups = useCallback(
    (
      nodeList: NodeItem[],
      routingCfg: RoutingConfig,
      prevGroups: ProxyGroupInfo[] = [],
      preferRoutingTargets = false
    ): ProxyGroupInfo[] => {
      const prevMap = new Map(prevGroups.map((g) => [g.name, g.now]));
      const nodeMembers = nodeList.map((n) => ({
        name: n.id,
        type: n.protocol,
        delay_ms: n.latencyMs ?? 120,
      }));
      const defaultMain = nodeList.length > 1 ? "自动测速" : nodeList[0]?.id ?? "us-demo-01";
      const mainMembers =
        nodeList.length > 1
          ? [{ name: "自动测速", type: "URLTest", delay_ms: null }, ...nodeMembers]
          : nodeMembers;
      const groups: ProxyGroupInfo[] = [
        {
          name: "Personal VPN",
          type: "Selector",
          selectable: true,
          now: prevMap.get("Personal VPN") || defaultMain,
          members: mainMembers,
        },
      ];
      for (const sg of routingCfg.serviceGroups) {
        if (!sg.enabled || sg.target === "DIRECT" || sg.target === "REJECT") continue;
        const resolvedDefault =
          sg.target === "AUTO"
            ? nodeList.length > 1
              ? "自动测速"
              : "Personal VPN"
            : sg.target.startsWith("node:")
              ? sg.target.slice(5)
              : sg.target.startsWith("group:")
                ? nodeList.find((n) => ((n.group || "").trim() || "未分组") === sg.target.slice(6))?.id || "Personal VPN"
                : "Personal VPN";
        const chosenNow = preferRoutingTargets
          ? resolvedDefault
          : prevMap.get(sg.name) || resolvedDefault;
        groups.push({
          name: sg.name,
          type: "Selector",
          selectable: true,
          now: chosenNow,
          members: [
            ...(nodeList.length > 1 ? [{ name: "自动测速", type: "URLTest", delay_ms: null }] : []),
            { name: "Personal VPN", type: "Selector", delay_ms: null },
            ...nodeMembers,
            { name: "DIRECT", type: "Direct", delay_ms: null },
          ],
        });
      }
      return groups;
    },
    []
  );

  const handleProxyStart = useCallback(async () => {
    if (!apiMode) {
      setProxyStatus((prev) =>
        prev
          ? {
              ...prev,
              running: true,
              lifecycle: "running",
              system_proxy_active: prev.settings.system_proxy,
              active_node: prev.active_node ?? nodes[0]?.id ?? "us-demo-01",
              groups: buildDemoProxyGroups(nodes, routing, prev.groups),
            }
          : prev
      );
      showToast("内置代理已启动（演示模式）", "ok");
      return;
    }
    setProxyBusy(true);
    try {
      const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/start", { method: "POST", body: {} });
      setProxyStatus(snap);
      showToast(
        snap.system_proxy_active
          ? `内置代理已启动（127.0.0.1:${snap.mixed_port}，系统代理已接管）`
          : `内置代理已启动（仅本地端口 127.0.0.1:${snap.mixed_port}）`,
        "ok"
      );
    } catch (err) {
      showToast((err as Error)?.message || "启动内置代理失败", "danger");
      void refreshProxyStatus();
    } finally {
      setProxyBusy(false);
    }
  }, [apiMode, buildDemoProxyGroups, nodes, refreshProxyStatus, routing, showToast]);

  const handleProxyStop = useCallback(async () => {
    if (!apiMode) {
      setProxyStatus((prev) =>
        prev
          ? {
              ...prev,
              running: false,
              lifecycle: "stopped",
              system_proxy_active: false,
              tun_active: false,
              up_bps: 0,
              down_bps: 0,
            }
          : prev
      );
      showToast("内置代理已停止（演示模式）", "accent");
      return;
    }
    setProxyBusy(true);
    try {
      const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/stop", { method: "POST", body: {} });
      setProxyStatus(snap);
      setProxyConnections([]);
      showToast("内置代理已停止，系统代理已还原", "accent");
    } catch (err) {
      showToast((err as Error)?.message || "停止内置代理失败", "danger");
    } finally {
      setProxyBusy(false);
    }
  }, [apiMode, showToast]);

  const handleProxyTakeover = useCallback(
    async (target: "sysproxy" | "tun", enabled: boolean) => {
      if (!apiMode) {
        setProxyStatus((prev) => {
          if (!prev) return prev;
          const wasRunning = prev.running;
          const nextSys =
            target === "sysproxy"
              ? enabled
              : !wasRunning && enabled
                ? false
                : prev.system_proxy_active;
          const nextTun =
            target === "tun"
              ? enabled
              : !wasRunning && enabled
                ? false
                : Boolean(prev.tun_active);
          const nextRunning = nextSys || nextTun;
          const nextGroups = nextRunning
            ? prev.groups.length === 0
              ? buildDemoProxyGroups(nodes, routing)
              : prev.groups
            : [];
          return {
            ...prev,
            running: nextRunning,
            lifecycle: nextRunning ? "running" : "stopped",
            active_node: nextRunning ? prev.active_node ?? nodes[0]?.id ?? "us-demo-01" : null,
            groups: nextGroups,
            system_proxy_active: nextSys,
            tun_active: nextTun,
            up_bps: nextRunning ? prev.up_bps : 0,
            down_bps: nextRunning ? prev.down_bps : 0,
          };
        });
        showToast(
          `${enabled ? "已开启" : "已关闭"}${target === "tun" ? " TUN 模式" : "系统代理"}（演示模式）`,
          enabled ? "ok" : "accent"
        );
        return;
      }
      setProxyBusy(true);
      try {
        const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/takeover", {
          method: "POST",
          body: { target, enabled },
        });
        setProxyStatus(snap);
        if (!snap.running) {
          setProxyConnections([]);
          showToast("内置代理已停止", "accent");
        } else {
          showToast(
            `${enabled ? "已开启" : "已关闭"}${target === "tun" ? " TUN 虚拟网卡" : "系统代理"}`,
            enabled ? "ok" : "accent"
          );
        }
      } catch (err) {
        showToast((err as Error)?.message || "切换流量接管失败", "danger");
        void refreshProxyStatus();
      } finally {
        setProxyBusy(false);
      }
    },
    [apiMode, buildDemoProxyGroups, nodes, refreshProxyStatus, routing, showToast]
  );

  const handleRelaunchElevated = useCallback(async () => {
    if (!apiMode) {
      setProxyStatus((prev) =>
        prev
          ? {
              ...prev,
              running: true,
              lifecycle: "running",
              is_elevated: true,
              tun_active: true,
              active_node: prev.active_node ?? nodes[0]?.name ?? "us-demo-01",
              core: { ...prev.core, is_elevated: true },
            }
          : prev
      );
      showToast("已模拟管理员提权并开启 TUN 模式（演示模式）", "ok");
      return;
    }
    try {
      await apiJson("/api/v1/proxy/relaunch-elevated", { method: "POST", body: {} });
      showToast("正在以管理员身份重启并自动开启 TUN 模式...", "accent");
    } catch (err) {
      showToast((err as Error)?.message || "提权重启失败", "danger");
    }
  }, [apiMode, nodes, showToast]);

  const handleProxyReload = useCallback(async () => {
    if (!apiMode) {
      showToast("已热重载本地代理配置（演示模式）", "ok");
      return;
    }
    setProxyBusy(true);
    try {
      const res = await apiJson<{ reloaded?: boolean; proxy?: ProxyStatusSnapshot }>("/api/v1/proxy/reload", {
        method: "POST",
        body: {},
      });
      if (res.proxy) setProxyStatus(res.proxy);
      showToast(res.reloaded ? "已热重载最新节点与分流规则" : "内置代理当前未运行", "ok");
    } catch (err) {
      showToast((err as Error)?.message || "热重载配置失败", "danger");
    } finally {
      setProxyBusy(false);
    }
  }, [apiMode, showToast]);

  const handleProxyUpdateSettings = useCallback(
    async (patch: Record<string, unknown>) => {
      if (!apiMode) {
        setProxyStatus((prev) =>
          prev
            ? {
                ...prev,
                mode: (patch.mode as string | undefined) ?? prev.mode,
                mixed_port: (patch.mixed_port as number | undefined) ?? prev.mixed_port,
                settings: { ...prev.settings, ...patch },
              }
            : prev
        );
        showToast("已更新代理设置（演示模式）", "ok");
        return;
      }
      setProxyBusy(true);
      try {
        const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/settings", {
          method: "PATCH",
          body: patch,
        });
        setProxyStatus(snap);
        showToast("代理运行设置已生效", "ok");
      } catch (err) {
        showToast((err as Error)?.message || "更新代理设置失败", "danger");
      } finally {
        setProxyBusy(false);
      }
    },
    [apiMode, showToast]
  );

  const handleProxySelect = useCallback(
    async (group: string, name: string) => {
      const displayLabel =
        name === "自动测速"
          ? translate(lang, "proxy.card.auto")
          : name === "Personal VPN"
            ? translate(lang, "proxy.group.main")
            : name === "DIRECT"
              ? translate(lang, "proxy.card.direct")
              : nodes.find((n) => n.id === name || n.name === name)?.name || name;
      if (!apiMode) {
        setProxyStatus((prev) =>
          prev
            ? {
                ...prev,
                active_node: group === "Personal VPN" ? name : prev.active_node,
                groups: prev.groups.map((g) => (g.name === group ? { ...g, now: name } : g)),
              }
            : prev
        );
        if (group !== "Personal VPN") {
          const nextTarget = proxyChoiceToRoutingTarget(name);
          setRouting((prev) => ({
            ...prev,
            preset: "custom",
            serviceGroups: prev.serviceGroups.map((sg) =>
              sg.name === group ? { ...sg, target: nextTarget } : sg
            ),
          }));
        }
        showToast(`已切换 ${group} → ${displayLabel}`, "ok");
        return;
      }
      try {
        const snap = await apiJson<ProxyStatusSnapshot & { routing?: RoutingConfig }>("/api/v1/proxy/select", {
          method: "POST",
          body: { group, name },
        });
        setProxyStatus(snap);
        if (snap.routing) setRouting(snap.routing);
        showToast(`已切换 ${group} → ${displayLabel}`, "ok");
      } catch (err) {
        showToast((err as Error)?.message || "切换出站节点失败", "danger");
      }
    },
    [apiMode, lang, nodes, showToast]
  );

  const handleProxyTestDelay = useCallback(
    async (group: string) => {
      if (!apiMode) {
        showToast("延迟测试完成（演示模式）", "ok");
        return;
      }
      try {
        const res = await apiJson<{
          tested_count?: number;
          ok_count?: number;
          timeout_count?: number;
          timeout_nodes?: string[];
        }>("/api/v1/proxy/delay", { method: "POST", body: { group } });
        await refreshProxyStatus();
        const tested = res.tested_count ?? 0;
        const okCount = res.ok_count ?? 0;
        const timeoutCount = res.timeout_count ?? 0;
        const timeoutNodes = res.timeout_nodes ?? [];
        if (tested > 0 && okCount === 0) {
          const names = timeoutNodes.length ? `（${timeoutNodes.join("、")}）` : "";
          appendLog("WARN", "proxy", `策略组「${group}」延迟测试：全部 ${tested} 个节点超时未连通${names}`);
          showToast(`「${group}」节点延迟测试超时${names}，未能连通远端节点`, "warn");
        } else if (timeoutCount > 0) {
          appendLog(
            "WARN",
            "proxy",
            `策略组「${group}」延迟测试完成：${okCount}/${tested} 连通，${timeoutCount} 超时（${timeoutNodes.join("、")}）`
          );
          showToast(`「${group}」延迟测试完成：${okCount}/${tested} 连通，${timeoutCount} 超时`, "warn");
        } else if (tested > 0) {
          appendLog("OK", "proxy", `策略组「${group}」延迟测试完成：${okCount}/${tested} 个节点连通`);
          showToast(`已完成「${group}」节点延迟测试（${okCount}/${tested} 连通）`, "ok");
        } else {
          showToast(`已完成「${group}」节点延迟测试`, "ok");
        }
      } catch (err) {
        await refreshProxyStatus();
        showToast((err as Error)?.message || "节点延迟测试失败", "warn");
      }
    },
    [apiMode, appendLog, refreshProxyStatus, showToast]
  );

  const handleProxyRefreshConnections = useCallback(async () => {
    if (!apiMode) return;
    setProxyConnectionsLoading(true);
    try {
      const res = await apiJson<{ connections?: ProxyConnectionItem[] }>("/api/v1/proxy/connections");
      setProxyConnections(res.connections ?? []);
    } catch {
      // ignore
    } finally {
      setProxyConnectionsLoading(false);
    }
  }, [apiMode]);

  const handleProxyCloseConnections = useCallback(
    async (id?: string) => {
      if (!apiMode) return;
      try {
        await apiJson("/api/v1/proxy/connections/close", { method: "POST", body: id ? { id } : {} });
        await handleProxyRefreshConnections();
        showToast(id ? "已断开指定连接" : "已断开全部活跃连接", "accent");
      } catch (err) {
        showToast((err as Error)?.message || "断开连接失败", "danger");
      }
    },
    [apiMode, handleProxyRefreshConnections, showToast]
  );

  const handleProxyInstallCore = useCallback(async () => {
    if (!apiMode) {
      showToast("演示模式无需下载内核", "accent");
      return;
    }
    setInstallingCore(true);
    try {
      const res = await apiJson<{ proxy?: ProxyStatusSnapshot }>("/api/v1/proxy/core/install", {
        method: "POST",
        body: {},
      });
      if (res.proxy) setProxyStatus(res.proxy);
      else await refreshProxyStatus();
      showToast("开源 Mihomo 内核已安装并通过 SHA-256 校验", "ok");
    } catch (err) {
      showToast((err as Error)?.message || "安装 Mihomo 内核失败", "danger");
    } finally {
      setInstallingCore(false);
    }
  }, [apiMode, refreshProxyStatus, showToast]);

  const handleCopyTerminalProxy = useCallback(() => {
    const port = proxyStatus?.mixed_port ?? 7897;
    const cmd = isMac
      ? proxyStatus?.terminal_commands?.bash ||
        `export http_proxy=http://127.0.0.1:${port} https_proxy=http://127.0.0.1:${port} all_proxy=socks5://127.0.0.1:${port}`
      : proxyStatus?.terminal_commands?.powershell ||
        `$env:HTTP_PROXY="http://127.0.0.1:${port}"; $env:HTTPS_PROXY="http://127.0.0.1:${port}"; $env:ALL_PROXY="socks5://127.0.0.1:${port}"`;
    navigator.clipboard?.writeText(cmd).catch(() => {});
    showToast(isMac ? "已复制终端代理命令（Bash/Zsh）" : "已复制终端代理命令（PowerShell）", "ok");
  }, [isMac, proxyStatus, showToast]);

  // Window maximize state listener
  useEffect(() => {
    if (!windowBridge || isMac) return;
    let unlisten: (() => void) | undefined;
    windowBridge.isMaximized().then(setIsMaximized).catch(() => {});
    windowBridge
      .onResized(() => {
        windowBridge.isMaximized().then(setIsMaximized).catch(() => {});
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [isMac, windowBridge]);

  // Disable native browser context menu in desktop app
  useEffect(() => {
    const onCtx = (e: MouseEvent) => e.preventDefault();
    document.addEventListener("contextmenu", onCtx);
    return () => document.removeEventListener("contextmenu", onCtx);
  }, []);

  // Global Escape handler (highest modal first)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (qrModalData) setQrModalData(null);
      else if (deviceModalOpen) setDeviceModalOpen(false);
      else if (nodeModalOpen) setNodeModalOpen(false);
      else if (settingsOpen) setSettingsOpen(false);
      else if (logOpen) setLogOpen(false);
      else if (view === "nodes" && selectedNodeId) setSelectedNodeId(null);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [deviceModalOpen, logOpen, nodeModalOpen, qrModalData, selectedNodeId, settingsOpen, view]);

  // Cleanup timers on unmount
  useEffect(() => {
    return () => {
      window.clearTimeout(toastTimerRef.current);
      window.clearInterval(subTimerRef.current);
      window.clearTimeout(launchTimerRef.current);
      window.clearTimeout(fallbackTimerRef.current);
    };
  }, []);

  const getImportNodes = useCallback(() => {
    if (importScope === "all") return nodes;
    const filtered = nodes.filter((n) => ((n.group || "").trim() || "未分组") === importScope);
    return filtered.length ? filtered : nodes;
  }, [importScope, nodes]);

  const currentSubScopeKey = useCallback(() => {
    return `${importScope || "all"}|${settings.clashMode || "url-test"}|${nodes.length}`;
  }, [importScope, nodes.length, settings.clashMode]);

  const beginLocalCountdown = useCallback(
    (initialSeconds: number, silent: boolean) => {
      window.clearInterval(subTimerRef.current);
      setSubActive(true);
      setSubOpen(!silent);
      setSubCountdown(initialSeconds);
      subTimerRef.current = window.setInterval(() => {
        setSubCountdown((prev) => {
          if (prev > 1) return prev - 1;
          window.clearInterval(subTimerRef.current);
          setSubActive(false);
          setSubOpen(false);
          setSubUrl(null);
          setSubScopeKey(null);
          appendLog("INFO", "mihomo", "临时本机订阅令牌已到期自动关闭");
          return 0;
        });
      }, 1000);
    },
    [appendLog]
  );

  const startLocalSubService = useCallback(
    async (silent: boolean, clientKeyOverride?: string | null, allowLan = false, deviceId?: string | null) => {
      const targetClient = clientKeyOverride === undefined ? subClientKey : clientKeyOverride;
      if (apiMode) {
        const res = await apiJson<{
          url: string;
          lan_url?: string;
          shadowrocket_sub_uri?: string;
          node_uris?: NodeShareUri[];
          client_links?: Record<string, string>;
          remaining_seconds?: number;
          remaining_hits?: number;
        }>("/api/v1/subscription/start", {
          method: "POST",
          body: {
            group: deviceId ? "all" : importScope,
            ttl: Number(settings.subTtl) || 180,
            strategy: settings.clashMode,
            client: targetClient,
            lan: allowLan,
            device_id: deviceId || undefined,
          },
        });
        setSubUrl(res.url);
        setSubClientLinks(res.client_links || null);
        setSubScopeKey(currentSubScopeKey());
        const ttl = res.remaining_seconds || Number(settings.subTtl) || 180;
        setSubRemainingHits(res.remaining_hits ?? 10);
        beginLocalCountdown(ttl, silent);
        return res;
      }
      const ttl = Number(settings.subTtl) || 180;
      setSubUrl(null);
      setSubClientLinks(null);
      setSubScopeKey(currentSubScopeKey());
      setSubRemainingHits(10);
      beginLocalCountdown(ttl, silent);
      return null;
    },
    [apiMode, beginLocalCountdown, currentSubScopeKey, importScope, settings.clashMode, settings.subTtl, subClientKey]
  );

  const buildSubscriptionUrl = useCallback(
    (clientKey: string | null) => {
      if (apiMode && subUrl) return subUrl;
      return `http://127.0.0.1:${settings.subPort}/sub?token=8f3c7a21d9e0b412a91d${
        clientKey ? `&client=${encodeURIComponent(clientKey)}` : ""
      }${importScope && importScope !== "all" ? `&group=${encodeURIComponent(importScope)}` : ""}`;
    },
    [apiMode, importScope, settings.subPort, subUrl]
  );

  const prewarmLocalSub = useCallback(() => {
    if (!apiMode || !getImportNodes().length) return;
    const key = currentSubScopeKey();
    if (subActive && subUrl && subScopeKey === key) return;
    if (subPrewarmRef.current?.key === key) return;
    const promise = startLocalSubService(true)
      .catch(() => null)
      .finally(() => {
        if (subPrewarmRef.current?.key === key) subPrewarmRef.current = null;
      });
    subPrewarmRef.current = { key, promise };
  }, [apiMode, currentSubScopeKey, getImportNodes, startLocalSubService, subActive, subScopeKey, subUrl]);

  const handleToggleSubBanner = (force?: boolean) => {
    const show = typeof force === "boolean" ? force : !subOpen;
    if (show) {
      startLocalSubService(false).catch((err: Error) => showToast(err.message, "danger"));
    } else {
      window.clearInterval(subTimerRef.current);
      window.clearTimeout(fallbackTimerRef.current);
      setSubOpen(false);
      setSubActive(false);
      setSubUrl(null);
      setSubScopeKey(null);
      if (apiMode) {
        apiJson("/api/v1/subscription/stop", { method: "POST", body: {} }).catch(() => {});
      }
    }
  };

  const handleCopySubUrl = () => {
    const url = buildSubscriptionUrl(subClientKey);
    navigator.clipboard?.writeText(url).catch(() => {});
    showToast("已复制 127.0.0.1 临时订阅链接", "ok");
  };

  const handleCopyImportSubUrl = async () => {
    const targetNodes = getImportNodes();
    if (!targetNodes.length) {
      showToast("当前范围暂无节点可复制", "warn");
      return;
    }
    setSubClientKey(null);
    setSubClientLabel("通用订阅");
    try {
      const res = await startLocalSubService(false, null);
      const url = res?.url || buildSubscriptionUrl(null);
      navigator.clipboard?.writeText(url).catch(() => {});
      showToast("已复制 127.0.0.1 临时订阅链接", "ok");
      appendLog("OK", "import", `已生成并复制临时订阅地址 (${Number(settings.subTtl) || 180}s 有效)`);
    } catch (err) {
      showToast((err as Error)?.message || "启动本机订阅失败", "danger");
    }
  };

  const handleImportToClient = async (clientKey: string) => {
    const cfg = CLIENT_SCHEMES[clientKey];
    if (!cfg) return;
    if (launchingClientRef.current) {
      showToast("正在拉起客户端，请稍候...", "accent");
      return;
    }
    const targetNodes = getImportNodes();
    if (!targetNodes.length) {
      showToast("当前范围暂无节点可导入", "warn");
      return;
    }
    launchingClientRef.current = true;
    window.clearTimeout(launchTimerRef.current);
    window.clearTimeout(fallbackTimerRef.current);
    launchTimerRef.current = window.setTimeout(() => {
      launchingClientRef.current = false;
    }, 2000);

    setSubClientKey(clientKey);
    setSubClientLabel(cfg.label);
    const scopeText = importScope === "all" ? "全部分组" : `仅「${importScope}」`;

    try {
      const scopeKey = currentSubScopeKey();
      let activeUrl = subUrl;
      let links = subClientLinks;
      const readySync = !apiMode || (subActive && subUrl && subScopeKey === scopeKey);
      if (!readySync) {
        if (subPrewarmRef.current?.key === scopeKey) {
          await subPrewarmRef.current.promise;
        }
        if (!subActive || !subUrl || subScopeKey !== scopeKey) {
          const started = await startLocalSubService(true, clientKey);
          if (started) {
            activeUrl = started.url;
            links = started.client_links || null;
          }
        }
      }
      const resolvedUrl = activeUrl || buildSubscriptionUrl(clientKey);
      const deepLink = links?.[clientKey] || cfg.scheme(resolvedUrl);

      if (apiMode) {
        await apiJson("/api/v1/subscription/launch", { method: "POST", body: { uri: deepLink } });
      } else {
        window.location.assign(deepLink);
      }

      appendLog(
        "INFO",
        "launcher",
        `已调用系统协议拉起 ${cfg.label}（${scopeText} · ${targetNodes.length} 节点 · ${deepLink.split("?")[0].split("/")[0]}//...）`
      );
      showToast(`正在拉起 ${cfg.label} 自动导入（${scopeText}）...`, "accent");

      if (apiMode) {
        fallbackTimerRef.current = window.setTimeout(async () => {
          try {
            const st = await apiJson<SubscriptionStatus>("/api/v1/subscription/status");
            if ((st.served_count ?? 0) > 0) {
              if (st.remaining_hits !== undefined) setSubRemainingHits(st.remaining_hits);
              showToast(`${cfg.label} 已成功拉取本机订阅`, "ok");
              appendLog("OK", "launcher", `${cfg.label} 已完成回源拉取（${st.served_count} 次）`);
            } else {
              setSubOpen(true);
              showToast(`未检测到 ${cfg.label} 拉取；若客户端报 502，请关闭代理后导入或直接下载 .yaml`, "warn");
              appendLog(
                "WARN",
                "launcher",
                `3.5 秒内未收到 ${cfg.label} 回源请求：若客户端启用了全局/TUN 代理访问 127.0.0.1 可能返回 502，可取消勾选代理后导入或直接「下载本地配置 (.yaml)」`
              );
            }
          } catch {
            // ignore
          }
        }, 3500);
      }
    } catch (err) {
      showToast((err as Error)?.message || "启动本机订阅失败", "danger");
    }
  };

  const handleExportClash = async () => {
    const targetNodes = getImportNodes();
    if (!targetNodes.length) {
      showToast("当前工作区无节点可导出", "warn");
      return;
    }
    const scopeLabel = importScope === "all" ? "全部分组" : `仅「${importScope}」`;
    if (apiMode) {
      try {
        const url = `/api/v1/export/clash?group=${encodeURIComponent(importScope || "all")}&strategy=${encodeURIComponent(
          settings.clashMode || "url-test"
        )}`;
        const filename = importScope === "all" ? "pvm-mihomo.yaml" : `pvm-mihomo-${importScope}.yaml`;
        const res = await apiJson<{ yaml?: string }>(url);
        const blob = new Blob([res.yaml || ""], { type: "text/yaml;charset=utf-8" });
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = filename;
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
        appendLog("OK", "mihomo", `已触发 Clash Meta 配置下载 (${scopeLabel} · ${targetNodes.length} 节点)`);
        showToast(`已开始下载 Clash Meta 配置（${scopeLabel}）`, "ok");
      } catch (err) {
        showToast((err as Error)?.message || "导出配置失败", "danger");
      }
      return;
    }

    const mode = settings.clashMode || "url-test";
    const lines = ["mixed-port: 7890", "mode: rule", "proxies:"];
    for (const n of targetNodes) {
      lines.push(`  - name: ${n.name}`);
      lines.push("    type: wireguard");
      lines.push(`    server: ${n.ip}`);
      lines.push(`    port: ${n.port}`);
      lines.push(`    public-key: ${n.wgPub}`);
      lines.push("    private-key: <CLIENT_PRIVATE_KEY_SEALED_IN_DEVICE>");
    }
    lines.push("proxy-groups:");
    const groups = getNodeGroups(nodes);
    if (importScope === "all" && groups.length > 1) {
      lines.push("  - name: Personal VPN");
      lines.push("    type: select");
      lines.push(`    proxies: [${groups.map((g) => g.name).join(", ")}]`);
      for (const g of groups) {
        const members = targetNodes.filter((n) => ((n.group || "").trim() || "未分组") === g.name);
        lines.push(`  - name: ${g.name}`);
        lines.push(`    type: ${mode}`);
        lines.push(`    proxies: [${members.map((m) => m.name).join(", ")}]`);
      }
    } else {
      lines.push(`  - name: ${importScope === "all" ? "Personal VPN" : importScope}`);
      lines.push(`    type: ${mode}`);
      lines.push(`    proxies: [${targetNodes.map((n) => n.name).join(", ")}]`);
    }
    const blob = new Blob([`${lines.join("\n")}\n`], { type: "text/yaml;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = importScope === "all" ? "pvm-mihomo-redacted.yaml" : `pvm-mihomo-${importScope}-redacted.yaml`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast(`已导出脱敏 Mihomo 配置（${scopeLabel}）`, "ok");
  };

  const handleExportSingbox = async () => {
    const targetNodes = getImportNodes();
    if (!targetNodes.length) {
      showToast("当前工作区无节点可导出", "warn");
      return;
    }
    const scopeLabel = importScope === "all" ? "全部分组" : `仅「${importScope}」`;
    const filename = importScope === "all" ? "kestrel-singbox.json" : `kestrel-singbox-${importScope}.json`;
    if (apiMode) {
      try {
        const url = `/api/v1/export/singbox?group=${encodeURIComponent(importScope || "all")}&strategy=${encodeURIComponent(
          settings.clashMode || "url-test"
        )}`;
        const res = await apiJson<{ json?: string }>(url);
        const blob = new Blob([res.json || "{}"], { type: "application/json;charset=utf-8" });
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = filename;
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
        showToast(`已导出 sing-box 1.14.5 配置（${scopeLabel}）`, "ok");
      } catch (err) {
        showToast((err as Error)?.message || "导出 sing-box 配置失败", "danger");
      }
      return;
    }
    showToast("演示模式下请先在桌面端运行以导出完整 sing-box 配置", "warn");
  };

  const handleExportShadowrocketConf = async () => {
    const filename = "kestrel-shadowrocket.conf";
    if (apiMode) {
      try {
        const res = await apiJson<{ conf?: string }>("/api/v1/export/shadowrocket-conf");
        const blob = new Blob([res.conf || ""], { type: "text/plain;charset=utf-8" });
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = filename;
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
        showToast("已导出 Shadowrocket 分流规则 (.conf)", "ok");
      } catch (err) {
        showToast((err as Error)?.message || "导出 Shadowrocket 规则失败", "danger");
      }
      return;
    }
    showToast("演示模式下请先在桌面端运行以导出 Shadowrocket 配置", "warn");
  };

  const handleOpenSubQr = async () => {
    const targetNodes = getImportNodes();
    if (!targetNodes.length) {
      showToast("当前范围暂无节点可订阅", "warn");
      return;
    }
    setSubClientKey(null);
    setSubClientLabel("Shadowrocket / 通用订阅");
    let resolvedUrl: string;
    let lanUrl = "";
    let shadowrocketSubUri = "";
    let nodeUris: NodeShareUri[] = [];
    let effectiveTtl = Number(settings.subTtl) || 180;
    try {
      const started = await startLocalSubService(true, null, true);
      resolvedUrl = started?.url || buildSubscriptionUrl(null);
      lanUrl = started?.lan_url || "";
      shadowrocketSubUri = started?.shadowrocket_sub_uri || "";
      nodeUris = started?.node_uris || [];
      if (started?.remaining_seconds) effectiveTtl = started.remaining_seconds;
    } catch (err) {
      showToast((err as Error)?.message || "启动本机订阅失败", "danger");
      return;
    }
    const scopeLabel = importScope === "all" ? "全部分组" : `仅「${importScope}」`;
    const displayEndpoint = lanUrl || resolvedUrl;
    const summary = `${displayEndpoint}\n\n# 订阅范围: ${scopeLabel} (${targetNodes.length} 节点)\n# 兼容客户端: Shadowrocket (iOS) / Clash Verge / FlClash / Clash Mi / Hiddify / Sing-box\n# 纳管节点: ${targetNodes
      .map((n) => n.name)
      .join(", ")}`;
    setQrModalData({
      mode: "subscription",
      title: translate(lang, "qrModal.subTitle", { scope: scopeLabel }),
      paneLabel: translate(lang, "qrModal.subPaneLabel"),
      paneBadge: translate(lang, "qrModal.subPaneBadge"),
      downloadLabel: translate(lang, "qrModal.downloadYaml"),
      copyLabel: translate(lang, "qrModal.copySub"),
      qrValue: shadowrocketSubUri || resolvedUrl,
      meta: `${scopeLabel} · ${effectiveTtl}s 有效 · ${targetNodes.length} 节点`,
      text: summary,
      lanUrl,
      shadowrocketSubUri,
      nodeUris,
      scopeLabel,
    });
  };

  const handleRefresh = async () => {
    if (apiMode) {
      try {
        const snap = await apiJson<WorkspaceSnapshot>("/api/v1/workspace");
        applyWorkspaceSnapshot(snap);
        showToast(translate(lang, "toast.refreshed"), "accent");
      } catch (err) {
        showToast((err as Error)?.message || translate(lang, "toast.refreshFailed"), "danger");
      }
      return;
    }
    appendLog("INFO", "workspace", "已重新读取本地 SQLite 账本与密钥引用");
    showToast(translate(lang, "toast.refreshedDemo"), "accent");
  };

  const runApiProbe = async (body: { node_id?: string; group?: string; speed_test: boolean }, label: string) => {
    try {
      const res = await apiJson<{
        results?: ProbeNodeResult[];
        failed_count?: number;
        workspace?: WorkspaceSnapshot;
      }>("/api/v1/nodes/probe", { method: "POST", body });
      setProbingAll(false);
      setProbingNodes({});
      if (res.workspace) applyWorkspaceSnapshot(res.workspace);
      const results = res.results || [];
      const failed = results.filter((r) => !r.ok);
      if (failed.length > 0 || (res.failed_count ?? 0) > 0) {
        const first = failed[0] || {};
        showToast(`${first.node_id ? `${first.node_id} ` : ""}测速失败：${first.error || "代理端口未连通"}`, "warn");
      } else if (results.length === 0) {
        showToast(`${label}：未匹配到可测速的节点`, "warn");
      } else {
        showToast(`${label}完成`, "ok");
      }
    } catch (err) {
      setProbingAll(false);
      setProbingNodes({});
      showToast((err as Error)?.message || "隔离测速失败", "danger");
    }
  };

  const handleProbeAll = () => {
    const scopedGroup = view === "nodes" && nodeGroupFilter !== "all" ? nodeGroupFilter : null;
    const targets = scopedGroup
      ? nodes.filter((n) => ((n.group || "").trim() || "未分组") === scopedGroup)
      : nodes;
    if (!targets.length || probingAll) return;
    setProbingAll(true);
    setProbingNodes(Object.fromEntries(targets.map((n) => [n.id, true])));
    if (apiMode) {
      void runApiProbe(
        { group: scopedGroup || "all", speed_test: true },
        scopedGroup ? `分组「${scopedGroup}」隔离测速` : "全部节点隔离测速"
      );
      return;
    }
    window.setTimeout(() => {
      setNodes((prev) =>
        prev.map((n, idx) =>
          targets.some((t) => t.id === n.id)
            ? {
                ...n,
                latencyMs: 46 + idx * 38 + Math.floor(Math.random() * 14),
                bandwidthMbps: Number((490 - idx * 82 + Math.random() * 24).toFixed(1)),
                exitIp: n.ip,
                lastProbe: "刚刚",
              }
            : n
        )
      );
      setProbingAll(false);
      setProbingNodes({});
      showToast(`${scopedGroup ? `分组「${scopedGroup}」` : "全部节点"}隔离测速完成`, "ok");
    }, 800);
  };

  const handleProbeGroup = (groupName: string) => {
    const targets = nodes.filter((n) => ((n.group || "").trim() || "未分组") === groupName);
    if (!targets.length || probingAll) return;
    setProbingAll(true);
    setProbingNodes(Object.fromEntries(targets.map((n) => [n.id, true])));
    if (apiMode) {
      void runApiProbe({ group: groupName, speed_test: true }, `分组「${groupName}」隔离测速`);
      return;
    }
    window.setTimeout(() => {
      setNodes((prev) =>
        prev.map((n, idx) =>
          targets.some((t) => t.id === n.id)
            ? {
                ...n,
                latencyMs: 46 + idx * 38 + Math.floor(Math.random() * 14),
                bandwidthMbps: Number((490 - idx * 82 + Math.random() * 24).toFixed(1)),
                exitIp: n.ip,
                lastProbe: "刚刚",
              }
            : n
        )
      );
      setProbingAll(false);
      setProbingNodes({});
      showToast(`分组「${groupName}」隔离测速完成`, "ok");
    }, 800);
  };

  const handleProbeSingle = (nodeId: string) => {
    const node = nodes.find((n) => n.id === nodeId);
    if (!node || probingNodes[nodeId]) return;
    setProbingNodes((prev) => ({ ...prev, [nodeId]: true }));
    if (apiMode) {
      void runApiProbe({ node_id: nodeId, speed_test: true }, `${node.name} 隔离测速`);
      return;
    }
    window.setTimeout(() => {
      const lat = node.id === "n-sg02" ? 51 : node.id === "n-jp03" ? 76 : 138;
      const bw = node.id === "n-sg02" ? 504.6 : node.id === "n-jp03" ? 412.8 : 326.5;
      setNodes((prev) =>
        prev.map((n) => (n.id === nodeId ? { ...n, latencyMs: lat, bandwidthMbps: bw, exitIp: n.ip, lastProbe: "刚刚" } : n))
      );
      setProbingNodes((prev) => {
        const next = { ...prev };
        delete next[nodeId];
        return next;
      });
      showToast(`${node.name} 测速 ${lat} ms`, "ok");
    }, 650);
  };

  const handleObserveNode = async (nodeId: string) => {
    const node = nodes.find((n) => n.id === nodeId);
    if (!node || probingNodes[nodeId]) return;
    setProbingNodes((prev) => ({ ...prev, [nodeId]: true }));
    appendLog("INFO", "ssh", `正在通过 SSH 只读观测 ${node.name} (核对主机指纹与协议运行状态)...`);
    if (apiMode) {
      try {
        const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(
          `/api/v1/nodes/${encodeURIComponent(nodeId)}/observe`,
          {
            method: "POST",
            body: { identity_file: node.sshKeyPath || settings.sshKeyPath || "" },
          }
        );
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        showToast(`${node.name} 只读观测完成`, "ok");
      } catch (err) {
        showToast((err as Error)?.message || "只读观测失败", "danger");
      } finally {
        setProbingNodes((prev) => {
          const next = { ...prev };
          delete next[nodeId];
          return next;
        });
      }
      return;
    }
    window.setTimeout(() => {
      const unlocked = gateBlocked && (blockedNodeId === node.id || node.status === "blocked");
      setNodes((prev) => prev.map((n) => (n.id === nodeId ? { ...n, status: "ok", lastObserved: "刚刚" } : n)));
      if (unlocked) {
        setGateBlocked(false);
        setBlockedNodeId(null);
        appendLog("OK", "gate", `${node.name} 只读复采完成：已核验远端实际状态，安全门禁恢复正常`);
        showToast("复采完成，安全门禁已解锁", "ok");
      } else {
        appendLog("OK", "ssh", `${node.name} 观测完成（修订 ${formatRevision(node.revision)} 与期望一致）`);
        showToast(`${node.name} 只读观测完成`, "ok");
      }
      setProbingNodes((prev) => {
        const next = { ...prev };
        delete next[nodeId];
        return next;
      });
    }, 600);
  };

  const handleDeleteNode = async (nodeId: string) => {
    const node = nodes.find((n) => n.id === nodeId);
    if (!node) return;
    if (
      !window.confirm(
        `确认从本机工作区移除节点「${node.name}」？\n（仅清理本地配置档案，不会自动修改或关闭远端 VPS 服务）`
      )
    ) {
      return;
    }
    if (apiMode) {
      try {
        const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(`/api/v1/nodes/${encodeURIComponent(nodeId)}`, {
          method: "DELETE",
          body: {},
        });
        if (selectedNodeId === nodeId) setSelectedNodeId(null);
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        showToast(`已移除节点 ${node.name}`, "warn");
      } catch (err) {
        showToast((err as Error)?.message || "移除节点失败", "danger");
      }
      return;
    }
    setNodes((prev) => prev.filter((n) => n.id !== nodeId));
    setPlans((prev) => prev.filter((p) => p.nodeId !== nodeId));
    if (selectedNodeId === nodeId) setSelectedNodeId(null);
    appendLog("WARN", "nodes", `已从工作区移除节点 ${node.name}`);
    showToast(`已移除节点 ${node.name}`, "warn");
  };

  const handleCreatePlanForNode = async (
    nodeId: string,
    action: "install" | "uninstall" | "rotate-server-key" | "revoke-remote" = "install",
    extra?: {
      forceReplace?: boolean;
      revokeControllers?: string[];
      revokeCredentialIds?: string[];
      targetLabel?: string;
    }
  ) => {
    if (gateBlocked) {
      showToast("门禁处于暂停状态，请先执行只读复采", "warn");
      return;
    }
    const node = nodes.find((n) => n.id === nodeId);
    if (!node) return;
    if (action === "uninstall") {
      const ok = window.confirm(
        translate(lang, "drawer.uninstallConfirm", { name: node.name, ip: node.ip })
      );
      if (!ok) return;
    } else if (action === "rotate-server-key") {
      const ok = window.confirm(
        `确定为节点「${node.name}」生成 R3 服务端密钥轮换计划？\n（仅生成待审批计划；执行后所有接入端和手机客户端需同步或重导新公钥）`
      );
      if (!ok) return;
    } else if (action === "revoke-remote") {
      const ok = window.confirm(
        `确定为节点「${node.name}」生成 R3 远端吊销计划（目标：${extra?.targetLabel || "外部凭据"}）？\n（仅生成待审批计划；批准后将立即移除对方在 VPS 上的接入权限）`
      );
      if (!ok) return;
    }
    if (apiMode) {
      try {
        const res = await apiJson<{ plan?: { id?: string; digest?: string }; id?: string; workspace?: WorkspaceSnapshot }>(
          `/api/v1/nodes/${encodeURIComponent(nodeId)}/plan`,
          {
            method: "POST",
            body: {
              action,
              force_replace: extra?.forceReplace ?? false,
              revoke_controllers: extra?.revokeControllers ?? [],
              revoke_credential_ids: extra?.revokeCredentialIds ?? [],
              identity_file: node.sshKeyPath || settings.sshKeyPath || "",
            },
          }
        );
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        const planId =
          res.id ||
          res.plan?.id ||
          (res.plan?.digest ? `${action}-${res.plan.digest.slice(0, 8)}` : selectedPlanId);
        setSelectedPlanId(planId);
        setView("changes");
        showToast(`已生成计划 ${planId}，请核对摘要后批准`, "accent");
      } catch (err) {
        showToast((err as Error)?.message || "生成变更计划失败", "danger");
      }
      return;
    }
    const newId = `${action}-${Date.now().toString().slice(-6)}`;
    const nextRev = Number(node.revision || 1) + 1;
    setPlans((prev) => [
      {
        id: newId,
        nodeId: node.id,
        nodeName: node.name,
        action,
        risk: action !== "install" ? "R3" : "R2",
        requiresR3Confirm: action === "rotate-server-key" || action === "revoke-remote",
        r3Warning:
          action === "rotate-server-key"
            ? "演示模式：将模拟轮换服务端身份密钥。"
            : action === "revoke-remote"
              ? `演示模式：将模拟从远端吊销 ${extra?.targetLabel || "外部凭据"}。`
              : "",
        status: "pending",
        createdAt: nowTimeStr().slice(0, 5),
        summary:
          action === "uninstall"
            ? `卸载回收远端节点服务 ${node.name}`
            : `收敛节点配置至 r${nextRev} (${node.sourceCidr})`,
        digest: "c9d8e7f6a5b4c3d2e1f009182736455463728190aabbccddeeff001122334455",
        diffs:
          action === "uninstall"
            ? [
                { field: "remote.service", before: `running (${node.protocol}:${node.port})`, after: "stopped & removed" },
                { field: "remote.firewall", before: `nftables (${node.sourceCidr})`, after: "table purged" },
                { field: "remote.owner", before: node.name, after: "(cleared)" },
              ]
            : [
                { field: "desired.revision", before: String(node.revision), after: String(nextRev) },
                { field: "firewall.source_cidr", before: node.sourceCidr, after: node.sourceCidr },
                { field: "firewall.ipv4_snat", before: node.snat ? "enabled" : "disabled", after: node.snat ? "enabled" : "disabled" },
              ],
      },
      ...prev,
    ]);
    setSelectedPlanId(newId);
    setView("changes");
    appendLog("INFO", "reconcile", `已为 ${node.name} 生成待审批计划 ${newId}`);
    showToast(`已生成计划 ${newId}，请核对摘要后批准`, "accent");
  };

  const handleSyncRemote = async (nodeId: string, acceptServerKeyChange: boolean) => {
    if (!apiMode) {
      showToast("演示模式下不支持远端同步", "warn");
      return;
    }
    try {
      const res = await apiJson<{ proxy_reloaded?: boolean; workspace?: WorkspaceSnapshot }>(
        `/api/v1/nodes/${encodeURIComponent(nodeId)}/sync-remote`,
        {
          method: "POST",
          body: { accept_server_key_change: acceptServerKeyChange },
        }
      );
      if (res.workspace) applyWorkspaceSnapshot(res.workspace);
      if (res.proxy_reloaded) {
        void refreshProxyStatus();
        showToast(`已同步 ${nodeId} 远端配置并热重载内置代理`, "ok");
      } else {
        showToast(`已同步 ${nodeId} 远端配置到本地`, "ok");
      }
    } catch (err) {
      showToast((err as Error)?.message || "同步远端配置失败", "danger");
    }
  };

  const handleCancelPlan = async (planId: string) => {
    const p = plans.find((x) => x.id === planId);
    if (!p || p.status !== "pending") return;
    if (apiMode) {
      try {
        const targetDigest = p.digest || p.id;
        const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(
          `/api/v1/plans/${encodeURIComponent(targetDigest)}/cancel`,
          { method: "POST", body: {} }
        );
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        showToast(`已取消计划 ${p.id}`, "warn");
      } catch (err) {
        showToast((err as Error)?.message || "取消计划失败", "danger");
      }
      return;
    }
    setPlans((prev) => prev.map((x) => (x.id === planId ? { ...x, status: "cancelled" } : x)));
    appendLog("WARN", "reconcile", `已取消待审批计划 ${p.id} (${p.nodeName})`);
    showToast(`已取消计划 ${p.id}`, "warn");
  };

  const handleSaveNode = async (data: NodeFormSubmit) => {
    const resolvedHostKey =
      data.hostKey || (demoMode ? "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthAutoNodeKey0001" : "");
    if (apiMode) {
      try {
        if (data.editingNodeId) {
          const res = await apiJson<{ remote_changed?: boolean; workspace?: WorkspaceSnapshot }>(
            `/api/v1/nodes/${encodeURIComponent(data.editingNodeId)}`,
            {
              method: "PATCH",
              body: {
                ip: data.ip,
                port: data.port,
                sshUser: data.sshUser,
                sshPort: data.sshPort,
                sshAuthMode: data.sshAuthMode,
                sshKeyPath: data.sshKeyPath,
                sshPassword: data.sshPassword || undefined,
                sni: data.sni,
                provider: data.provider,
                region: data.region,
                group: data.group,
                sourceCidr: data.sourceCidr,
                snat: data.snat,
                hostKey: resolvedHostKey || undefined,
                hostFp: data.hostFp,
              },
            }
          );
          setNodeModalOpen(false);
          setView("nodes");
          if (res.workspace) applyWorkspaceSnapshot(res.workspace);
          showToast(res.remote_changed ? "节点配置已更新" : "已保存节点配置", "ok");
        } else {
          const res = await apiJson<{ node?: { id?: string }; workspace?: WorkspaceSnapshot }>("/api/v1/nodes", {
            method: "POST",
            body: {
              name: data.name,
              ip: data.ip,
              protocol: data.protocol,
              port: data.port,
              sshUser: data.sshUser,
              sshPort: data.sshPort,
              sshAuthMode: data.sshAuthMode,
              sshKeyPath: data.sshKeyPath || undefined,
              sshPassword: data.sshPassword || undefined,
              sni: data.sni,
              provider: data.provider,
              region: data.region,
              group: data.group,
              sourceCidr: data.sourceCidr,
              snat: data.snat,
              hostKey: resolvedHostKey || undefined,
              fetch_host_key: !resolvedHostKey,
              joinExisting: data.joinExisting,
              forceReplace: data.forceReplace,
              realityPublicKey: data.realityPublicKey,
              realityShortId: data.realityShortId,
              flow: data.flow,
              serverPublicKey: data.serverPublicKey,
              serverAddress: data.serverAddress,
              usedWgIps: data.usedWgIps,
              initialObservation: data.initialObservation,
            },
          });
          setNodeModalOpen(false);
          setView("nodes");
          if (res.node?.id) setSelectedNodeId(res.node.id);
          if (res.workspace) applyWorkspaceSnapshot(res.workspace);
          showToast(`已登记节点 ${data.name}（分组「${data.group}」）`, "ok");
        }
      } catch (err) {
        showToast((err as Error)?.message || "保存节点失败", "danger");
      }
      return;
    }

    if (data.editingNodeId) {
      setNodes((prev) =>
        prev.map((n) =>
          n.id === data.editingNodeId
            ? {
                ...n,
                ip: data.ip,
                port: data.port,
                sshUser: data.sshUser,
                sshPort: data.sshPort,
                sshAuthMode: data.sshAuthMode,
                sshKeyPath: data.sshKeyPath,
                hasSshPassword: data.sshAuthMode === "password",
                sni: data.sni,
                provider: data.provider,
                region: data.region,
                group: data.group,
                sourceCidr: data.sourceCidr,
                hostKey: resolvedHostKey,
                hostFp: data.hostFp,
                snat: data.snat,
              }
            : n
        )
      );
      showToast(`节点 ${data.name} 已保存`, "ok");
    } else {
      const idx = nodes.length + 1;
      const newId = `n-${Date.now().toString().slice(-5)}`;
      const newNode: NodeItem = {
        id: newId,
        name: data.name,
        protocol: data.protocol,
        sni: data.sni,
        provider: data.provider,
        region: data.region,
        group: data.group,
        ip: data.ip,
        port: data.port,
        sshUser: data.sshUser,
        sshPort: data.sshPort,
        sshAuthMode: data.sshAuthMode,
        sshKeyPath: data.sshKeyPath,
        hasSshPassword: data.sshAuthMode === "password",
        subnet: data.protocol === "wireguard" ? `10.20${5 + idx}.0.0/24` : "",
        sourceCidr: data.sourceCidr,
        snat: data.snat,
        status: "partial",
        latencyMs: null,
        bandwidthMbps: null,
        exitIp: "未测速",
        revision: 1,
        hostKey: resolvedHostKey,
        hostFp: data.hostFp,
        wgPub: data.protocol === "wireguard" ? `NewNodeSynthPubKey0000000000000000000000${idx}=` : "",
        lastProbe: "未测速",
        lastObserved: "尚未观测",
      };
      setNodes((prev) => [...prev, newNode]);
      setSelectedNodeId(newId);
      appendLog(
        "OK",
        "nodes",
        `已登记新节点 ${data.name}（${getProtocolMeta(data.protocol).full} · 分组「${data.group}」· ${data.ip}:${data.port}）`
      );
      showToast(`已登记节点 ${data.name}（分组「${data.group}」）`, "ok");
    }
    setNodeModalOpen(false);
    setView("nodes");
  };

  const handleApproveExecute = async (
    planId: string,
    opts?: { confirmR3?: boolean; confirmNodeId?: string }
  ) => {
    if (gateBlocked) {
      showToast("安全门禁已暂停，必须先只读复采解锁", "warn");
      return;
    }
    const plan = plans.find((p) => p.id === planId);
    if (!plan || plan.status !== "pending" || applyingPlanId) return;
    setApplyingPlanId(planId);
    appendLog("INFO", "reconcile", `核验计划摘要 ${(plan.digest || plan.id).slice(0, 12)}... 并开始安全执行`);

    if (apiMode) {
      try {
        const targetDigest = plan.digest || plan.id;
        const planNode = nodes.find((n) => n.id === plan.nodeId);
        const res = await apiJson<{ status?: string; workspace?: WorkspaceSnapshot }>(
          `/api/v1/plans/${encodeURIComponent(targetDigest)}/approve-execute`,
          {
            method: "POST",
            body: {
              identity_file: planNode?.sshKeyPath || settings.sshKeyPath || "",
              confirm_r3: opts?.confirmR3 ?? false,
              confirm_node_id: opts?.confirmNodeId ?? "",
            },
          }
        );
        setApplyingPlanId(null);
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        if (res.status === "rolled_back") {
          showToast(`计划 ${plan.id} 未通过验证，已安全回滚至基线`, "warn");
        } else {
          showToast(`计划 ${plan.id} 已批准并收敛`, "ok");
        }
      } catch (err) {
        setApplyingPlanId(null);
        try {
          const snap = await apiJson<WorkspaceSnapshot>("/api/v1/workspace");
          applyWorkspaceSnapshot(snap);
        } catch {
          // ignore
        }
        showToast((err as Error)?.message || "计划执行失败", "danger");
      }
      return;
    }

    window.setTimeout(() => {
      setApplyingPlanId(null);
      setPlans((prev) => prev.map((p) => (p.id === planId ? { ...p, status: "applied" } : p)));
      setConvergedCount((c) => c + 1);
      setGeneration((g) => g + 1);
      setNodes((prev) =>
        prev.map((n) =>
          n.id === plan.nodeId
            ? {
                ...n,
                status: plan.action === "destroy" ? "partial" : "ok",
                revision: plan.action === "destroy" ? n.revision : Number(n.revision || 1) + 1,
                lastObserved: plan.action === "destroy" ? "待下线确认" : "刚刚收敛",
              }
            : n
        )
      );
      showToast(`计划 ${plan.id} 已批准并收敛`, "ok");
    }, 900);
  };

  const handlePatchSettings = async (patch: Partial<AppSettings>, toastKey?: string) => {
    setSettings((prev) => ({ ...prev, ...patch }));
    if (apiMode) {
      try {
        const res = await apiJson<{ workspace?: WorkspaceSnapshot; settings?: Partial<AppSettings> }>(
          "/api/v1/settings",
          { method: "POST", body: patch }
        );
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        else if (res.settings) setSettings((prev) => ({ ...prev, ...res.settings }));
        if (toastKey) showToast(translate(lang, toastKey), "ok");
      } catch (err) {
        showToast((err as Error)?.message || translate(lang, "settings.saveFailed"), "danger");
      }
      return;
    }
    if (subActive && patch.subTtl !== undefined) {
      setSubCountdown(patch.subTtl);
    }
    if (toastKey) showToast(translate(lang, toastKey), "ok");
  };

  const handleGenerateSshKey = async () => {
    try {
      let res: {
        private_key_path?: string;
        created?: boolean;
        auth_command?: string;
        workspace?: WorkspaceSnapshot;
      };
      if (apiMode) {
        res = await apiJson("/api/v1/settings/generate-ssh-key", { method: "POST", body: {} });
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
      } else {
        const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthDemoOperatorKey0000000000000001 personal-vpn-manager";
        res = {
          private_key_path: "~/.ssh/pvm_ed25519",
          created: true,
          auth_command: `sudo sh -c 'id -u pvm >/dev/null 2>&1 || useradd -m -s /bin/bash pvm; mkdir -p /home/pvm/.ssh && chmod 700 /home/pvm/.ssh && (grep -qxF "${pub}" /home/pvm/.ssh/authorized_keys 2>/dev/null || echo "${pub}" >> /home/pvm/.ssh/authorized_keys) && chmod 600 /home/pvm/.ssh/authorized_keys && chown -R pvm:pvm /home/pvm/.ssh && echo "pvm ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/pvm && chmod 440 /etc/sudoers.d/pvm && visudo -cf /etc/sudoers.d/pvm >/dev/null && echo PVM_SSH_READY:pvm'`,
        };
        setSettings((prev) => ({ ...prev, sshKeyPath: res.private_key_path || prev.sshKeyPath }));
      }
      setCachedAuthCommand(res.auth_command || "");
      showToast(translate(lang, res.created ? "toast.sshKeyCreated" : "toast.sshKeyReused"), "ok");
    } catch (err) {
      showToast((err as Error)?.message || translate(lang, "toast.sshKeyFailed"), "danger");
    }
  };

  const handleDownloadUpdate = async () => {
    const res = updateState.result;
    if (!res?.asset_url || !res.asset_name || updateState.downloading) return;
    setUpdateState((prev) => ({ ...prev, downloading: true }));
    try {
      const dl = apiMode
        ? await apiJson<{ ok: boolean; file_path: string; sha256?: string; verified?: boolean }>(
            "/api/v1/updates/download",
            {
              method: "POST",
              body: { asset_url: res.asset_url, sha256_url: res.sha256_url || "", file_name: res.asset_name },
            }
          )
        : { ok: true, file_path: `C:\\Temp\\pvm-updates\\${res.asset_name}`, sha256: "demo000000000000", verified: true };
      setUpdateState((prev) => ({ ...prev, downloading: false, downloaded: dl }));
      showToast(translate(lang, "toast.downloadSuccess"), "ok");
    } catch (err) {
      setUpdateState((prev) => ({ ...prev, downloading: false }));
      showToast((err as Error)?.message || translate(lang, "toast.downloadFailed"), "danger");
    }
  };

  const handleLaunchInstaller = async () => {
    const fp = updateState.downloaded?.file_path;
    if (!fp) return;
    try {
      if (apiMode) {
        await apiJson("/api/v1/updates/open-file", { method: "POST", body: { file_path: fp } });
      }
      showToast(translate(lang, "toast.installerLaunched"), "ok");
    } catch (err) {
      showToast((err as Error)?.message || translate(lang, "toast.openUrlFailed"), "danger");
    }
  };

  const openExternalUrl = async (url: string) => {
    try {
      if (apiMode) {
        await apiJson("/api/v1/updates/open-url", { method: "POST", body: { url } });
      } else {
        window.open(url, "_blank", "noopener");
      }
    } catch (err) {
      showToast((err as Error)?.message || translate(lang, "toast.openUrlFailed"), "danger");
    }
  };

  const handleStartDragging = (e: React.MouseEvent) => {
    if (e.button !== 0 || e.detail !== 1) return;
    if ((e.target as HTMLElement).closest("button, a, input, select, textarea, [role='menu']")) return;
    if (windowBridge) {
      e.stopPropagation();
      windowBridge.startDragging().catch(() => {});
    }
  };

  const handleSaveDevice = async (data: DeviceFormSubmit) => {
    if (apiMode) {
      try {
        if (data.editingDeviceId) {
          const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(
            `/api/v1/devices/${encodeURIComponent(data.editingDeviceId)}`,
            {
              method: "PATCH",
              body: {
                name: data.name,
                platform: data.platform,
                nodeIds: data.nodeIds,
                wgPublicKey: data.wgPublicKey || undefined,
              },
            }
          );
          if (res.workspace) applyWorkspaceSnapshot(res.workspace);
          setDeviceModalOpen(false);
          setEditingDeviceId(null);
          showToast(`已更新设备「${data.name}」并标记受影响节点待收敛`, "ok");
        } else {
          const res = await apiJson<{
            device?: { id: string; name: string };
            ephemeral_wg_private_key?: string | null;
            workspace?: WorkspaceSnapshot;
          }>("/api/v1/devices", {
            method: "POST",
            body: {
              name: data.name,
              platform: data.platform,
              nodeIds: data.nodeIds,
              wgPublicKey: data.wgPublicKey || undefined,
              generateEphemeralWg: !data.wgPublicKey,
            },
          });
          if (res.workspace) applyWorkspaceSnapshot(res.workspace);
          setDeviceModalOpen(false);
          setEditingDeviceId(null);
          setView("devices");
          showToast(`已创建设备「${data.name}」，请对绑定节点执行部署计划使其生效`, "ok");
        }
      } catch (err) {
        showToast((err as Error)?.message || "保存设备失败", "danger");
      }
      return;
    }

    const firstNode = data.nodeIds[0] || "";
    if (data.editingDeviceId) {
      setDevices((prev) =>
        prev.map((d) =>
          d.id === data.editingDeviceId
            ? { ...d, name: data.name, platform: data.platform, nodeId: firstNode, nodeIds: data.nodeIds }
            : d
        )
      );
      showToast(`已保存设备 ${data.name}`, "ok");
    } else {
      const dev: DeviceItem = {
        id: `dev-${Date.now().toString().slice(-5)}`,
        name: data.name,
        platform: data.platform,
        nodeId: firstNode,
        nodeIds: data.nodeIds,
        tunnelIp: `10.203.219.${10 + devices.length}/32`,
        status: "online",
        lastHandshake: "已签发独立凭据",
        pubKey: data.wgPublicKey || `DevSynthPubKey${Date.now().toString().slice(-6)}0000000000000000000000=`,
        keyVersion: 1,
      };
      setDevices((prev) => [...prev, dev]);
      showToast(`已创建设备 ${data.name}`, "ok");
    }
    setDeviceModalOpen(false);
    setEditingDeviceId(null);
    setView("devices");
  };

  const handleOpenDeviceQr = async (deviceId: string) => {
    const device = devices.find((d) => d.id === deviceId);
    if (!device) return;
    if (apiMode) {
      try {
        const started = await startLocalSubService(true, null, true, deviceId);
        const resolvedUrl = started?.url || buildSubscriptionUrl(null);
        const lanUrl = started?.lan_url || "";
        const shadowrocketSubUri = started?.shadowrocket_sub_uri || "";
        const nodeUris = started?.node_uris || [];
        const effectiveTtl = started?.remaining_seconds || Number(settings.subTtl) || 180;
        const displayEndpoint = lanUrl || resolvedUrl;
        const boundCount = device.nodeIds?.length || nodeUris.length;
        const summary = `${displayEndpoint}\n\n# 设备专属订阅: ${device.name} (v${device.keyVersion || 1})\n# 绑定节点数: ${boundCount}\n# 独立凭据已注入（吊销本设备不影响其他设备）`;
        setQrModalData({
          mode: "subscription",
          title: translate(lang, "qrModal.deviceTitle", { name: device.name }),
          paneLabel: translate(lang, "qrModal.subPaneLabel"),
          paneBadge: translate(lang, "qrModal.paneBadge"),
          downloadLabel: translate(lang, "qrModal.downloadYaml"),
          copyLabel: translate(lang, "qrModal.copySub"),
          qrValue: shadowrocketSubUri || resolvedUrl,
          meta: `${device.name} · ${effectiveTtl}s 有效 · ${boundCount} 节点`,
          text: summary,
          lanUrl,
          shadowrocketSubUri,
          nodeUris,
          scopeLabel: device.name,
        });
      } catch (err) {
        showToast((err as Error)?.message || "生成设备专属订阅失败", "danger");
      }
      return;
    }
    const node = nodes.find((n) => n.id === device.nodeId);
    const endpoint = node ? `${node.ip}:${node.port}` : "198.51.100.14:51820";
    const peerKey = node ? node.wgPub : "SynthServerPubKey00000000000000000000000000=";
    const conf = `[Interface]\n# Device: ${device.name}\nPrivateKey = <CLIENT_PRIVATE_KEY_SEALED_IN_DEVICE>\nAddress = ${device.tunnelIp}\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ${peerKey}\nEndpoint = ${endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25`;
    setQrModalData({
      mode: "device",
      title: translate(lang, "qrModal.deviceTitle", { name: device.name }),
      paneLabel: translate(lang, "qrModal.paneLabel"),
      paneBadge: translate(lang, "qrModal.paneBadge"),
      downloadLabel: translate(lang, "qrModal.downloadConf"),
      copyLabel: translate(lang, "qrModal.copyConf"),
      qrValue: conf,
      meta: `${device.tunnelIp} · ${node ? node.name : ""}`,
      text: conf,
      deviceSlug: device.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-"),
    });
  };

  const handleRotateDevice = async (deviceId: string) => {
    const device = devices.find((d) => d.id === deviceId);
    if (!device || device.status === "revoked") return;
    if (!window.confirm(translate(lang, "devices.rotateConfirm", { name: device.name }))) return;
    if (apiMode) {
      try {
        const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(
          `/api/v1/devices/${encodeURIComponent(deviceId)}/rotate`,
          { method: "POST", body: {} }
        );
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        showToast(`已轮换设备「${device.name}」凭据，请对受影响节点执行部署计划`, "ok");
      } catch (err) {
        showToast((err as Error)?.message || "轮换设备密钥失败", "danger");
      }
      return;
    }
    setDevices((prev) =>
      prev.map((d) => (d.id === deviceId ? { ...d, keyVersion: (d.keyVersion || 1) + 1 } : d))
    );
    showToast(`${device.name} 密钥已轮换`, "ok");
  };

  const handleRevokeDevice = async (deviceId: string) => {
    const device = devices.find((d) => d.id === deviceId);
    if (!device || device.status === "revoked") return;
    if (!window.confirm(translate(lang, "devices.revokeConfirm", { name: device.name }))) return;
    if (apiMode) {
      try {
        const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(
          `/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`,
          { method: "POST", body: {} }
        );
        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
        showToast(`已吊销设备「${device.name}」，请对绑定节点执行部署计划从远端移除`, "warn");
      } catch (err) {
        showToast((err as Error)?.message || "吊销设备失败", "danger");
      }
      return;
    }
    setDevices((prev) =>
      prev.map((d) =>
        d.id === deviceId ? { ...d, status: "revoked", lastHandshake: translate(lang, "devices.revoked") } : d
      )
    );
    showToast(`已吊销设备 ${device.name}`, "warn");
  };

  const pendingCount = plans.filter((p) => p.status === "pending").length;
  const activeDrawerNode = view === "nodes" ? nodes.find((n) => n.id === selectedNodeId) || null : null;
  const editingNode = editingNodeId ? nodes.find((n) => n.id === editingNodeId) || null : null;
  const editingDevice = editingDeviceId ? devices.find((d) => d.id === editingDeviceId) || null : null;

  return (
    <div className="h-screen w-screen overflow-hidden m-0 p-0">
      <div className="app-window w-full h-full min-w-0 overflow-hidden flex relative">
        <Sidebar
          activeView={view}
          collapsed={sidebarCollapsed}
          isMac={isMac}
          nodes={nodes}
          nodeCount={nodes.length}
          deviceCount={
            devices.length > 0
              ? `${devices.filter((d) => d.status !== "revoked").length}/${devices.length}`
              : 0
          }
          pendingCount={pendingCount}
          gateBlocked={gateBlocked}
          logOpen={logOpen}
          hasUpdate={Boolean(updateState.result?.has_update)}
          proxyStatus={proxyStatus}
          proxyBusy={proxyBusy}
          lang={lang}
          onSelectView={setView}
          onSetTakeover={(target, enabled) => void handleProxyTakeover(target, enabled)}
          onRelaunchElevated={() => void handleRelaunchElevated()}
          onToggleLogs={() => setLogOpen((v) => !v)}
          onOpenSettings={() => setSettingsOpen(true)}
          onStartDragging={handleStartDragging}
        />

        <div className="main-canvas flex-1 flex flex-col min-w-0 relative my-2 mr-2 rounded-2xl overflow-hidden">
          <Toolbar
            view={view}
            gateBlocked={gateBlocked}
            nodes={nodes}
            probingAll={probingAll}
            subActive={subActive}
            importScope={importScope}
            showWindowControls={showWindowControls}
            isMaximized={isMaximized}
            lang={lang}
            onToggleSidebar={() => {
              setSidebarCollapsed((prev) => {
                const next = !prev;
                try {
                  localStorage.setItem("pvm_sidebar_collapsed", next ? "1" : "0");
                } catch {
                  // ignore
                }
                return next;
              });
            }}
            onRefresh={() => void handleRefresh()}
            onProbeAll={handleProbeAll}
            onContextAdd={() => {
              if (view === "devices") {
                if (!nodes.length) {
                  showToast("请先至少登记一个节点再创建设备", "warn");
                  setEditingNodeId(null);
                  setNodeModalOpen(true);
                } else {
                  setDeviceModalOpen(true);
                }
              } else {
                setEditingNodeId(null);
                setNodeModalOpen(true);
              }
            }}
            onToggleSubBanner={() => handleToggleSubBanner()}
            onChangeImportScope={(scope) => {
              setImportScope(scope || "all");
              appendLog("INFO", "import", `已切换订阅导入范围：${scope === "all" ? "全部节点" : `仅「${scope}」`}`);
              prewarmLocalSub();
            }}
            onOpenSubQr={() => void handleOpenSubQr()}
            onCopySubUrl={() => void handleCopyImportSubUrl()}
            onImportToClient={(key) => void handleImportToClient(key)}
            onExportClash={() => void handleExportClash()}
            onExportSingbox={() => void handleExportSingbox()}
            onExportShadowrocketConf={() => void handleExportShadowrocketConf()}
            onPrewarmSub={prewarmLocalSub}
            onWinMinimize={() => windowBridge?.minimize().catch(() => {})}
            onWinToggleMaximize={() => windowBridge?.toggleMaximize().catch(() => {})}
            onWinClose={() => windowBridge?.close().catch(() => {})}
            onStartDragging={handleStartDragging}
          />

          <SubBanner
            open={subOpen}
            clientLabel={subClientLabel}
            subUrl={buildSubscriptionUrl(subClientKey)}
            countdown={subCountdown}
            remainingHits={subRemainingHits}
            lang={lang}
            onCopy={handleCopySubUrl}
            onClose={() => handleToggleSubBanner(false)}
          />

          <div className="flex-1 flex min-h-0 min-w-0 overflow-hidden">
            <main className="flex-1 min-w-0 overflow-y-auto px-6 py-6 space-y-5">
              {!hydrated ? (
                <WorkspaceSkeleton />
              ) : view === "workspace" ? (
                <WorkspaceView
                  nodes={nodes}
                  devices={devices}
                  plans={plans}
                  convergedCount={convergedCount}
                  gateBlocked={gateBlocked}
                  blockedNodeId={blockedNodeId}
                  lang={lang}
                  onJumpToBlockedNode={() => {
                    if (blockedNodeId) setSelectedNodeId(blockedNodeId);
                    setView("nodes");
                  }}
                  onJumpToPlan={(planId) => {
                    setSelectedPlanId(planId);
                    setView("changes");
                  }}
                  onViewAllChanges={() => setView("changes")}
                  onAddNode={() => {
                    setEditingNodeId(null);
                    setNodeModalOpen(true);
                  }}
                />
              ) : view === "proxy" ? (
                <ProxyView
                  proxy={proxyStatus}
                  nodes={nodes}
                  devices={devices}
                  busy={proxyBusy}
                  installingCore={installingCore}
                  probingAll={probingAll}
                  probingNodes={probingNodes}
                  connections={proxyConnections}
                  connectionsLoading={proxyConnectionsLoading}
                  isMac={isMac}
                  lang={lang}
                  onStart={() => void handleProxyStart()}
                  onStop={() => void handleProxyStop()}
                  onReload={() => void handleProxyReload()}
                  onUpdateSettings={handleProxyUpdateSettings}
                  onSetTakeover={handleProxyTakeover}
                  onRelaunchElevated={handleRelaunchElevated}
                  onSelectProxy={(group, name) => void handleProxySelect(group, name)}
                  onTestDelay={handleProxyTestDelay}
                  onProbeAll={handleProbeAll}
                  onProbeNode={handleProbeSingle}
                  onRefreshConnections={() => void handleProxyRefreshConnections()}
                  onCloseConnections={(id) => void handleProxyCloseConnections(id)}
                  onInstallCore={() => void handleProxyInstallCore()}
                  onCopyTerminalCommand={handleCopyTerminalProxy}
                  onOpenRouting={() => setView("routing")}
                  onOpenProxySettings={() => {
                    setSettingsTab("proxy");
                    setSettingsOpen(true);
                  }}
                />
              ) : view === "nodes" ? (
                <NodesView
                  nodes={nodes}
                  selectedNodeId={selectedNodeId}
                  probingNodes={probingNodes}
                  probingAll={probingAll}
                  query={nodeQuery}
                  classifyBy={nodeClassifyBy}
                  groupFilter={nodeGroupFilter}
                  regionFilter={nodeRegionFilter}
                  lang={lang}
                  onQueryChange={setNodeQuery}
                  onClassifyByChange={setNodeClassifyBy}
                  onGroupFilterChange={setNodeGroupFilter}
                  onRegionFilterChange={setNodeRegionFilter}
                  onSelectNode={(id) => setSelectedNodeId((prev) => (prev === id ? null : id))}
                  onProbeSingle={handleProbeSingle}
                  onProbeGroup={handleProbeGroup}
                  onProbeAll={handleProbeAll}
                  onOpenNodeModal={(id) => {
                    setEditingNodeId(id);
                    setNodeModalOpen(true);
                  }}
                />
              ) : view === "devices" ? (
                <DevicesView
                  devices={devices}
                  nodes={nodes}
                  lang={lang}
                  onAddDevice={() => {
                    setEditingDeviceId(null);
                    setDeviceModalOpen(true);
                  }}
                  onEditDevice={(id) => {
                    setEditingDeviceId(id);
                    setDeviceModalOpen(true);
                  }}
                  onAddNode={() => {
                    setEditingNodeId(null);
                    setNodeModalOpen(true);
                  }}
                  onOpenQr={(deviceId) => void handleOpenDeviceQr(deviceId)}
                  onRotateKey={(deviceId) => void handleRotateDevice(deviceId)}
                  onRevokeDevice={(deviceId) => void handleRevokeDevice(deviceId)}
                  onJumpToNode={(nodeId) => {
                    setSelectedNodeId(nodeId);
                    setView("nodes");
                  }}
                />
              ) : view === "routing" ? (
                <RoutingView
                  routing={routing}
                  nodes={nodes}
                  apiMode={apiMode}
                  lang={lang}
                  onSaveRouting={async (cfg) => {
                    if (apiMode) {
                      try {
                        const res = await apiJson<{
                          routing?: RoutingConfig;
                          proxy_reloaded?: boolean;
                          workspace?: WorkspaceSnapshot;
                        }>("/api/v1/routing", { method: "POST", body: cfg });
                        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
                        else if (res.routing) setRouting(res.routing);
                        if (res.proxy_reloaded) {
                          void refreshProxyStatus();
                          showToast("分流规则已保存并自动热重载到本机内置代理", "ok");
                        } else {
                          showToast("分流规则已保存，将在内置代理、客户端导出与订阅中自动生效", "ok");
                        }
                      } catch (err) {
                        showToast((err as Error)?.message || "保存分流规则失败", "danger");
                      }
                      return;
                    }
                    setRouting(cfg);
                    if (proxyStatus?.running) {
                      setProxyStatus((prev) =>
                        prev
                          ? { ...prev, groups: buildDemoProxyGroups(nodes, cfg, prev.groups, true) }
                          : prev
                      );
                    }
                    showToast("分流规则已保存（演示模式）", "ok");
                  }}
                  onPreviewRouting={async (cfg) => {
                    if (!apiMode) {
                      const activeGroups = cfg.serviceGroups.filter((g) => g.enabled);
                      const activeCustom = cfg.customRules.filter((r) => r.enabled);
                      const clashRules = [
                        ...activeCustom.map((r) => `  - ${r.ruleType},${r.value},${r.target}`),
                        ...(cfg.bypassLan ? ["  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "  - DOMAIN-SUFFIX,local,DIRECT"] : []),
                        ...activeGroups.flatMap((g) => g.domains.slice(0, 3).map((d) => `  - DOMAIN-SUFFIX,${d},${g.target === "DIRECT" || g.target === "REJECT" ? g.target : g.name}`)),
                        ...(cfg.bypassCn ? ["  - DOMAIN-SUFFIX,cn,DIRECT", "  - GEOIP,CN,DIRECT,no-resolve"] : []),
                        `  - MATCH,${cfg.finalAction}`,
                      ];
                      const sbRules: Array<Record<string, unknown>> = [
                        { action: "sniff" },
                        { protocol: "dns", action: "hijack-dns" },
                        ...activeCustom.map((r) => ({
                          [r.ruleType === "DOMAIN" ? "domain" : r.ruleType === "DOMAIN-KEYWORD" ? "domain_keyword" : r.ruleType.startsWith("IP-") ? "ip_cidr" : "domain_suffix"]: [r.value],
                          ...(r.target === "REJECT" ? { action: "reject" } : { outbound: r.target === "DIRECT" ? "direct" : r.target }),
                        })),
                        ...(cfg.bypassLan ? [{ ip_is_private: true, outbound: "direct" }] : []),
                        ...activeGroups.map((g) => ({
                          domain_suffix: g.domains,
                          ...(g.target === "REJECT" ? { action: "reject" } : { outbound: g.target === "DIRECT" ? "direct" : g.name }),
                        })),
                        ...(cfg.bypassCn ? [{ domain_suffix: ["cn"], outbound: "direct" }] : []),
                      ];
                      const srRules = [
                        ...activeCustom.map((r) => `${r.ruleType},${r.value},${r.target === "DIRECT" || r.target === "REJECT" ? r.target : "PROXY"}`),
                        ...(cfg.bypassLan ? ["IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "DOMAIN-SUFFIX,local,DIRECT"] : []),
                        ...activeGroups.flatMap((g) => g.domains.slice(0, 3).map((d) => `DOMAIN-SUFFIX,${d},${g.target === "DIRECT" || g.target === "REJECT" ? g.target : "PROXY"}`)),
                        ...(cfg.bypassCn ? ["DOMAIN-SUFFIX,cn,DIRECT", "GEOIP,CN,DIRECT"] : []),
                        `FINAL,${cfg.finalAction === "DIRECT" ? "DIRECT" : "PROXY"}`,
                      ];
                      return {
                        ok: true,
                        clash_yaml: `mixed-port: 7890\nmode: rule\ndns:\n  enable: true\n  enhanced-mode: ${cfg.dnsMode}\nrules:\n${clashRules.join("\n")}\n`,
                        singbox_json: JSON.stringify({ route: { rules: sbRules, final: cfg.finalAction === "DIRECT" ? "direct" : "Personal VPN", auto_detect_interface: true } }, null, 2),
                        shadowrocket_conf: `[General]\nbypass-system = true\ndns-server = 223.5.5.5, 1.1.1.1\n\n[Rule]\n${srRules.join("\n")}\n`,
                      };
                    }
                    try {
                      return await apiJson<RoutingPreviewResult>("/api/v1/routing/preview", {
                        method: "POST",
                        body: {
                          routing: cfg,
                          group: importScope,
                          strategy: settings.clashMode,
                        },
                      });
                    } catch (err) {
                      showToast((err as Error)?.message || "预览分流配置失败", "danger");
                      return null;
                    }
                  }}
                  onToast={showToast}
                />
              ) : view === "changes" ? (
                <ChangesView
                  plans={plans}
                  selectedPlanId={selectedPlanId}
                  applyingPlanId={applyingPlanId}
                  gateBlocked={gateBlocked}
                  lang={lang}
                  onSelectPlan={setSelectedPlanId}
                  onCopyDigest={(digest) => {
                    navigator.clipboard?.writeText(digest).catch(() => {});
                    showToast("已复制计划 SHA-256 摘要", "ok");
                  }}
                  onCancelPlan={(planId) => void handleCancelPlan(planId)}
                  onApproveExecute={(planId, opts) => void handleApproveExecute(planId, opts)}
                />
              ) : (
                <BackupsView
                  backups={backups}
                  generation={generation}
                  authority={authority}
                  isMac={isMac}
                  gateBlocked={gateBlocked}
                  busy={backupBusy}
                  lang={lang}
                  onCreateBackup={async (passphrase) => {
                    if (apiMode) {
                      setBackupBusy(true);
                      try {
                        const res = await apiJson<{ backup?: { filename?: string }; workspace?: WorkspaceSnapshot }>(
                          "/api/v1/backups/create",
                          { method: "POST", body: { passphrase: passphrase || "" } }
                        );
                        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
                        showToast(`已生成加密归档 ${res.backup?.filename || ""}`, "ok");
                      } catch (err) {
                        showToast((err as Error)?.message || "创建加密备份失败", "danger");
                      } finally {
                        setBackupBusy(false);
                      }
                      return;
                    }
                    const nextGen = generation + 1;
                    setGeneration(nextGen);
                    const bk: BackupItem = {
                      id: `bk-${String(nextGen).padStart(3, "0")}`,
                      filename: `pvm-ws-gen${nextGen}.tar.age`,
                      createdAt: nowTimeStr().slice(0, 5),
                      size: "49.1 KB",
                      generation: nextGen,
                      encryptionMode: passphrase ? "passphrase" : "x25519",
                      sigStatus: "verified",
                      digest: "b2c3d4e5f6a708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091",
                      verifiedAt: "刚刚",
                    };
                    setBackups((prev) => [bk, ...prev]);
                    showToast(`已生成加密归档 ${bk.filename}`, "ok");
                  }}
                  onExportRecoveryKit={async () => {
                    if (!apiMode) {
                      showToast("演示模式下不可导出真实恢复密钥包", "warn");
                      return;
                    }
                    setBackupBusy(true);
                    try {
                      const res = await apiJson<{ kit?: Record<string, unknown>; workspace?: WorkspaceSnapshot }>(
                        "/api/v1/backups/export-recovery-kit",
                        { method: "POST", body: {} }
                      );
                      if (res.workspace) applyWorkspaceSnapshot(res.workspace);
                      const blob = new Blob([`${JSON.stringify(res.kit, null, 2)}\n`], {
                        type: "application/json;charset=utf-8",
                      });
                      const objUrl = URL.createObjectURL(blob);
                      const a = document.createElement("a");
                      a.href = objUrl;
                      a.download = `kestrel-recovery-kit-g${generation}.json`;
                      a.click();
                      window.setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
                      showToast("已导出离线恢复密钥包，请与归档文件分开妥善保管", "warn");
                    } catch (err) {
                      showToast((err as Error)?.message || "导出恢复密钥包失败", "danger");
                    } finally {
                      setBackupBusy(false);
                    }
                  }}
                  onVerifyBackup={async (id) => {
                    if (apiMode) {
                      setBackupBusy(true);
                      try {
                        const res = await apiJson<{ workspace?: WorkspaceSnapshot }>(
                          `/api/v1/backups/${encodeURIComponent(id)}/verify`,
                          { method: "POST", body: {} }
                        );
                        if (res.workspace) applyWorkspaceSnapshot(res.workspace);
                        showToast("归档 Ed25519 签名与全部密文 SHA-256 验证通过", "ok");
                      } catch (err) {
                        showToast((err as Error)?.message || "归档校验失败", "danger");
                      } finally {
                        setBackupBusy(false);
                      }
                      return;
                    }
                    showToast("归档签名与完整性验证通过", "ok");
                  }}
                  onDryRunRestore={async (params) => {
                    if (apiMode) {
                      try {
                        const res = await apiJson<{ preview: RestorePreview }>("/api/v1/backups/restore", {
                          method: "POST",
                          body: { ...params, dry_run: true },
                        });
                        showToast("沙箱恢复演练通过（未修改当前工作区）", "accent");
                        return res.preview;
                      } catch (err) {
                        showToast((err as Error)?.message || "沙箱恢复演练失败", "danger");
                        return null;
                      }
                    }
                    showToast("沙箱恢复演练通过（演示模式）", "accent");
                    return {
                      ok: true,
                      backup_id: params.id_or_path,
                      workspace_id: "demo",
                      generation,
                      current_generation: generation,
                      encryption_mode: "x25519",
                      nodes_count: nodes.length,
                      devices_count: devices.length,
                      secrets_count: nodes.length * 2,
                      sqlite_integrity: "ok",
                      has_pending_attempts: false,
                      warnings: [],
                    };
                  }}
                  onApplyRestore={async (params) => {
                    if (!apiMode) {
                      showToast("演示模式下跳过正式恢复", "warn");
                      return true;
                    }
                    setBackupBusy(true);
                    try {
                      const res = await apiJson<{ workspace?: WorkspaceSnapshot }>("/api/v1/backups/restore", {
                        method: "POST",
                        body: { ...params, dry_run: false },
                      });
                      if (res.workspace) applyWorkspaceSnapshot(res.workspace);
                      showToast("跨设备恢复已完成并重新封印密钥，请对各节点执行只读观测", "ok");
                      return true;
                    } catch (err) {
                      showToast((err as Error)?.message || "恢复归档失败", "danger");
                      return false;
                    } finally {
                      setBackupBusy(false);
                    }
                  }}
                />
              )}
            </main>

            <NodeDrawer
              node={activeDrawerNode}
              devices={devices}
              isProbing={activeDrawerNode ? Boolean(probingNodes[activeDrawerNode.id]) : false}
              gateBlocked={gateBlocked}
              lang={lang}
              onClose={() => setSelectedNodeId(null)}
              onEdit={(id) => {
                setEditingNodeId(id);
                setNodeModalOpen(true);
              }}
              onObserve={(id) => void handleObserveNode(id)}
              onProbe={handleProbeSingle}
              onOpenLogs={(id) => {
                const n = nodes.find((x) => x.id === id);
                if (n) appendLog("INFO", "inspector", `聚焦节点 ${n.name} (${n.ip}) 实时遥测流`);
                setLogOpen(true);
              }}
              onDelete={(id) => void handleDeleteNode(id)}
              onCreatePlan={(id) => void handleCreatePlanForNode(id, "install")}
              onUninstallPlan={(id) => void handleCreatePlanForNode(id, "uninstall")}
              onRotateServerKey={(id) => void handleCreatePlanForNode(id, "rotate-server-key")}
              onSyncRemote={(id, acceptKey) => handleSyncRemote(id, acceptKey)}
              onRevokeRemote={(id, target) =>
                void handleCreatePlanForNode(id, "revoke-remote", {
                  revokeControllers: target.controllerId ? [target.controllerId] : [],
                  revokeCredentialIds: target.credentialId ? [target.credentialId] : [],
                  targetLabel: target.label,
                })
              }
              onToast={showToast}
            />
          </div>

          <LogDrawer
            open={logOpen}
            logs={logs}
            lang={lang}
            onClear={() => {
              setLogs([]);
              showToast(translate(lang, "logs.cleared"), "accent");
            }}
            onClose={() => setLogOpen(false)}
          />
        </div>

        <NodeModal
          open={nodeModalOpen}
          editingNode={editingNode}
          nodes={nodes}
          customGroups={customGroups}
          defaultGroup={view === "nodes" && nodeClassifyBy !== "region" && nodeGroupFilter !== "all" ? nodeGroupFilter : ""}
          apiMode={apiMode}
          cachedAuthCommand={cachedAuthCommand}
          lang={lang}
          onCacheAuthCommand={(cmd, kp) => {
            setCachedAuthCommand(cmd);
            if (kp) setSettings((prev) => ({ ...prev, sshKeyPath: kp }));
          }}
          onAddCustomGroup={(grp) => setCustomGroups((prev) => (prev.includes(grp) ? prev : [...prev, grp]))}
          onToast={showToast}
          onLog={appendLog}
          onClose={() => setNodeModalOpen(false)}
          onSave={handleSaveNode}
        />

        <DeviceModal
          open={deviceModalOpen}
          editingDevice={editingDevice}
          nodes={nodes}
          selectedNodeId={selectedNodeId}
          lang={lang}
          onToast={showToast}
          onClose={() => {
            setDeviceModalOpen(false);
            setEditingDeviceId(null);
          }}
          onSave={(d) => void handleSaveDevice(d)}
        />

        <QrModal
          data={qrModalData}
          lang={lang}
          onClose={() => setQrModalData(null)}
          onCopy={(text, kind) => {
            if (!qrModalData) return;
            if (kind === "local-sub") {
              handleCopySubUrl();
              return;
            }
            navigator.clipboard?.writeText(text).catch(() => {});
            if (kind === "lan-sub") {
              showToast("已复制局域网临时订阅链接", "ok");
            } else if (kind === "node-uri") {
              showToast("已复制节点分享链接", "ok");
            } else {
              showToast("已复制脱敏 WireGuard 配置", "ok");
            }
          }}
          onDownload={() => {
            if (!qrModalData) return;
            if (qrModalData.mode === "subscription") {
              void handleExportClash();
              return;
            }
            const blob = new Blob([`${qrModalData.text}\n`], { type: "text/plain;charset=utf-8" });
            const a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = `pvm-${qrModalData.deviceSlug || "device"}-redacted.conf`;
            a.click();
            URL.revokeObjectURL(a.href);
            showToast("已下载脱敏 .conf 配置模板", "ok");
          }}
        />

        <SettingsModal
          open={settingsOpen}
          tab={settingsTab}
          settings={settings}
          proxyStatus={proxyStatus}
          proxyBusy={proxyBusy}
          installingCore={installingCore}
          updateState={updateState}
          cachedAuthCommand={cachedAuthCommand}
          lang={lang}
          onSwitchTab={setSettingsTab}
          onPatchSettings={(patch, toastKey) => void handlePatchSettings(patch, toastKey)}
          onUpdateProxySettings={handleProxyUpdateSettings}
          onInstallProxyCore={handleProxyInstallCore}
          onGenerateSshKey={handleGenerateSshKey}
          onCheckUpdates={checkForUpdates}
          onDownloadUpdate={handleDownloadUpdate}
          onLaunchInstaller={handleLaunchInstaller}
          onOpenProjectRepo={() => openExternalUrl(`https://github.com/${(settings.updateRepo || "Lysander-Lee/kestrel-crossing").trim()}`)}
          onOpenReleasePage={() =>
            openExternalUrl(
              updateState.result?.release_url ||
                `https://github.com/${(settings.updateRepo || "Lysander-Lee/kestrel-crossing").trim()}/releases`
            )
          }
          onToast={showToast}
          onClose={() => setSettingsOpen(false)}
        />

        <ToastHost toast={toast} />
      </div>
    </div>
  );
}
