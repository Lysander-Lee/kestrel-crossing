import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  ChevronLeft,
  ChevronRight,
  Globe,
  Layers,
  Loader2,
  LogOut,
  PanelLeft,
  RefreshCw,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTheme } from "../hooks/useTheme";
import { Locale, translate } from "../i18n";
import { apiJson, isTauriRuntime } from "../lib/api";
import { resolveRegionMeta } from "../lib/region";
import { NodeItem, ProxyStatusSnapshot, ThemePreference, WorkspaceSnapshot } from "../types/api";
import { FlagIcon } from "./RegionBadge";

function readStoredTheme(): ThemePreference {
  try {
    const v = localStorage.getItem("pvm_theme");
    if (v === "light" || v === "dark" || v === "system") return v;
  } catch {
    // ignore
  }
  return "system";
}

function readStoredLang(): Locale {
  try {
    const v = localStorage.getItem("pvm_lang");
    if (v === "zh-CN" || v === "en-US") return v;
  } catch {
    // ignore
  }
  return "zh-CN";
}

export function TrayPopover() {
  const [themePref, setThemePref] = useState<ThemePreference>(() => readStoredTheme());
  const [lang, setLang] = useState<Locale>(() => readStoredLang());
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [proxy, setProxy] = useState<ProxyStatusSnapshot | null>(null);
  const [subView, setSubView] = useState<"main" | "nodes">("main");
  const [busyTarget, setBusyTarget] = useState<"sysproxy" | "tun" | "mode" | "select" | null>(null);
  const [pinging, setPinging] = useState(false);
  const [elevatePrompt, setElevatePrompt] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useTheme(themePref);

  const loadSnapshot = useCallback(async () => {
    try {
      const [ws, status] = await Promise.all([
        apiJson<WorkspaceSnapshot>("/api/v1/workspace"),
        apiJson<ProxyStatusSnapshot>("/api/v1/proxy/status"),
      ]);
      setNodes(Array.isArray(ws.nodes) ? ws.nodes : []);
      setProxy(status);
      if (ws.settings?.theme === "light" || ws.settings?.theme === "dark" || ws.settings?.theme === "system") {
        setThemePref(ws.settings.theme);
      }
      if (ws.settings?.language === "zh-CN" || ws.settings?.language === "en-US") {
        setLang(ws.settings.language);
      }
    } catch (err) {
      setErrorMsg((err as Error)?.message || "加载状态失败");
    }
  }, []);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot]);

  useEffect(() => {
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === "pvm_theme") {
        setThemePref(readStoredTheme());
      } else if (ev.key === "pvm_lang") {
        setLang(readStoredLang());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlistenShown: (() => void) | undefined;
    let unlistenState: (() => void) | undefined;

    listen("tray-popover-shown", () => {
      setSubView("main");
      setErrorMsg(null);
      setElevatePrompt(false);
      setThemePref(readStoredTheme());
      setLang(readStoredLang());
      void loadSnapshot();
    })
      .then((fn) => {
        unlistenShown = fn;
      })
      .catch(() => {});

    listen<ProxyStatusSnapshot>("proxy-state-changed", (ev) => {
      if (ev.payload) {
        setProxy(ev.payload);
      }
    })
      .then((fn) => {
        unlistenState = fn;
      })
      .catch(() => {});

    return () => {
      unlistenShown?.();
      unlistenState?.();
    };
  }, [loadSnapshot]);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape") return;
      if (subView === "nodes") {
        setSubView("main");
        return;
      }
      if (isTauriRuntime()) {
        void invoke("tray_hide_popover");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [subView]);

  const running = Boolean(proxy?.running);
  const sysProxyLive = running && Boolean(proxy?.system_proxy_active);
  const tunLive = running && Boolean(proxy?.tun_active);
  const visualState = tunLive ? "tun" : sysProxyLive ? "sys" : "off";
  const isElevated = Boolean(proxy?.is_elevated ?? proxy?.core.is_elevated);
  const coreReady = Boolean(proxy?.core.available);
  const mode = proxy?.mode || "rule";

  const mainGroup = useMemo(
    () => proxy?.groups.find((g) => g.name === "Personal VPN") ?? null,
    [proxy?.groups]
  );

  const delayMap = useMemo(() => {
    const map = new Map<string, number | null>();
    if (mainGroup) {
      for (const mem of mainGroup.members) {
        map.set(mem.name, mem.delay_ms);
      }
    }
    return map;
  }, [mainGroup]);

  const activeNode = useMemo(() => {
    if (nodes.length === 0) return null;
    if (proxy?.active_node) {
      const hit = nodes.find((n) => n.id === proxy.active_node || n.name === proxy.active_node);
      if (hit) return hit;
    }
    const saved = proxy?.settings.selected_choices?.["Personal VPN"];
    if (saved) {
      const hit = nodes.find((n) => n.id === saved || n.name === saved);
      if (hit) return hit;
    }
    return nodes[0];
  }, [nodes, proxy?.active_node, proxy?.settings.selected_choices]);

  const getNodeDelay = useCallback(
    (node: NodeItem): number | null => {
      const live = delayMap.get(node.id) ?? delayMap.get(node.name);
      if (live !== undefined) return live;
      return node.latencyMs ?? null;
    },
    [delayMap]
  );

  const activeDelay = activeNode ? getNodeDelay(activeNode) : null;
  const activeRegion = activeNode
    ? resolveRegionMeta(activeNode.region, activeNode.countryCode, lang)
    : null;

  const openMainWindow = async (view: "nodes" | "proxy" | null) => {
    if (!isTauriRuntime()) return;
    await invoke("tray_show_main", { view });
  };

  const handleQuit = async () => {
    if (!isTauriRuntime()) return;
    await invoke("tray_quit_app");
  };

  const handleToggleTakeover = async (target: "sysproxy" | "tun", enabled: boolean) => {
    if (busyTarget !== null || nodes.length === 0) return;
    if (target === "tun" && enabled && !isElevated) {
      setErrorMsg(null);
      setElevatePrompt(true);
      return;
    }
    setElevatePrompt(false);
    setErrorMsg(null);
    setBusyTarget(target);
    try {
      const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/takeover", {
        method: "POST",
        body: { target, enabled },
      });
      setProxy(snap);
    } catch (err) {
      setErrorMsg((err as Error)?.message || "切换流量接管失败");
    } finally {
      setBusyTarget(null);
    }
  };

  const handleRelaunchElevated = async () => {
    setErrorMsg(null);
    setBusyTarget("tun");
    try {
      await apiJson("/api/v1/proxy/relaunch-elevated", { method: "POST" });
    } catch (err) {
      setErrorMsg((err as Error)?.message || "提权重启失败");
      setBusyTarget(null);
    }
  };

  const handleChangeMode = async (nextMode: "rule" | "global" | "direct") => {
    if (busyTarget !== null || mode === nextMode) return;
    setErrorMsg(null);
    setBusyTarget("mode");
    try {
      const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/settings", {
        method: "PATCH",
        body: { mode: nextMode },
      });
      setProxy(snap);
    } catch (err) {
      setErrorMsg((err as Error)?.message || "切换出站规则失败");
    } finally {
      setBusyTarget(null);
    }
  };

  const handleSelectNode = async (node: NodeItem) => {
    if (busyTarget !== null) return;
    setErrorMsg(null);
    setBusyTarget("select");
    try {
      const snap = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/select", {
        method: "POST",
        body: { group: "Personal VPN", name: node.id },
      });
      setProxy(snap);
      setSubView("main");
    } catch (err) {
      setErrorMsg((err as Error)?.message || "切换节点失败");
    } finally {
      setBusyTarget(null);
    }
  };

  const handlePingNodes = async () => {
    if (pinging || nodes.length === 0) return;
    setErrorMsg(null);
    setPinging(true);
    try {
      if (running) {
        await apiJson("/api/v1/proxy/delay", {
          method: "POST",
          body: { group: "Personal VPN", timeout_ms: 4500 },
        });
        const status = await apiJson<ProxyStatusSnapshot>("/api/v1/proxy/status");
        setProxy(status);
      } else {
        await apiJson("/api/v1/nodes/probe", {
          method: "POST",
          body: { speed_test: false },
        });
        const ws = await apiJson<WorkspaceSnapshot>("/api/v1/workspace");
        setNodes(Array.isArray(ws.nodes) ? ws.nodes : []);
      }
    } catch (err) {
      setErrorMsg((err as Error)?.message || "测速失败");
    } finally {
      setPinging(false);
    }
  };

  const statusDotColor =
    visualState === "tun"
      ? "var(--tun-dot)"
      : visualState === "sys"
        ? "var(--ok-dot)"
        : "var(--tertiary-foreground)";

  const renderDelayLabel = (ms: number | null) => {
    if (ms === null || ms === undefined) {
      return {
        text: translate(lang, "proxy.delay.untested"),
        color: "var(--muted-foreground)",
        mono: false,
      };
    }
    if (ms <= 0) {
      return {
        text: translate(lang, "proxy.delay.timeout"),
        color: "var(--danger)",
        mono: false,
      };
    }
    return {
      text: `${ms}ms`,
      color: ms < 120 ? "var(--ok)" : "var(--warn)",
      mono: true,
    };
  };

  const mainLatency = !activeNode
    ? { text: translate(lang, "tray.goAdd"), color: "var(--muted-foreground)", mono: false }
    : !running
      ? { text: translate(lang, "tray.disconnected"), color: "var(--muted-foreground)", mono: false }
      : renderDelayLabel(activeDelay);

  const isEmpty = nodes.length === 0;
  const takeoverDisabled = busyTarget !== null || isEmpty || (!running && !coreReady);

  return (
    <div className="w-screen h-screen p-3 bg-transparent select-none">
      <div
        className="w-full h-full p-3 flex flex-col justify-between rounded-2xl border overflow-hidden"
        style={{
          background: "var(--card)",
          color: "var(--foreground)",
          borderColor: "var(--border-strong)",
          boxShadow: "0 4px 12px rgba(0, 0, 0, 0.22)",
        }}
      >
      {subView === "main" ? (
        <div className="flex flex-col justify-between gap-2.5 h-full">
          {/* 1. Single-row status + current node */}
          <button
            type="button"
            onClick={() => {
              if (isEmpty) {
                void openMainWindow("nodes");
              } else {
                setSubView("nodes");
              }
            }}
            className="btn-spring w-full rounded-xl px-2.5 py-2 flex items-center justify-between gap-2 text-left cursor-pointer border"
            style={{
              background: "var(--surface-subtle)",
              borderColor: "var(--border)",
            }}
          >
            <div className="flex items-center gap-2 min-w-0 flex-1">
              <span
                className="w-2 h-2 rounded-full shrink-0"
                style={{ background: statusDotColor }}
              />
              {activeRegion ? <FlagIcon code={activeRegion.code} /> : null}
              <span className="text-[12.5px] leading-none font-semibold font-mono truncate">
                {activeNode ? activeNode.name : translate(lang, "tray.noNodes")}
              </span>
            </div>
            <div className="flex items-center gap-1 shrink-0">
              <span
                className={`text-[11.5px] leading-none ${mainLatency.mono ? "font-mono tabular-nums" : "font-medium"}`}
                style={{ color: mainLatency.color }}
              >
                {mainLatency.text}
              </span>
              <ChevronRight className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted-foreground)" }} />
            </div>
          </button>

          {/* 2. System Proxy & TUN Takeover Switches */}
          <div className="space-y-1.5">
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                role="switch"
                aria-checked={sysProxyLive}
                disabled={takeoverDisabled}
                onClick={() => void handleToggleTakeover("sysproxy", !sysProxyLive)}
                className="btn-spring h-8 px-2.5 rounded-xl text-[12px] font-medium inline-flex items-center justify-center gap-1.5 border cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                style={
                  sysProxyLive
                    ? {
                        background: "var(--ok-btn)",
                        borderColor: "transparent",
                        color: "#ffffff",
                      }
                    : {
                        background: "var(--surface-subtle)",
                        borderColor: "var(--border)",
                        color: "var(--body-foreground)",
                      }
                }
              >
                {busyTarget === "sysproxy" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                ) : (
                  <Globe className="w-3.5 h-3.5 shrink-0" />
                )}
                <span className="leading-none truncate">{translate(lang, "proxy.sysproxy.active")}</span>
              </button>

              <button
                type="button"
                role="switch"
                aria-checked={tunLive}
                disabled={takeoverDisabled}
                onClick={() => void handleToggleTakeover("tun", !tunLive)}
                className="btn-spring h-8 px-2.5 rounded-xl text-[12px] font-medium inline-flex items-center justify-center gap-1.5 border cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                style={
                  tunLive
                    ? {
                        background: "var(--tun-btn)",
                        borderColor: "transparent",
                        color: "#ffffff",
                      }
                    : {
                        background: "var(--surface-subtle)",
                        borderColor: "var(--border)",
                        color: "var(--body-foreground)",
                      }
                }
              >
                {busyTarget === "tun" ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                ) : (
                  <Layers className="w-3.5 h-3.5 shrink-0" />
                )}
                <span className="leading-none truncate">{translate(lang, "proxy.tun.label")}</span>
              </button>
            </div>

            {elevatePrompt ? (
              <div
                className="rounded-lg px-2 py-1.5 flex items-center justify-between gap-2 text-[11.5px] border"
                style={{
                  background: "var(--warn-bg)",
                  borderColor: "var(--border)",
                }}
              >
                <span className="truncate font-medium" style={{ color: "var(--warn)" }}>
                  {translate(lang, "tray.needAdmin")}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleRelaunchElevated()}
                    className="btn-spring px-2 py-0.5 rounded text-[11px] font-medium text-white cursor-pointer"
                    style={{ background: "var(--tun-btn)" }}
                  >
                    {translate(lang, "tray.relaunchElevated")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setElevatePrompt(false)}
                    className="px-1 text-[12px] cursor-pointer"
                    style={{ color: "var(--muted-foreground)" }}
                    aria-label="Close"
                  >
                    ×
                  </button>
                </div>
              </div>
            ) : null}

            {errorMsg ? (
              <div
                className="rounded-lg px-2 py-1.5 flex items-center justify-between gap-2 text-[11.5px] border"
                style={{
                  background: "var(--danger-bg)",
                  borderColor: "var(--border)",
                }}
              >
                <span className="truncate" style={{ color: "var(--danger)" }} title={errorMsg}>
                  {errorMsg}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => void openMainWindow("proxy")}
                    className="px-1.5 py-0.5 rounded text-[11px] font-medium cursor-pointer"
                    style={{ color: "var(--foreground)", background: "var(--card)" }}
                  >
                    {translate(lang, "tray.viewDetails")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setErrorMsg(null)}
                    className="px-1 text-[12px] cursor-pointer"
                    style={{ color: "var(--muted-foreground)" }}
                    aria-label="Close"
                  >
                    ×
                  </button>
                </div>
              </div>
            ) : null}
          </div>

          {/* 3. Outbound Mode Segmented Control */}
          <div
            className="grid grid-cols-3 gap-1 p-1 rounded-xl border"
            style={{
              background: "var(--surface-subtle)",
              borderColor: "var(--border)",
            }}
          >
            {(
              [
                ["rule", translate(lang, "proxy.mode.rule")],
                ["global", translate(lang, "proxy.mode.global")],
                ["direct", translate(lang, "proxy.mode.direct")],
              ] as const
            ).map(([key, label]) => {
              const active = mode === key;
              return (
                <button
                  key={key}
                  type="button"
                  disabled={busyTarget !== null}
                  onClick={() => void handleChangeMode(key)}
                  className="btn-spring h-7 flex items-center justify-center rounded-lg text-[12px] leading-none font-medium cursor-pointer transition-all"
                  style={
                    active
                      ? {
                          background: "var(--card)",
                          color: "var(--foreground)",
                          boxShadow: "0 1px 2px rgba(0, 0, 0, 0.10), 0 0 0 1px rgba(0, 0, 0, 0.05)",
                        }
                      : {
                          background: "transparent",
                          color: "var(--body-foreground)",
                        }
                  }
                >
                  {label}
                </button>
              );
            })}
          </div>

          {/* 4. Footer */}
          <div
            className="pt-2 flex items-center justify-between gap-2 text-[12px]"
            style={{ borderTop: "1px solid var(--divider)" }}
          >
            <button
              type="button"
              onClick={() => void openMainWindow(null)}
              className="btn-spring h-7 px-2.5 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer"
              style={{
                background: "var(--surface-subtle)",
                color: "var(--foreground)",
              }}
            >
              <PanelLeft className="w-3.5 h-3.5 shrink-0" />
              <span className="leading-none">{translate(lang, "tray.openPanel")}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleQuit()}
              title={translate(lang, "tray.quitTooltip")}
              className="btn-spring h-7 px-2.5 rounded-lg font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors hover:bg-[var(--danger-bg)] hover:text-[var(--danger)] text-[var(--body-foreground)]"
            >
              <LogOut className="w-3.5 h-3.5 shrink-0" />
              <span className="leading-none">{translate(lang, "tray.quit")}</span>
            </button>
          </div>
        </div>
      ) : (
        /* Secondary View: Node Switcher + Ping */
        <div className="flex flex-col gap-2 h-full min-h-0">
          <div
            className="flex items-center justify-between pb-1.5 shrink-0"
            style={{ borderBottom: "1px solid var(--divider)" }}
          >
            <button
              type="button"
              onClick={() => setSubView("main")}
              className="btn-spring h-6 inline-flex items-center gap-1 text-[12px] font-medium px-1.5 rounded-md cursor-pointer"
              style={{
                color: "var(--foreground)",
                background: "var(--surface-subtle)",
              }}
            >
              <ChevronLeft className="w-3.5 h-3.5 shrink-0" />
              <span className="leading-none">{translate(lang, "tray.back")}</span>
            </button>

            <span className="text-[12px] leading-none font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "tray.switchNode")}
            </span>

            <button
              type="button"
              disabled={pinging}
              onClick={() => void handlePingNodes()}
              className="btn-spring h-6 inline-flex items-center gap-1 text-[12px] font-medium px-1.5 rounded-md cursor-pointer disabled:opacity-50"
              style={{
                color: "var(--body-foreground)",
                background: "var(--surface-subtle)",
              }}
            >
              <RefreshCw className={`w-3 h-3 shrink-0 ${pinging ? "animate-spin" : ""}`} />
              <span className="leading-none">{translate(lang, "tray.ping")}</span>
            </button>
          </div>

          <div className="flex-1 min-h-0 overflow-y-auto space-y-1 pr-0.5">
            {nodes.map((node) => {
              const selected = activeNode?.id === node.id;
              const reg = resolveRegionMeta(node.region, node.countryCode, lang);
              const delay = getNodeDelay(node);
              const delayUi = renderDelayLabel(delay);
              const dotColor = visualState === "tun" ? "var(--tun-dot)" : "var(--ok-dot)";
              return (
                <button
                  key={node.id}
                  type="button"
                  disabled={busyTarget !== null}
                  onClick={() => void handleSelectNode(node)}
                  className="btn-spring w-full rounded-xl px-2.5 py-1.5 flex items-center justify-between gap-2 text-left cursor-pointer border"
                  style={{
                    background: selected ? "var(--hover)" : "transparent",
                    borderColor: selected ? "var(--border)" : "transparent",
                  }}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <FlagIcon code={reg.code} />
                    <span className="text-[12px] leading-none font-mono font-medium truncate">
                      {node.name}
                    </span>
                  </span>
                  <span className="flex items-center gap-1.5 shrink-0">
                    <span
                      className={`text-[11.5px] leading-none ${!pinging && delayUi.mono ? "font-mono tabular-nums" : "font-medium"}`}
                      style={{ color: pinging ? "var(--muted-foreground)" : delayUi.color }}
                    >
                      {pinging ? translate(lang, "tray.pinging") : delayUi.text}
                    </span>
                    {selected ? (
                      <span className="w-2 h-2 rounded-full" style={{ background: dotColor }} />
                    ) : (
                      <span className="w-2 h-2" />
                    )}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}
      </div>
    </div>
  );
}
