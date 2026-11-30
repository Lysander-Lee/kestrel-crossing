import {
  Activity,
  Check,
  ChevronDown,
  Copy,
  Download,
  Link2,
  Loader2,
  PanelLeft,
  Plus,
  QrCode,
  RefreshCw,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Locale, translate } from "../i18n";
import { formatGroupLabel, getNodeGroups } from "../lib/region";
import { NodeItem, ViewKey } from "../types/api";

interface ToolbarProps {
  view: ViewKey;
  gateBlocked: boolean;
  nodes: NodeItem[];
  probingAll: boolean;
  subActive: boolean;
  importScope: string;
  showWindowControls: boolean;
  isMaximized: boolean;
  lang: Locale;
  onToggleSidebar: () => void;
  onRefresh: () => void;
  onProbeAll: () => void;
  onContextAdd: () => void;
  onToggleSubBanner: () => void;
  onChangeImportScope: (scope: string) => void;
  onOpenSubQr: () => void;
  onCopySubUrl: () => void;
  onImportToClient: (clientKey: string) => void;
  onExportClash: () => void;
  onExportSingbox: () => void;
  onExportShadowrocketConf: () => void;
  onPrewarmSub: () => void;
  onWinMinimize: () => void;
  onWinToggleMaximize: () => void;
  onWinClose: () => void;
  onStartDragging: (e: React.MouseEvent) => void;
}

export function Toolbar({
  view,
  gateBlocked,
  nodes,
  probingAll,
  subActive,
  importScope,
  showWindowControls,
  isMaximized,
  lang,
  onToggleSidebar,
  onRefresh,
  onProbeAll,
  onContextAdd,
  onToggleSubBanner,
  onChangeImportScope,
  onOpenSubQr,
  onCopySubUrl,
  onImportToClient,
  onExportClash,
  onExportSingbox,
  onExportShadowrocketConf,
  onPrewarmSub,
  onWinMinimize,
  onWinToggleMaximize,
  onWinClose,
  onStartDragging,
}: ToolbarProps) {
  const [importOpen, setImportOpen] = useState(false);
  const [scopeOpen, setScopeOpen] = useState(false);
  const importWrapRef = useRef<HTMLDivElement>(null);
  const scopeWrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (scopeOpen && scopeWrapRef.current && !scopeWrapRef.current.contains(e.target as Node)) {
        setScopeOpen(false);
      }
      if (importOpen && importWrapRef.current && !importWrapRef.current.contains(e.target as Node)) {
        setImportOpen(false);
        setScopeOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (scopeOpen) setScopeOpen(false);
        else if (importOpen) setImportOpen(false);
      }
    };
    document.addEventListener("click", onDocClick);
    document.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("click", onDocClick);
      document.removeEventListener("keydown", onEsc);
    };
  }, [importOpen, scopeOpen]);

  const groups = getNodeGroups(nodes);
  const validScope =
    importScope === "all" || groups.some((g) => g.name === importScope) ? importScope : "all";
  const scopeLabel =
    validScope === "all"
      ? `${translate(lang, groups.length > 1 ? "import.allNodesGrouped" : "import.allNodes")} · ${nodes.length}`
      : `${translate(lang, "import.onlyGroup", { group: formatGroupLabel(validScope, lang) })} (${
          groups.find((g) => g.name === validScope)?.count ?? 0
        })`;

  const titles: Record<ViewKey, string> = {
    workspace: translate(lang, "toolbar.title.workspace"),
    proxy: translate(lang, "toolbar.title.proxy"),
    nodes: translate(lang, "toolbar.title.nodes"),
    devices: translate(lang, "toolbar.title.devices"),
    routing: translate(lang, "toolbar.title.routing"),
    changes: translate(lang, "toolbar.title.changes"),
    backups: translate(lang, "toolbar.title.backups"),
  };

  const addLabel = translate(lang, view === "devices" ? "toolbar.addDevice" : "toolbar.addNode");
  const showVpsActions = view !== "proxy";

  const handleToggleImport = () => {
    if (!nodes.length) return;
    const next = !importOpen;
    setImportOpen(next);
    setScopeOpen(false);
    if (next) onPrewarmSub();
  };

  return (
    <header
      onDoubleClick={(e) => {
        if ((e.target as HTMLElement).closest("button, a, input, select, [role='menu']")) return;
        onWinToggleMaximize();
      }}
      onMouseDown={onStartDragging}
      className="toolbar-surface h-[52px] px-5 flex items-center justify-between gap-3 shrink-0 z-20 relative select-none"
    >
      <div onMouseDown={onStartDragging} className="min-w-0 flex-1 flex items-center gap-2.5">
        <button
          type="button"
          onClick={onToggleSidebar}
          title={translate(lang, "sidebar.toggle")}
          aria-label={translate(lang, "sidebar.toggle")}
          className="icon-btn-sm btn-spring"
        >
          <PanelLeft className="w-3.5 h-3.5" />
        </button>
        <span className="text-[14px] font-semibold tracking-[-0.015em] truncate">
          {titles[view]}
        </span>
        {gateBlocked ? (
          <span
            className="text-[11px] px-2 py-0.5 rounded-full font-medium tabular-nums shrink-0"
            style={{ background: "var(--warn-bg)", color: "var(--warn)" }}
          >
            {translate(lang, "toolbar.badge.blocked")}
          </span>
        ) : null}
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={onRefresh}
          title={translate(lang, "toolbar.refresh")}
          aria-label={translate(lang, "toolbar.refresh")}
          className="icon-btn btn-spring"
        >
          <RefreshCw className="w-3.5 h-3.5" />
        </button>

        {showVpsActions ? (
          <>
            <button
              type="button"
              onClick={onProbeAll}
              disabled={nodes.length === 0 || probingAll}
              title={translate(lang, "toolbar.probeAll")}
              aria-label={translate(lang, "toolbar.probeAll")}
              className="icon-btn btn-spring"
              style={{ color: "var(--accent)" }}
            >
              {probingAll ? (
                <Loader2 className="w-4 h-4 spin-slow" />
              ) : (
                <Activity className="w-4 h-4" />
              )}
            </button>

            <button
              type="button"
              onClick={onContextAdd}
              title={addLabel}
              aria-label={addLabel}
              className="icon-btn btn-spring"
            >
              <Plus className="w-4 h-4" />
            </button>

            <button
              type="button"
              onClick={onToggleSubBanner}
              title={translate(lang, "toolbar.localSub")}
              aria-label={translate(lang, "toolbar.localSub")}
              className="icon-btn relative btn-spring"
            >
              <Link2 className="w-3.5 h-3.5" />
              {subActive ? (
                <span
                  className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full"
                  style={{ background: "var(--ok-dot)" }}
                />
              ) : null}
            </button>

            <div ref={importWrapRef} className="relative">
          <button
            type="button"
            onClick={handleToggleImport}
            disabled={nodes.length === 0}
            title={translate(lang, "toolbar.importTitle")}
            aria-label={translate(lang, "toolbar.import")}
            aria-expanded={importOpen}
            className="btn-spring px-3.5 h-8 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-45 disabled:cursor-not-allowed"
            style={{ background: "var(--accent)" }}
          >
            <Download className="w-3.5 h-3.5" />
            <span>{translate(lang, "toolbar.import")}</span>
            <ChevronDown className="w-3 h-3 opacity-85" />
          </button>

          {importOpen && nodes.length > 0 ? (
            <div
              role="menu"
              className="absolute right-0 top-[calc(100%+8px)] w-[276px] rounded-2xl sheet-glass p-2 z-30 sheet-enter space-y-1.5"
            >
              <div
                ref={scopeWrapRef}
                className="relative px-1 pt-0.5 pb-1.5 mb-0.5 border-b flex items-center justify-between gap-2 text-[11.5px]"
                style={{ borderColor: "var(--border)" }}
              >
                <span className="shrink-0 font-medium pl-1" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "import.scope")}
                </span>
                <div className="relative flex-1 min-w-0">
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setScopeOpen((v) => !v);
                    }}
                    aria-expanded={scopeOpen}
                    className="w-full flex items-center justify-between gap-1.5 px-2.5 py-1.5 rounded-xl border text-[11.5px] font-semibold btn-spring"
                    style={{
                      background: "var(--surface-elevated)",
                      borderColor: "var(--border)",
                      color: "var(--foreground)",
                    }}
                  >
                    <span className="truncate">{scopeLabel}</span>
                    <ChevronDown className="w-3.5 h-3.5 shrink-0 opacity-65" />
                  </button>

                  {scopeOpen ? (
                    <div className="absolute right-0 top-[calc(100%+6px)] w-full min-w-[222px] rounded-xl sheet-glass p-1.5 z-40 space-y-0.5">
                      <button
                        type="button"
                        onClick={() => {
                          onChangeImportScope("all");
                          setScopeOpen(false);
                        }}
                        className="dropdown-option btn-spring"
                      >
                        <span className="truncate">
                          {translate(lang, groups.length > 1 ? "import.allNodesGrouped" : "import.allNodes")}{" "}
                          <span className="tabular-nums opacity-60">{nodes.length}</span>
                        </span>
                        {validScope === "all" ? (
                          <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
                        ) : null}
                      </button>
                      {groups.length > 0 ? (
                        <>
                          <div className="my-1 border-t" style={{ borderColor: "var(--border)" }} />
                          {groups.map((g) => (
                            <button
                              key={g.name}
                              type="button"
                              onClick={() => {
                                onChangeImportScope(g.name);
                                setScopeOpen(false);
                              }}
                              className="dropdown-option btn-spring"
                            >
                              <span className="truncate">
                                {translate(lang, "import.onlyGroup", { group: formatGroupLabel(g.name, lang) })}{" "}
                                <span className="tabular-nums opacity-60">{g.count}</span>
                              </span>
                              {validScope === g.name ? (
                                <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
                              ) : null}
                            </button>
                          ))}
                        </>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onOpenSubQr();
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  <QrCode className="w-4 h-4" />
                </span>
                <span>{translate(lang, "import.scanQr")}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onCopySubUrl();
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  <Copy className="w-4 h-4" />
                </span>
                <span>{translate(lang, "import.copyUrl")}</span>
              </button>

              <div className="my-1 border-t" style={{ borderColor: "var(--border)" }} />

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onImportToClient("clash-verge");
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-full flex items-center justify-center shrink-0 text-white"
                  style={{ background: "linear-gradient(135deg, #c084fc 0%, #6366f1 100%)" }}
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                    <path d="M5 6.5 8.5 9a6.8 6.8 0 0 1 7 0L19 6.5v5.8a6.2 6.2 0 0 1-14 0V6.5Zm4.5 6a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Zm5 0a1.1 1.1 0 1 0 0 2.2 1.1 1.1 0 0 0 0-2.2Z" />
                  </svg>
                </span>
                <span>{translate(lang, "import.toClient", { client: "Clash Verge" })}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onImportToClient("flclash");
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "rgba(59, 130, 246, 0.12)", color: "#2563eb" }}
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                    <path d="M6 6.5c0-.8.7-1.5 1.5-1.5h10a1.5 1.5 0 0 1 0 3h-10A1.5 1.5 0 0 1 6 6.5Zm0 5.5c0-.8.7-1.5 1.5-1.5h6.5a1.5 1.5 0 0 1 0 3H7.5A1.5 1.5 0 0 1 6 12Zm2.5 5.5a1.5 1.5 0 1 1 3 0 1.5 1.5 0 0 1-3 0Z" />
                  </svg>
                </span>
                <span>{translate(lang, "import.toClient", { client: "FlClash" })}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onImportToClient("clash-mi");
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg border flex items-center justify-center shrink-0"
                  style={{ background: "var(--card)", borderColor: "var(--border-strong)", color: "var(--foreground)" }}
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M6 8V5l3 2h6l3-2v3l1 7a4 4 0 0 1-4 4H9a4 4 0 0 1-4-4l1-7Z" />
                    <circle cx="10" cy="12" r="0.8" fill="currentColor" />
                    <circle cx="14" cy="12" r="0.8" fill="currentColor" />
                    <path d="M11 15h2" />
                  </svg>
                </span>
                <span>{translate(lang, "import.toClient", { client: "Clash Mi" })}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onImportToClient("hiddify");
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "rgba(37, 99, 235, 0.12)", color: "#2563eb" }}
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                    <path d="M5 10.5 10.5 6v12H5v-7.5Zm7.5-3.5L18 3.5V18h-5.5V7Z" />
                  </svg>
                </span>
                <span>{translate(lang, "import.toClient", { client: "Hiddify" })}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onImportToClient("sing-box");
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "rgba(29, 78, 216, 0.12)", color: "#1d4ed8" }}
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" />
                    <path d="M12 12l8-4.5" />
                    <path d="M12 12v9" />
                    <path d="M12 12L4 7.5" />
                  </svg>
                </span>
                <span>{translate(lang, "import.toClient", { client: "Sing-box" })}</span>
              </button>

              <div className="my-1 border-t" style={{ borderColor: "var(--border)" }} />

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onExportClash();
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                >
                  <Download className="w-4 h-4" />
                </span>
                <span>{translate(lang, "import.downloadYaml")}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onExportSingbox();
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                >
                  <Download className="w-4 h-4" />
                </span>
                <span>{translate(lang, "import.downloadSingbox")}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setImportOpen(false);
                  onExportShadowrocketConf();
                }}
                className="import-item btn-spring"
              >
                <span
                  className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0"
                  style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                >
                  <Download className="w-4 h-4" />
                </span>
                <span>{translate(lang, "import.downloadSrConf")}</span>
              </button>
            </div>
          ) : null}
            </div>
          </>
        ) : null}

        {showWindowControls ? (
          <div
            className="flex items-center gap-0.5 ml-1 pl-2.5 border-l"
            style={{ borderColor: "var(--divider)" }}
          >
            <button
              type="button"
              onClick={onWinMinimize}
              title={translate(lang, "window.minimize")}
              aria-label={translate(lang, "window.minimize")}
              className="win-ctrl-btn btn-spring"
            >
              <svg className="w-3 h-3" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round">
                <line x1="2" y1="6" x2="10" y2="6" />
              </svg>
            </button>
            <button
              type="button"
              onClick={onWinToggleMaximize}
              title={translate(lang, isMaximized ? "window.restore" : "window.maximize")}
              aria-label={translate(lang, isMaximized ? "window.restore" : "window.maximize")}
              className="win-ctrl-btn btn-spring"
            >
              {isMaximized ? (
                <svg className="w-3 h-3" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.25" strokeLinejoin="round">
                  <rect x="2" y="3.8" width="6.2" height="6.2" rx="1" />
                  <path d="M4.2 3.8V2.5a.5.5 0 0 1 .5-.5h4.8a.5.5 0 0 1 .5.5v4.8a.5.5 0 0 1-.5.5H8.2" />
                </svg>
              ) : (
                <svg className="w-3 h-3" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round">
                  <rect x="2" y="2" width="8" height="8" rx="1.2" />
                </svg>
              )}
            </button>
            <button
              type="button"
              onClick={onWinClose}
              title={translate(lang, "window.close")}
              aria-label={translate(lang, "window.close")}
              className="win-ctrl-btn win-ctrl-close btn-spring"
            >
              <svg className="w-3 h-3" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round">
                <line x1="2.5" y1="2.5" x2="9.5" y2="9.5" />
                <line x1="9.5" y1="2.5" x2="2.5" y2="9.5" />
              </svg>
            </button>
          </div>
        ) : null}
      </div>
    </header>
  );
}
