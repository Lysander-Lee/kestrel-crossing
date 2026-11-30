import {
  Archive,
  GitBranch,
  LayoutGrid,
  Lock,
  Monitor,
  Power,
  Route,
  Server,
  Settings,
  Terminal,
} from "lucide-react";
import { Locale, translate } from "../i18n";
import { NodeItem, ProxyStatusSnapshot, ViewKey } from "../types/api";
import { BrandMark } from "./BrandMark";
import { ProxyCapsule } from "./ProxyCapsule";

interface SidebarProps {
  activeView: ViewKey;
  collapsed: boolean;
  isMac: boolean;
  nodes: NodeItem[];
  nodeCount: number;
  deviceCount: number;
  pendingCount: number;
  gateBlocked: boolean;
  logOpen: boolean;
  hasUpdate: boolean;
  proxyStatus: ProxyStatusSnapshot | null;
  proxyBusy: boolean;
  lang: Locale;
  onSelectView: (view: ViewKey) => void;
  onToggleProxy: () => void;
  onToggleLogs: () => void;
  onOpenSettings: () => void;
  onStartDragging: (e: React.MouseEvent) => void;
}

export function Sidebar({
  activeView,
  collapsed,
  isMac,
  nodes,
  nodeCount,
  deviceCount,
  pendingCount,
  gateBlocked,
  logOpen,
  hasUpdate,
  proxyStatus,
  proxyBusy,
  lang,
  onSelectView,
  onToggleProxy,
  onToggleLogs,
  onOpenSettings,
  onStartDragging,
}: SidebarProps) {
  const navItems: Array<{
    key: ViewKey;
    labelKey: string;
    icon: React.ReactNode;
    badge?: number;
    badgePending?: boolean;
  }> = [
    { key: "proxy", labelKey: "nav.proxy", icon: <Power className="w-4 h-4 shrink-0" /> },
    { key: "workspace", labelKey: "nav.workspace", icon: <LayoutGrid className="w-4 h-4 shrink-0" /> },
    { key: "nodes", labelKey: "nav.nodes", icon: <Server className="w-4 h-4 shrink-0" />, badge: nodeCount },
    { key: "devices", labelKey: "nav.devices", icon: <Monitor className="w-4 h-4 shrink-0" />, badge: deviceCount },
    { key: "routing", labelKey: "nav.routing", icon: <Route className="w-4 h-4 shrink-0" /> },
    {
      key: "changes",
      labelKey: "nav.changes",
      icon: <GitBranch className="w-4 h-4 shrink-0" />,
      badge: pendingCount,
      badgePending: true,
    },
    { key: "backups", labelKey: "nav.backups", icon: <Archive className="w-4 h-4 shrink-0" /> },
  ];

  const custodyTitle = translate(lang, isMac ? "sidebar.keychainTitle" : "sidebar.dpapiTitle");
  const custodyText = isMac ? "Keychain" : "DPAPI";

  return (
    <aside
      className={`sidebar-surface shrink-0 flex flex-col justify-between select-none ${
        collapsed ? "is-collapsed" : ""
      } ${isMac ? "is-macos" : ""}`}
    >
      <div>
        <div
          onMouseDown={onStartDragging}
          className="sidebar-brand pt-5 pb-4 flex items-center gap-2.5 overflow-hidden whitespace-nowrap"
        >
          <BrandMark />
          <span
            className="sidebar-label text-[14px] font-semibold tracking-[-0.015em] truncate"
            style={{ color: "var(--foreground)" }}
          >
            {translate(lang, "app.name")}
          </span>
        </div>

        <nav className="px-3 space-y-1">
          {navItems.map((item) => {
            const active = activeView === item.key;
            const showBadge =
              typeof item.badge === "number" && (!item.badgePending || item.badge > 0);
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onSelectView(item.key)}
                title={translate(lang, item.labelKey)}
                className="sidebar-nav-btn w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium text-left btn-spring"
                style={{
                  background: active ? "var(--card)" : "transparent",
                  color: active ? "var(--foreground)" : "var(--muted-foreground)",
                  boxShadow: active ? "0 1px 2px rgba(0, 0, 0, 0.06)" : "none",
                }}
              >
                {item.icon}
                <span className="sidebar-label truncate">{translate(lang, item.labelKey)}</span>
                {showBadge ? (
                  <span
                    className={`sidebar-badge ml-auto text-[11px] tabular-nums px-1.5 py-0.5 rounded-full ${
                      item.badgePending ? "font-semibold" : ""
                    }`}
                    style={
                      item.badgePending
                        ? {
                            background: gateBlocked ? "var(--warn-bg)" : "var(--accent-soft)",
                            color: gateBlocked ? "var(--warn)" : "var(--accent)",
                          }
                        : undefined
                    }
                  >
                    {item.badge}
                  </span>
                ) : null}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="px-3 pb-3 pt-2 space-y-1.5">
        <ProxyCapsule
          proxy={proxyStatus}
          nodes={nodes}
          busy={proxyBusy}
          collapsed={collapsed}
          active={activeView === "proxy"}
          lang={lang}
          onOpenView={() => onSelectView("proxy")}
          onToggle={onToggleProxy}
        />

        <button
          type="button"
          onClick={onToggleLogs}
          title={translate(lang, "sidebar.logs")}
          aria-label={translate(lang, "sidebar.logs")}
          className="sidebar-nav-btn w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium text-left btn-spring"
          style={{
            background: logOpen ? "var(--accent-soft)" : "transparent",
            color: logOpen ? "var(--accent)" : "var(--muted-foreground)",
          }}
        >
          <Terminal className="w-4 h-4 shrink-0" />
          <span className="sidebar-label truncate">{translate(lang, "sidebar.logs")}</span>
        </button>

        <button
          type="button"
          onClick={onOpenSettings}
          title={translate(lang, "sidebar.settings")}
          aria-label={translate(lang, "sidebar.settings")}
          className="sidebar-nav-btn w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium text-left btn-spring"
          style={{ color: "var(--muted-foreground)" }}
        >
          <span className="relative w-4 h-4 shrink-0 inline-flex items-center justify-center">
            <Settings className="w-4 h-4" />
            {hasUpdate ? (
              <span
                className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full"
                style={{ background: "var(--accent)" }}
              />
            ) : null}
          </span>
          <span className="sidebar-label truncate">{translate(lang, "sidebar.settings")}</span>
        </button>

        <div
          className="w-full flex items-center gap-2.5 px-3 py-1.5 text-[11.5px] font-medium overflow-hidden whitespace-nowrap"
          style={{ color: "var(--muted-foreground)" }}
          title={custodyTitle}
        >
          <span className="relative w-4 h-4 shrink-0 inline-flex items-center justify-center">
            <Lock className="w-3.5 h-3.5" />
            <span
              className="absolute -bottom-0.5 -right-0.5 w-1.5 h-1.5 rounded-full"
              style={{ background: "var(--ok-dot)" }}
            />
          </span>
          <span className="sidebar-dpapi-text">{custodyText}</span>
        </div>
      </div>
    </aside>
  );
}
