import { Globe, Layers, Loader2, Power } from "lucide-react";
import { Locale, translate } from "../i18n";
import { resolveRegionMeta } from "../lib/region";
import { NodeItem, ProxyStatusSnapshot } from "../types/api";
import { FlagIcon } from "./RegionBadge";

interface ProxyCapsuleProps {
  proxy: ProxyStatusSnapshot | null;
  nodes: NodeItem[];
  busy: boolean;
  collapsed: boolean;
  active: boolean;
  lang: Locale;
  onOpenView: () => void;
  onSetTakeover: (target: "sysproxy" | "tun", enabled: boolean) => void;
  onRelaunchElevated: () => void;
}

export function ProxyCapsule({
  proxy,
  nodes,
  busy,
  collapsed,
  active,
  lang,
  onOpenView,
  onSetTakeover,
  onRelaunchElevated,
}: ProxyCapsuleProps) {
  const running = Boolean(proxy?.running);
  const sysProxyLive = running && Boolean(proxy?.system_proxy_active);
  const tunLive = running && Boolean(proxy?.tun_active);
  const visualState = tunLive ? "tun" : sysProxyLive ? "sys" : "off";
  const isElevated = Boolean(proxy?.is_elevated ?? proxy?.core.is_elevated);
  const coreReady = Boolean(proxy?.core.available);

  const modeLabel =
    proxy?.mode === "global"
      ? translate(lang, "proxy.mode.global")
      : proxy?.mode === "direct"
        ? translate(lang, "proxy.mode.direct")
        : translate(lang, "proxy.mode.rule");

  const matchedNode = proxy?.active_node
    ? nodes.find((n) => n.id === proxy.active_node || n.name === proxy.active_node)
    : nodes[0];
  const regMeta = matchedNode ? resolveRegionMeta(matchedNode.region, matchedNode.countryCode, lang) : null;
  const nodeLabel = matchedNode?.name || proxy?.active_node || `:${proxy?.mixed_port ?? 7897}`;

  const takeoverTags = [
    sysProxyLive ? translate(lang, "proxy.sysproxy.active") : null,
    tunLive ? "TUN" : null,
  ].filter(Boolean);

  if (collapsed) {
    const collapsedTitle = running
      ? `${nodeLabel} · ${takeoverTags.length ? takeoverTags.join(" + ") : modeLabel}`
      : nodeLabel;
    return (
      <button
        type="button"
        onClick={onOpenView}
        title={collapsedTitle}
        aria-label={collapsedTitle}
        className="sidebar-nav-btn w-full flex items-center justify-center p-2 rounded-lg btn-spring"
        style={{
          background: active
            ? "var(--card)"
            : visualState === "tun"
              ? "var(--tun-surface)"
              : visualState === "sys"
                ? "var(--ok-surface)"
                : "transparent",
          color:
            visualState === "tun"
              ? "var(--tun)"
              : visualState === "sys"
                ? "var(--ok)"
                : "var(--muted-foreground)",
        }}
      >
        <span className="relative inline-flex items-center justify-center w-4 h-4">
          {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Power className="w-4 h-4" />}
          <span
            className="absolute -top-0.5 -right-0.5 w-1.5 h-1.5 rounded-full"
            style={{
              background:
                visualState === "tun"
                  ? "var(--tun-dot)"
                  : visualState === "sys"
                    ? "var(--ok-dot)"
                    : "var(--tertiary-foreground)",
            }}
          />
        </span>
      </button>
    );
  }

  const sysProxyLabel = lang === "en-US" ? "Proxy" : translate(lang, "proxy.sysproxy.active");

  return (
    <div
      className="rounded-xl border p-2.5 space-y-2 transition-colors"
      style={{
        background:
          visualState === "tun"
            ? "var(--tun-surface)"
            : visualState === "sys"
              ? "var(--ok-surface)"
              : "var(--card)",
        borderColor:
          visualState === "tun"
            ? "var(--tun-border)"
            : visualState === "sys"
              ? "var(--ok-border)"
              : active
                ? "var(--border-strong)"
                : "var(--border)",
        boxShadow: active ? "0 1px 2px rgba(0, 0, 0, 0.06)" : "none",
      }}
    >
      <button
        type="button"
        onClick={onOpenView}
        className="w-full flex items-center justify-between gap-2 text-left min-w-0 group"
      >
        <div className="flex items-center gap-1.5 min-w-0">
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{
              background:
                visualState === "tun"
                  ? "var(--tun-dot)"
                  : visualState === "sys"
                    ? "var(--ok-dot)"
                    : "var(--tertiary-foreground)",
            }}
          />
          {regMeta ? <FlagIcon code={regMeta.code} /> : null}
          <span
            className="text-[12px] font-semibold font-mono truncate"
            style={{ color: running ? "var(--foreground)" : "var(--body-foreground)" }}
          >
            {busy ? translate(lang, "proxy.action.switching") : nodeLabel}
          </span>
        </div>

        {busy ? (
          <Loader2 className="w-3 h-3 animate-spin shrink-0" style={{ color: "var(--muted-foreground)" }} />
        ) : running ? (
          <span
            className="text-[10.5px] font-medium px-1.5 py-0.2 rounded shrink-0"
            style={
              visualState === "tun"
                ? { background: "var(--tun-bg)", color: "var(--tun)" }
                : { background: "var(--ok-bg)", color: "var(--ok)" }
            }
          >
            {modeLabel}
          </span>
        ) : null}
      </button>

      <div className="grid grid-cols-2 gap-1.5">
        <button
          type="button"
          role="switch"
          aria-checked={sysProxyLive}
          aria-label={translate(lang, "proxy.sysproxy.active")}
          title={translate(lang, "proxy.sysproxy.active")}
          disabled={busy || (!running && !coreReady)}
          onClick={() => onSetTakeover("sysproxy", !sysProxyLive)}
          className="btn-spring h-7 px-2 rounded-lg border text-[11px] font-medium inline-flex items-center justify-center gap-1.5 transition-all disabled:opacity-45 disabled:cursor-not-allowed"
          style={
            sysProxyLive
              ? {
                  background: "var(--ok-btn)",
                  borderColor: "transparent",
                  color: "#ffffff",
                }
              : {
                  background: "var(--card)",
                  borderColor: "var(--border)",
                  color: "var(--body-foreground)",
                }
          }
        >
          <Globe className="w-3 h-3 shrink-0" />
          <span className="truncate">{sysProxyLabel}</span>
        </button>

        <button
          type="button"
          role="switch"
          aria-checked={tunLive}
          aria-label={translate(lang, "proxy.tun.label")}
          title={translate(lang, "proxy.tun.label")}
          disabled={busy || (!running && !coreReady)}
          onClick={() => {
            if (tunLive) {
              onSetTakeover("tun", false);
            } else if (isElevated) {
              onSetTakeover("tun", true);
            } else if (
              window.confirm(
                `${translate(lang, "proxy.tun.elevateTitle")}\n\n${translate(lang, "proxy.tun.elevateDesc")}`
              )
            ) {
              onRelaunchElevated();
            }
          }}
          className="btn-spring h-7 px-2 rounded-lg border text-[11px] font-medium inline-flex items-center justify-center gap-1.5 transition-all disabled:opacity-45 disabled:cursor-not-allowed"
          style={
            tunLive
              ? {
                  background: "var(--tun-btn)",
                  borderColor: "transparent",
                  color: "#ffffff",
                }
              : {
                  background: "var(--card)",
                  borderColor: "var(--border)",
                  color: "var(--body-foreground)",
                }
          }
        >
          <Layers className="w-3 h-3 shrink-0" />
          <span className="truncate">TUN</span>
        </button>
      </div>
    </div>
  );
}
