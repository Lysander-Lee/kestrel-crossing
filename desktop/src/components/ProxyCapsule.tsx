import { Loader2, Power } from "lucide-react";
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
  onToggle: () => void;
}

export function ProxyCapsule({
  proxy,
  nodes,
  busy,
  collapsed,
  active,
  lang,
  onOpenView,
  onToggle,
}: ProxyCapsuleProps) {
  const running = Boolean(proxy?.running);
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

  const meta = running
    ? `${matchedNode?.name || proxy?.active_node || `:${proxy?.mixed_port ?? 7897}`} · ${modeLabel}`
    : matchedNode
      ? matchedNode.name
      : `:${proxy?.mixed_port ?? 7897}`;

  if (collapsed) {
    return (
      <button
        type="button"
        onClick={onOpenView}
        title={running ? `${translate(lang, "proxy.capsule.on")} · ${meta}` : translate(lang, "proxy.capsule.title")}
        className="sidebar-nav-btn w-full flex items-center justify-center p-2 rounded-lg btn-spring"
        style={{
          background: active ? "var(--card)" : running ? "var(--ok-bg)" : "transparent",
          color: running ? "var(--ok)" : "var(--muted-foreground)",
        }}
      >
        <span className="relative inline-flex items-center justify-center w-4 h-4">
          {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Power className="w-4 h-4" />}
          <span
            className="absolute -top-0.5 -right-0.5 w-1.5 h-1.5 rounded-full"
            style={{ background: running ? "var(--ok-dot)" : "var(--tertiary-foreground)" }}
          />
        </span>
      </button>
    );
  }

  return (
    <div
      className="rounded-xl border px-3 py-2.5 flex items-center justify-between gap-2.5 transition-colors"
      style={{
        background: running ? "var(--ok-bg)" : "var(--card)",
        borderColor: running ? "rgba(36, 138, 61, 0.28)" : active ? "var(--border-strong)" : "var(--border)",
        boxShadow: active ? "0 1px 2px rgba(0, 0, 0, 0.06)" : "none",
      }}
    >
      <button
        type="button"
        onClick={onOpenView}
        className="min-w-0 flex-1 text-left space-y-1"
      >
        <div className="flex items-center gap-1.5 min-w-0">
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ background: running ? "var(--ok-dot)" : "var(--tertiary-foreground)" }}
          />
          <span
            className="text-[12px] font-semibold truncate leading-none"
            style={{ color: running ? "var(--ok)" : "var(--foreground)" }}
          >
            {running ? translate(lang, "proxy.capsule.on") : translate(lang, "proxy.capsule.title")}
          </span>
        </div>
        <div
          className="flex items-center gap-1.5 text-[11px] font-mono tabular-nums truncate"
          style={{ color: "var(--muted-foreground)" }}
        >
          {regMeta ? <FlagIcon code={regMeta.code} /> : null}
          <span className="truncate">{busy ? translate(lang, "proxy.action.switching") : meta}</span>
        </div>
      </button>

      <button
        type="button"
        role="switch"
        aria-checked={running}
        disabled={busy}
        aria-label={running ? translate(lang, "proxy.action.stop") : translate(lang, "proxy.action.start")}
        title={running ? translate(lang, "proxy.action.stop") : translate(lang, "proxy.action.start")}
        onClick={onToggle}
        className="btn-spring w-7 h-7 rounded-full border flex items-center justify-center shrink-0 transition-all disabled:opacity-50"
        style={
          running
            ? {
                background: "var(--ok)",
                borderColor: "transparent",
                color: "#ffffff",
                boxShadow: "0 2px 8px rgba(36, 138, 61, 0.35)",
              }
            : {
                background: "var(--background)",
                borderColor: "var(--border-strong)",
                color: "var(--muted-foreground)",
              }
        }
      >
        {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Power className="w-3.5 h-3.5" />}
      </button>
    </div>
  );
}
