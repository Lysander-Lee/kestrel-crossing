import { AlertCircle, ArrowRight, Eye, Shield } from "lucide-react";
import { EmptyCard } from "../components/EmptyCard";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { DeviceItem, NodeItem, PlanItem } from "../types/api";

interface WorkspaceViewProps {
  nodes: NodeItem[];
  devices: DeviceItem[];
  plans: PlanItem[];
  convergedCount: number;
  gateBlocked: boolean;
  blockedNodeId: string | null;
  lang: Locale;
  onJumpToBlockedNode: () => void;
  onJumpToPlan: (planId: string) => void;
  onViewAllChanges: () => void;
  onAddNode: () => void;
}

export function WorkspaceView({
  nodes,
  devices,
  plans,
  convergedCount,
  gateBlocked,
  blockedNodeId,
  lang,
  onJumpToBlockedNode,
  onJumpToPlan,
  onViewAllChanges,
  onAddNode,
}: WorkspaceViewProps) {
  const onlineDevices = devices.filter((d) => d.status === "online").length;
  const pendingPlans = plans.filter((p) => p.status === "pending").length;
  const blockedNode = nodes.find((n) => n.id === blockedNodeId);

  return (
    <>
      {gateBlocked ? (
        <div
          className="rounded-2xl border px-5 py-3.5 flex items-center justify-between gap-4"
          style={{ background: "var(--warn-bg)", borderColor: "rgba(201, 52, 0, 0.22)" }}
        >
          <div className="flex items-center gap-3 min-w-0">
            <span
              className="w-6 h-6 rounded-full flex items-center justify-center shrink-0"
              style={{ background: "rgba(201, 52, 0, 0.14)", color: "var(--warn)" }}
            >
              <AlertCircle className="w-3.5 h-3.5" />
            </span>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold" style={{ color: "var(--warn)" }}>
                {translate(lang, "ws.gateBannerTitle")}
              </div>
              <div className="text-[12px] truncate" style={{ color: "var(--body-foreground)" }}>
                {translate(lang, "ws.gateBannerDesc", {
                  name: blockedNode ? blockedNode.name : translate(lang, "common.unknown"),
                })}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={onJumpToBlockedNode}
            className="btn-spring shrink-0 px-3.5 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5"
            style={{ background: "var(--warn)" }}
          >
            <Eye className="w-3.5 h-3.5" />
            <span>{translate(lang, "ws.goReconcile")}</span>
          </button>
        </div>
      ) : null}

      <section className="panel-surface rounded-2xl grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x overflow-hidden">
        <div className="px-5 py-4">
          <div className="text-[11.5px] font-medium" style={{ color: "var(--muted-foreground)" }}>
            {translate(lang, "ws.statNodes")}
          </div>
          <div className="mt-1.5 text-[24px] font-semibold tracking-[-0.02em] tabular-nums">
            {nodes.length}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-[11.5px] font-medium" style={{ color: "var(--muted-foreground)" }}>
            {translate(lang, "ws.statDevices")}
          </div>
          <div className="mt-1.5 text-[24px] font-semibold tracking-[-0.02em] tabular-nums">
            {onlineDevices}
            <span className="text-[14px] font-normal" style={{ color: "var(--tertiary-foreground)" }}>
              {" "}
              / {devices.length}
            </span>
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-[11.5px] font-medium" style={{ color: "var(--muted-foreground)" }}>
            {translate(lang, "ws.statConverged")}
          </div>
          <div className="mt-1.5 text-[24px] font-semibold tracking-[-0.02em] tabular-nums">
            {convergedCount}
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-[11.5px] font-medium" style={{ color: "var(--muted-foreground)" }}>
            {translate(lang, "ws.statGate")}
          </div>
          <div
            className="mt-1.5 flex flex-wrap items-center gap-2 text-[20px] font-semibold tracking-[-0.02em]"
            style={{ color: gateBlocked ? "var(--warn)" : "var(--ok)" }}
          >
            <span className="inline-flex items-center gap-1.5 whitespace-nowrap shrink-0">
              <Shield className="w-4 h-4" />
              <span>{translate(lang, gateBlocked ? "ws.gatePaused" : "ws.gateNormal")}</span>
            </span>
            {pendingPlans > 0 ? (
              <span
                className="text-[11px] font-medium px-2 py-0.5 rounded-full tabular-nums ml-auto whitespace-nowrap shrink-0"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                {translate(lang, "ws.pendingApprovals", { count: pendingPlans })}
              </span>
            ) : null}
          </div>
        </div>
      </section>

      {!plans.length ? (
        <EmptyCard
          title={translate(lang, "ws.emptyPlans")}
          actionLabel={translate(lang, "ws.addFirstNode")}
          onAction={onAddNode}
        />
      ) : (
        <section className="panel-surface rounded-2xl overflow-hidden">
          <div
            className="px-5 py-3.5 border-b flex items-center justify-between"
            style={{ borderColor: "var(--border)" }}
          >
            <span className="text-[13px] font-semibold tracking-[-0.01em]">
              {translate(lang, "ws.recentPlans")}
            </span>
            <button
              type="button"
              onClick={onViewAllChanges}
              className="text-[12px] font-medium inline-flex items-center gap-1 btn-spring"
              style={{ color: "var(--accent)" }}
            >
              <span>{translate(lang, "ws.allChanges")}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="divide-y" style={{ borderColor: "var(--border)" }}>
            {plans.map((p) => {
              const stText =
                p.status === "applied"
                  ? translate(lang, "status.applied")
                  : p.status === "pending"
                    ? translate(lang, "status.pending")
                    : translate(lang, "status.cancelled");
              return (
                <div
                  key={p.id}
                  onClick={() => onJumpToPlan(p.id)}
                  className="px-5 py-3 flex items-center justify-between gap-4 cursor-pointer row-hover transition-colors"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <StatusBadge status={p.status} lang={lang} />
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium truncate">
                        {p.nodeName} · <span style={{ color: "var(--body-foreground)" }}>{p.summary}</span>
                      </div>
                      <div className="text-[11px] mono" style={{ color: "var(--tertiary-foreground)" }}>
                        {p.id} · {p.action.toUpperCase()} · {p.risk}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0 text-[12px]">
                    <span className="tabular-nums" style={{ color: "var(--muted-foreground)" }}>
                      {p.createdAt}
                    </span>
                    <span
                      className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                      style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                    >
                      {stText}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </>
  );
}
