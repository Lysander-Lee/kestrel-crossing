import { ArrowRight, Copy, Loader2, X } from "lucide-react";
import { EmptyCard } from "../components/EmptyCard";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { ChangesTab, MigrationState, PlanItem } from "../types/api";

interface ChangesViewProps {
  tab: ChangesTab;
  plans: PlanItem[];
  selectedPlanId: string | null;
  applyingPlanId: string | null;
  migration: MigrationState | null;
  gateBlocked: boolean;
  hasNodes: boolean;
  lang: Locale;
  onSwitchTab: (tab: ChangesTab) => void;
  onSelectPlan: (planId: string) => void;
  onCopyDigest: (digest: string) => void;
  onCancelPlan: (planId: string) => void;
  onApproveExecute: (planId: string) => void;
  onAdvanceMigration: () => void;
  onRollbackMigration: () => void;
  onCreateDestroyPlan: () => void;
  onAddNode: () => void;
}

export function ChangesView({
  tab,
  plans,
  selectedPlanId,
  applyingPlanId,
  migration,
  gateBlocked,
  hasNodes,
  lang,
  onSwitchTab,
  onSelectPlan,
  onCopyDigest,
  onCancelPlan,
  onApproveExecute,
  onAdvanceMigration,
  onRollbackMigration,
  onCreateDestroyPlan,
  onAddNode,
}: ChangesViewProps) {
  const seg = (
    <div className="flex items-center justify-between gap-4">
      <div
        className="inline-flex items-center rounded-lg border p-0.5 gap-0.5"
        style={{ background: "var(--card)", borderColor: "var(--border)" }}
      >
        {(["plans", "migration"] as const).map((k) => {
          const active = tab === k;
          return (
            <button
              key={k}
              type="button"
              onClick={() => onSwitchTab(k)}
              className="px-3.5 py-1.5 rounded-md text-[12px] font-medium btn-spring"
              style={{
                background: active ? "var(--foreground)" : "transparent",
                color: active ? "var(--background)" : "var(--muted-foreground)",
              }}
            >
              {translate(lang, k === "plans" ? "changes.tab.plans" : "changes.tab.migration")}
            </button>
          );
        })}
      </div>
    </div>
  );

  if (tab === "migration") {
    if (!migration) {
      return (
        <>
          {seg}
          <EmptyCard
            title={translate(lang, "changes.noMigration")}
            actionLabel={hasNodes ? undefined : translate(lang, "toolbar.addNode")}
            onAction={hasNodes ? undefined : onAddNode}
          />
        </>
      );
    }
    const m = migration;
    return (
      <>
        {seg}
        <div className="panel-surface rounded-2xl p-6 space-y-6">
          <div
            className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b"
            style={{ borderColor: "var(--border)" }}
          >
            <div className="flex items-center gap-3">
              <span
                className="px-2.5 py-1 rounded-lg border text-[12px] font-semibold mono"
                style={{ background: "var(--hover)", borderColor: "var(--border)" }}
              >
                {m.sourceName}
              </span>
              <ArrowRight className="w-3.5 h-3.5" />
              <span
                className="px-2.5 py-1 rounded-lg border text-[12px] font-semibold mono"
                style={{
                  background: "var(--accent-soft)",
                  borderColor: "rgba(0,113,227,0.2)",
                  color: "var(--accent)",
                }}
              >
                {m.targetName}
              </span>
            </div>
            <span
              className="text-[12px] font-medium px-2.5 py-1 rounded-full"
              style={{
                background: m.rolledBack
                  ? "var(--warn-bg)"
                  : m.step >= 4
                    ? "var(--ok-bg)"
                    : "var(--accent-soft)",
                color: m.rolledBack
                  ? "var(--warn)"
                  : m.step >= 4
                    ? "var(--ok)"
                    : "var(--accent)",
              }}
            >
              {m.rolledBack
                ? translate(lang, "changes.migRolledBack")
                : m.step >= 4
                  ? translate(lang, "changes.migRetention")
                  : translate(lang, "changes.migStepWait", { step: m.step })}
            </span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {m.steps.map((label, idx) => {
              const stepNum = idx + 1;
              const done =
                !m.rolledBack &&
                (stepNum < m.step || (m.step === 4 && stepNum === 4 && Boolean(m.retentionStartedAt)));
              const active = !m.rolledBack && stepNum === m.step && !done;
              return (
                <div
                  key={label}
                  className="p-3.5 rounded-xl border space-y-2"
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--card)",
                    borderColor: active ? "rgba(0,113,227,0.28)" : "var(--border)",
                  }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] mono font-semibold" style={{ color: "var(--muted-foreground)" }}>
                      STEP 0{stepNum}
                    </span>
                    <StatusBadge status={done ? "ok" : active ? "pending" : "partial"} lang={lang} />
                  </div>
                  <div className="text-[13px] font-semibold">{label}</div>
                </div>
              );
            })}
          </div>

          <div className="pt-2 flex items-center justify-between gap-3">
            <button
              type="button"
              onClick={onRollbackMigration}
              className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium"
              style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--warn)" }}
            >
              {translate(lang, "changes.migRollbackBtn")}
            </button>
            <div className="flex items-center gap-2">
              {m.step < 4 && !m.rolledBack ? (
                <button
                  type="button"
                  onClick={onAdvanceMigration}
                  className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white"
                  style={{ background: "var(--accent)" }}
                >
                  {translate(lang, "changes.migNextBtn")}
                </button>
              ) : m.step >= 4 && !m.rolledBack ? (
                <button
                  type="button"
                  onClick={onCreateDestroyPlan}
                  className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white"
                  style={{ background: "var(--danger)" }}
                >
                  {translate(lang, "changes.migDestroyBtn")}
                </button>
              ) : null}
            </div>
          </div>
        </div>
      </>
    );
  }

  if (!plans.length) {
    return (
      <>
        {seg}
        <EmptyCard title={translate(lang, "changes.noPlans")} />
      </>
    );
  }

  const selectedPlan = plans.find((p) => p.id === selectedPlanId) || plans[0];
  const isApplying = applyingPlanId === selectedPlan.id;

  return (
    <>
      {seg}
      <div className="grid grid-cols-12 gap-5 items-start">
        <div
          className="col-span-12 lg:col-span-5 panel-surface rounded-2xl overflow-hidden divide-y"
          style={{ borderColor: "var(--border)" }}
        >
          {plans.map((p) => {
            const active = selectedPlan.id === p.id;
            const stText =
              p.status === "applied"
                ? translate(lang, "status.applied")
                : p.status === "pending"
                  ? translate(lang, "status.pending")
                  : translate(lang, "status.cancelled");
            return (
              <div
                key={p.id}
                onClick={() => onSelectPlan(p.id)}
                className="px-4 py-3 cursor-pointer transition-colors"
                style={{ background: active ? "var(--accent-soft)" : "transparent" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <StatusBadge status={p.status} isProbing={applyingPlanId === p.id} lang={lang} />
                    <span className="text-[13px] font-semibold truncate">{p.nodeName}</span>
                  </div>
                  <span
                    className="text-[11px] px-2 py-0.5 rounded-full font-medium shrink-0"
                    style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                  >
                    {stText}
                  </span>
                </div>
                <div className="mt-1 text-[12px] truncate" style={{ color: "var(--body-foreground)" }}>
                  {p.summary}
                </div>
                <div
                  className="mt-1 text-[11px] mono flex items-center justify-between"
                  style={{ color: "var(--tertiary-foreground)" }}
                >
                  <span>{p.id}</span>
                  <span>{p.createdAt}</span>
                </div>
              </div>
            );
          })}
        </div>

        <div className="col-span-12 lg:col-span-7 panel-surface rounded-2xl overflow-hidden">
          <div
            className="px-5 py-4 border-b flex items-center justify-between gap-3"
            style={{ borderColor: "var(--border)" }}
          >
            <div className="min-w-0">
              <div className="text-[14px] font-semibold truncate">
                {selectedPlan.nodeName} · {selectedPlan.action.toUpperCase()}
              </div>
              <div className="text-[11.5px] mono" style={{ color: "var(--muted-foreground)" }}>
                {selectedPlan.id} · {translate(lang, "changes.riskLevel", { risk: selectedPlan.risk })}
              </div>
            </div>
            <button
              type="button"
              onClick={() => onCopyDigest(selectedPlan.digest)}
              title={translate(lang, "changes.copyDigestTitle")}
              className="btn-spring px-2.5 py-1 rounded-lg border text-[11px] mono inline-flex items-center gap-1.5"
              style={{ borderColor: "var(--border)", color: "var(--body-foreground)" }}
            >
              <Copy className="w-3.5 h-3.5" />
              <span>{selectedPlan.digest.slice(0, 12)}...</span>
            </button>
          </div>

          <div className="divide-y text-[12px]" style={{ borderColor: "var(--border)" }}>
            <div
              className="px-5 py-2 grid grid-cols-12 font-medium"
              style={{ background: "var(--hover)", color: "var(--muted-foreground)" }}
            >
              <div className="col-span-4">{translate(lang, "changes.col.field")}</div>
              <div className="col-span-4">{translate(lang, "changes.col.before")}</div>
              <div className="col-span-4">{translate(lang, "changes.col.after")}</div>
            </div>
            {selectedPlan.diffs.map((d) => (
              <div key={d.field} className="px-5 py-2.5 grid grid-cols-12 gap-2 mono text-[11.5px]">
                <div className="col-span-4 font-medium truncate" style={{ color: "var(--foreground)" }}>
                  {d.field}
                </div>
                <div className="col-span-4 truncate" style={{ color: "var(--muted-foreground)" }}>
                  {d.before}
                </div>
                <div className="col-span-4 truncate font-medium" style={{ color: "var(--accent)" }}>
                  {d.after}
                </div>
              </div>
            ))}
          </div>

          {selectedPlan.status === "pending" ? (
            <div
              className="px-5 py-3.5 border-t flex items-center justify-between gap-3"
              style={{ borderColor: "var(--border)", background: "var(--hover)" }}
            >
              <button
                type="button"
                onClick={() => onCancelPlan(selectedPlan.id)}
                title={translate(lang, "changes.cancelPlan")}
                aria-label={translate(lang, "changes.cancelPlan")}
                className="icon-btn btn-spring"
                style={{ color: "var(--danger)" }}
              >
                <X className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                disabled={gateBlocked || isApplying}
                onClick={() => onApproveExecute(selectedPlan.id)}
                className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-45 disabled:cursor-not-allowed"
                style={{ background: "var(--accent)" }}
              >
                {isApplying ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 spin-slow" />
                    <span>{translate(lang, "changes.executing")}</span>
                  </>
                ) : gateBlocked ? (
                  <span>{translate(lang, "drawer.gateLocked")}</span>
                ) : (
                  <span>{translate(lang, "changes.approveExecute")}</span>
                )}
              </button>
            </div>
          ) : null}
        </div>
      </div>
    </>
  );
}
