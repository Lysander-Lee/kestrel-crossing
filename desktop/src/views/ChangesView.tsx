import { AlertTriangle, Copy, Loader2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { EmptyCard } from "../components/EmptyCard";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { PlanItem } from "../types/api";

interface ChangesViewProps {
  plans: PlanItem[];
  selectedPlanId: string | null;
  applyingPlanId: string | null;
  gateBlocked: boolean;
  lang: Locale;
  onSelectPlan: (planId: string) => void;
  onCopyDigest: (digest: string) => void;
  onCancelPlan: (planId: string) => void;
  onApproveExecute: (planId: string, opts?: { confirmR3?: boolean; confirmNodeId?: string }) => void;
}

export function ChangesView({
  plans,
  selectedPlanId,
  applyingPlanId,
  gateBlocked,
  lang,
  onSelectPlan,
  onCopyDigest,
  onCancelPlan,
  onApproveExecute,
}: ChangesViewProps) {
  const [r3Checked, setR3Checked] = useState(false);
  const [r3TypedName, setR3TypedName] = useState("");

  const selectedPlan = plans.length ? plans.find((p) => p.id === selectedPlanId) || plans[0] : null;

  useEffect(() => {
    setR3Checked(false);
    setR3TypedName("");
  }, [selectedPlan?.id]);

  if (!selectedPlan) {
    return <EmptyCard title={translate(lang, "changes.noPlans")} />;
  }

  const isApplying = applyingPlanId === selectedPlan.id;
  const needsR3Confirm = selectedPlan.status === "pending" && Boolean(selectedPlan.requiresR3Confirm);
  const r3Ready = !needsR3Confirm || (r3Checked && r3TypedName.trim() === selectedPlan.nodeName);

  return (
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
                    {p.risk === "R3" ? (
                      <span
                        className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                        style={{
                          background: "color-mix(in srgb, var(--danger) 14%, transparent)",
                          color: "var(--danger)",
                        }}
                      >
                        R3
                      </span>
                    ) : null}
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
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[14px] font-semibold truncate">
                  {selectedPlan.nodeName} · {selectedPlan.action.toUpperCase()}
                </span>
                {selectedPlan.risk === "R3" ? (
                  <span
                    className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                    style={{
                      background: "color-mix(in srgb, var(--danger) 14%, transparent)",
                      color: "var(--danger)",
                    }}
                  >
                    R3
                  </span>
                ) : null}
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
              className="px-5 py-2 grid grid-cols-12 gap-3 text-[11px] font-medium"
              style={{ background: "var(--hover)", color: "var(--muted-foreground)" }}
            >
              <div className="col-span-3">{translate(lang, "changes.col.field")}</div>
              <div className="col-span-4">{translate(lang, "changes.col.before")}</div>
              <div className="col-span-5">{translate(lang, "changes.col.after")}</div>
            </div>
            {selectedPlan.diffs.map((d) => (
              <div key={d.field} className="px-5 py-2.5 grid grid-cols-12 gap-3 text-[12px] leading-relaxed items-start">
                <div className="col-span-3 mono text-[11px] font-medium break-words" style={{ color: "var(--foreground)" }}>
                  {d.field}
                </div>
                <div className="col-span-4 break-words" style={{ color: "var(--muted-foreground)" }}>
                  {d.before}
                </div>
                <div className="col-span-5 break-words font-medium" style={{ color: "var(--accent)" }}>
                  {d.after}
                </div>
              </div>
            ))}
          </div>

          {needsR3Confirm ? (
            <div
              className="px-5 py-3.5 border-t space-y-2.5 text-[12px]"
              style={{
                borderColor: "color-mix(in srgb, var(--danger) 28%, transparent)",
                background: "color-mix(in srgb, var(--danger) 8%, var(--card))",
              }}
            >
              <div className="flex items-start gap-2 font-semibold" style={{ color: "var(--danger)" }}>
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{translate(lang, "changes.r3ConfirmTitle")}</span>
              </div>
              {selectedPlan.r3Warning ? (
                <div className="text-[11.5px] leading-snug pl-6" style={{ color: "var(--body-foreground)" }}>
                  {selectedPlan.r3Warning}
                </div>
              ) : null}
              <label className="flex items-start gap-2 pl-6 cursor-pointer select-none text-[11.5px]">
                <input
                  type="checkbox"
                  checked={r3Checked}
                  onChange={(e) => setR3Checked(e.target.checked)}
                  className="mt-0.5 accent-[#e5484d]"
                />
                <span style={{ color: "var(--body-foreground)" }}>
                  {translate(lang, "changes.r3CheckLabel")}
                </span>
              </label>
              <div className="pl-6 space-y-1">
                <label className="block text-[11px] font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "changes.r3TypeLabel", { name: selectedPlan.nodeName })}
                </label>
                <input
                  type="text"
                  value={r3TypedName}
                  onChange={(e) => setR3TypedName(e.target.value)}
                  placeholder={selectedPlan.nodeName}
                  className="field-input mono text-[11.5px]"
                />
              </div>
            </div>
          ) : null}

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
                disabled={gateBlocked || isApplying || !r3Ready}
                onClick={() =>
                  onApproveExecute(
                    selectedPlan.id,
                    needsR3Confirm
                      ? { confirmR3: true, confirmNodeId: r3TypedName.trim() }
                      : undefined
                  )
                }
                className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-45 disabled:cursor-not-allowed"
                style={{ background: needsR3Confirm ? "var(--danger)" : "var(--accent)" }}
              >
                {isApplying ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 spin-slow" />
                    <span>{translate(lang, "changes.executing")}</span>
                  </>
                ) : gateBlocked ? (
                  <span>{translate(lang, "drawer.gateLocked")}</span>
                ) : (
                  <span>
                    {translate(lang, needsR3Confirm ? "changes.r3ApproveBtn" : "changes.approveExecute")}
                  </span>
                )}
              </button>
            </div>
          ) : null}
        </div>
      </div>
  );
}
