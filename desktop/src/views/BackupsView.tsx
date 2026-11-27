import { Eye, Lock, Plus, RotateCw, Shield } from "lucide-react";
import { EmptyCard } from "../components/EmptyCard";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { BackupItem } from "../types/api";

interface BackupsViewProps {
  backups: BackupItem[];
  generation: number;
  isMac: boolean;
  lang: Locale;
  onCreateBackup: () => void;
  onVerifyBackup: (id: string) => void;
  onDryRunRestore: (id: string) => void;
}

export function BackupsView({
  backups,
  generation,
  isMac,
  lang,
  onCreateBackup,
  onVerifyBackup,
  onDryRunRestore,
}: BackupsViewProps) {
  return (
    <>
      <div className="panel-surface rounded-2xl px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-6 text-[12px]">
          <div className="flex items-center gap-2">
            <span style={{ color: "var(--ok)" }}>
              <Lock className="w-3.5 h-3.5" />
            </span>
            <span className="font-medium">
              {translate(lang, isMac ? "backups.keychainCustody" : "backups.dpapiCustody")}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span style={{ color: "var(--accent)" }}>
              <Shield className="w-4 h-4" />
            </span>
            <span>{translate(lang, "backups.ageSign")}</span>
          </div>
          <div className="mono text-[12px]" style={{ color: "var(--muted-foreground)" }}>
            {translate(lang, "backups.generation", { gen: generation })}
          </div>
        </div>
        <button
          type="button"
          onClick={onCreateBackup}
          className="btn-spring px-3.5 h-8 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5"
          style={{ background: "var(--accent)" }}
        >
          <Plus className="w-3.5 h-3.5" />
          <span>{translate(lang, "backups.createNow")}</span>
        </button>
      </div>

      {!backups.length ? (
        <EmptyCard
          title={translate(lang, "backups.empty")}
          actionLabel={translate(lang, "backups.createFirst")}
          onAction={onCreateBackup}
        />
      ) : (
        <div className="panel-surface rounded-2xl overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr
                className="border-b text-[11.5px] font-medium whitespace-nowrap"
                style={{ borderColor: "var(--border)", color: "var(--muted-foreground)" }}
              >
                <th className="py-2.5 pl-5 pr-3">{translate(lang, "backups.col.file")}</th>
                <th className="py-2.5 px-3">{translate(lang, "backups.col.sig")}</th>
                <th className="py-2.5 px-3">{translate(lang, "backups.col.gen")}</th>
                <th className="py-2.5 px-3">{translate(lang, "backups.col.size")}</th>
                <th className="py-2.5 px-3">{translate(lang, "backups.col.created")}</th>
                <th className="py-2.5 pl-3 pr-5 text-right">{translate(lang, "backups.col.actions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y text-[12.5px]" style={{ borderColor: "var(--border)" }}>
              {backups.map((b) => (
                <tr key={b.id} className="row-hover transition-colors">
                  <td className="py-3 pl-5 pr-3">
                    <div className="font-medium mono text-[12px]">{b.filename}</div>
                    <div className="text-[11px] mono" style={{ color: "var(--tertiary-foreground)" }}>
                      sha256:{b.digest.slice(0, 16)}...
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <StatusBadge status={b.sigStatus} lang={lang} />
                      <span className="text-[12px]">{b.verifiedAt}</span>
                    </div>
                  </td>
                  <td className="py-3 px-3 mono text-[12px] whitespace-nowrap">G{b.generation}</td>
                  <td className="py-3 px-3 tabular-nums text-[12px] whitespace-nowrap">{b.size}</td>
                  <td className="py-3 px-3 tabular-nums text-[12px] whitespace-nowrap" style={{ color: "var(--muted-foreground)" }}>
                    {b.createdAt}
                  </td>
                  <td className="py-3 pl-3 pr-5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => onVerifyBackup(b.id)}
                        title={translate(lang, "backups.verify")}
                        aria-label={translate(lang, "backups.verify")}
                        className="icon-btn-sm btn-spring"
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDryRunRestore(b.id)}
                        title={translate(lang, "backups.restoreDryRun")}
                        aria-label={translate(lang, "backups.restoreDryRun")}
                        className="icon-btn-sm btn-spring"
                        style={{ color: "var(--accent)" }}
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
