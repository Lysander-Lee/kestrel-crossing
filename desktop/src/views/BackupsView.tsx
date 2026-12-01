import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  RotateCw,
  Shield,
  Upload,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { EmptyCard } from "../components/EmptyCard";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { formatRelativeTimeLabel } from "../lib/region";
import { AuthorityPublic, BackupItem, RestorePreview } from "../types/api";

interface BackupsViewProps {
  backups: BackupItem[];
  generation: number;
  authority?: AuthorityPublic;
  isMac: boolean;
  gateBlocked: boolean;
  busy: boolean;
  lang: Locale;
  onCreateBackup: (passphrase?: string) => Promise<void>;
  onExportRecoveryKit: () => Promise<void>;
  onVerifyBackup: (id: string) => Promise<void>;
  onDryRunRestore: (params: {
    id_or_path: string;
    secret?: string;
    trusted_pubkey?: string;
  }) => Promise<RestorePreview | null>;
  onApplyRestore: (params: {
    id_or_path: string;
    secret?: string;
    trusted_pubkey?: string;
    allow_downgrade?: boolean;
  }) => Promise<boolean>;
}

export function BackupsView({
  backups,
  generation,
  authority,
  isMac,
  gateBlocked,
  busy,
  lang,
  onCreateBackup,
  onExportRecoveryKit,
  onVerifyBackup,
  onDryRunRestore,
  onApplyRestore,
}: BackupsViewProps) {
  const [createOpen, setCreateOpen] = useState(false);
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState("");

  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState("");
  const [restoreSecret, setRestoreSecret] = useState("");
  const [restoreTrustedPk, setRestoreTrustedPk] = useState("");
  const [allowDowngrade, setAllowDowngrade] = useState(false);
  const [preview, setPreview] = useState<RestorePreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);

  useEffect(() => {
    if (!restoreOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setRestoreOpen(false);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [restoreOpen]);

  const openRestoreFor = (targetIdOrPath: string) => {
    setRestoreTarget(targetIdOrPath);
    setRestoreSecret("");
    setRestoreTrustedPk("");
    setAllowDowngrade(false);
    setPreview(null);
    setRestoreOpen(true);
  };

  const handleRunDryRun = async (target?: string) => {
    const idOrPath = (target ?? restoreTarget).trim();
    if (!idOrPath) return;
    setPreviewBusy(true);
    try {
      const res = await onDryRunRestore({
        id_or_path: idOrPath,
        secret: restoreSecret.trim() || undefined,
        trusted_pubkey: restoreTrustedPk.trim() || undefined,
      });
      if (res) {
        setRestoreTarget(idOrPath);
        setPreview(res);
        setRestoreOpen(true);
      }
    } finally {
      setPreviewBusy(false);
    }
  };

  const handleConfirmCreate = async () => {
    const pw = usePassphrase ? passphrase.trim() : "";
    if (usePassphrase && pw.length < 8) return;
    await onCreateBackup(pw || undefined);
    setPassphrase("");
    setUsePassphrase(false);
    setCreateOpen(false);
  };

  const handleConfirmRestore = async () => {
    if (!restoreTarget.trim()) return;
    const ok = await onApplyRestore({
      id_or_path: restoreTarget.trim(),
      secret: restoreSecret.trim() || undefined,
      trusted_pubkey: restoreTrustedPk.trim() || undefined,
      allow_downgrade: allowDowngrade,
    });
    if (ok) {
      setRestoreOpen(false);
      setPreview(null);
      setRestoreSecret("");
    }
  };

  return (
    <>
      <div className="panel-surface rounded-2xl px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-5 text-[12px]">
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
          {authority?.signing_public_key_hex ? (
            <div
              className="mono text-[11px] px-2 py-0.5 rounded-md border"
              style={{ borderColor: "var(--border)", color: "var(--tertiary-foreground)" }}
              title={`Ed25519 Public Key: ${authority.signing_public_key_hex}`}
            >
              sig:{authority.signing_public_key_hex.slice(0, 12)}...
            </div>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void onExportRecoveryKit()}
            className="btn-spring px-3 h-8 rounded-full border text-[12px] font-medium inline-flex items-center gap-1.5 disabled:opacity-45"
            style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>{translate(lang, "backups.exportKit")}</span>
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => openRestoreFor("")}
            className="btn-spring px-3 h-8 rounded-full border text-[12px] font-medium inline-flex items-center gap-1.5 disabled:opacity-45"
            style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
          >
            <Upload className="w-3.5 h-3.5" />
            <span>{translate(lang, "backups.importRestore")}</span>
          </button>
          <button
            type="button"
            disabled={busy || gateBlocked}
            onClick={() => setCreateOpen((v) => !v)}
            className="btn-spring px-3.5 h-8 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-45 disabled:cursor-not-allowed"
            style={{ background: "var(--accent)" }}
          >
            {busy ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <Plus className="w-3.5 h-3.5" />}
            <span>{translate(lang, "backups.createNow")}</span>
          </button>
        </div>
      </div>

      {createOpen ? (
        <div className="panel-surface rounded-2xl p-5 space-y-3.5">
          <div className="flex items-center justify-between">
            <div className="text-[13px] font-semibold">{translate(lang, "backups.createPanelTitle")}</div>
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              title={translate(lang, "common.close")}
              aria-label={translate(lang, "common.close")}
              className="icon-btn-sm rounded-full btn-spring"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-[12px]">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="radio"
                checked={!usePassphrase}
                onChange={() => setUsePassphrase(false)}
              />
              <span>{translate(lang, "backups.modeX25519")}</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="radio"
                checked={usePassphrase}
                onChange={() => setUsePassphrase(true)}
              />
              <span>{translate(lang, "backups.modePassphrase")}</span>
            </label>
          </div>
          {usePassphrase ? (
            <div className="max-w-md space-y-1">
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={translate(lang, "backups.passphrasePlaceholder")}
                className="field-input text-[12px]"
              />
              <div className="text-[11px]" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "backups.passphraseHint")}
              </div>
            </div>
          ) : null}
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="btn-spring px-3 py-1.5 rounded-lg border text-[12px]"
              style={{ borderColor: "var(--border)" }}
            >
              {translate(lang, "common.cancel")}
            </button>
            <button
              type="button"
              disabled={busy || (usePassphrase && passphrase.trim().length < 8)}
              onClick={() => void handleConfirmCreate()}
              className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white disabled:opacity-45"
              style={{ background: "var(--accent)" }}
            >
              {busy ? translate(lang, "common.processing") : translate(lang, "backups.confirmCreate")}
            </button>
          </div>
        </div>
      ) : null}

      {!backups.length ? (
        <EmptyCard
          title={translate(lang, "backups.empty")}
          actionLabel={translate(lang, "backups.createFirst")}
          onAction={() => void onCreateBackup()}
        />
      ) : (
        <div className="panel-surface rounded-2xl overflow-x-auto w-0 min-w-full">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr
                className="border-b text-[11.5px] font-medium whitespace-nowrap"
                style={{ borderColor: "var(--border)", color: "var(--muted-foreground)" }}
              >
                <th className="py-2.5 pl-4 pr-2">{translate(lang, "backups.col.file")}</th>
                <th className="py-2.5 px-2">{translate(lang, "backups.col.sig")}</th>
                <th className="py-2.5 px-2">{translate(lang, "backups.col.gen")}</th>
                <th className="py-2.5 px-2">{translate(lang, "backups.col.size")}</th>
                <th className="py-2.5 px-2">{translate(lang, "backups.col.created")}</th>
                <th className="py-2.5 pl-2 pr-4 text-right">{translate(lang, "backups.col.actions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y text-[12.5px]" style={{ borderColor: "var(--border)" }}>
              {backups.map((b) => (
                <tr key={b.id} className="row-hover transition-colors">
                  <td className="py-3 pl-4 pr-2 max-w-[260px]">
                    <div className="font-medium mono text-[12px] flex items-center gap-1.5 min-w-0">
                      <span className="truncate" title={b.filename}>
                        {b.filename}
                      </span>
                      {b.encryptionMode ? (
                        <span
                          className="text-[10.5px] px-1.5 py-0.5 rounded-full shrink-0"
                          style={{ background: "var(--badge-bg)", color: "var(--muted-foreground)" }}
                        >
                          {b.encryptionMode}
                        </span>
                      ) : null}
                    </div>
                    <div className="text-[11px] mono truncate" style={{ color: "var(--tertiary-foreground)" }}>
                      sha256:{b.digest.slice(0, 16)}...
                    </div>
                  </td>
                  <td className="py-3 px-2 whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <StatusBadge status={b.sigStatus} lang={lang} />
                      <span className="text-[12px]">{formatRelativeTimeLabel(b.verifiedAt, lang)}</span>
                    </div>
                  </td>
                  <td className="py-3 px-2 mono text-[12px] whitespace-nowrap">G{b.generation}</td>
                  <td className="py-3 px-2 tabular-nums text-[12px] whitespace-nowrap">{b.size}</td>
                  <td className="py-3 px-2 tabular-nums text-[12px] whitespace-nowrap" style={{ color: "var(--muted-foreground)" }}>
                    {formatRelativeTimeLabel(b.createdAt, lang)}
                  </td>
                  <td className="py-3 pl-2 pr-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void onVerifyBackup(b.id)}
                        title={translate(lang, "backups.verify")}
                        aria-label={translate(lang, "backups.verify")}
                        className="icon-btn-sm btn-spring"
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={busy || previewBusy}
                        onClick={() => {
                          if (b.encryptionMode === "passphrase") {
                            openRestoreFor(b.id);
                          } else {
                            void handleRunDryRun(b.id);
                          }
                        }}
                        title={translate(lang, "backups.restoreDryRun")}
                        aria-label={translate(lang, "backups.restoreDryRun")}
                        className="icon-btn-sm btn-spring"
                        style={{ color: "var(--accent)" }}
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => openRestoreFor(b.path || b.id)}
                        title={translate(lang, "backups.openRestore")}
                        aria-label={translate(lang, "backups.openRestore")}
                        className="icon-btn-sm btn-spring"
                      >
                        <Download className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {restoreOpen ? (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setRestoreOpen(false);
          }}
          className="modal-mask absolute inset-0 z-40 flex items-center justify-center p-4"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={translate(lang, "backups.restoreModalTitle")}
            className="sheet-glass w-full max-w-[540px] rounded-2xl overflow-hidden sheet-enter"
          >
            <div className="px-6 py-4 border-b flex items-center justify-between" style={{ borderColor: "var(--border)" }}>
              <h3 className="text-[15px] font-semibold tracking-[-0.015em]">
                {translate(lang, "backups.restoreModalTitle")}
              </h3>
              <button
                type="button"
                onClick={() => setRestoreOpen(false)}
                title={translate(lang, "common.close")}
                aria-label={translate(lang, "common.close")}
                className="icon-btn-sm rounded-full btn-spring"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="p-6 space-y-3.5 text-[12px] max-h-[70vh] overflow-y-auto">
              <div>
                <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "backups.restoreTargetLabel")}
                </label>
                <input
                  type="text"
                  value={restoreTarget}
                  onChange={(e) => setRestoreTarget(e.target.value)}
                  placeholder="C:\Users\...\pvm-ws-gen2-....tar.age"
                  className="field-input mono"
                />
              </div>

              <div>
                <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "backups.restoreSecretLabel")}
                </label>
                <input
                  type="password"
                  value={restoreSecret}
                  onChange={(e) => setRestoreSecret(e.target.value)}
                  placeholder={translate(lang, "backups.restoreSecretPlaceholder")}
                  className="field-input mono"
                />
              </div>

              <div>
                <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "backups.restorePubKeyLabel")}
                </label>
                <input
                  type="text"
                  value={restoreTrustedPk}
                  onChange={(e) => setRestoreTrustedPk(e.target.value)}
                  placeholder={translate(lang, "backups.restorePubKeyPlaceholder")}
                  className="field-input mono"
                />
              </div>

              {preview ? (
                <div
                  className="rounded-xl border p-4 space-y-2.5"
                  style={{ background: "var(--card)", borderColor: "var(--border)" }}
                >
                  <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--ok)" }}>
                    <CheckCircle2 className="w-4 h-4" />
                    <span>{translate(lang, "backups.dryRunPassed")}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-[11.5px] mono">
                    <div>
                      {translate(lang, "backups.previewGen")}: G{preview.generation} (本地 G{preview.current_generation})
                    </div>
                    <div>
                      SQLite: {preview.sqlite_integrity}
                    </div>
                    <div>
                      {translate(lang, "backups.previewCounts", {
                        nodes: preview.nodes_count,
                        devices: preview.devices_count,
                        secrets: preview.secrets_count,
                      })}
                    </div>
                    <div>
                      {translate(lang, "backups.previewMode")}: {preview.encryption_mode}
                    </div>
                  </div>
                  {preview.warnings.length > 0 ? (
                    <div
                      className="rounded-lg p-2.5 space-y-1 text-[11.5px]"
                      style={{ background: "var(--warn-bg)", color: "var(--warn)" }}
                    >
                      {preview.warnings.map((w, i) => (
                        <div key={i} className="flex items-start gap-1.5">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                          <span>{w}</span>
                        </div>
                      ))}
                    </div>
                  ) : null}
                  {preview.generation < preview.current_generation ? (
                    <label className="inline-flex items-center gap-2 text-[11.5px] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={allowDowngrade}
                        onChange={(e) => setAllowDowngrade(e.target.checked)}
                      />
                      <span>{translate(lang, "backups.allowDowngrade")}</span>
                    </label>
                  ) : null}
                </div>
              ) : null}
            </div>

            <div
              className="px-6 py-3.5 border-t flex items-center justify-between gap-2"
              style={{ background: "var(--surface-footer)", borderColor: "var(--border)" }}
            >
              <button
                type="button"
                disabled={previewBusy || !restoreTarget.trim()}
                onClick={() => void handleRunDryRun()}
                className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-1.5 disabled:opacity-45"
                style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--accent)" }}
              >
                {previewBusy ? <Loader2 className="w-3.5 h-3.5 spin-slow" /> : <RotateCw className="w-3.5 h-3.5" />}
                <span>{translate(lang, "backups.runDryRunBtn")}</span>
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setRestoreOpen(false)}
                  className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium"
                  style={{ background: "var(--card)", borderColor: "var(--border)" }}
                >
                  {translate(lang, "common.cancel")}
                </button>
                <button
                  type="button"
                  disabled={
                    busy ||
                    !preview ||
                    (preview.generation < preview.current_generation && !allowDowngrade)
                  }
                  onClick={() => void handleConfirmRestore()}
                  className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white disabled:opacity-45 disabled:cursor-not-allowed"
                  style={{ background: "var(--accent)" }}
                >
                  {translate(lang, "backups.applyRestoreBtn")}
                </button>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
