import { Copy, Download, X } from "lucide-react";
import { Locale, translate } from "../i18n";
import { buildQrCells } from "../lib/region";

export interface QrModalData {
  mode: "device" | "subscription";
  title: string;
  paneLabel: string;
  paneBadge: string;
  downloadLabel: string;
  copyLabel: string;
  seed: string;
  meta: string;
  text: string;
  deviceSlug?: string;
}

interface QrModalProps {
  data: QrModalData | null;
  lang: Locale;
  onClose: () => void;
  onCopy: () => void;
  onDownload: () => void;
}

export function QrModal({ data, lang, onClose, onCopy, onDownload }: QrModalProps) {
  if (!data) return null;
  const cells = buildQrCells(data.seed);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="modal-mask absolute inset-0 z-40 flex items-center justify-center p-4"
    >
      <div className="sheet-glass w-full max-w-[600px] rounded-2xl overflow-hidden sheet-enter">
        <div className="px-6 py-4 border-b flex items-center justify-between" style={{ borderColor: "var(--border)" }}>
          <h3 className="text-[15px] font-semibold tracking-[-0.015em]">{data.title}</h3>
          <button
            type="button"
            onClick={onClose}
            title={translate(lang, "common.close")}
            aria-label={translate(lang, "common.close")}
            className="icon-btn-sm rounded-full btn-spring"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="p-6 grid grid-cols-12 gap-5 items-start">
          <div className="col-span-12 sm:col-span-5 flex flex-col items-center gap-2.5">
            <div className="p-3 rounded-xl bg-white border" style={{ borderColor: "var(--border)" }}>
              <svg className="w-40 h-40 block" viewBox="0 0 21 21" shapeRendering="crispEdges" role="img" aria-label={data.title}>
                {cells.map((cell) => (
                  <rect key={`${cell.r}-${cell.c}`} x={cell.c} y={cell.r} width="1" height="1" fill="#1d1d1f" />
                ))}
              </svg>
            </div>
            <div className="text-[11px] mono text-center" style={{ color: "var(--muted-foreground)" }}>
              {data.meta}
            </div>
          </div>
          <div className="col-span-12 sm:col-span-7 space-y-2">
            <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--muted-foreground)" }}>
              <span className="font-medium">{data.paneLabel}</span>
              <span className="mono" style={{ color: "var(--ok)" }}>
                {data.paneBadge}
              </span>
            </div>
            <pre
              className="mono text-[11px] leading-relaxed p-3.5 rounded-xl border overflow-x-auto select-all"
              style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
            >
              {data.text}
            </pre>
          </div>
        </div>

        <div
          className="px-6 py-3.5 border-t flex items-center justify-end gap-2"
          style={{ background: "var(--surface-footer)", borderColor: "var(--border)" }}
        >
          <button
            type="button"
            onClick={onDownload}
            className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-1.5"
            style={{ background: "var(--card)", borderColor: "var(--border)" }}
          >
            <Download className="w-3.5 h-3.5" />
            <span>{data.downloadLabel}</span>
          </button>
          <button
            type="button"
            onClick={onCopy}
            className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5"
            style={{ background: "var(--accent)" }}
          >
            <Copy className="w-3.5 h-3.5" />
            <span>{data.copyLabel}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
