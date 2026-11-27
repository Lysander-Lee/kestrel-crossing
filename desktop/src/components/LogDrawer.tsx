import { Trash2, X } from "lucide-react";
import { Locale, translate } from "../i18n";
import { LogEntry } from "../types/api";

interface LogDrawerProps {
  open: boolean;
  logs: LogEntry[];
  lang: Locale;
  onClear: () => void;
  onClose: () => void;
}

export function LogDrawer({ open, logs, lang, onClear, onClose }: LogDrawerProps) {
  if (!open) return null;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="absolute inset-0 z-30 flex flex-col justify-end"
      style={{ background: "rgba(0, 0, 0, 0.14)" }}
    >
      <div
        className="glass-dark h-[268px] border-t flex flex-col log-enter text-white"
        style={{ borderColor: "rgba(255, 255, 255, 0.12)" }}
      >
        <div
          className="px-5 py-2.5 border-b flex items-center justify-between gap-3 shrink-0"
          style={{ borderColor: "rgba(255, 255, 255, 0.10)" }}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="w-2 h-2 rounded-full pulse-dot shrink-0" style={{ background: "var(--ok-dot)" }} />
            <span className="text-[12px] font-semibold tracking-[-0.01em]">{translate(lang, "logs.title")}</span>
            <span className="mono text-[10.5px] px-2 py-0.5 rounded bg-white/10 text-white/75 truncate">
              /api/v1/events/stream
            </span>
            <span className="tabular-nums text-[11px] text-white/55">
              {translate(lang, "logs.count", { count: logs.length })}
            </span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={onClear}
              title={translate(lang, "logs.clear")}
              aria-label={translate(lang, "logs.clear")}
              className="w-7 h-7 rounded-md border border-white/15 bg-white/5 hover:bg-white/15 text-white/80 flex items-center justify-center btn-spring"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={onClose}
              title={translate(lang, "logs.close")}
              aria-label={translate(lang, "logs.close")}
              className="w-7 h-7 rounded-md border border-white/15 bg-white/5 hover:bg-white/15 text-white/80 flex items-center justify-center btn-spring"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto px-5 py-3 space-y-1.5 mono text-[11.5px] leading-relaxed">
          {!logs.length ? (
            <div className="py-8 text-center text-white/45">{translate(lang, "logs.empty")}</div>
          ) : (
            logs.map((item, idx) => {
              const badgeColor =
                item.level === "ERROR"
                  ? "text-red-400"
                  : item.level === "WARN"
                    ? "text-amber-300"
                    : item.level === "OK"
                      ? "text-emerald-400"
                      : "text-sky-300";
              return (
                <div key={`${item.ts}-${idx}`} className="flex items-start gap-2.5 py-0.5 border-b border-white/5">
                  <span className="text-white/40 shrink-0">{item.ts}</span>
                  <span className={`w-11 shrink-0 font-semibold ${badgeColor}`}>{item.level}</span>
                  <span className="text-white/60 shrink-0">[{item.source}]</span>
                  <span className="text-white/90 break-all">{item.msg}</span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
