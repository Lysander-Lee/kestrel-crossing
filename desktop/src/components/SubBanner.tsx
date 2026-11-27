import { Check, Clock, Copy, Link2, X } from "lucide-react";
import { useState } from "react";
import { Locale, translate } from "../i18n";

interface SubBannerProps {
  open: boolean;
  clientLabel: string;
  subUrl: string;
  countdown: number;
  remainingHits: number;
  lang: Locale;
  onCopy: () => void;
  onClose: () => void;
}

export function SubBanner({
  open,
  clientLabel,
  subUrl,
  countdown,
  remainingHits,
  lang,
  onCopy,
  onClose,
}: SubBannerProps) {
  const [copied, setCopied] = useState(false);

  if (!open) return null;

  const handleCopy = () => {
    onCopy();
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div
      className="px-6 py-2.5 border-b flex items-center justify-between gap-4 text-[12px]"
      style={{ background: "var(--accent-soft)", borderColor: "rgba(0, 113, 227, 0.22)" }}
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <span className="w-2 h-2 rounded-full pulse-dot shrink-0" style={{ background: "var(--ok-dot)" }} />
        <Link2 className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
        <span
          className="px-2 py-0.5 rounded-full text-[11px] font-medium shrink-0"
          style={{ background: "var(--surface-elevated)", color: "var(--accent)" }}
        >
          {clientLabel || translate(lang, "sub.generic")}
        </span>
        <code
          className="mono px-2 py-0.5 rounded text-[11px] truncate border"
          style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
        >
          {subUrl}
        </code>
        <span className="inline-flex items-center gap-1 shrink-0 tabular-nums text-[11.5px]" style={{ color: "var(--muted-foreground)" }}>
          <Clock className="w-3.5 h-3.5 shrink-0" />
          <span>{translate(lang, "sub.ttlFmt", { seconds: countdown, hits: remainingHits })}</span>
        </span>
      </div>
      <div className="flex items-center gap-1.5 shrink-0">
        <button
          type="button"
          onClick={handleCopy}
          title={translate(lang, "sub.copyUrl")}
          aria-label={translate(lang, "sub.copyUrl")}
          className="icon-btn-sm btn-spring"
          style={{ color: "var(--accent)" }}
        >
          {copied ? <Check className="w-3.5 h-3.5" style={{ color: "var(--ok)" }} /> : <Copy className="w-3.5 h-3.5" />}
        </button>
        <button
          type="button"
          onClick={onClose}
          title={translate(lang, "sub.closeBanner")}
          aria-label={translate(lang, "sub.closeBanner")}
          className="icon-btn-sm btn-spring"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
