import { Activity, AlertCircle, Check, Loader2, Minus } from "lucide-react";
import { Locale, translate } from "../i18n";

interface StatusBadgeProps {
  status: string;
  isProbing?: boolean;
  lang: Locale;
}

export function StatusBadge({ status, isProbing = false, lang }: StatusBadgeProps) {
  if (isProbing) {
    return (
      <span
        className="w-5 h-5 rounded-full inline-flex items-center justify-center shrink-0"
        style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
        title={translate(lang, "status.probing")}
      >
        <Loader2 className="w-3.5 h-3.5 spin-slow" />
      </span>
    );
  }
  if (status === "ok" || status === "online" || status === "applied" || status === "verified") {
    return (
      <span
        className="w-5 h-5 rounded-full inline-flex items-center justify-center shrink-0"
        style={{ background: "var(--ok-bg)", color: "var(--ok)" }}
        title={translate(lang, "status.ok")}
      >
        <Check className="w-3.5 h-3.5" strokeWidth={2.4} />
      </span>
    );
  }
  if (status === "blocked" || status === "revoked" || status === "cancelled") {
    return (
      <span
        className="w-5 h-5 rounded-full inline-flex items-center justify-center shrink-0"
        style={{ background: "var(--warn-bg)", color: "var(--warn)" }}
        title={translate(lang, "status.blocked")}
      >
        <AlertCircle className="w-3.5 h-3.5" />
      </span>
    );
  }
  if (status === "pending") {
    return (
      <span
        className="w-5 h-5 rounded-full inline-flex items-center justify-center shrink-0"
        style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
        title={translate(lang, "status.pending")}
      >
        <Activity className="w-3.5 h-3.5" />
      </span>
    );
  }
  return (
    <span
      className="w-5 h-5 rounded-full inline-flex items-center justify-center shrink-0"
      style={{ background: "var(--badge-bg)", color: "var(--muted-foreground)" }}
      title={translate(lang, "status.idle")}
    >
      <Minus className="w-3.5 h-3.5" strokeWidth={2.3} />
    </span>
  );
}
