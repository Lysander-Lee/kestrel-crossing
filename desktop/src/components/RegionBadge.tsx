import { Globe } from "lucide-react";
import { Locale } from "../i18n";
import { resolveRegionMeta } from "../lib/region";

export function FlagIcon({ code }: { code?: string }) {
  const cc = (code || "").trim().toUpperCase();
  const cls = "w-4 h-3 rounded-[2px] shrink-0 shadow-[0_0_0_1px_rgba(0,0,0,0.12)]";

  switch (cc) {
    case "SG":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="6" fill="#EF3340" />
          <rect y="6" width="16" height="6" fill="#FFFFFF" />
          <circle cx="4.2" cy="3" r="1.8" fill="#FFFFFF" />
          <circle cx="4.9" cy="3" r="1.5" fill="#EF3340" />
          <circle cx="6.2" cy="2.2" r="0.35" fill="#FFFFFF" />
          <circle cx="6.8" cy="3.1" r="0.35" fill="#FFFFFF" />
          <circle cx="5.7" cy="3.8" r="0.35" fill="#FFFFFF" />
        </svg>
      );
    case "JP":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#FFFFFF" />
          <circle cx="8" cy="6" r="3.1" fill="#BC002D" />
        </svg>
      );
    case "HK":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#DE2910" />
          <path d="M8 3.2c.9 0 1.4.8 1 1.6.9-.4 1.8.2 1.7 1.1-.1.9-1.1 1.3-1.8.8.4.8-.1 1.7-1 1.6-.9-.1-1.3-1-.8-1.7-.9.4-1.8-.2-1.7-1.1.1-.9 1.1-1.2 1.8-.7-.4-.8.1-1.6.8-1.6z" fill="#FFFFFF" />
        </svg>
      );
    case "TW":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#FE0000" />
          <rect width="8" height="6" fill="#000095" />
          <circle cx="4" cy="3" r="1.6" fill="#FFFFFF" />
        </svg>
      );
    case "US":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#FFFFFF" />
          <path d="M0 0h16v1.5H0zm0 3h16v1.5H0zm0 3h16v1.5H0zm0 3h16v1.5H0z" fill="#B22234" />
          <rect width="7.2" height="6.5" fill="#3C3B6E" />
          <circle cx="2" cy="1.8" r="0.45" fill="#FFFFFF" />
          <circle cx="4.8" cy="1.8" r="0.45" fill="#FFFFFF" />
          <circle cx="3.4" cy="3.3" r="0.45" fill="#FFFFFF" />
          <circle cx="2" cy="4.8" r="0.45" fill="#FFFFFF" />
          <circle cx="4.8" cy="4.8" r="0.45" fill="#FFFFFF" />
        </svg>
      );
    case "DE":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="4" fill="#18181B" />
          <rect y="4" width="16" height="4" fill="#DD0000" />
          <rect y="8" width="16" height="4" fill="#FFCE00" />
        </svg>
      );
    case "GB":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#012169" />
          <path d="M0 0l16 12M16 0L0 12" stroke="#FFFFFF" strokeWidth="2.2" />
          <path d="M0 0l16 12M16 0L0 12" stroke="#C8102E" strokeWidth="1" />
          <path d="M8 0v12M0 6h16" stroke="#FFFFFF" strokeWidth="3.2" />
          <path d="M8 0v12M0 6h16" stroke="#C8102E" strokeWidth="1.8" />
        </svg>
      );
    case "KR":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#FFFFFF" />
          <path d="M8 3.2a2.8 2.8 0 0 1 0 5.6 1.4 1.4 0 0 1 0-2.8 1.4 1.4 0 0 0 0-2.8z" fill="#CD2E3A" />
          <path d="M8 8.8a2.8 2.8 0 0 1 0-5.6 1.4 1.4 0 0 1 0 2.8 1.4 1.4 0 0 0 0 2.8z" fill="#0047A0" />
          <path d="M2.2 3.2l1.6-1.4M12.2 1.8l1.6 1.4M2.2 8.8l1.6 1.4M12.2 10.2l1.6-1.4" stroke="#18181B" strokeWidth="0.9" />
        </svg>
      );
    case "AU":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#00008B" />
          <rect width="7" height="5" fill="#012169" />
          <path d="M3.5 0v5M0 2.5h7" stroke="#FFFFFF" strokeWidth="1.4" />
          <path d="M3.5 0v5M0 2.5h7" stroke="#C8102E" strokeWidth="0.7" />
          <circle cx="12" cy="3.5" r="0.7" fill="#FFFFFF" />
          <circle cx="13.5" cy="6" r="0.7" fill="#FFFFFF" />
          <circle cx="11.5" cy="8.5" r="0.7" fill="#FFFFFF" />
          <circle cx="4" cy="8.5" r="0.9" fill="#FFFFFF" />
        </svg>
      );
    case "CA":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="4" height="12" fill="#D80621" />
          <rect x="4" width="8" height="12" fill="#FFFFFF" />
          <rect x="12" width="4" height="12" fill="#D80621" />
          <path d="M8 3.2l.8 1.8 1.6-.4-.6 1.6 1.1.8-1.8.4.2 1.6H6.7l.2-1.6-1.8-.4 1.1-.8-.6-1.6 1.6.4z" fill="#D80621" />
        </svg>
      );
    case "NL":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="4" fill="#AE1C28" />
          <rect y="4" width="16" height="4" fill="#FFFFFF" />
          <rect y="8" width="16" height="4" fill="#21468B" />
        </svg>
      );
    case "FR":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="5.3" height="12" fill="#0055A4" />
          <rect x="5.3" width="5.4" height="12" fill="#FFFFFF" />
          <rect x="10.7" width="5.3" height="12" fill="#EF4135" />
        </svg>
      );
    case "CH":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#DA291C" />
          <path d="M7 2.5h2v7H7zm-2.5 2.5h7v2h-7z" fill="#FFFFFF" />
        </svg>
      );
    case "CN":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="12" fill="#DE2910" />
          <polygon points="3.5,1.6 4.1,3.5 2.5,2.3 4.5,2.3 2.9,3.5" fill="#FFDE00" />
          <circle cx="5.8" cy="1.7" r="0.4" fill="#FFDE00" />
          <circle cx="6.5" cy="2.7" r="0.4" fill="#FFDE00" />
          <circle cx="6.2" cy="4" r="0.4" fill="#FFDE00" />
          <circle cx="5.2" cy="4.8" r="0.4" fill="#FFDE00" />
        </svg>
      );
    case "RU":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="4" fill="#FFFFFF" />
          <rect y="4" width="16" height="4" fill="#0039A6" />
          <rect y="8" width="16" height="4" fill="#D52B1E" />
        </svg>
      );
    case "IN":
      return (
        <svg viewBox="0 0 16 12" className={cls}>
          <rect width="16" height="4" fill="#FF9933" />
          <rect y="4" width="16" height="4" fill="#FFFFFF" />
          <rect y="8" width="16" height="4" fill="#138808" />
          <circle cx="8" cy="6" r="1.3" fill="none" stroke="#000080" strokeWidth="0.7" />
        </svg>
      );
    default:
      if (cc && cc !== "XX" && /^[A-Z]{2}$/.test(cc)) {
        return (
          <span
            className="inline-flex items-center justify-center w-4 h-3 rounded-[2px] text-[8px] font-bold leading-none shrink-0"
            style={{ background: "rgba(0, 122, 255, 0.12)", color: "var(--accent)", border: "1px solid rgba(0, 122, 255, 0.22)" }}
          >
            {cc}
          </span>
        );
      }
      return (
        <span
          className="inline-flex items-center justify-center w-4 h-3 rounded-[2px] shrink-0"
          style={{ background: "var(--surface-subtle)", color: "var(--muted-foreground)" }}
        >
          <Globe className="w-2.5 h-2.5" />
        </span>
      );
  }
}

export function RegionBadge({
  region,
  codeHint,
  lang,
}: {
  region?: string;
  codeHint?: string;
  lang: Locale;
}) {
  const meta = resolveRegionMeta(region, codeHint, lang);
  return (
    <span className="inline-flex items-center gap-1.5 min-w-0">
      <FlagIcon code={meta.code} />
      <span className="truncate">{meta.label}</span>
    </span>
  );
}
