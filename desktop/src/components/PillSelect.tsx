import { Check, ChevronDown, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

export interface PillSelectOption {
  value: string;
  label: string;
}

interface PillSelectProps {
  value: string;
  options: PillSelectOption[];
  disabled?: boolean;
  showDot?: boolean;
  alignRight?: boolean;
  openUpward?: boolean;
  searchable?: boolean;
  searchPlaceholder?: string;
  minWidth?: string;
  ariaLabel?: string;
  onChange: (val: string) => void;
}

function defaultDotColor(target: string): string {
  if (target === "DIRECT") return "var(--ok)";
  if (target === "REJECT") return "var(--danger)";
  return "var(--accent)";
}

export function PillSelect({
  value,
  options,
  disabled = false,
  showDot = false,
  alignRight = true,
  openUpward = false,
  searchable,
  searchPlaceholder = "Search...",
  minWidth = "144px",
  ariaLabel,
  onChange,
}: PillSelectProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) {
      setQuery("");
      return;
    }
    const onDoc = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const showSearch = searchable ?? options.length > 8;
  const filteredOptions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (o) => o.label.toLowerCase().includes(q) || o.value.toLowerCase().includes(q)
    );
  }, [options, query]);

  const currentLabel = options.find((o) => o.value === value)?.label || value;

  return (
    <div ref={wrapRef} className="relative" style={{ minWidth }}>
      <button
        type="button"
        disabled={disabled}
        aria-label={ariaLabel}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="w-full h-8 px-2.5 rounded-lg border text-[12px] font-medium inline-flex items-center justify-between gap-2 btn-spring disabled:opacity-40 disabled:cursor-not-allowed"
        style={{
          background: "var(--card)",
          borderColor: open ? "var(--accent)" : "var(--border-strong)",
          color: "var(--foreground)",
        }}
      >
        <span className="inline-flex items-center gap-1.5 min-w-0">
          {showDot ? (
            <span
              className="w-1.5 h-1.5 rounded-full shrink-0"
              style={{ background: defaultDotColor(value) }}
            />
          ) : null}
          <span className="truncate">{currentLabel}</span>
        </span>
        <ChevronDown
          className="w-3.5 h-3.5 shrink-0 transition-transform"
          style={{
            color: "var(--muted-foreground)",
            transform: open ? "rotate(180deg)" : "none",
          }}
        />
      </button>

      {open && !disabled ? (
        <div
          className={`absolute ${alignRight ? "right-0" : "left-0"} ${
            openUpward ? "bottom-[calc(100%+6px)]" : "top-[calc(100%+6px)]"
          } min-w-full w-max max-w-[260px] rounded-xl sheet-glass p-1.5 z-50 sheet-enter`}
        >
          {showSearch ? (
            <div className="relative mb-1.5">
              <Search
                className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                style={{ color: "var(--tertiary-foreground)" }}
              />
              <input
                type="text"
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={searchPlaceholder}
                className="field-input pl-8 !py-1 text-[11.5px]"
              />
            </div>
          ) : null}
          <div className="max-h-[220px] overflow-y-auto space-y-0.5">
            {filteredOptions.length === 0 ? (
              <div className="px-2.5 py-3 text-center text-[11.5px]" style={{ color: "var(--muted-foreground)" }}>
                —
              </div>
            ) : (
              filteredOptions.map((o) => {
                const selected = o.value === value;
                return (
                  <button
                    key={o.value}
                    type="button"
                    onClick={() => {
                      onChange(o.value);
                      setOpen(false);
                    }}
                    className="dropdown-option btn-spring"
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      {showDot ? (
                        <span
                          className="w-1.5 h-1.5 rounded-full shrink-0"
                          style={{ background: defaultDotColor(o.value) }}
                        />
                      ) : null}
                      <span className="truncate">{o.label}</span>
                    </span>
                    {selected ? <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} /> : null}
                  </button>
                );
              })
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
