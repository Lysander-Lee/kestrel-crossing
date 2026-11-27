interface BrandMarkProps {
  className?: string;
  gradientId?: string;
}

export function BrandMark({ className = "w-[26px] h-[26px] shrink-0", gradientId = "kc-brand-bg" }: BrandMarkProps) {
  return (
    <svg className={className} viewBox="0 0 128 128" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id={gradientId} x1="64" y1="4" x2="64" y2="124" gradientUnits="userSpaceOnUse">
          <stop offset="0" style={{ stopColor: "var(--brand-bg-start)" }} />
          <stop offset="1" style={{ stopColor: "var(--brand-bg-end)" }} />
        </linearGradient>
      </defs>
      <rect x="4" y="4" width="120" height="120" rx="28" fill={`url(#${gradientId})`} />
      <rect
        x="4.75"
        y="4.75"
        width="118.5"
        height="118.5"
        rx="27.25"
        style={{ stroke: "var(--brand-rim)" }}
        strokeWidth="1.5"
      />
      <g transform="translate(64 64) rotate(-26)">
        <rect x="-32" y="-17" width="14" height="44" rx="5" style={{ fill: "var(--brand-blade-1)" }} />
        <rect x="-7" y="-23" width="14" height="46" rx="5" style={{ fill: "var(--brand-blade-2)" }} />
        <rect x="18" y="-27" width="14" height="44" rx="5" style={{ fill: "var(--brand-blade-3)" }} />
      </g>
    </svg>
  );
}
