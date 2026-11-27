import { Archive, Plus } from "lucide-react";

interface EmptyCardProps {
  title: string;
  actionLabel?: string;
  onAction?: () => void;
}

export function EmptyCard({ title, actionLabel, onAction }: EmptyCardProps) {
  return (
    <div className="panel-surface rounded-2xl py-16 px-6 flex flex-col items-center justify-center text-center gap-3">
      <div
        className="w-10 h-10 rounded-xl flex items-center justify-center"
        style={{ background: "var(--badge-bg)", color: "var(--muted-foreground)" }}
      >
        <Archive className="w-4 h-4" />
      </div>
      <div className="text-[13px] font-medium" style={{ color: "var(--muted-foreground)" }}>
        {title}
      </div>
      {actionLabel && onAction ? (
        <button
          type="button"
          onClick={onAction}
          className="btn-spring mt-1 px-4 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5"
          style={{ background: "var(--accent)" }}
        >
          <Plus className="w-3.5 h-3.5" />
          <span>{actionLabel}</span>
        </button>
      ) : null}
    </div>
  );
}
