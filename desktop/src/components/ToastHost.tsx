import { ToastMessage } from "../types/api";

export function ToastHost({ toast }: { toast: ToastMessage | null }) {
  if (!toast) return null;
  const color =
    toast.tone === "danger"
      ? "var(--danger)"
      : toast.tone === "warn"
        ? "var(--warn)"
        : toast.tone === "accent"
          ? "var(--accent)"
          : "var(--ok-dot)";

  return (
    <div
      key={toast.id}
      role="status"
      aria-live="polite"
      className="toast-enter absolute bottom-5 left-1/2 z-50 glass-overlay px-4 py-2 rounded-full border text-[12px] font-medium flex items-center gap-2 max-w-[90%]"
      style={{
        borderColor: "var(--border-strong)",
        boxShadow: "var(--shadow-popover)",
        color: "var(--foreground)",
      }}
    >
      <span className="w-2 h-2 rounded-full shrink-0" style={{ background: color }} />
      <span className="truncate">{toast.msg}</span>
    </div>
  );
}
