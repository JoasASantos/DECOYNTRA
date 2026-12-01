import { useEffect, useState } from "react";
import { CheckCircle2, CircleAlert, X } from "lucide-react";

export type ToastTone = "success" | "error" | "info";
interface ToastItem {
  id: number;
  tone: ToastTone;
  title: string;
  detail?: string;
}

type Listener = (items: ToastItem[]) => void;
let items: ToastItem[] = [];
let nextId = 1;
const listeners = new Set<Listener>();

function emit() {
  listeners.forEach((l) => l(items));
}

function push(tone: ToastTone, title: string, detail?: string) {
  const id = nextId++;
  // Same message twice in a row (e.g. several queries failing together) collapses into one toast.
  if (items.some((t) => t.title === title && t.detail === detail)) return;
  items = [...items.slice(-3), { id, tone, title, detail }];
  emit();
  window.setTimeout(() => dismiss(id), tone === "error" ? 8000 : 4000);
}

function dismiss(id: number) {
  items = items.filter((t) => t.id !== id);
  emit();
}

export const toast = {
  success: (title: string, detail?: string) => push("success", title, detail),
  error: (title: string, detail?: string) => push("error", title, detail),
  info: (title: string, detail?: string) => push("info", title, detail),
};

export function Toaster() {
  const [list, setList] = useState<ToastItem[]>(items);
  useEffect(() => {
    listeners.add(setList);
    return () => {
      listeners.delete(setList);
    };
  }, []);

  return (
    <div aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2">
      {list.map((t) => (
        <div
          key={t.id}
          role={t.tone === "error" ? "alert" : "status"}
          className="pointer-events-auto flex items-start gap-2.5 rounded-[var(--radius-inner)] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-3 text-[13px] shadow-[0_8px_24px_-12px_rgba(0,0,0,0.45)]"
          style={{ animation: "toast-in 160ms ease-out" }}
        >
          {t.tone === "error" ? (
            <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-[var(--heat-2)]" />
          ) : (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ok)]" />
          )}
          <div className="min-w-0 flex-1">
            <div className="font-medium">{t.title}</div>
            {t.detail && <div className="mt-0.5 break-words text-[var(--text-muted)]">{t.detail}</div>}
          </div>
          <button
            onClick={() => dismiss(t.id)}
            aria-label="Dismiss"
            className="cursor-pointer rounded p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
