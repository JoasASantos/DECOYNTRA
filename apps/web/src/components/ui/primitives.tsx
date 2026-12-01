import React from "react";
import { createPortal } from "react-dom";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import { AlertCircle, RotateCw } from "lucide-react";

/** clsx + tailwind-merge: a caller's className reliably overrides primitive defaults (e.g. w-60 over w-full). */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function Card({ className, children }: { className?: string; children: React.ReactNode }) {
  return (
    <div
      className={cn(
        "rounded-[var(--radius-shell)] border border-[var(--border-subtle)] bg-[var(--bg-surface)]",
        className
      )}
    >
      {children}
    </div>
  );
}

/** Section heading inside a Card: title + optional one-line description + right-side actions. */
export function CardHeader({
  title,
  description,
  actions,
  className,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("mb-4 flex flex-wrap items-start justify-between gap-3", className)}>
      <div className="min-w-0">
        <h2 className="text-[15px] font-semibold">{title}</h2>
        {description && <p className="mt-0.5 max-w-[70ch] text-[13px] text-[var(--text-muted)]">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export type BadgeVariant = "neutral" | "accent" | "warning" | "critical" | "success" | "planned" | "heat";

export function Badge({
  variant = "neutral",
  children,
  className,
  title,
}: {
  variant?: BadgeVariant;
  children: React.ReactNode;
  className?: string;
  title?: string;
}) {
  const styles: Record<BadgeVariant, string> = {
    neutral: "bg-[var(--bg-elevated)] text-[var(--text-muted)] border-[var(--border-subtle)]",
    accent: "bg-[var(--accent-soft)] text-[var(--accent-primary)] border-[color-mix(in_srgb,var(--accent-primary)_30%,transparent)]",
    success: "bg-[color-mix(in_srgb,var(--ok)_12%,transparent)] text-[var(--ok)] border-[color-mix(in_srgb,var(--ok)_30%,transparent)]",
    // Adversary-side tones come from the heat ramp so severity always reads as "theirs".
    warning: "bg-[color-mix(in_srgb,var(--heat-1)_12%,transparent)] text-[var(--heat-1)] border-[color-mix(in_srgb,var(--heat-1)_32%,transparent)]",
    critical: "bg-[color-mix(in_srgb,var(--heat-2)_12%,transparent)] text-[var(--heat-2)] border-[color-mix(in_srgb,var(--heat-2)_34%,transparent)]",
    heat: "bg-[color-mix(in_srgb,var(--heat-3)_12%,transparent)] text-[var(--heat-3)] border-[color-mix(in_srgb,var(--heat-3)_34%,transparent)]",
    planned: "bg-transparent text-[var(--text-muted)] border-dashed border-[var(--border-strong)]",
  };
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-[var(--radius-chip)] border px-1.5 py-0.5 text-[11.5px] font-medium leading-4",
        styles[variant],
        className
      )}
    >
      {children}
    </span>
  );
}

export function severityVariant(severity: string): BadgeVariant {
  return severity === "critical" ? "critical" : severity === "high" ? "warning" : severity === "medium" ? "accent" : "neutral";
}

export function Button({
  variant = "primary",
  size = "md",
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
}) {
  const variants: Record<string, string> = {
    primary: "bg-[var(--accent-primary)] text-[var(--accent-contrast)] font-semibold hover:brightness-110",
    secondary:
      "border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-elevated)]",
    ghost: "text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]",
    danger:
      "border border-[color-mix(in_srgb,var(--heat-2)_35%,transparent)] text-[var(--heat-2)] hover:bg-[color-mix(in_srgb,var(--heat-2)_12%,transparent)]",
  };
  const sizes: Record<string, string> = {
    sm: "h-8 px-2.5 text-[13px]",
    md: "h-9 px-3.5 text-[13.5px]",
  };
  return (
    <button
      type={props.type ?? "button"}
      className={cn(
        "inline-flex cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-[var(--radius-inner)] font-medium transition-[background-color,border-color,filter] disabled:cursor-not-allowed disabled:opacity-50",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    />
  );
}

const fieldBase =
  "h-9 w-full rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 text-[13.5px] text-[var(--text-primary)] transition-colors placeholder:text-[var(--text-muted)]/70 hover:border-[var(--border-strong)] focus:border-[var(--accent-primary)] focus:outline-none focus:ring-2 focus:ring-[var(--focus-ring)]/40";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  function Input(props, ref) {
    return <input ref={ref} {...props} className={cn(fieldBase, props.className)} />;
  }
);

export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={cn(fieldBase, "pr-8", props.className)} />;
}

export function Textarea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={cn(fieldBase, "h-auto py-2 font-mono text-[12.5px] leading-5", props.className)} />;
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 py-px text-[11px] text-[var(--text-muted)]">
      {children}
    </kbd>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      aria-hidden
      className={cn("h-4 rounded-md bg-[var(--bg-elevated)]", className)}
      style={{
        backgroundImage: "linear-gradient(90deg, transparent, color-mix(in srgb, var(--border-subtle) 60%, transparent), transparent)",
        backgroundSize: "200% 100%",
        animation: "shimmer 1.6s linear infinite",
      }}
    />
  );
}

export function EmptyState({
  icon: Icon,
  title,
  children,
  action,
  className,
}: {
  icon?: React.ComponentType<{ className?: string }>;
  title: string;
  children?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-2 rounded-[var(--radius-inner)] border border-dashed border-[var(--border-subtle)] px-6 py-10 text-center",
        className
      )}
    >
      {Icon && <Icon className="h-5 w-5 text-[var(--text-muted)]" />}
      <div className="text-[13.5px] font-medium">{title}</div>
      {children && <div className="max-w-[52ch] text-[13px] text-[var(--text-muted)]">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) {
  const message = error instanceof Error ? error.message : String(error ?? "Unknown error");
  return (
    <div
      role="alert"
      className={cn(
        "flex items-start gap-3 rounded-[var(--radius-inner)] border border-[color-mix(in_srgb,var(--heat-2)_30%,transparent)] bg-[var(--heat-soft)] p-3 text-[13px]",
        className
      )}
    >
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--heat-2)]" />
      <div className="min-w-0 flex-1">
        <div className="font-medium">This data didn't load.</div>
        <div className="mt-0.5 break-words text-[var(--text-muted)]">{message}</div>
      </div>
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry}>
          <RotateCw className="h-3.5 w-3.5" /> Retry
        </Button>
      )}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
  icon: Icon,
  tone = "neutral",
  loading,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  icon?: React.ComponentType<{ className?: string }>;
  tone?: "neutral" | "heat";
  loading?: boolean;
}) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between gap-2 text-[13px] text-[var(--text-muted)]">
        <span>{label}</span>
        {Icon && <Icon className={cn("h-4 w-4", tone === "heat" ? "text-[var(--heat-2)]" : "text-[var(--accent-primary)]")} />}
      </div>
      {loading ? (
        <Skeleton className="mt-3 h-7 w-16" />
      ) : (
        <div className={cn("tabular mt-2 text-[28px] font-semibold leading-8 tracking-tight", tone === "heat" && "heat-text")}>
          {value}
        </div>
      )}
      {hint && <div className="mt-1 text-[12.5px] text-[var(--text-muted)]">{hint}</div>}
    </Card>
  );
}

/** Side sheet for create/edit flows. Esc and backdrop close it; focus moves into it on open. */
export function Drawer({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  width = "max-w-md",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  width?: string;
}) {
  const panelRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    window.setTimeout(() => panelRef.current?.querySelector<HTMLElement>("input,select,textarea,button")?.focus(), 0);
    return () => {
      window.removeEventListener("keydown", onKey);
      prev?.focus?.();
    };
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50" onMouseDown={onClose}>
      <div className="absolute inset-0 bg-black/45" />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onMouseDown={(e) => e.stopPropagation()}
        className={cn(
          "absolute inset-y-0 right-0 flex w-full flex-col border-l border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-[-24px_0_60px_-30px_rgba(0,0,0,0.6)]",
          width
        )}
        style={{ animation: "drawer-in 180ms ease-out" }}
      >
        <div className="flex items-start justify-between gap-3 border-b border-[var(--border-subtle)] px-5 py-4">
          <div>
            <h2 className="text-[15px] font-semibold">{title}</h2>
            {description && <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">{description}</p>}
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <svg viewBox="0 0 16 16" className="h-4 w-4" aria-hidden>
              <path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
            </svg>
          </button>
        </div>
        <div className="flex-1 overflow-y-auto px-5 py-5">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-[var(--border-subtle)] px-5 py-3">{footer}</div>}
      </div>
    </div>
  );
}

/** Segmented filter with counts, e.g. All 12 / Live 8 / Draft 3. */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T;
  onChange: (v: T) => void;
  options: Array<{ value: T; label: string; count?: number }>;
  label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="inline-flex rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={value === o.value}
          onClick={() => onChange(o.value)}
          className={cn(
            "flex cursor-pointer items-center gap-1.5 rounded-[8px] px-2.5 py-1 text-[13px] transition-colors",
            value === o.value
              ? "bg-[var(--bg-surface)] font-medium text-[var(--text-primary)] shadow-[0_1px_0_var(--border-subtle)]"
              : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          )}
        >
          {o.label}
          {o.count !== undefined && <span className="tabular text-[12px] text-[var(--text-muted)]">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function StatusDot({ tone, label }: { tone: "ok" | "idle" | "warn" | "off"; label: string }) {
  const color = { ok: "var(--ok)", idle: "var(--text-muted)", warn: "var(--heat-1)", off: "var(--border-strong)" }[tone];
  return (
    <span className="inline-flex items-center gap-1.5 text-[13px]">
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
      {label}
    </span>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1.5">
      <span className="text-[13px] font-medium">{label}</span>
      {children}
      {hint && <span className="block text-[12.5px] text-[var(--text-muted)]">{hint}</span>}
    </label>
  );
}

/** Centered dialog: focus moves in on open and returns on close; Esc and backdrop dismiss it. */
export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = "md",
  tone = "default",
}: {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  description?: React.ReactNode;
  children?: React.ReactNode;
  footer?: React.ReactNode;
  size?: "sm" | "md" | "lg";
  tone?: "default" | "danger";
}) {
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "Tab" && ref.current) {
        // Keep keyboard focus inside the dialog.
        const f = ref.current.querySelectorAll<HTMLElement>("button,input,select,textarea,a[href],[tabindex]:not([tabindex='-1'])");
        if (!f.length) return;
        const first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    window.setTimeout(() => {
      const el = ref.current?.querySelector<HTMLElement>("[data-autofocus]") ?? ref.current?.querySelector<HTMLElement>("input,textarea,select,button");
      el?.focus();
    }, 0);
    document.body.style.overflow = "hidden";
    return () => {
      window.removeEventListener("keydown", onKey);
      document.body.style.overflow = "";
      prev?.focus?.();
    };
  }, [open, onClose]);
  if (!open) return null;
  const widths = { sm: "max-w-md", md: "max-w-xl", lg: "max-w-3xl" };
  return (
    <div className="fixed inset-0 z-[55] flex items-start justify-center overflow-y-auto bg-black/50 px-4 py-[8vh]" onMouseDown={onClose}>
      <div
        ref={ref}
        role={tone === "danger" ? "alertdialog" : "dialog"}
        aria-modal="true"
        aria-label={typeof title === "string" ? title : undefined}
        onMouseDown={(e) => e.stopPropagation()}
        className={cn(
          "w-full rounded-[var(--radius-shell)] border border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-[0_24px_60px_-20px_rgba(0,0,0,0.6)]",
          widths[size]
        )}
        style={{ animation: "toast-in 160ms ease-out" }}
      >
        <div className="flex items-start justify-between gap-3 px-5 pt-5">
          <div className="min-w-0">
            <h2 className="text-[16px] font-semibold">{title}</h2>
            {description && <div className="mt-1 text-[13.5px] text-[var(--text-muted)]">{description}</div>}
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="-mt-1 -mr-1 cursor-pointer rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <svg viewBox="0 0 16 16" className="h-4 w-4" aria-hidden>
              <path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
            </svg>
          </button>
        </div>
        {children && <div className="px-5 pt-4 pb-1">{children}</div>}
        {footer && <div className="mt-4 flex justify-end gap-2 border-t border-[var(--border-subtle)] px-5 py-3">{footer}</div>}
      </div>
    </div>
  );
}

/** Confirmation for consequential actions. The confirm button repeats the action's verb. */
export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  children,
  confirmLabel,
  tone = "default",
  busy,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  children?: React.ReactNode;
  confirmLabel: string;
  tone?: "default" | "danger";
  busy?: boolean;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      size="sm"
      tone={tone}
      description={children}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} data-autofocus>
            Cancel
          </Button>
          <Button
            onClick={onConfirm}
            disabled={busy}
            className={tone === "danger" ? "bg-[var(--heat-2)] text-white hover:brightness-110" : undefined}
          >
            {confirmLabel}
          </Button>
        </>
      }
    />
  );
}

export interface MenuItem {
  label: string;
  icon?: React.ComponentType<{ className?: string }>;
  onSelect: () => void;
  tone?: "default" | "danger";
  disabled?: boolean;
  separatorBefore?: boolean;
}

/** Row-action menu (⋯). Rendered in a portal so table overflow never clips it; flips up near the viewport bottom. */
export function Menu({ items, label = "More actions" }: { items: MenuItem[]; label?: string }) {
  const [pos, setPos] = React.useState<{ top?: number; bottom?: number; right: number } | null>(null);
  const btnRef = React.useRef<HTMLButtonElement>(null);
  const menuRef = React.useRef<HTMLDivElement>(null);
  const open = pos !== null;
  const close = React.useCallback(() => setPos(null), []);

  const toggle = () => {
    if (open) return close();
    const r = btnRef.current!.getBoundingClientRect();
    const estimated = items.length * 32 + 16;
    const up = r.bottom + estimated > window.innerHeight - 8;
    setPos({ right: window.innerWidth - r.right, ...(up ? { bottom: window.innerHeight - r.top + 4 } : { top: r.bottom + 4 }) });
  };

  React.useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!menuRef.current?.contains(t) && !btnRef.current?.contains(t)) close();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        close();
        btnRef.current?.focus();
      }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const els = [...(menuRef.current?.querySelectorAll<HTMLElement>("[role=menuitem]:not([disabled])") ?? [])];
        const i = els.indexOf(document.activeElement as HTMLElement);
        els[(i + (e.key === "ArrowDown" ? 1 : -1) + els.length) % els.length]?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    window.setTimeout(() => menuRef.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus(), 0);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", close, true);
      window.removeEventListener("resize", close);
    };
  }, [open, close]);

  return (
    <>
      <button
        ref={btnRef}
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={toggle}
        className={cn(
          "inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]",
          open && "bg-[var(--bg-elevated)] text-[var(--text-primary)]"
        )}
      >
        <svg viewBox="0 0 16 16" className="h-4 w-4" aria-hidden>
          <circle cx="3.5" cy="8" r="1.3" fill="currentColor" />
          <circle cx="8" cy="8" r="1.3" fill="currentColor" />
          <circle cx="12.5" cy="8" r="1.3" fill="currentColor" />
        </svg>
      </button>
      {open &&
        createPortal(
          <div
            ref={menuRef}
            role="menu"
            aria-label={label}
            style={{ position: "fixed", top: pos.top, bottom: pos.bottom, right: pos.right }}
            className="z-[70] min-w-[210px] rounded-[var(--radius-inner)] border border-[var(--border-strong)] bg-[var(--bg-surface)] p-1 shadow-[0_12px_32px_-12px_rgba(0,0,0,0.55)]"
          >
            {items.map((it) => (
              <React.Fragment key={it.label}>
                {it.separatorBefore && <div className="my-1 border-t border-[var(--border-subtle)]" />}
                <button
                  role="menuitem"
                  disabled={it.disabled}
                  onClick={() => {
                    close();
                    it.onSelect();
                  }}
                  className={cn(
                    "flex w-full cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[13px] focus:bg-[var(--bg-elevated)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-40",
                    it.tone === "danger" ? "text-[var(--heat-2)] hover:bg-[var(--heat-soft)]" : "hover:bg-[var(--bg-elevated)]"
                  )}
                >
                  {it.icon && <it.icon className="h-3.5 w-3.5" />}
                  {it.label}
                </button>
              </React.Fragment>
            ))}
          </div>,
          document.body
        )}
    </>
  );
}
