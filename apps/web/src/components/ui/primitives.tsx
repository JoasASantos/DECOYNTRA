import React from "react";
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
        "inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-[var(--radius-inner)] font-medium transition-[background-color,border-color,filter] disabled:cursor-not-allowed disabled:opacity-50",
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
