import React from "react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/** clsx + tailwind-merge: a caller's className reliably overrides primitive defaults (e.g. w-60 over w-full). */
function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function Card({ className, children }: { className?: string; children: React.ReactNode }) {
  return (
    <div
      className={cn(
        "rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-xs transition-colors",
        className
      )}
    >
      {children}
    </div>
  );
}

export function Badge({
  variant = "neutral",
  children,
  className,
}: {
  variant?: "neutral" | "accent" | "warning" | "critical" | "success" | "planned";
  children: React.ReactNode;
  className?: string;
}) {
  const styles: Record<string, string> = {
    neutral: "bg-[var(--bg-elevated)] text-[var(--text-muted)] border-[var(--border-subtle)]",
    accent: "bg-[var(--accent-soft)] text-[var(--accent-primary)] border-[var(--accent-primary)]/30",
    success: "bg-emerald-500/10 text-emerald-500 border-emerald-500/30",
    warning: "bg-amber-500/10 text-amber-500 border-amber-500/30",
    critical: "bg-rose-500/10 text-rose-500 border-rose-500/30",
    planned: "bg-slate-500/10 text-slate-400 border-slate-500/25",
  };
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium tracking-wide",
        styles[variant],
        className
      )}
    >
      {children}
    </span>
  );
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
    primary:
      "bg-[var(--accent-primary)] text-slate-950 font-semibold hover:opacity-90 disabled:opacity-50",
    secondary:
      "border border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-primary)] hover:border-[var(--accent-primary)]/50",
    ghost: "text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]",
    danger: "bg-rose-500/15 text-rose-500 border border-rose-500/30 hover:bg-rose-500/25",
  };
  const sizes: Record<string, string> = {
    sm: "h-8 px-3 text-xs",
    md: "h-9 px-4 text-sm",
  };
  return (
    <button
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg transition-all cursor-pointer disabled:cursor-not-allowed",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    />
  );
}

export function Input(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...props}
      className={cn(
        "h-9 w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--accent-primary)] focus:outline-none",
        props.className
      )}
    />
  );
}

export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...props}
      className={cn(
        "h-9 w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 text-sm text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none",
        props.className
      )}
    />
  );
}
