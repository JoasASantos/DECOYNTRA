import React, { useState } from "react";
import { Moon, ShieldCheck, Sun } from "lucide-react";
import { apiFetch, setStoredToken } from "../lib/api";
import type { ThemeMode } from "../hooks/useTheme";
import type { AuthUser } from "../types";
import { Button, Input, cn } from "../components/ui/primitives";

interface AuthResponse {
  access_token: string;
  user: AuthUser;
}

// Demo credentials are only prefilled in local development builds, never in production bundles.
const DEV_DEFAULTS = import.meta.env.DEV
  ? { tenant: "Aegis Defense Lab", name: "Security Architect", email: "admin@decoyntra.io", password: "Decoyntra!2026" }
  : { tenant: "", name: "", email: "", password: "" };

/** Concentric lure rings (cool) with adversary probes (warm) landing on them. */
function MirageField() {
  const probes = [
    { x: 236, y: 118, r: 4.5, d: 0 },
    { x: 150, y: 262, r: 3.5, d: 1.2 },
    { x: 318, y: 238, r: 5.5, d: 2.1 },
    { x: 102, y: 150, r: 3, d: 2.8 },
    { x: 280, y: 330, r: 3.5, d: 3.6 },
  ];
  return (
    <svg viewBox="0 0 420 420" className="h-full w-full" aria-hidden>
      <defs>
        <radialGradient id="probe" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--heat-1)" />
          <stop offset="60%" stopColor="var(--heat-2)" />
          <stop offset="100%" stopColor="var(--heat-3)" stopOpacity="0" />
        </radialGradient>
      </defs>
      {[190, 150, 112, 76, 42].map((r, i) => (
        <circle
          key={r}
          cx="210"
          cy="210"
          r={r}
          fill="none"
          stroke="var(--accent-primary)"
          strokeOpacity={0.12 + i * 0.12}
          strokeDasharray={i % 2 ? "2 6" : undefined}
        />
      ))}
      <circle cx="210" cy="210" r="6" fill="var(--accent-primary)" />
      {probes.map((p, i) => (
        <g key={i}>
          <line x1="210" y1="210" x2={p.x} y2={p.y} stroke="var(--heat-2)" strokeOpacity="0.18" />
          <circle cx={p.x} cy={p.y} r={p.r * 3} fill="url(#probe)" opacity="0.35">
            <animate attributeName="opacity" values="0.1;0.45;0.1" dur="4.2s" begin={`${p.d}s`} repeatCount="indefinite" />
          </circle>
          <circle cx={p.x} cy={p.y} r={p.r} fill="var(--heat-2)" />
        </g>
      ))}
    </svg>
  );
}

export function AuthPage({
  theme,
  onToggleTheme,
  onAuthenticated,
}: {
  theme: ThemeMode;
  onToggleTheme: () => void;
  onAuthenticated: (user: AuthUser) => void;
}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [tenantName, setTenantName] = useState(DEV_DEFAULTS.tenant);
  const [fullName, setFullName] = useState(DEV_DEFAULTS.name);
  const [email, setEmail] = useState(DEV_DEFAULTS.email);
  const [password, setPassword] = useState(DEV_DEFAULTS.password);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const path = mode === "register" ? "/auth/register" : "/auth/login";
      const body = mode === "register" ? { tenant_name: tenantName, full_name: fullName, email, password } : { email, password };
      const res = await apiFetch<AuthResponse>(path, { method: "POST", body: JSON.stringify(body) });
      setStoredToken(res.access_token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed. Check your email and password.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid min-h-screen bg-[var(--bg-canvas)] lg:grid-cols-[1.1fr_1fr]">
      {/* Brand panel */}
      <section className="relative hidden flex-col justify-between overflow-hidden border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] p-12 lg:flex">
        <div className="flex items-center gap-2.5">
          <svg viewBox="0 0 32 32" className="h-7 w-7 text-[var(--accent-primary)]" aria-hidden>
            <circle cx="16" cy="16" r="14.5" fill="none" stroke="currentColor" strokeOpacity="0.25" />
            <circle cx="16" cy="16" r="10" fill="none" stroke="currentColor" strokeOpacity="0.5" />
            <circle cx="16" cy="16" r="5.5" fill="none" stroke="currentColor" />
            <circle cx="16" cy="16" r="2" fill="currentColor" />
          </svg>
          <span className="text-[15px] font-semibold tracking-[0.06em]">DECOYNTRA</span>
        </div>

        <div className="pointer-events-none absolute top-1/2 left-1/2 h-[560px] w-[560px] -translate-x-1/2 -translate-y-[62%] opacity-90">
          <MirageField />
        </div>

        <div className="relative max-w-md">
          <h1 className="text-[34px] leading-[1.12] font-semibold tracking-[-0.02em]">
            The defensive layer for the autonomous threat era.
          </h1>
          <ul className="mt-6 space-y-2.5 text-[14px] text-[var(--text-muted)]">
            <li>Lures that no legitimate user ever touches, so every interaction is a signal.</li>
            <li>Recognises 75 offensive AI agent frameworks, then traps them in tarpits, mazes and canaries.</li>
            <li>Every response policy-gated, human-approved and written to a tamper-evident log.</li>
          </ul>
        </div>
      </section>

      {/* Form panel */}
      <section className="relative flex items-center justify-center px-6 py-12">
        <button
          onClick={onToggleTheme}
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          className="absolute top-5 right-5 cursor-pointer rounded-md p-2 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
        >
          {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        <div className="w-full max-w-sm">
          <h2 className="text-[22px] font-semibold tracking-[-0.015em]">
            {mode === "login" ? "Sign in to your workspace" : "Create a workspace"}
          </h2>
          <p className="mt-1 text-[13.5px] text-[var(--text-muted)]">
            {mode === "login"
              ? "Use the email you were invited with."
              : "You become the administrator of a new, isolated tenant."}
          </p>

          <form onSubmit={handleSubmit} className="mt-7 space-y-4" noValidate={false}>
            {mode === "register" && (
              <>
                <label className="block space-y-1.5">
                  <span className="text-[13px] font-medium">Organization</span>
                  <Input value={tenantName} onChange={(e) => setTenantName(e.target.value)} required autoComplete="organization" />
                </label>
                <label className="block space-y-1.5">
                  <span className="text-[13px] font-medium">Your name</span>
                  <Input value={fullName} onChange={(e) => setFullName(e.target.value)} required autoComplete="name" />
                </label>
              </>
            )}
            <label className="block space-y-1.5">
              <span className="text-[13px] font-medium">Work email</span>
              <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" />
            </label>
            <label className="block space-y-1.5">
              <span className="text-[13px] font-medium">Password</span>
              <Input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={10}
                autoComplete={mode === "login" ? "current-password" : "new-password"}
              />
              {mode === "register" && <span className="block text-[12.5px] text-[var(--text-muted)]">At least 10 characters.</span>}
            </label>

            {error && (
              <div
                role="alert"
                className="rounded-[var(--radius-inner)] border border-[color-mix(in_srgb,var(--heat-2)_30%,transparent)] bg-[var(--heat-soft)] px-3 py-2 text-[13px] text-[var(--heat-2)]"
              >
                {error}
              </div>
            )}

            <Button type="submit" disabled={loading} className="h-10 w-full">
              {loading ? (mode === "login" ? "Signing in…" : "Creating workspace…") : mode === "login" ? "Sign in" : "Create workspace"}
            </Button>
          </form>

          <p className="mt-6 text-center text-[13px] text-[var(--text-muted)]">
            {mode === "login" ? "New to DECOYNTRA? " : "Already have a workspace? "}
            <button
              type="button"
              onClick={() => {
                setMode(mode === "login" ? "register" : "login");
                setError(null);
              }}
              className={cn("cursor-pointer font-medium text-[var(--accent-primary)] hover:underline")}
            >
              {mode === "login" ? "Create a workspace" : "Sign in"}
            </button>
          </p>

          <div className="mt-10 flex items-start gap-2 text-[12.5px] text-[var(--text-muted)]">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--accent-primary)]" />
            <span>Each tenant is isolated by scoped tokens and row-level security. Passwords are hashed with Argon2id.</span>
          </div>
        </div>
      </section>
    </div>
  );
}
