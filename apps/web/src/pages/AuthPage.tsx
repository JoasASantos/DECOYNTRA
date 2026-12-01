import React, { useState } from "react";
import { Moon, Radar, Shield, Sun } from "lucide-react";
import { apiFetch, setStoredToken } from "../lib/api";
import type { ThemeMode } from "../hooks/useTheme";
import type { AuthUser } from "../types";
import { Button, Card, Input } from "../components/ui/primitives";

interface AuthResponse {
  access_token: string;
  user: AuthUser;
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
  const [mode, setMode] = useState<"login" | "register">("register");
  const [tenantName, setTenantName] = useState("Aegis Defense Lab");
  const [fullName, setFullName] = useState("Security Architect");
  const [email, setEmail] = useState("admin@decoyntra.io");
  const [password, setPassword] = useState("Decoyntra!2026");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const path = mode === "register" ? "/auth/register" : "/auth/login";
      const body =
        mode === "register"
          ? { tenant_name: tenantName, full_name: fullName, email, password }
          : { email, password };
      const res = await apiFetch<AuthResponse>(path, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setStoredToken(res.access_token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[var(--bg-canvas)] px-4 py-12">
      <div className="absolute right-6 top-6">
        <button
          onClick={onToggleTheme}
          className="flex h-9 items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 text-xs font-medium cursor-pointer"
        >
          {theme === "dark" ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
          <span>{theme === "dark" ? "Light Mode" : "Black Mode"}</span>
        </button>
      </div>

      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--accent-primary)]/40 bg-[var(--accent-soft)] text-[var(--accent-primary)]">
            <Radar className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight">DECOYNTRA</h1>
          <p className="mt-1 text-sm text-[var(--text-muted)]">
            Adaptive Cyber Deception Platform · decoyntra.io
          </p>
        </div>

        <Card className="p-6">
          <div className="mb-5 grid grid-cols-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-1 text-xs font-medium">
            <button
              type="button"
              onClick={() => setMode("register")}
              className={`rounded-md py-2 cursor-pointer ${
                mode === "register" ? "bg-[var(--bg-surface)] text-[var(--accent-primary)] shadow-xs" : "text-[var(--text-muted)]"
              }`}
            >
              Create Tenant
            </button>
            <button
              type="button"
              onClick={() => setMode("login")}
              className={`rounded-md py-2 cursor-pointer ${
                mode === "login" ? "bg-[var(--bg-surface)] text-[var(--accent-primary)] shadow-xs" : "text-[var(--text-muted)]"
              }`}
            >
              Sign In
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === "register" && (
              <>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-[var(--text-muted)]">Organization / Tenant</label>
                  <Input value={tenantName} onChange={(e) => setTenantName(e.target.value)} required />
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-medium text-[var(--text-muted)]">Administrator Name</label>
                  <Input value={fullName} onChange={(e) => setFullName(e.target.value)} required />
                </div>
              </>
            )}

            <div>
              <label className="mb-1.5 block text-xs font-medium text-[var(--text-muted)]">Work Email</label>
              <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-[var(--text-muted)]">
                Password <span className="text-[11px] opacity-70">(Argon2id protected)</span>
              </label>
              <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={10} />
            </div>

            {error && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-500">
                {error}
              </div>
            )}

            <Button type="submit" disabled={loading} className="w-full">
              {loading ? "Authenticating..." : mode === "register" ? "Initialize Tenant & Enter Command Center" : "Sign In"}
            </Button>
          </form>

          <div className="mt-5 flex items-center gap-2 border-t border-[var(--border-subtle)] pt-4 text-[11px] text-[var(--text-muted)]">
            <Shield className="h-3.5 w-3.5 text-[var(--accent-primary)] shrink-0" />
            <span>Multi-tenant isolation enforced via JWT scoping &amp; PostgreSQL Row-Level Security.</span>
          </div>
        </Card>
      </div>
    </div>
  );
}
