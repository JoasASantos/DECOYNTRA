import { Suspense, useCallback, useEffect, useState } from "react";
import { MutationCache, QueryCache, QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { SidebarLayout } from "./components/layout/SidebarLayout";
import { CommandPalette } from "./components/shell/CommandPalette";
import { ErrorBoundary } from "./components/shell/ErrorBoundary";
import { Skeleton } from "./components/ui/primitives";
import { useTelemetrySocket } from "./hooks/useTelemetrySocket";
import { useTheme } from "./hooks/useTheme";
import { ApiError, apiFetch, getStoredToken, setStoredToken } from "./lib/api";
import { useHashRoute } from "./lib/router";
import { Toaster, toast } from "./lib/toast";
import { AuthPage } from "./pages/AuthPage";
import { PAGES, type NavRoute } from "./routes";
import type { AuthUser, TelemetryEvent } from "./types";

declare module "@tanstack/react-query" {
  interface Register {
    mutationMeta: { successMessage?: string; errorMessage?: string; silent?: boolean };
  }
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      // Client errors (auth, validation, not found) won't fix themselves; transient ones get 2 retries with backoff.
      retry: (count, error) => !(error instanceof ApiError && error.status >= 400 && error.status < 500) && count < 2,
      retryDelay: (attempt) => Math.min(1000 * 2 ** attempt, 8000),
    },
  },
  queryCache: new QueryCache({
    onError: (error, query) => {
      // Only surface background-refresh failures; first-load failures render inline ErrorStates.
      if (query.state.data !== undefined) toast.error("Couldn't refresh data", (error as Error).message);
    },
  }),
  mutationCache: new MutationCache({
    onSuccess: (_d, _v, _c, mutation) => {
      if (mutation.meta?.successMessage) toast.success(mutation.meta.successMessage);
    },
    onError: (error, _v, _c, mutation) => {
      if (!mutation.meta?.silent) toast.error(mutation.meta?.errorMessage ?? "That didn't work", (error as Error).message);
    },
  }),
});

function PageFallback() {
  return (
    <div className="space-y-4" aria-busy="true" aria-label="Loading page">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => (
          <Skeleton key={i} className="h-[104px] rounded-[var(--radius-shell)]" />
        ))}
      </div>
      <Skeleton className="h-72 rounded-[var(--radius-shell)]" />
    </div>
  );
}

const PLANNED: Partial<Record<NavRoute, { title: string; moduleCode: string; summary: string }>> = {
  mtd: { title: "MORPH — Moving Target Defense", moduleCode: "03", summary: "Policy-driven rotation of synthetic assets, short-lived identity recommendations, and configuration drift analysis." },
  "digital-twin": { title: "TWIN — Cyber Digital Twin", moduleCode: "04", summary: "Logical environment representation and isolated graph simulation for evaluating defensive postures." },
  exposures: { title: "ZERO — Exposure Containment Engine", moduleCode: "05", summary: "Authorized CVE/CVSS/CISA KEV prioritization and virtual patching approval workflows." },
  "threat-hunting": { title: "HUNT — Adversarial Threat Hunting", moduleCode: "06", summary: "Deep behavioral correlation, investigation workspaces, and STIX 2.1 bundle export." },
  validation: { title: "PROOF — Continuous Defensive Security Validation", moduleCode: "09", summary: "Controlled lab replay scenarios for verifying detection coverage and regression testing." },
  "research-lab": { title: "Research Lab", moduleCode: "LAB", summary: "Static vs adaptive deception benchmarks, false-positive metrics, and time-to-detection experiments." },
};

function Page({ route, user, liveEvents, navigate }: { route: NavRoute; user: AuthUser; liveEvents: TelemetryEvent[]; navigate: (r: NavRoute) => void }) {
  const P = PAGES;
  const planned = PLANNED[route];
  if (planned) return <P.PlannedModulePage {...planned} />;
  switch (route) {
    case "command-center":
      return <P.CommandCenterPage liveEvents={liveEvents} onNavigate={navigate} />;
    case "deception-fabric":
      return <P.DeceptionFabricPage />;
    case "campaigns":
      return <P.CampaignsPage />;
    case "code-deception":
      return <P.CodeDeceptionPage />;
    case "adversary-intelligence":
      return <P.AdversaryIntelPage />;
    case "offensive-agents":
      return <P.OffensiveAgentsPage />;
    case "attack-graph":
      return <P.AttackGraphPage />;
    case "defensive-agents":
      return <P.DefensiveAgentsPage />;
    case "friction":
      return <P.FrictionPage />;
    case "integrations":
      return <P.IntegrationsPage />;
    case "audit-logs":
      return <P.AuditLogsPage />;
    case "reports":
      return <P.ReportsAndSettingsPage mode="reports" user={user} />;
    case "settings":
      return <P.ReportsAndSettingsPage mode="settings" user={user} />;
    default:
      return null;
  }
}

function AuthenticatedShell({
  user,
  onLogout,
  theme,
  onToggleTheme,
}: {
  user: AuthUser;
  onLogout: () => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
}) {
  const [route, navigate] = useHashRoute();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const qc = useQueryClient();

  const refreshOnTelemetry = useCallback(() => {
    for (const key of ["command-center", "telemetry-events", "sentinel-alerts", "sentinel-sessions", "mirage-assets", "intel-attribution-summary"]) {
      qc.invalidateQueries({ queryKey: [key] });
    }
  }, [qc]);
  const { connected, liveEvents } = useTelemetrySocket(true, refreshOnTelemetry);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <SidebarLayout
      user={user}
      activeRoute={route}
      onNavigate={navigate}
      theme={theme}
      onToggleTheme={onToggleTheme}
      wsConnected={connected}
      onLogout={onLogout}
      onOpenPalette={() => setPaletteOpen(true)}
      liveEvents={liveEvents}
    >
      <ErrorBoundary resetKey={route}>
        <Suspense fallback={<PageFallback />}>
          <Page route={route} user={user} liveEvents={liveEvents} navigate={navigate} />
        </Suspense>
      </ErrorBoundary>
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={navigate}
        onToggleTheme={onToggleTheme}
        onLogout={onLogout}
        theme={theme}
      />
    </SidebarLayout>
  );
}

function AppContent() {
  const { theme, toggleTheme } = useTheme();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  useEffect(() => {
    if (!getStoredToken()) {
      setBootstrapping(false);
      return;
    }
    apiFetch<AuthUser>("/auth/me")
      .then((u) => setUser(u))
      .catch(() => setStoredToken(null))
      .finally(() => setBootstrapping(false));
  }, []);

  const logout = useCallback(() => {
    setStoredToken(null);
    queryClient.clear(); // never show one tenant's cached data to the next session
    setUser(null);
  }, []);

  if (bootstrapping) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] text-[13px] text-[var(--text-muted)]">
        Connecting to the control plane…
      </div>
    );
  }

  if (!user) {
    return <AuthPage theme={theme} onToggleTheme={toggleTheme} onAuthenticated={setUser} />;
  }

  return <AuthenticatedShell user={user} theme={theme} onToggleTheme={toggleTheme} onLogout={logout} />;
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AppContent />
      <Toaster />
    </QueryClientProvider>
  );
}
