import { useCallback, useEffect, useState } from "react";
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { SidebarLayout, type NavRoute } from "./components/layout/SidebarLayout";
import { useTelemetrySocket } from "./hooks/useTelemetrySocket";
import { useTheme } from "./hooks/useTheme";
import { apiFetch, getStoredToken, setStoredToken } from "./lib/api";
import { AdversaryIntelPage } from "./pages/AdversaryIntelPage";
import { AttackGraphPage } from "./pages/AttackGraphPage";
import { AuthPage } from "./pages/AuthPage";
import { CommandCenterPage } from "./pages/CommandCenterPage";
import { DeceptionFabricPage } from "./pages/DeceptionFabricPage";
import { DefensiveAgentsPage } from "./pages/DefensiveAgentsPage";
import { OffensiveAgentsPage } from "./pages/OffensiveAgentsPage";
import {
  AuditLogsPage,
  CampaignsPage,
  FrictionPage,
  IntegrationsPage,
  PlannedModulePage,
  ReportsAndSettingsPage,
} from "./pages/OperationsPages";
import type { AuthUser } from "./types";

const queryClient = new QueryClient();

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
  const [route, setRoute] = useState<NavRoute>("command-center");
  const qc = useQueryClient();

  const refreshOnTelemetry = useCallback(() => {
    qc.invalidateQueries({ queryKey: ["command-center"] });
    qc.invalidateQueries({ queryKey: ["telemetry-events"] });
    qc.invalidateQueries({ queryKey: ["sentinel-alerts"] });
    qc.invalidateQueries({ queryKey: ["mirage-assets"] });
  }, [qc]);

  const { connected, liveEvents } = useTelemetrySocket(true, refreshOnTelemetry);

  const renderPage = () => {
    switch (route) {
      case "command-center":
        return <CommandCenterPage liveEvents={liveEvents} onNavigate={setRoute} />;
      case "deception-fabric":
        return <DeceptionFabricPage />;
      case "campaigns":
        return <CampaignsPage />;
      case "adversary-intelligence":
        return <AdversaryIntelPage />;
      case "offensive-agents":
        return <OffensiveAgentsPage />;
      case "attack-graph":
        return <AttackGraphPage />;
      case "defensive-agents":
        return <DefensiveAgentsPage />;
      case "friction":
        return <FrictionPage />;
      case "integrations":
        return <IntegrationsPage />;
      case "audit-logs":
        return <AuditLogsPage />;
      case "reports":
        return <ReportsAndSettingsPage mode="reports" user={user} />;
      case "settings":
        return <ReportsAndSettingsPage mode="settings" user={user} />;
      case "mtd":
        return <PlannedModulePage title="MORPH — Moving Target Defense" moduleCode="03" summary="Policy-driven rotation of synthetic assets, short-lived identity recommendations, and configuration drift analysis." />;
      case "digital-twin":
        return <PlannedModulePage title="TWIN — Cyber Digital Twin" moduleCode="04" summary="Logical environment representation and isolated graph simulation for evaluating defensive postures." />;
      case "exposures":
        return <PlannedModulePage title="ZERO — Exposure Containment Engine" moduleCode="05" summary="Authorized CVE/CVSS/CISA KEV prioritization and virtual patching approval workflows." />;
      case "threat-hunting":
        return <PlannedModulePage title="HUNT — Adversarial Threat Hunting" moduleCode="06" summary="Deep behavioral correlation, investigation workspaces, and STIX 2.1 bundle export." />;
      case "validation":
        return <PlannedModulePage title="PROOF — Continuous Defensive Security Validation" moduleCode="09" summary="Controlled lab replay scenarios for verifying detection coverage and regression testing." />;
      case "research-lab":
        return <PlannedModulePage title="Research Lab" moduleCode="LAB" summary="Static vs adaptive deception benchmarks, false-positive metrics, and time-to-detection experiments." />;
    }
  };

  return (
    <SidebarLayout
      user={user}
      activeRoute={route}
      onNavigate={setRoute}
      theme={theme}
      onToggleTheme={onToggleTheme}
      wsConnected={connected}
      onLogout={onLogout}
    >
      {renderPage()}
    </SidebarLayout>
  );
}

function AppContent() {
  const { theme, toggleTheme } = useTheme();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setBootstrapping(false);
      return;
    }
    apiFetch<AuthUser>("/auth/me")
      .then((u) => setUser(u))
      .catch(() => setStoredToken(null))
      .finally(() => setBootstrapping(false));
  }, []);

  if (bootstrapping) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[var(--bg-canvas)] text-xs text-[var(--text-muted)]">
        Initializing DECOYNTRA Control Plane...
      </div>
    );
  }

  if (!user) {
    return <AuthPage theme={theme} onToggleTheme={toggleTheme} onAuthenticated={setUser} />;
  }

  return (
    <AuthenticatedShell
      user={user}
      theme={theme}
      onToggleTheme={toggleTheme}
      onLogout={() => {
        setStoredToken(null);
        setUser(null);
      }}
    />
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AppContent />
    </QueryClientProvider>
  );
}
