import React from "react";
import {
  Activity,
  Bot,
  CheckCircle2,
  Cpu,
  Crosshair,
  FileBarChart2,
  FlaskConical,
  Gauge,
  GitBranch,
  Layers,
  Lock,
  LogOut,
  Moon,
  Network,
  Radar,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Target,
  Waypoints,
} from "lucide-react";
import type { AuthUser } from "../../types";
import type { ThemeMode } from "../../hooks/useTheme";
import { Badge } from "../ui/primitives";

export type NavRoute =
  | "command-center"
  | "deception-fabric"
  | "campaigns"
  | "adversary-intelligence"
  | "offensive-agents"
  | "mtd"
  | "digital-twin"
  | "exposures"
  | "threat-hunting"
  | "attack-graph"
  | "defensive-agents"
  | "validation"
  | "friction"
  | "research-lab"
  | "integrations"
  | "reports"
  | "audit-logs"
  | "settings";

export const NAV_ITEMS: Array<{
  id: NavRoute;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  planned?: boolean;
  experimental?: boolean;
}> = [
  { id: "command-center", label: "Command Center", icon: Radar },
  { id: "deception-fabric", label: "Deception Fabric", icon: Layers },
  { id: "campaigns", label: "Deception Campaigns", icon: Target },
  { id: "adversary-intelligence", label: "Adversary Intelligence", icon: ShieldAlert },
  { id: "offensive-agents", label: "Offensive AI Agents", icon: Crosshair },
  { id: "mtd", label: "Moving Target Defense", icon: Waypoints },
  { id: "digital-twin", label: "Cyber Digital Twin", icon: Cpu },
  { id: "exposures", label: "Exposure Management", icon: Lock },
  { id: "threat-hunting", label: "Threat Hunting", icon: Search },
  { id: "attack-graph", label: "Attack Graph", icon: GitBranch },
  { id: "defensive-agents", label: "Defensive Agents", icon: Bot },
  { id: "validation", label: "Security Validation", icon: ShieldCheck },
  { id: "friction", label: "Adversarial Friction", icon: Gauge, experimental: true },
  { id: "research-lab", label: "Research Lab", icon: FlaskConical },
  { id: "integrations", label: "Integrations", icon: Network },
  { id: "reports", label: "Reports", icon: FileBarChart2 },
  { id: "audit-logs", label: "Audit Logs", icon: CheckCircle2 },
  { id: "settings", label: "Settings", icon: Settings },
];

export function SidebarLayout({
  user,
  activeRoute,
  onNavigate,
  theme,
  onToggleTheme,
  wsConnected,
  onLogout,
  children,
}: {
  user: AuthUser;
  activeRoute: NavRoute;
  onNavigate: (route: NavRoute) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  wsConnected: boolean;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className="flex min-h-screen bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {/* Persistent Command Sidebar */}
      <aside className="sticky top-0 flex h-screen w-64 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent-primary)] border border-[var(--accent-primary)]/30">
              <Radar className="h-4 w-4" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wider">DECOYNTRA</div>
              <div className="text-[10px] font-medium uppercase tracking-widest text-[var(--text-muted)]">
                Adaptive Deception
              </div>
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeRoute === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onNavigate(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-[13px] font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-[var(--accent-soft)] text-[var(--accent-primary)]"
                    : "text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.planned && (
                  <span className="rounded px-1.5 py-0.5 text-[9px] uppercase tracking-wider bg-[var(--bg-elevated)] text-[var(--text-muted)] border border-[var(--border-subtle)]">
                    Planned
                  </span>
                )}
                {item.experimental && (
                  <span className="rounded px-1.5 py-0.5 text-[9px] uppercase tracking-wider bg-amber-500/10 text-amber-500 border border-amber-500/30">
                    Exp
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[var(--border-subtle)] p-3 text-xs">
          <div className="mb-2 flex items-center justify-between">
            <span className="truncate font-medium text-[var(--text-primary)]">{user.tenant_name}</span>
            <Badge variant="accent">{user.role}</Badge>
          </div>
          <div className="flex items-center justify-between text-[var(--text-muted)]">
            <span className="truncate">{user.email}</span>
            <button
              onClick={onLogout}
              title="Sign out"
              className="rounded p-1 hover:bg-[var(--bg-elevated)] hover:text-rose-500 cursor-pointer"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/90 px-6 backdrop-blur-sm">
          <div className="flex items-center gap-3">
            <h1 className="text-sm font-semibold tracking-tight">
              {NAV_ITEMS.find((i) => i.id === activeRoute)?.label}
            </h1>
            <span className="hidden sm:inline text-xs text-[var(--text-muted)]">
              • Make reality the attacker&apos;s hardest problem.
            </span>
          </div>

          <div className="flex items-center gap-3">
            <div className="flex items-center gap-1.5 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1 text-xs">
              <Activity className={`h-3.5 w-3.5 ${wsConnected ? "text-emerald-500" : "text-amber-500"}`} />
              <span className="text-[var(--text-muted)]">{wsConnected ? "Telemetry Live" : "Connecting"}</span>
            </div>

            <button
              onClick={onToggleTheme}
              aria-label="Toggle Light/Dark theme"
              className="flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 text-xs font-medium text-[var(--text-primary)] hover:border-[var(--accent-primary)]/50 cursor-pointer"
            >
              {theme === "dark" ? <Sun className="h-3.5 w-3.5 text-amber-400" /> : <Moon className="h-3.5 w-3.5 text-slate-700" />}
              <span>{theme === "dark" ? "Light" : "Black"}</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
