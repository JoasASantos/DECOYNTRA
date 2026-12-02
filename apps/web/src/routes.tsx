import { lazy, type ComponentType, type LazyExoticComponent } from "react";
import {
  Bot,
  CheckCircle2,
  Cpu,
  Crosshair,
  FileBarChart2,
  FlaskConical,
  GitPullRequest,
  Gauge,
  GitBranch,
  Layers,
  Lock,
  Network,
  Radar,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Waypoints,
} from "lucide-react";

export type NavRoute =
  | "command-center"
  | "adversary-intelligence"
  | "offensive-agents"
  | "attack-graph"
  | "deception-fabric"
  | "code-deception"
  | "campaigns"
  | "adaptive-deception"
  | "defensive-agents"
  | "validation"
  | "integrations"
  | "settings"
  // Reachable from context links and the command palette, not from the sidebar:
  | "reports"
  | "audit-logs";

export type NavGroup = "Overview" | "Detect and attribute" | "Deceive" | "Respond and validate" | "Platform";

export interface RouteDef {
  id: NavRoute;
  label: string;
  description: string;
  group: NavGroup;
  icon: ComponentType<{ className?: string }>;
  status?: "core" | "experimental";
  hidden?: boolean;
  keywords?: string;
}

export const NAV_GROUPS: NavGroup[] = ["Overview", "Detect and attribute", "Deceive", "Respond and validate", "Platform"];

export const ROUTES: RouteDef[] = [
  { id: "command-center", label: "Command Center", group: "Overview", icon: Radar,
    description: "Live view of who is touching your lures and how the fabric is holding up." },
  { id: "adversary-intelligence", label: "Detections", group: "Detect and attribute", icon: ShieldAlert,
    description: "Investigations grouped by session, with behaviour, attribution and the adaptation each one suggests.",
    keywords: "alerts sentinel sessions behaviour hunting investigations triage" },
  { id: "offensive-agents", label: "Offensive AI agents", group: "Detect and attribute", icon: Crosshair,
    description: "Which agentic attack frameworks are probing you, and the fingerprints that identify them.",
    keywords: "signatures fingerprints attribution artex pentagi catalog behaviour" },
  { id: "attack-graph", label: "Attack graph", group: "Detect and attribute", icon: GitBranch,
    description: "Paths adversaries took through the synthetic environment." },
  { id: "deception-fabric", label: "Deception fabric", group: "Deceive", icon: Layers,
    description: "Provision, deploy and retire synthetic assets.", keywords: "decoys lures assets mirage deploy counter-agent" },
  { id: "code-deception", label: "Code decoys", group: "Deceive", icon: GitPullRequest,
    description: "Plant decoy credentials in your repositories and trace any use back to the file.",
    keywords: "github repository honeytoken canary deception-as-code pull request" },
  { id: "campaigns", label: "Campaigns", group: "Deceive", icon: Target,
    description: "Group lures around a detection objective and track how well they work." },
  { id: "adaptive-deception", label: "Adaptive deception", group: "Deceive", icon: Sparkles, status: "core",
    description: "What the fabric learned, the adaptations it recommends, and what changed after you applied them.",
    keywords: "adaptive engine recommendations rotation closed loop effectiveness morph" },
  { id: "defensive-agents", label: "Adaptive defense", group: "Respond and validate", icon: Bot,
    description: "Defensive actions proposed by CORTEX, gated by policy and human approval.", keywords: "cortex approvals ai response" },
  { id: "validation", label: "Security validation", group: "Respond and validate", icon: ShieldCheck, status: "experimental",
    description: "Adversarial friction and evidence that the fabric works.", keywords: "friction afi proof benchmark reports" },
  { id: "integrations", label: "Integrations", group: "Platform", icon: Network,
    description: "Send detections to your SIEM and exchange threat intel.",
    keywords: "connectors siem elastic splunk sentinel misp taxii webhook cloudflare crowdstrike github" },
  { id: "settings", label: "Settings", group: "Platform", icon: Settings,
    description: "Workspace, audit log and reports.", keywords: "audit log reports workspace users" },
  { id: "reports", label: "Reports", group: "Platform", icon: FileBarChart2, hidden: true,
    description: "Executive and technical summaries of deception activity." },
  { id: "audit-logs", label: "Audit log", group: "Platform", icon: CheckCircle2, hidden: true,
    description: "Tamper-evident record of every action, with hash-chain verification." },
];

export const ROUTE_BY_ID = Object.fromEntries(ROUTES.map((r) => [r.id, r])) as Record<NavRoute, RouteDef>;
export const DEFAULT_ROUTE: NavRoute = "command-center";

export function isNavRoute(value: string): value is NavRoute {
  return value in ROUTE_BY_ID;
}

// Pages are code-split: each loads on first visit, keeping the initial bundle small.
const named = <T extends Record<string, unknown>>(loader: () => Promise<T>, key: keyof T) =>
  lazy(async () => ({ default: (await loader())[key] as ComponentType<any> }));

export const PAGES: Record<string, LazyExoticComponent<ComponentType<any>>> = {
  CommandCenterPage: named(() => import("./pages/CommandCenterPage"), "CommandCenterPage"),
  DeceptionFabricPage: named(() => import("./pages/DeceptionFabricPage"), "DeceptionFabricPage"),
  AdversaryIntelPage: named(() => import("./pages/AdversaryIntelPage"), "AdversaryIntelPage"),
  OffensiveAgentsPage: named(() => import("./pages/OffensiveAgentsPage"), "OffensiveAgentsPage"),
  AttackGraphPage: named(() => import("./pages/AttackGraphPage"), "AttackGraphPage"),
  DefensiveAgentsPage: named(() => import("./pages/DefensiveAgentsPage"), "DefensiveAgentsPage"),
  CampaignsPage: named(() => import("./pages/OperationsPages"), "CampaignsPage"),
  FrictionPage: named(() => import("./pages/OperationsPages"), "FrictionPage"),
  IntegrationsPage: named(() => import("./pages/OperationsPages"), "IntegrationsPage"),
  AuditLogsPage: named(() => import("./pages/OperationsPages"), "AuditLogsPage"),
  ReportsAndSettingsPage: named(() => import("./pages/OperationsPages"), "ReportsAndSettingsPage"),
  CodeDeceptionPage: named(() => import("./pages/CodeDeceptionPage"), "CodeDeceptionPage"),
  ValidationPage: named(() => import("./pages/ValidationPage"), "ValidationPage"),
  AdaptiveDeceptionPage: named(() => import("./pages/AdaptiveDeceptionPage"), "AdaptiveDeceptionPage"),
  PlannedModulePage: named(() => import("./pages/OperationsPages"), "PlannedModulePage"),
};
