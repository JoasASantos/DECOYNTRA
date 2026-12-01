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
  Target,
  Waypoints,
} from "lucide-react";

export type NavRoute =
  | "command-center"
  | "deception-fabric"
  | "campaigns"
  | "code-deception"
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

export type NavGroup = "Overview" | "Detect and attribute" | "Deceive" | "Respond" | "Platform";

export interface RouteDef {
  id: NavRoute;
  label: string;
  description: string;
  group: NavGroup;
  icon: ComponentType<{ className?: string }>;
  status?: "planned" | "experimental";
  keywords?: string;
}

export const NAV_GROUPS: NavGroup[] = ["Overview", "Detect and attribute", "Deceive", "Respond", "Platform"];

export const ROUTES: RouteDef[] = [
  { id: "command-center", label: "Command Center", group: "Overview", icon: Radar,
    description: "Live view of who is touching your lures and how the fabric is holding up." },
  { id: "adversary-intelligence", label: "Detections", group: "Detect and attribute", icon: ShieldAlert,
    description: "Triage SENTINEL detections with the evidence behind each one.", keywords: "alerts sentinel adversary intelligence triage" },
  { id: "offensive-agents", label: "Offensive AI agents", group: "Detect and attribute", icon: Crosshair,
    description: "Which agentic attack frameworks are probing you, and the fingerprints that identify them.",
    keywords: "signatures fingerprints attribution artex pentagi catalog" },
  { id: "threat-hunting", label: "Threat hunting", group: "Detect and attribute", icon: Search, status: "planned",
    description: "Correlate behaviour across sessions and export STIX 2.1 bundles.", keywords: "hunt stix indicators" },
  { id: "attack-graph", label: "Attack graph", group: "Detect and attribute", icon: GitBranch,
    description: "Paths adversaries took through the synthetic environment." },
  { id: "deception-fabric", label: "Deception fabric", group: "Deceive", icon: Layers,
    description: "Provision, deploy and retire synthetic assets.", keywords: "decoys lures assets mirage deploy" },
  { id: "code-deception", label: "Code decoys", group: "Deceive", icon: GitPullRequest,
    description: "Plant decoy credentials in your repositories and trace any use back to the file.",
    keywords: "github repository honeytoken canary deception-as-code pull request" },
  { id: "campaigns", label: "Campaigns", group: "Deceive", icon: Target,
    description: "Group lures around a detection objective and track how well they work." },
  { id: "mtd", label: "Target rotation", group: "Deceive", icon: Waypoints, status: "planned",
    description: "Rotate synthetic assets and identities on a policy schedule.", keywords: "morph rotation" },
  { id: "digital-twin", label: "Digital twin", group: "Deceive", icon: Cpu, status: "planned",
    description: "Model the environment to test defensive postures in isolation.", keywords: "twin simulation" },
  { id: "friction", label: "Adversarial friction", group: "Deceive", icon: Gauge, status: "experimental",
    description: "How much effort the fabric costs an attacker, per dimension.", keywords: "afi index" },
  { id: "defensive-agents", label: "Defensive agents", group: "Respond", icon: Bot,
    description: "Recommendations from CORTEX agents, gated by policy and human approval.", keywords: "cortex approvals ai" },
  { id: "exposures", label: "Exposures", group: "Respond", icon: Lock, status: "planned",
    description: "Prioritise CVEs by exploitability and approve virtual patches.", keywords: "zero cve kev" },
  { id: "validation", label: "Security validation", group: "Respond", icon: ShieldCheck, status: "planned",
    description: "Replay lab scenarios to confirm detections still fire.", keywords: "proof regression" },
  { id: "integrations", label: "Integrations", group: "Platform", icon: Network,
    description: "Send detections to your SIEM and exchange threat intel.",
    keywords: "connectors siem elastic splunk sentinel misp taxii webhook" },
  { id: "reports", label: "Reports", group: "Platform", icon: FileBarChart2,
    description: "Executive and technical summaries of deception activity." },
  { id: "audit-logs", label: "Audit log", group: "Platform", icon: CheckCircle2,
    description: "Tamper-evident record of every action, with hash-chain verification." },
  { id: "research-lab", label: "Research lab", group: "Platform", icon: FlaskConical, status: "planned",
    description: "Benchmark static versus adaptive deception." },
  { id: "settings", label: "Settings", group: "Platform", icon: Settings,
    description: "Tenant, users and platform configuration." },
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
  PlannedModulePage: named(() => import("./pages/OperationsPages"), "PlannedModulePage"),
};
