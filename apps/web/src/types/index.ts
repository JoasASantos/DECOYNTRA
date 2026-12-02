export type UserRole = "administrator" | "operator" | "analyst" | "viewer";

export interface AuthUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
}

export interface DeceptionTemplate {
  template_id: string;
  name: string;
  category: string;
  version: string;
  description: string;
  default_endpoint_prefix: string;
  tags: string[];
  mitre_lures: string[];
  routes: string[];
  asset_type?: string;
  source?: "builtin" | "custom";
  dynamic?: boolean;
  parameters?: TemplateParameter[];
}

export interface TemplateParameter {
  key: string;
  label: string;
  default: string;
  max_length: number;
}

export interface TemplateRoute {
  status: number;
  content_type: string;
  body: unknown;
  event: string;
}

export interface TemplateManifest {
  schema?: string;
  name: string;
  category: string;
  description: string;
  endpoint_prefix: string;
  tags: string[];
  mitre: string[];
  parameters: TemplateParameter[];
  routes: Record<string, TemplateRoute>;
}

export interface TemplateUsage {
  lures: number;
  live: number;
  interactions: number;
  sessions: number;
  detections: number;
  sessions_per_lure: number;
}

export interface StudioTemplate {
  template_id: string;
  name: string;
  category: string;
  asset_type: string;
  description: string;
  version: string;
  status: "draft" | "published" | "archived";
  source: "builtin" | "custom";
  dynamic: boolean;
  has_draft: boolean;
  based_on?: string | null;
  tags: string[];
  mitre_lures: string[];
  routes: string[];
  usage: TemplateUsage;
  updated_at?: string;
}

export interface StudioList {
  templates: StudioTemplate[];
  asset_types: Array<{ id: string; label: string; categories: string[] }>;
  custom_categories: string[];
}

export interface TemplateTestResult {
  ok: boolean;
  checks: Array<{ check: string; ok: boolean; detail: string }>;
  warnings: string[];
  digest: string | null;
  routes: Array<{ path: string; status: number; content_type: string; event: string; bytes: number }>;
}

export interface TemplateVersion {
  version: number;
  state: "draft" | "published" | "superseded";
  sha256: string;
  change_note: string;
  created_at: string;
  published_at: string | null;
  tested: boolean;
  test_ok: boolean;
  manifest?: TemplateManifest;
  test?: TemplateTestResult | null;
}

export interface StudioDetail {
  template_id: string;
  source: "builtin" | "custom";
  status: "draft" | "published" | "archived";
  dynamic: boolean;
  name: string;
  based_on?: string | null;
  published_version?: number | null;
  manifest?: TemplateManifest;
  versions: TemplateVersion[];
  draft: TemplateVersion | null;
  published: TemplateVersion | null;
  diff: { fields: string[]; added_routes: string[]; removed_routes: string[]; changed_routes: string[] } | null;
}

export interface ManifestValidation {
  ok: boolean;
  errors: string[];
  warnings: string[];
}

export interface CampaignCriterion {
  metric: string;
  target: number;
}

export interface CampaignSummary {
  lures: number;
  live_lures: number;
  interactions: number;
  sessions: number;
  detections: number;
}

export interface DeceptionCampaign {
  id: string;
  tenant_id: string;
  name: string;
  objective: string;
  status: "draft" | "active" | "paused" | "completed" | string;
  version: number;
  effectiveness_score: number;
  created_at: string;
  goals?: string[];
  scope?: { zones?: string[]; environments?: string[]; notes?: string };
  success_criteria?: CampaignCriterion[];
  owner?: string;
  starts_at?: string | null;
  ends_at?: string | null;
  launched_at?: string | null;
  closed_at?: string | null;
  closing_note?: string;
  period_ended?: boolean;
  summary?: CampaignSummary;
}

export interface CampaignReport {
  report: { version: string; generated_at: string; start: string; end: string; final: boolean };
  campaign: DeceptionCampaign;
  headline: CampaignSummary & { high_confidence: number; effectiveness: number; time_to_first_detection_hours: number | null };
  detections: { by_severity: Record<string, number>; triaged: number; false_positives: number; false_positive_rate_pct: number | null };
  signals: {
    rules: Array<{ rule_id: string; title: string; count: number }>;
    techniques: Array<{ technique_id: string; count: number }>;
    agent_frameworks: Array<{ framework: string; count: number }>;
  };
  correlation: { sessions_on_multiple_lures: number; sessions_reusing_bait: number; sessions_engaged_by_counter_agent: number };
  coverage: { scope_zones: string[]; covered_zones: string[]; missing_zones: string[]; lure_zones: string[] };
  lures: Array<{ id: string; name: string; template_id: string; zone: string; state: string; sessions: number }>;
  criteria: Array<CampaignCriterion & { label: string; direction: "min" | "max"; unit: string; observed: number | null; status: "met" | "not_met" | "pending" | "unknown" }>;
  criteria_summary: { met: number; not_met: number; pending: number; unknown: number };
  limitations: string[];
}

export interface CampaignDetail extends DeceptionCampaign {
  report: CampaignReport;
  lures: DeceptionAsset[];
}

export interface CampaignOptions {
  goals: Array<{ id: string; label: string }>;
  metrics: Array<{ id: string; label: string; direction: "min" | "max"; unit: string }>;
}

export interface DeceptionAsset {
  id: string;
  tenant_id: string;
  campaign_id: string | null;
  name: string;
  asset_type: string;
  template_id: string;
  deployment_location: string;
  endpoint_path: string;
  risk_context: string;
  health_status: string;
  isolation_status: string;
  lifecycle_status: string;
  config_version: number;
  tags: string[];
  sensor_id: string;
  interaction_count: number;
  last_interaction_at: string | null;
  counter_agent?: CounterAgentConfig;
  template_version?: number | null;
  template_params?: Record<string, string>;
  created_at: string;
}

export interface CounterAgentConfig {
  mode: "observe" | "engage";
  trigger_tier: "T1" | "T2";
  tarpit: boolean;
  tarpit_base_ms: number;
  tarpit_max_ms: number;
  maze: boolean;
  canaries: boolean;
  behavior_trigger?: boolean;
  workers?: boolean;
  divert?: boolean;
  divert_ttl_minutes?: number;
}

export interface CounterAgentSummary {
  engaged_sessions: number;
  engaged_requests: number;
  time_burned_seconds: number;
  maze_pages_served: number;
  canaries_issued: number;
  canaries_reused: number;
  tactics: Record<string, number>;
}

export interface CodePlacement {
  id: string;
  connector_id: string;
  repository: string;
  kind: string;
  kind_label: string;
  path: string;
  base_branch: string;
  branch: string;
  lure_asset_id: string | null;
  pr_number: number | null;
  pr_url: string | null;
  status: "pending" | "pr_open" | "merged" | "closed" | "failed";
  last_error: string;
  created_at: string;
  updated_at: string;
  canary_uses: number;
}

export interface TelemetryEvent {
  event_id: string;
  asset_id: string;
  asset_name?: string;
  session_id: string;
  sensor_id?: string;
  source_ip: string;
  event_category: string;
  event_action: string;
  severity: "low" | "medium" | "high" | "critical";
  detection_confidence: number;
  mitre_techniques: string[];
  redacted_payload: Record<string, unknown>;
  /** REST returns full hits; the live WebSocket frame carries signature IDs only. */
  agent_signature_hits?: Array<SignatureHit | string>;
  occurred_at: string;
}

export interface SentinelAlert {
  id: string;
  asset_id: string;
  session_id: string;
  rule_id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  risk_score: number;
  confidence: number;
  observed_facts: string[];
  inferred_objectives: Array<{ hypothesis: string; confidence: string; note: string }>;
  mitre_mappings: string[];
  explanation: string;
  agent_framework?: string | null;
  agent_attribution?: AgentAttribution | null;
  behavior?: BehaviorProfile | null;
  recommended_adaptations?: Adaptation[];
  status: string;
  analyst_notes: string;
  created_at: string;
}

// ---------------------------------------------------------------- Behaviour and adaptation
export type BehaviorLabel = "llm_agent_likely" | "automated_scanner" | "scripted_automation" | "human_likely" | "inconclusive";

export interface BehaviorEvidence {
  feature: string;
  value: string;
  supports: BehaviorLabel;
  weight: number;
  note: string;
}

export interface BehaviorProfile {
  session_id: string;
  label: BehaviorLabel;
  label_text: string;
  confidence: number;
  scores: Partial<Record<BehaviorLabel, number>>;
  features: Record<string, number>;
  evidence: BehaviorEvidence[];
  sample_size: number;
  model_version: string;
  analyst_label: BehaviorLabel | null;
  analyst_note: string;
  updated_at: string | null;
}

export interface Adaptation {
  id: string;
  title: string;
  rationale: string;
  expected_effect: string;
  priority: "high" | "medium" | "low";
  action: null | { type: "set_counter_agent"; asset_id: string; config: Record<string, unknown> } | { type: "open_integrations" };
}

export type AdaptationVerdict = "improved" | "no_change" | "worse" | "insufficient_data";

export interface AdaptationWindowMetrics {
  requests: number;
  sessions: number;
  agent_sessions: number;
  time_burned_per_agent_session_s: number;
  requests_per_agent_session: number;
  followed_links_per_agent_session: number;
  maze_pages: number;
  canaries_issued: number;
  canary_reuses: number;
  detections: number;
  detection_rate: number;
}

export interface AdaptationRecord {
  id: string;
  asset_id: string;
  asset_name: string | null;
  kind: string;
  source: "recommendation" | "manual" | "revert" | "auto";
  recommendation_id: string | null;
  title: string;
  before: Record<string, unknown>;
  after: Record<string, unknown>;
  applied_at: string;
  reverted_at: string | null;
  measurement: {
    status: "measuring" | "measured" | "reverted";
    verdict: AdaptationVerdict;
    reason: string;
    caveat: string;
    primary_metric: keyof AdaptationWindowMetrics;
    window: { start: string; applied: string; end: string; hours: number; progress: number };
    before: AdaptationWindowMetrics;
    after: AdaptationWindowMetrics;
    deltas: Partial<Record<keyof AdaptationWindowMetrics, number | null>>;
  };
}

// ---------------------------------------------------------------- Offensive AI agent intelligence
export type SignatureTier = "T1" | "T2" | "T3";

export interface AgentAttribution {
  is_known_agent: boolean;
  attributed_framework: string | null;
  best_tier: SignatureTier | null;
  confidence: number;
  candidate_frameworks: Array<{ framework: string; score: number }>;
  mitre: string[];
  hit_count: number;
}

export interface SignatureHit {
  signature_id: string;
  tier: SignatureTier;
  attribution: string;
  confidence: number;
  frameworks: string[];
  kind: string;
  field: string;
  mitre: string[];
  description: string;
  evidence: string;
}

export interface AgentSignature {
  id: string;
  source: string;
  frameworks: string[];
  tier: SignatureTier;
  attribution: string;
  confidence: number;
  kind: string;
  mitre: string[];
  field: string;
  op: string;
  nocase: boolean;
  value: string;
  description: string;
  stage: string;
  reference: string;
}

export interface SignatureStats {
  total: number;
  by_tier: Record<string, number>;
  by_field: Record<string, number>;
  frameworks: number;
  top_frameworks: Array<{ framework: string; signatures: number }>;
  sources: Array<{ name: string; url: string; license: string; commit?: string }>;
  generated_at: string | null;
}

export interface AttributionSummary {
  total_agent_alerts: number;
  frameworks: Array<{
    framework: string;
    alerts: number;
    sessions: number;
    first_seen: string;
    last_seen: string;
    mitre: string[];
  }>;
}

// ---------------------------------------------------------------- Live connectors
export interface ConnectorTypeSpec {
  name: string;
  config: string[];
  required: string[];
  secrets: string[];
  required_secrets: string[];
  capabilities: string[];
}

export interface LiveConnector {
  id: string;
  connector_type: string;
  name: string;
  enabled: boolean;
  forward_alerts: boolean;
  min_severity: "low" | "medium" | "high" | "critical";
  config: Record<string, unknown>;
  secrets_configured: string[];
  taxii_token_configured: boolean;
  last_status: string;
  last_error: string;
  last_dispatch_at: string | null;
  queue: { pending: number; delivered: number; dead: number };
  created_at: string;
  updated_at: string;
  taxii?: { discovery_url: string; api_root: string; username: string; password: string; note: string };
}

export interface ConnectorDeliveryItem {
  id: string;
  status: "pending" | "delivered" | "dead";
  attempts: number;
  last_error: string;
  next_attempt_at: string | null;
  created_at: string;
  delivered_at: string | null;
  alert: { id: string; rule_id: string; title: string; severity: string; agent_framework: string | null };
}

export interface ConnectorActionResult {
  ok: boolean;
  connector: string;
  detail: string;
  status_code?: number | null;
  sent?: number;
  received?: number;
  imported?: number;
}

export interface DefensiveRecommendation {
  id: string;
  source_module: string;
  agent_name: string;
  action_type: string;
  target_asset_id: string | null;
  title: string;
  rationale: string;
  scope: Record<string, unknown>;
  preconditions: string[];
  rollback_strategy: string;
  risk_level: string;
  requires_approval: boolean;
  policy_status: string;
  policy_reasons: string[];
  approval_status: string;
  required_approvals?: number;
  approvals?: number;
  votes?: Array<{ user_id: string; email: string; decision: "approved" | "rejected"; comment: string; at: string }>;
  expires_at: string;
  created_at: string;
}

export interface CommandCenterMetrics {
  kpis: {
    active_deception_assets: number;
    total_deception_assets: number;
    deception_interactions: number;
    suspicious_sessions: number;
    high_confidence_detections: number;
    active_campaigns: number;
    assets_requiring_attention: number;
    pending_defensive_approvals: number;
  };
  afi: {
    methodology_version: string;
    experimental: boolean;
    overall_score: number | null;
    measurement_confidence: number;
    unknown_weight: number;
    disclaimer: string;
    dimensions: Array<{
      key: string;
      label: string;
      weight_pct: number;
      score: number | null;
      status: "measured" | "unknown";
      evidence: string;
    }>;
  };
  sensors: Array<{ sensor_id: string; status: string; isolation: string }>;
}

export interface ModuleStatusItem {
  module: string;
  code: string;
  status: "active" | "experimental" | "planned";
  summary: string;
}

export type AutopilotMode = "off" | "dry_run" | "auto";
export type AutopilotDecisionKind = "applied" | "would_apply" | "skipped" | "kept" | "auto_reverted";

export interface AutopilotPolicy {
  mode: AutopilotMode;
  allowed: string[];
  min_confidence: number;
  cooldown_hours: number;
  daily_budget: number;
  auto_revert_on_worse: boolean;
  window_hours: number;
  excluded_asset_ids: string[];
  contain: ContainPolicy;
  updated_by: string | null;
  updated_at: string | null;
}

export interface ContainPolicy {
  enabled: boolean;
  on_canary_reuse: boolean;
  on_honeytoken: boolean;
  after_engaged_minutes: number;
  connector_ids: string[];
  allowlist: string[];
  block_non_global: boolean;
  daily_cap: number;
}

export interface AutopilotDecision {
  id: string;
  asset_id: string;
  asset_name: string | null;
  alert_id: string | null;
  recommendation_id: string;
  recommendation: string;
  decision: AutopilotDecisionKind;
  reason: string;
  adaptation_id: string | null;
  created_at: string;
}

export interface AutopilotState {
  policy: AutopilotPolicy;
  eligible: Array<{ id: string; title: string }>;
  stats: { last_24h: Partial<Record<AutopilotDecisionKind, number>>; applied_24h: number };
  decisions: AutopilotDecision[];
}

export type InventoryKind = "web_app" | "api" | "identity" | "database" | "secrets_store" | "cloud_account" | "ai_service" | "docs" | "repository";

export interface InventoryAsset {
  id: string;
  key: string;
  name: string;
  kind: InventoryKind;
  environment: "production" | "staging" | "development";
  zone: string;
  criticality: "low" | "medium" | "high" | "critical";
  internet_facing: boolean;
  owner: string;
  links: string[];
  tags: string[];
  sources: Array<{ source: string; ref: string; seen_at: string }>;
  first_seen: string;
  last_seen: string;
}

export interface PlacementAsset extends Pick<InventoryAsset, "id" | "name" | "kind" | "zone" | "environment" | "criticality" | "internet_facing" | "sources"> {
  risk: number;
  coverage: number;
  status: "covered" | "partial" | "exposed";
  covered_by: string[];
  reasons: string[];
  downstream: string[];
}

export interface Placement {
  rank: number;
  asset_id: string;
  asset_name: string;
  asset_kind: InventoryKind;
  zone: string;
  action: "deploy_lure" | "code_decoy";
  template_id: string | null;
  template_name: string | null;
  gain: number;
  gain_pct: number;
  reasons: string[];
  covers: string[];
}

export interface PlacementPlan {
  version: string;
  coverage: { before_pct: number; after_pct: number; total_risk: number; assets: number; exposed: number; partial: number; covered: number };
  assets: PlacementAsset[];
  placements: Placement[];
  method: string;
  agent_sessions_7d: number;
}

export type HoneytokenKind = "api_key" | "aws_key" | "db_url" | "login" | "jwt" | "canary";
export type HoneytokenStatus = "active" | "triggered" | "expired" | "revoked";

export interface Honeytoken {
  id: string;
  kind: HoneytokenKind;
  label: string;
  planted_in: string;
  provider: "synthetic" | "aws";
  fields: Record<string, string> & { snippet?: string };
  status: HoneytokenStatus;
  lure_asset_id: string | null;
  lure_name: string | null;
  inventory_asset_id: string | null;
  issued_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  reuse_count: number;
  last_reuse_at: string | null;
  last_reuse_ip: string | null;
  last_reuse_session: string | null;
}

export interface TimelineStep {
  at: string;
  kind: "http" | "llm" | "mcp";
  action: string;
  detail: string;
  severity: string;
  asset_id: string;
  followed_link: boolean;
  tactics: string[];
  delay_ms: number;
  canaries_issued: number;
  canary_reused: boolean;
  tools_declared: string[];
}

export interface SessionTimelineData {
  session_id: string;
  steps: TimelineStep[];
  summary: { steps: number; mcp_calls: number; prompts: number; tools_called: string[]; followed_links: number; time_burned_s: number; canaries_issued: number; canary_reused: boolean };
}

export interface AiLureSummary {
  sessions: number;
  mcp_calls: number;
  prompts: number;
  tools_called: Array<[string, number]>;
  mcp_methods: Array<[string, number]>;
  prompt_intents: Array<[string, number]>;
  mcp_clients: Array<[string, number]>;
  tools_declared_by_agents: Array<[string, number]>;
  recent_sessions: Array<{ session_id: string; mcp_calls: number; prompts: number; last_seen: string; tools: string[]; intents: string[] }>;
}
