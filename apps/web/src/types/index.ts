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
}

export interface DeceptionCampaign {
  id: string;
  tenant_id: string;
  name: string;
  objective: string;
  status: string;
  version: number;
  effectiveness_score: number;
  created_at: string;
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
  created_at: string;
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
  status: string;
  analyst_notes: string;
  created_at: string;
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
