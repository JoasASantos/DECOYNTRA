import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Check, Play, ShieldCheck, X } from "lucide-react";
import { apiFetch } from "../lib/api";
import type { DefensiveRecommendation } from "../types";
import { Badge, Button, Card } from "../components/ui/primitives";

interface CortexAgentsResponse {
  provider_config: {
    provider: string;
    model: string;
    token_budget: number;
    mode: string;
    llm_configured: boolean;
  };
  agents: Array<{
    name: string;
    role: string;
    allowed_tools: string[];
    token_budget: number;
    timeout_seconds: number;
    status: string;
  }>;
  execution_history: Array<{
    id: string;
    agent_name: string;
    provider: string;
    model: string;
    latency_ms: number;
    status: string;
    output_schema_valid: boolean;
    created_at: string;
  }>;
}

export function DefensiveAgentsPage() {
  const queryClient = useQueryClient();

  const { data: cortex } = useQuery({
    queryKey: ["cortex-agents"],
    queryFn: () => apiFetch<CortexAgentsResponse>("/cortex/agents"),
  });

  const { data: approvals = [] } = useQuery({
    queryKey: ["approvals"],
    queryFn: () => apiFetch<DefensiveRecommendation[]>("/approvals"),
  });

  const analyzeMutation = useMutation({
    mutationFn: () =>
      apiFetch("/cortex/analyze", {
        method: "POST",
        body: JSON.stringify({ agent_name: "Response Planning Agent" }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["cortex-agents"] });
      queryClient.invalidateQueries({ queryKey: ["approvals"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
  });

  const decideMutation = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      apiFetch(`/approvals/${id}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision, comment: "Reviewed in Defensive Agents console" }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
  });

  return (
    <div className="space-y-6">
      {/* Provider Config + Trigger */}
      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Bot className="h-5 w-5 text-[var(--accent-primary)]" />
              <h2 className="text-sm font-semibold">CORTEX Defensive Orchestrator (Recommendation-Only)</h2>
            </div>
            <p className="mt-1 text-xs text-[var(--text-muted)]">
              Provider: <span className="font-mono font-medium">{cortex?.provider_config.provider ?? "deterministic"}</span>{" "}
              · Model: <span className="font-mono">{cortex?.provider_config.model}</span> · Token Budget:{" "}
              <span className="font-mono">{cortex?.provider_config.token_budget}</span>
            </p>
          </div>
          <Button onClick={() => analyzeMutation.mutate()} disabled={analyzeMutation.isPending}>
            <Play className="h-4 w-4" />
            {analyzeMutation.isPending ? "Analyzing..." : "Generate Defensive Recommendations"}
          </Button>
        </div>
      </Card>

      {/* Approval Queue */}
      <Card className="p-5">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[var(--accent-primary)]" />
            <h2 className="text-sm font-semibold">Policy-Validated Human Approval Queue ({approvals.length})</h2>
          </div>
          <Badge variant="accent">Policy Engine Enforced</Badge>
        </div>

        <div className="space-y-3">
          {approvals.map((rec) => (
            <div key={rec.id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <Badge variant={rec.approval_status === "approved" ? "success" : rec.approval_status === "rejected" ? "critical" : "warning"}>
                      {rec.approval_status}
                    </Badge>
                    <Badge variant="neutral">{rec.action_type}</Badge>
                    <span className="text-[11px] text-[var(--text-muted)]">by {rec.agent_name}</span>
                  </div>
                  <div className="mt-2 text-sm font-semibold">{rec.title}</div>
                  <p className="mt-1 text-[var(--text-muted)]">{rec.rationale}</p>
                  <div className="mt-2 text-[11px] text-[var(--text-muted)]">
                    <span className="font-semibold">Rollback:</span> {rec.rollback_strategy}
                  </div>
                </div>

                {rec.approval_status === "pending" && (
                  <div className="flex items-center gap-2">
                    <Button size="sm" onClick={() => decideMutation.mutate({ id: rec.id, decision: "approved" })}>
                      <Check className="h-3.5 w-3.5" /> Approve
                    </Button>
                    <Button size="sm" variant="danger" onClick={() => decideMutation.mutate({ id: rec.id, decision: "rejected" })}>
                      <X className="h-3.5 w-3.5" /> Reject
                    </Button>
                  </div>
                )}
              </div>
            </div>
          ))}
          {approvals.length === 0 && (
            <p className="py-6 text-center text-xs text-[var(--text-muted)]">
              No proposed defensive recommendations yet. Run CORTEX analysis above.
            </p>
          )}
        </div>
      </Card>

      {/* 8 Specialized Agents */}
      <Card className="p-5">
        <h2 className="mb-3 text-sm font-semibold">Specialized Defensive Agent Registry (8 Agents)</h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
          {cortex?.agents.map((ag) => (
            <div key={ag.name} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-xs">
              <div className="font-semibold">{ag.name}</div>
              <p className="mt-1 text-[11px] text-[var(--text-muted)]">{ag.role}</p>
              <div className="mt-2 flex flex-wrap gap-1">
                {ag.allowed_tools.map((t) => (
                  <span key={t} className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10px]">
                    {t}
                  </span>
                ))}
              </div>
              <div className="mt-2 text-[10px] text-[var(--text-muted)]">
                Budget: {ag.token_budget} tok · Timeout: {ag.timeout_seconds}s
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
