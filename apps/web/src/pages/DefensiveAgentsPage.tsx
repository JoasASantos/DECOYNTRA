import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Check, Clock3, ShieldCheck, Sparkles, Undo2, X } from "lucide-react";
import { apiFetch } from "../lib/api";
import { apiTime, formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { DefensiveRecommendation } from "../types";
import { announceIfRequested } from "../components/ChangeRequests";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Field, Modal, Segmented, Select, Skeleton, Textarea } from "../components/ui/primitives";

interface CortexAgentsResponse {
  provider_config: { provider: string; model: string; token_budget: number; mode: string; llm_configured: boolean };
  agents: Array<{ name: string; role: string; allowed_tools: string[]; token_budget: number; timeout_seconds: number; status: string }>;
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

type Queue = "pending" | "approved" | "rejected";

function riskVariant(level: string) {
  return level === "critical" ? "critical" : level === "high" ? "warning" : level === "medium" ? "accent" : "neutral";
}

const RISKS = ["low", "medium", "high", "critical"] as const;

function ApprovalPolicyButton() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["approval-policy"], queryFn: () => apiFetch<{ required: Record<string, number> }>("/approvals/policy") });
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<Record<string, number>>({});
  const save = useMutation({
    mutationFn: () => apiFetch("/approvals/policy", { method: "PUT", body: JSON.stringify(draft) }),
    meta: { errorMessage: "Couldn't save the policy (administrators only)" },
    onSuccess: (r) => {
      if (!announceIfRequested(r)) toast.success("Approval policy saved");
      setOpen(false);
      ["approval-policy", "approvals", "change-requests"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  const req = q.data?.required;
  return (
    <>
      <Button size="sm" variant="ghost" onClick={() => { setDraft(req ?? {}); setOpen(true); }}>
        Approvers: {req ? RISKS.map((r) => req[r]).join("/") : "…"}
      </Button>
      <Modal open={open} onClose={() => setOpen(false)} title="Who must approve"
        description="Distinct people required before an action of each risk level runs. One rejection stops it."
        footer={<><Button variant="secondary" onClick={() => setOpen(false)}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending}>Save policy</Button></>}>
        <div className="grid grid-cols-2 gap-3">
          {RISKS.map((r) => (
            <Field key={r} label={`${r[0].toUpperCase()}${r.slice(1)} risk`}>
              <Select value={draft[r] ?? 1} onChange={(e) => setDraft({ ...draft, [r]: Number(e.target.value) })}>
                {[1, 2, 3].map((n) => <option key={n} value={n}>{n} {n === 1 ? "person" : "people"}</option>)}
              </Select>
            </Field>
          ))}
          <div className="col-span-2">
            <Field label="Platform changes" hint="Autopilot to auto, activating a model, lowering any of these numbers.">
              <Select value={draft.platform ?? 1} onChange={(e) => setDraft({ ...draft, platform: Number(e.target.value) })}>
                {[1, 2, 3].map((n) => <option key={n} value={n}>{n} {n === 1 ? "administrator (no four-eyes)" : "administrators"}</option>)}
              </Select>
            </Field>
          </div>
        </div>
      </Modal>
    </>
  );
}

function RecommendationCard({ rec }: { rec: DefensiveRecommendation }) {
  const qc = useQueryClient();
  const [pending, setPending] = useState<"approved" | "rejected" | null>(null);
  const [comment, setComment] = useState("");
  const decide = useMutation({
    mutationFn: (decision: "approved" | "rejected") =>
      apiFetch(`/approvals/${rec.id}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision, comment: comment.trim() || "Reviewed in the Defensive agents console" }),
      }),
    meta: { errorMessage: "Couldn't record the decision" },
    onSuccess: (d, decision) => {
      const r = d as { approval_status: string; approvals: number; required_approvals: number };
      if (decision === "approved" && r.approval_status === "pending")
        toast.success("Approval recorded", `${r.required_approvals - r.approvals} more needed from a different person`);
      else toast.success(decision === "approved" ? "Approved" : "Rejected", rec.title);
      setPending(null);
      setComment("");
      ["approvals", "command-center"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  const expired = apiTime(rec.expires_at) < Date.now();

  return (
    <article className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5 text-[12.5px] text-[var(--text-muted)]">
            <Badge variant={riskVariant(rec.risk_level)} className="capitalize">
              {rec.risk_level} risk
            </Badge>
            <Badge className="font-mono">{rec.action_type}</Badge>
            {(rec.required_approvals ?? 1) > 1 && (
              <Badge variant={rec.approval_status === "approved" ? "success" : "accent"}>
                {rec.approvals ?? 0} of {rec.required_approvals} approvals
              </Badge>
            )}
            <span>
              proposed by {rec.agent_name}, {timeAgo(rec.created_at)}
            </span>
          </div>
          <h3 className="mt-2 text-[14.5px] font-semibold">{rec.title}</h3>
          <p className="mt-1 max-w-[80ch] text-[13px] text-[var(--text-muted)]">{rec.rationale}</p>
          {(rec.votes?.length ?? 0) > 0 && (
            <p className="mt-1.5 text-[12px] text-[var(--text-muted)]">
              {rec.votes!.map((v) => `${v.decision === "approved" ? "Approved" : "Rejected"} by ${v.email}`).join(", ")}
            </p>
          )}
        </div>
        {rec.approval_status === "pending" && (
          <div className="flex shrink-0 gap-2">
            <Button size="sm" variant="secondary" disabled={decide.isPending} onClick={() => setPending("rejected")}>
              <X className="h-3.5 w-3.5" /> Reject
            </Button>
            <Button size="sm" disabled={decide.isPending || expired} onClick={() => setPending("approved")}>
              <Check className="h-3.5 w-3.5" /> Approve
            </Button>
          </div>
        )}
      </div>

      <dl className="mt-3 grid gap-3 border-t border-[var(--border-subtle)] pt-3 text-[12.5px] md:grid-cols-3">
        <div>
          <dt className="text-[var(--text-muted)]">Before it runs</dt>
          <dd className="mt-1 space-y-0.5">
            {rec.preconditions.length ? rec.preconditions.map((p, i) => <div key={i}>{p}</div>) : <div>No preconditions</div>}
          </dd>
        </div>
        <div>
          <dt className="flex items-center gap-1 text-[var(--text-muted)]">
            <Undo2 className="h-3 w-3" /> How to undo it
          </dt>
          <dd className="mt-1">{rec.rollback_strategy}</dd>
        </div>
        <div>
          <dt className="flex items-center gap-1 text-[var(--text-muted)]">
            <ShieldCheck className="h-3 w-3" /> Policy check
          </dt>
          <dd className="mt-1 space-y-0.5">
            {rec.policy_reasons.map((r, i) => (
              <div key={i}>{r}</div>
            ))}
            <div className="flex items-center gap-1 text-[var(--text-muted)]" title={formatDateTime(rec.expires_at)}>
              <Clock3 className="h-3 w-3" /> {expired ? "Expired" : `Expires ${formatDateTime(rec.expires_at)}`}
            </div>
          </dd>
        </div>
      </dl>

      <Modal
        open={!!pending}
        onClose={() => setPending(null)}
        size="sm"
        tone={pending === "rejected" ? "danger" : "default"}
        title={pending === "approved" ? "Approve this action?" : "Reject this action?"}
        description={rec.title}
        footer={
          <>
            <Button variant="secondary" onClick={() => setPending(null)}>
              Cancel
            </Button>
            <Button onClick={() => pending && decide.mutate(pending)} disabled={decide.isPending}>
              {pending === "approved" ? "Approve" : "Reject"}
            </Button>
          </>
        }
      >
        <label className="block space-y-1.5">
          <span className="text-[12.5px] text-[var(--text-muted)]">Comment for the audit log</span>
          <Textarea
            rows={3}
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            className="font-sans text-[13px]"
            placeholder={pending === "approved" ? "Why this is safe to run" : "Why this should not run"}
          />
        </label>
        {pending === "approved" && (
          <p className="mt-2 text-[12.5px] text-[var(--text-muted)]">Undo: {rec.rollback_strategy}</p>
        )}
      </Modal>
    </article>
  );
}

export function DefensiveAgentsPage() {
  const qc = useQueryClient();
  const [queue, setQueue] = useState<Queue>("pending");
  const cortexQ = useQuery({ queryKey: ["cortex-agents"], queryFn: () => apiFetch<CortexAgentsResponse>("/cortex/agents") });
  const approvalsQ = useQuery({ queryKey: ["approvals"], queryFn: () => apiFetch<DefensiveRecommendation[]>("/approvals") });

  const analyze = useMutation({
    mutationFn: () => apiFetch("/cortex/analyze", { method: "POST", body: JSON.stringify({ agent_name: "Response Planning Agent" }) }),
    meta: { successMessage: "New recommendations are ready for review", errorMessage: "The agents couldn't produce recommendations" },
    onSuccess: () => ["cortex-agents", "approvals", "command-center"].forEach((k) => qc.invalidateQueries({ queryKey: [k] })),
  });

  const approvals = approvalsQ.data ?? [];
  const counts = {
    pending: approvals.filter((a) => a.approval_status === "pending").length,
    approved: approvals.filter((a) => a.approval_status === "approved").length,
    rejected: approvals.filter((a) => a.approval_status === "rejected").length,
  };
  const visible = approvals.filter((a) => a.approval_status === queue);
  const cfg = cortexQ.data?.provider_config;

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[var(--radius-inner)] bg-[var(--accent-soft)]">
              <Bot className="h-5 w-5 text-[var(--accent-primary)]" />
            </div>
            <div>
              <h2 className="text-[15px] font-semibold">Defensive agents propose, you decide</h2>
              <p className="mt-0.5 max-w-[70ch] text-[13px] text-[var(--text-muted)]">
                CORTEX agents read your detections and propose responses. Nothing runs until it passes the policy engine and a
                person approves it.
              </p>
              {cfg && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <Badge>{cfg.llm_configured ? cfg.provider : "Deterministic rules"}</Badge>
                  {cfg.llm_configured && <Badge className="font-mono">{cfg.model}</Badge>}
                  <Badge>{cfg.token_budget.toLocaleString()} token budget</Badge>
                </div>
              )}
            </div>
          </div>
          <Button onClick={() => analyze.mutate()} disabled={analyze.isPending}>
            <Sparkles className="h-4 w-4" /> {analyze.isPending ? "Analysing detections…" : "Ask for recommendations"}
          </Button>
        </div>
      </Card>

      <Card className="p-5">
        <CardHeader
          title="Approval queue"
          description="Every proposal shows what it needs, how to undo it, and why policy allowed it."
          actions={
            <div className="flex flex-wrap items-center gap-2">
            <ApprovalPolicyButton />
            <Segmented
              label="Approval queue"
              value={queue}
              onChange={setQueue}
              options={[
                { value: "pending", label: "Waiting", count: counts.pending },
                { value: "approved", label: "Approved", count: counts.approved },
                { value: "rejected", label: "Rejected", count: counts.rejected },
              ]}
            />
            </div>
          }
        />
        {approvalsQ.error ? (
          <ErrorState error={approvalsQ.error} onRetry={() => approvalsQ.refetch()} />
        ) : approvalsQ.isLoading ? (
          <Skeleton className="h-32" />
        ) : visible.length === 0 ? (
          <EmptyState
            icon={ShieldCheck}
            title={queue === "pending" ? "Nothing is waiting for you" : `No ${queue} proposals`}
            action={
              queue === "pending" ? (
                <Button size="sm" variant="secondary" onClick={() => analyze.mutate()} disabled={analyze.isPending}>
                  <Sparkles className="h-3.5 w-3.5" /> Ask for recommendations
                </Button>
              ) : undefined
            }
          >
            {queue === "pending" ? "Ask the agents to review current detections and propose responses." : undefined}
          </EmptyState>
        ) : (
          <div className="space-y-3">
            {visible.map((rec) => (
              <RecommendationCard key={rec.id} rec={rec} />
            ))}
          </div>
        )}
      </Card>

      <div className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
        <Card className="p-5">
          <CardHeader title="Agents" description="Each agent can only use the tools listed, within its budget and timeout." />
          {cortexQ.isLoading ? (
            <Skeleton className="h-40" />
          ) : (
            <ul className="divide-y divide-[var(--border-subtle)]">
              {cortexQ.data?.agents.map((ag) => (
                <li key={ag.name} className="py-3 first:pt-0 last:pb-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13.5px] font-medium">{ag.name}</span>
                    <span className="text-[12px] text-[var(--text-muted)]">
                      {ag.token_budget.toLocaleString()} tokens, {ag.timeout_seconds}s
                    </span>
                  </div>
                  <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">{ag.role}</p>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {ag.allowed_tools.map((t) => (
                      <code key={t} className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[11px]">
                        {t}
                      </code>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card className="p-5">
          <CardHeader title="Recent runs" description="Every agent call is logged with latency and output validation." />
          {(cortexQ.data?.execution_history.length ?? 0) === 0 ? (
            <p className="text-[13px] text-[var(--text-muted)]">No runs yet.</p>
          ) : (
            <ul className="space-y-2">
              {cortexQ.data!.execution_history.slice(0, 10).map((run) => (
                <li key={run.id} className="flex items-center gap-3 text-[13px]">
                  <span
                    className="h-1.5 w-1.5 shrink-0 rounded-full"
                    style={{ background: run.status === "completed" && run.output_schema_valid ? "var(--ok)" : "var(--heat-2)" }}
                  />
                  <span className="min-w-0 flex-1 truncate">{run.agent_name}</span>
                  <span className="tabular text-[12px] text-[var(--text-muted)]">{run.latency_ms} ms</span>
                  {!run.output_schema_valid && <Badge variant="critical">invalid output</Badge>}
                  <span className="w-20 text-right text-[12px] text-[var(--text-muted)]">{timeAgo(run.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}
