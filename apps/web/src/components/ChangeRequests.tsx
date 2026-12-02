import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { apiFetch } from "../lib/api";
import { timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import { Badge, type BadgeVariant, Button, Card, CardHeader } from "./ui/primitives";

export interface ChangeRequest {
  id: string;
  kind: string;
  kind_text: string;
  summary: string;
  status: "pending" | "executed" | "rejected" | "expired" | "failed" | "withdrawn";
  required: number;
  approvals: number;
  votes: Array<{ email: string; decision: string; comment: string; at: string }>;
  requested_by: string;
  requested_by_email: string;
  result: string;
  created_at: string;
  expires_at: string;
}
const STATUS: Record<ChangeRequest["status"], BadgeVariant> = { pending: "accent", executed: "success", rejected: "critical", expired: "neutral", failed: "critical", withdrawn: "neutral" };

export function useChangeRequests() {
  return useQuery({ queryKey: ["change-requests"], queryFn: () => apiFetch<{ items: ChangeRequest[]; pending: number; platform_required: number }>("/change-requests"), refetchInterval: 30_000 });
}

/** Toast for an action that may have become a change request (HTTP 202 with change_request). Returns true if it did. */
export function announceIfRequested(result: unknown): boolean {
  const cr = (result as { change_request?: ChangeRequest } | null)?.change_request;
  if (!cr) return false;
  toast.success("Sent for approval", `${cr.required - cr.approvals} more administrator${cr.required - cr.approvals === 1 ? "" : "s"} must approve: ${cr.kind_text}.`);
  return true;
}

/** Small line shown next to a control when a change of that kind is waiting for approval. */
export function PendingChangeNote({ kind }: { kind: string }) {
  const q = useChangeRequests();
  const cr = q.data?.items.find((c) => c.kind === kind && c.status === "pending");
  if (!cr) return null;
  return (
    <p className="mt-2 flex items-center gap-1.5 text-[12.5px] text-[var(--accent-primary)]">
      <ShieldCheck className="h-3.5 w-3.5" /> Waiting for approval ({cr.approvals} of {cr.required}): {cr.summary}
    </p>
  );
}

export function ChangeRequestsCard({ userId }: { userId?: string }) {
  const qc = useQueryClient();
  const q = useChangeRequests();
  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      apiFetch<ChangeRequest>(`/change-requests/${id}/decide`, { method: "POST", body: JSON.stringify({ decision }) }),
    meta: { errorMessage: "Couldn't record the decision" },
    onSuccess: (cr) => {
      toast.success(cr.status === "executed" ? "Change applied" : cr.status === "rejected" ? "Change rejected"
        : cr.status === "withdrawn" ? "Request withdrawn" : "Approval recorded",
        cr.result || cr.summary);
      ["change-requests", "autopilot", "learning", "approval-policy"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  const items = q.data?.items ?? [];
  return (
    <Card className="p-5">
      <CardHeader
        title="Changes awaiting approval"
        description={`Sensitive platform changes need ${q.data?.platform_required ?? 1} administrator${(q.data?.platform_required ?? 1) === 1 ? "" : "s"}. The requester counts as the first; one rejection cancels; requests expire after 72 hours.`}
      />
      {items.length === 0 ? (
        <p className="text-[13px] text-[var(--text-muted)]">
          {(q.data?.platform_required ?? 1) > 1 ? "Nothing waiting." : "Four-eyes is off: raise “Platform changes” in the approval policy to require a second administrator."}
        </p>
      ) : (
        <ul className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
          {items.slice(0, 10).map((c) => (
            <li key={c.id} className="grid grid-cols-[1fr_auto] items-start gap-3 py-2.5 text-[13px]">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={STATUS[c.status]} className="capitalize">{c.status}</Badge>
                  <span className="font-medium">{c.kind_text}</span>
                  <span className="text-[12px] text-[var(--text-muted)]">{c.approvals} of {c.required}, by {c.requested_by_email}, {timeAgo(c.created_at)}</span>
                </div>
                <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">{c.summary}</p>
                {c.result && <p className="text-[12px] text-[var(--text-muted)]">{c.result}</p>}
              </div>
              {c.status === "pending" && (
                c.requested_by === userId ? (
                  <Button size="sm" variant="secondary" onClick={() => decide.mutate({ id: c.id, decision: "rejected" })} disabled={decide.isPending}>Withdraw</Button>
                ) : (
                  <div className="flex gap-1.5">
                    <Button size="sm" variant="secondary" onClick={() => decide.mutate({ id: c.id, decision: "rejected" })} disabled={decide.isPending}>Reject</Button>
                    <Button size="sm" onClick={() => decide.mutate({ id: c.id, decision: "approved" })} disabled={decide.isPending}>Approve</Button>
                  </div>
                )
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
