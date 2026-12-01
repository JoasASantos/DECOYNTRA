import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, CheckCircle2, Eye, Gauge, Lightbulb, Ruler, Sparkles } from "lucide-react";
import { apiFetch } from "../lib/api";
import { apiTime, formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { NavRoute } from "../routes";
import type { Adaptation, CounterAgentSummary, DeceptionAsset, SentinelAlert } from "../types";
import { Badge, Button, Card, CardHeader, EmptyState, Modal, Skeleton, cn } from "../components/ui/primitives";

type AuditEntry = { id: string; action: string; resource_id: string; created_at: string; details: Record<string, any> };
type Grouped = Adaptation & { key: string; alerts: number; sessions: Set<string>; lastSeen: number; assetName?: string };

const PRIORITY_RANK = { high: 0, medium: 1, low: 2 };
const SILENT_DAYS = 7;

function diff(before: Record<string, unknown> | undefined, after: Record<string, unknown>) {
  return Object.keys(after).filter((k) => JSON.stringify(before?.[k]) !== JSON.stringify(after[k])).map((k) => ({ k, from: before?.[k], to: after[k] }));
}

export function AdaptiveDeceptionPage({ onNavigate }: { onNavigate: (r: NavRoute) => void }) {
  const qc = useQueryClient();
  const alertsQ = useQuery({ queryKey: ["sentinel-alerts"], queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts") });
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });
  const counterQ = useQuery({ queryKey: ["counter-agent-summary"], queryFn: () => apiFetch<CounterAgentSummary>("/intel/counter-agent/summary") });
  const auditQ = useQuery({ queryKey: ["audit-logs", "adaptations"], queryFn: () => apiFetch<AuditEntry[]>("/audit-logs?limit=500") });
  const [applying, setApplying] = useState<Grouped | null>(null);

  const assets = assetsQ.data ?? [];
  const assetById = useMemo(() => Object.fromEntries(assets.map((a) => [a.id, a])), [assets]);

  // Observe → recommend: deduplicate the per-detection recommendations into one decision each.
  const recommendations = useMemo(() => {
    const map = new Map<string, Grouped>();
    for (const al of alertsQ.data ?? []) {
      if (["resolved", "false_positive"].includes(al.status)) continue;
      for (const r of al.recommended_adaptations ?? []) {
        if (r.id === "keep-observing") continue;
        const target = r.action && "asset_id" in r.action ? r.action.asset_id : "tenant";
        const key = `${r.id}:${target}`;
        const g = map.get(key) ?? { ...r, key, alerts: 0, sessions: new Set<string>(), lastSeen: 0, assetName: assetById[target]?.name };
        g.alerts += 1;
        g.sessions.add(al.session_id);
        g.lastSeen = Math.max(g.lastSeen, apiTime(al.created_at));
        map.set(key, g);
      }
    }
    // Hide recommendations already satisfied by the lure's current configuration.
    return [...map.values()]
      .filter((g) => {
        if (g.action?.type !== "set_counter_agent") return true;
        const current = assetById[g.action.asset_id]?.counter_agent as Record<string, unknown> | undefined;
        return diff(current, g.action.config).length > 0;
      })
      .sort((a, b) => PRIORITY_RANK[a.priority] - PRIORITY_RANK[b.priority] || b.alerts - a.alerts);
  }, [alertsQ.data, assetById]);

  const applied = (auditQ.data ?? []).filter((e) => e.action === "mirage.counter_agent.updated");
  const live = assets.filter((a) => a.lifecycle_status === "deployed");
  const now = Date.now();
  const silent = live.filter((a) => !a.last_interaction_at || now - apiTime(a.last_interaction_at) > SILENT_DAYS * 86400_000);
  const effectiveness = live.length ? Math.round(((live.length - silent.length) / live.length) * 100) : null;

  const apply = useMutation({
    mutationFn: (g: Grouped) =>
      g.action?.type === "set_counter_agent"
        ? apiFetch(`/mirage/assets/${g.action.asset_id}/counter-agent`, { method: "PUT", body: JSON.stringify(g.action.config) })
        : Promise.resolve(null),
    meta: { errorMessage: "Couldn't apply the adaptation" },
    onSuccess: (_r, g) => {
      toast.success("Adaptation applied", g.title);
      setApplying(null);
      ["mirage-assets", "audit-logs", "sentinel-alerts"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  const loading = alertsQ.isLoading || assetsQ.isLoading;
  const stages = [
    { icon: Eye, label: "Observe", value: `${new Set((alertsQ.data ?? []).map((a) => a.session_id)).size} sessions` },
    { icon: Lightbulb, label: "Recommend", value: `${recommendations.length} pending` },
    { icon: CheckCircle2, label: "Apply", value: `${applied.length} applied` },
    { icon: Ruler, label: "Measure", value: `${counterQ.data?.time_burned_seconds ?? 0} s agent time burned` },
  ];

  return (
    <div className="space-y-5">
      {/* Loop strip */}
      <Card className="p-4">
        <ol className="flex flex-wrap items-center gap-2" aria-label="Adaptive loop">
          {stages.map((s, i) => (
            <li key={s.label} className="flex items-center gap-2">
              <div className="flex items-center gap-2.5 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-3 py-2">
                <s.icon className="h-4 w-4 text-[var(--accent-primary)]" />
                <div>
                  <div className="text-[12px] text-[var(--text-muted)]">{s.label}</div>
                  <div className="tabular text-[13.5px] font-medium">{loading ? "—" : s.value}</div>
                </div>
              </div>
              {i < stages.length - 1 && <ArrowRight className="h-3.5 w-3.5 text-[var(--text-muted)]" />}
            </li>
          ))}
          <li className="ml-auto flex gap-6 pl-2">
            <div>
              <div className="text-[12px] text-[var(--text-muted)]">Lures producing signal</div>
              <div className="tabular text-[20px] font-semibold">{effectiveness === null ? "—" : `${effectiveness}%`}</div>
            </div>
            <div>
              <div className="text-[12px] text-[var(--text-muted)]">Silent for {SILENT_DAYS}+ days</div>
              <div className="tabular text-[20px] font-semibold" style={{ color: silent.length ? "var(--heat-1)" : undefined }}>
                {loading ? "—" : silent.length}
              </div>
            </div>
          </li>
        </ol>
      </Card>

      <div className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
        {/* Recommendations */}
        <Card className="p-5">
          <CardHeader title="Recommended adaptations" description="Built from open detections, behaviour profiles and each lure's current setup." />
          {loading ? (
            <Skeleton className="h-40" />
          ) : recommendations.length === 0 ? (
            <EmptyState icon={Sparkles} title="Nothing to adapt right now">
              The fabric's configuration fits the activity it has seen. New detections refresh this list.
            </EmptyState>
          ) : (
            <ul className="space-y-2.5">
              {recommendations.map((r) => (
                <li key={r.key} className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={r.priority === "high" ? "critical" : r.priority === "medium" ? "warning" : "neutral"} className="capitalize">
                          {r.priority}
                        </Badge>
                        <span className="text-[14px] font-medium">{r.title}</span>
                      </div>
                      <p className="mt-1 text-[13px] text-[var(--text-muted)]">{r.rationale}</p>
                      <p className="mt-1 text-[12.5px]">
                        <span className="text-[var(--text-muted)]">Expected: </span>
                        {r.expected_effect}
                      </p>
                      <p className="mt-1.5 text-[12px] text-[var(--text-muted)]">
                        Based on {r.alerts} detection{r.alerts === 1 ? "" : "s"} across {r.sessions.size} session{r.sessions.size === 1 ? "" : "s"}, last{" "}
                        {timeAgo(new Date(r.lastSeen).toISOString())}
                      </p>
                    </div>
                    <div className="flex shrink-0 flex-col gap-1.5">
                      {r.action?.type === "set_counter_agent" && (
                        <Button size="sm" onClick={() => setApplying(r)}>
                          Apply
                        </Button>
                      )}
                      {r.action?.type === "open_integrations" && (
                        <Button size="sm" variant="secondary" onClick={() => onNavigate("integrations")}>
                          Open integrations
                        </Button>
                      )}
                      <Button size="sm" variant="ghost" onClick={() => onNavigate("adversary-intelligence")}>
                        Evidence
                      </Button>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {/* Lure effectiveness */}
        <Card className="overflow-hidden">
          <div className="flex items-center justify-between px-5 pt-5">
            <div>
              <h2 className="text-[15px] font-semibold">Lure effectiveness</h2>
              <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">Which lures produce signal and which to replace.</p>
            </div>
            <Gauge className="h-4 w-4 text-[var(--text-muted)]" />
          </div>
          {live.length === 0 ? (
            <p className="p-5 text-[13px] text-[var(--text-muted)]">No live lures.</p>
          ) : (
            <table className="mt-3 w-full text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                  <th className="px-5 py-2 font-medium">Lure</th>
                  <th className="px-3 py-2 text-right font-medium">Touches</th>
                  <th className="px-5 py-2 font-medium">Signal</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {[...live]
                  .sort((a, b) => b.interaction_count - a.interaction_count)
                  .map((a) => {
                    const isSilent = silent.includes(a);
                    return (
                      <tr key={a.id}>
                        <td className="px-5 py-2">
                          <div className="truncate font-medium">{a.name}</div>
                          <div className="text-[11.5px] text-[var(--text-muted)]">
                            {a.counter_agent?.mode === "observe" ? "observe only" : `engages ${a.counter_agent?.trigger_tier ?? "T1"}`}
                          </div>
                        </td>
                        <td className="tabular px-3 py-2 text-right">{a.interaction_count}</td>
                        <td className="px-5 py-2">
                          {isSilent ? (
                            <Badge variant="warning" title="No interaction in the last week: consider a different template or placement">
                              Silent
                            </Badge>
                          ) : (
                            <Badge variant="success">Producing</Badge>
                          )}
                        </td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      {/* Applied */}
      <Card className="p-5">
        <CardHeader title="Applied adaptations" description="Every change, who made it and what it changed. Recorded in the audit log." />
        {auditQ.isLoading ? (
          <Skeleton className="h-16" />
        ) : applied.length === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">No adaptations applied yet.</p>
        ) : (
          <ul className="divide-y divide-[var(--border-subtle)]">
            {applied.slice(0, 20).map((e) => {
              const changes = diff(e.details?.previous ?? undefined, e.details?.current ?? {});
              return (
                <li key={e.id} className="flex flex-wrap items-center gap-3 py-2.5 text-[13px]">
                  <CheckCircle2 className="h-3.5 w-3.5 text-[var(--ok)]" />
                  <span className="font-medium">{assetById[e.resource_id]?.name ?? "Lure"}</span>
                  <span className="flex flex-wrap gap-1.5">
                    {changes.length === 0 ? (
                      <span className="text-[var(--text-muted)]">no effective change</span>
                    ) : (
                      changes.map((c) => (
                        <code key={c.k} className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[11.5px]">
                          {c.k}: {String(c.from ?? "—")} → {String(c.to)}
                        </code>
                      ))
                    )}
                  </span>
                  <span className="ml-auto text-[12px] text-[var(--text-muted)]" title={formatDateTime(e.created_at)}>
                    {timeAgo(e.created_at)}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </Card>

      {applying && applying.action?.type === "set_counter_agent" && (
        <Modal
          open
          onClose={() => setApplying(null)}
          size="sm"
          title="Apply this adaptation?"
          description={applying.title}
          footer={
            <>
              <Button variant="secondary" onClick={() => setApplying(null)}>
                Cancel
              </Button>
              <Button onClick={() => apply.mutate(applying)} disabled={apply.isPending}>
                {apply.isPending ? "Applying…" : "Apply"}
              </Button>
            </>
          }
        >
          <div className="space-y-1.5 text-[13px]">
            {diff(assetById[applying.action.asset_id]?.counter_agent as Record<string, unknown> | undefined, applying.action.config).map((c) => (
              <div key={c.k} className={cn("flex items-center gap-2 font-mono text-[12.5px]")}>
                <span className="text-[var(--text-muted)]">{c.k}</span>
                <span>{String(c.from ?? "—")}</span>
                <ArrowRight className="h-3 w-3" />
                <span className="text-[var(--accent-primary)]">{String(c.to)}</span>
              </div>
            ))}
            <p className="pt-2 text-[12.5px] text-[var(--text-muted)]">
              Applies to the live lure immediately and is recorded in the audit log. Revert any time from the lure's counter-agent settings.
            </p>
          </div>
        </Modal>
      )}
    </div>
  );
}
