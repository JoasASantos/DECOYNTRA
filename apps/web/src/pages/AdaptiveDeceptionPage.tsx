import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, CheckCircle2, Eye, Gauge, Info, Lightbulb, RotateCcw, Ruler, Sparkles } from "lucide-react";
import { apiFetch } from "../lib/api";
import { apiTime, formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { NavRoute } from "../routes";
import type { Adaptation, AdaptationRecord, AdaptationVerdict, CounterAgentSummary, DeceptionAsset, SentinelAlert } from "../types";
import { AutopilotPanel } from "../components/AutopilotPanel";
import { Badge, Button, Card, CardHeader, ConfirmDialog, EmptyState, Modal, Skeleton, cn } from "../components/ui/primitives";

const VERDICT: Record<AdaptationVerdict, { label: string; tone: "success" | "neutral" | "critical" | "warning" }> = {
  improved: { label: "Improved", tone: "success" },
  no_change: { label: "No change", tone: "neutral" },
  worse: { label: "Worse", tone: "critical" },
  insufficient_data: { label: "Not enough data", tone: "warning" },
};

const SOURCE: Record<AdaptationRecord["source"], string> = {
  recommendation: "from a recommendation",
  manual: "manual",
  revert: "revert",
  auto: "by autopilot",
};

function pct(d: number | null | undefined, before?: number) {
  if (d === null || d === undefined || (before === 0 && d !== 0)) return before === 0 && d ? "new" : "—";
  return `${d >= 0 ? "+" : ""}${Math.round(d * 100)}%`;
}

function MeasuredRow({ a, onRevert }: { a: AdaptationRecord; onRevert: (a: AdaptationRecord) => void }) {
  const m = a.measurement;
  const changes = diff(a.before, a.after);
  const rows: Array<[string, keyof AdaptationRecord["measurement"]["before"], string]> = [
    ["Agent time burned / session", "time_burned_per_agent_session_s", "s"],
    ["Requests / agent session", "requests_per_agent_session", ""],
    ["Maze links followed / session", "followed_links_per_agent_session", ""],
    ["Detections / session", "detection_rate", ""],
  ];
  return (
    <li className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {m.status === "measuring" ? (
              <>
                <Badge variant="accent">Measuring {Math.round(m.window.progress * 100)}%</Badge>
                <span className="text-[12px] text-[var(--text-muted)]">early read: {VERDICT[m.verdict].label.toLowerCase()}</span>
              </>
            ) : m.status === "reverted" ? (
              <Badge variant="planned">Reverted</Badge>
            ) : (
              <Badge variant={VERDICT[m.verdict].tone}>{VERDICT[m.verdict].label}</Badge>
            )}
            <span className="text-[13.5px] font-medium">{a.title}</span>
            <span className="text-[12px] text-[var(--text-muted)]">
              {a.asset_name}, {SOURCE[a.source] ?? a.source}, {timeAgo(a.applied_at)}
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {changes.map((c) => (
              <code key={c.k} className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[11.5px]">
                {c.k}: {String(c.from ?? "—")} → {String(c.to)}
              </code>
            ))}
          </div>
        </div>
        {!a.reverted_at && a.source !== "revert" && Object.keys(a.before).length > 0 && (
          <Button size="sm" variant="ghost" onClick={() => onRevert(a)}>
            <RotateCcw className="h-3.5 w-3.5" /> Revert
          </Button>
        )}
      </div>
      {m.status === "measuring" && (
        <div className="mt-2 h-1 rounded-full bg-[var(--bg-elevated)]">
          <div className="h-1 rounded-full bg-[var(--accent-primary)]" style={{ width: `${m.window.progress * 100}%` }} />
        </div>
      )}
      <table className="mt-3 w-full text-[12.5px]">
        <thead>
          <tr className="text-[var(--text-muted)]">
            <th className="py-1 text-left font-normal">{m.window.hours} h before vs after</th>
            <th className="py-1 text-right font-normal">Before</th>
            <th className="py-1 text-right font-normal">After</th>
            <th className="py-1 text-right font-normal">Change</th>
          </tr>
        </thead>
        <tbody className="tabular">
          {rows.map(([label, key, unit]) => {
            const d = m.deltas[key];
            const primary = key === m.primary_metric;
            return (
              <tr key={key} className={cn(primary && "font-medium")}>
                <td className="py-0.5">{label}{primary && <span className="ml-1 text-[11px] text-[var(--accent-primary)]">primary</span>}</td>
                <td className="py-0.5 text-right">{m.before[key]}{unit}</td>
                <td className="py-0.5 text-right">{m.after[key]}{unit}</td>
                <td className={cn("py-0.5 text-right", d && d > 0 ? "text-[var(--ok)]" : d && d < 0 ? "text-[var(--heat-2)]" : "text-[var(--text-muted)]")}>
                  {pct(d, m.before[key])}
                </td>
              </tr>
            );
          })}
          <tr className="text-[var(--text-muted)]">
            <td className="py-0.5">Agent sessions observed</td>
            <td className="py-0.5 text-right">{m.before.agent_sessions}</td>
            <td className="py-0.5 text-right">{m.after.agent_sessions}</td>
            <td />
          </tr>
        </tbody>
      </table>
      <p className="mt-2 flex items-start gap-1.5 text-[12px] text-[var(--text-muted)]">
        <Info className="mt-0.5 h-3 w-3 shrink-0" />
        <span>
          {m.reason} {m.caveat}
        </span>
      </p>
    </li>
  );
}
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
  const adaptationsQ = useQuery({
    queryKey: ["adaptations"],
    queryFn: () => apiFetch<{ summary: Record<string, number>; items: AdaptationRecord[] }>("/adaptations?limit=50"),
    refetchInterval: 60_000,
  });
  const [applying, setApplying] = useState<Grouped | null>(null);
  const [reverting, setReverting] = useState<AdaptationRecord | null>(null);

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

  const applied = adaptationsQ.data?.items ?? [];
  const summary = adaptationsQ.data?.summary ?? {};
  const live = assets.filter((a) => a.lifecycle_status === "deployed");
  const now = Date.now();
  const silent = live.filter((a) => !a.last_interaction_at || now - apiTime(a.last_interaction_at) > SILENT_DAYS * 86400_000);
  const effectiveness = live.length ? Math.round(((live.length - silent.length) / live.length) * 100) : null;

  const apply = useMutation({
    mutationFn: (g: Grouped) =>
      g.action?.type === "set_counter_agent"
        ? apiFetch("/adaptations", {
            method: "POST",
            body: JSON.stringify({ asset_id: g.action.asset_id, config: g.action.config, recommendation_id: g.id, title: g.title }),
          })
        : Promise.resolve(null),
    meta: { errorMessage: "Couldn't apply the adaptation" },
    onSuccess: (_r, g) => {
      toast.success("Adaptation applied", g.title);
      setApplying(null);
      ["mirage-assets", "adaptations", "sentinel-alerts"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  const revert = useMutation({
    mutationFn: (a: AdaptationRecord) => apiFetch(`/adaptations/${a.id}/revert`, { method: "POST" }),
    meta: { errorMessage: "Couldn't revert" },
    onSuccess: (_r, a) => {
      toast.success("Reverted", a.title);
      setReverting(null);
      ["mirage-assets", "adaptations", "sentinel-alerts"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  const loading = alertsQ.isLoading || assetsQ.isLoading;
  const stages = [
    { icon: Eye, label: "Observe", value: `${new Set((alertsQ.data ?? []).map((a) => a.session_id)).size} sessions` },
    { icon: Lightbulb, label: "Recommend", value: `${recommendations.length} pending` },
    { icon: CheckCircle2, label: "Apply", value: `${applied.filter((a) => a.source !== "revert").length} applied` },
    {
      icon: Ruler,
      label: "Measure",
      value: `${summary.improved ?? 0} improved, ${summary.measuring ?? 0} measuring`,
    },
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

      <AutopilotPanel assets={assets} />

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

      {/* Applied and measured */}
      <Card className="p-5">
        <CardHeader
          title="Applied adaptations, measured"
          description="Each change compared with an equal window before it, per agent session. Revert anything that did not help."
          actions={
            <span className="text-[12.5px] text-[var(--text-muted)]">
              {counterQ.data?.time_burned_seconds ?? 0} s agent time burned overall
            </span>
          }
        />
        {adaptationsQ.isLoading ? (
          <Skeleton className="h-24" />
        ) : applied.length === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">No adaptations applied yet.</p>
        ) : (
          <ul className="space-y-2.5">
            {applied.slice(0, 20).map((a) => (
              <MeasuredRow key={a.id} a={a} onRevert={setReverting} />
            ))}
          </ul>
        )}
      </Card>

      <ConfirmDialog
        open={!!reverting}
        onClose={() => setReverting(null)}
        onConfirm={() => reverting && revert.mutate(reverting)}
        busy={revert.isPending}
        title="Revert this adaptation?"
        confirmLabel="Revert"
      >
        {reverting?.asset_name} goes back to its previous counter-agent settings. The revert is recorded and measured like any other change.
      </ConfirmDialog>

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
