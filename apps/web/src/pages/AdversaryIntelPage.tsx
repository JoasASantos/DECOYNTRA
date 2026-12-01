import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Crosshair, Download, ShieldAlert, Sparkles } from "lucide-react";
import { apiFetch } from "../lib/api";
import { apiTime, formatDateTime, timeAgo } from "../lib/time";
import type { Adaptation, BehaviorLabel, BehaviorProfile, SentinelAlert, TelemetryEvent } from "../types";
import { toast } from "../lib/toast";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  Input,
  Segmented,
  Select,
  Skeleton,
  cn,
  severityVariant,
} from "../components/ui/primitives";
import { TierBadge } from "./OffensiveAgentsPage";

type Session = {
  session_id: string;
  event_count: number;
  alert_count: number;
  max_risk_score: number;
  source_ips: string[];
  mitre_techniques: string[];
  last_seen: string;
};
type Queue = "open" | "investigating" | "closed" | "all";

const STATUS_LABEL: Record<string, string> = {
  open: "Open",
  investigating: "Investigating",
  contained: "Contained",
  resolved: "Resolved",
  false_positive: "False positive",
};
const CLOSED = new Set(["contained", "resolved", "false_positive"]);

function riskColor(score: number) {
  return score >= 90 ? "var(--heat-3)" : score >= 75 ? "var(--heat-2)" : score >= 50 ? "var(--heat-1)" : "var(--border-strong)";
}

const BEHAVIOR_TONE: Record<BehaviorLabel, "critical" | "warning" | "accent" | "success" | "neutral"> = {
  llm_agent_likely: "critical",
  automated_scanner: "warning",
  scripted_automation: "accent",
  human_likely: "success",
  inconclusive: "neutral",
};
const BEHAVIOR_TEXT: Record<BehaviorLabel, string> = {
  llm_agent_likely: "LLM agent likely",
  automated_scanner: "Automated scanner",
  scripted_automation: "Scripted automation",
  human_likely: "Human likely",
  inconclusive: "Inconclusive",
};

function Metric({ label, value, hint, color }: { label: string; value: string; hint: string; color?: string }) {
  return (
    <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-3 py-2.5" title={hint}>
      <div className="text-[12px] text-[var(--text-muted)]">{label}</div>
      <div className="tabular mt-0.5 text-[20px] leading-6 font-semibold" style={{ color }}>
        {value}
      </div>
      <div className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">{hint}</div>
    </div>
  );
}

function BehaviorPanel({ profile }: { profile: BehaviorProfile }) {
  const qc = useQueryClient();
  const feedback = useMutation({
    mutationFn: (label: BehaviorLabel) =>
      apiFetch(`/sentinel/sessions/${encodeURIComponent(profile.session_id)}/profile/feedback`, {
        method: "POST",
        body: JSON.stringify({ label }),
      }),
    meta: { successMessage: "Thanks, recorded for model calibration", errorMessage: "Couldn't record feedback" },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sentinel-alerts"] }),
  });
  const scores = Object.entries(profile.scores).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0));
  return (
    <section className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Activity className="h-4 w-4 text-[var(--accent-primary)]" />
        <h3 className="text-[13.5px] font-semibold">Behaviour</h3>
        <Badge variant={BEHAVIOR_TONE[profile.label]}>{profile.label_text}</Badge>
        <span className="text-[12.5px] text-[var(--text-muted)]">
          {Math.round(profile.confidence * 100)}% confidence from {profile.sample_size} request{profile.sample_size === 1 ? "" : "s"}
        </span>
      </div>
      <div className="mt-3 grid gap-4 md:grid-cols-[1fr_200px]">
        <ul className="space-y-1.5 text-[12.5px]">
          {profile.evidence.slice(0, 5).map((e, i) => (
            <li key={i} className="flex gap-2">
              <span className="mt-[6px] h-1 w-1 shrink-0 rounded-full bg-[var(--accent-primary)]" />
              <span>
                {e.note}{" "}
                <code className="text-[11.5px] text-[var(--text-muted)]">
                  {e.feature}={e.value}
                </code>
              </span>
            </li>
          ))}
        </ul>
        <div className="space-y-1">
          {scores.map(([k, v]) => (
            <div key={k} className="flex items-center gap-2 text-[11.5px]">
              <span className="w-24 truncate text-[var(--text-muted)]">{BEHAVIOR_TEXT[k as BehaviorLabel]}</span>
              <div className="h-1.5 flex-1 rounded-full bg-[var(--bg-elevated)]">
                <div className="h-1.5 rounded-full bg-[var(--accent-primary)]" style={{ width: `${(v ?? 0) * 100}%` }} />
              </div>
            </div>
          ))}
        </div>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-[var(--border-subtle)] pt-3 text-[12.5px]">
        <span className="text-[var(--text-muted)]">{profile.analyst_label ? "Your label:" : "Is this right?"}</span>
        <Select
          value={profile.analyst_label ?? ""}
          onChange={(e) => e.target.value && feedback.mutate(e.target.value as BehaviorLabel)}
          className="h-8 w-60"
          aria-label="Analyst behaviour label"
        >
          <option value="">Choose the real behaviour</option>
          {(Object.keys(BEHAVIOR_TEXT) as BehaviorLabel[]).map((k) => (
            <option key={k} value={k}>
              {BEHAVIOR_TEXT[k]}
            </option>
          ))}
        </Select>
        <span className="text-[var(--text-muted)]">Used to calibrate the model; never overwrites it.</span>
      </div>
    </section>
  );
}

function AdaptationPanel({ items }: { items: Adaptation[] }) {
  const qc = useQueryClient();
  const apply = useMutation({
    mutationFn: (a: Adaptation) =>
      a.action?.type === "set_counter_agent"
        ? apiFetch("/adaptations", {
            method: "POST",
            body: JSON.stringify({ asset_id: a.action.asset_id, config: a.action.config, recommendation_id: a.id, title: a.title }),
          })
        : Promise.resolve(null),
    meta: { errorMessage: "Couldn't apply the adaptation" },
    onSuccess: (_r, a) => {
      toast.success("Adaptation applied", a.title);
      ["sentinel-alerts", "mirage-assets", "adaptations"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  return (
    <section className="rounded-[var(--radius-inner)] border border-[color-mix(in_srgb,var(--accent-primary)_30%,transparent)] bg-[var(--accent-soft)] p-4">
      <div className="flex items-center gap-2">
        <Sparkles className="h-4 w-4 text-[var(--accent-primary)]" />
        <h3 className="text-[13.5px] font-semibold">Recommended deception adaptation</h3>
      </div>
      <ul className="mt-2 space-y-2.5">
        {items.map((a) => (
          <li key={a.id} className="flex flex-wrap items-start justify-between gap-3 text-[13px]">
            <div className="min-w-0 flex-1">
              <div className="font-medium">{a.title}</div>
              <div className="text-[12.5px] text-[var(--text-muted)]">{a.rationale}</div>
            </div>
            {a.action?.type === "set_counter_agent" && (
              <Button size="sm" onClick={() => apply.mutate(a)} disabled={apply.isPending}>
                Apply
              </Button>
            )}
            {a.action?.type === "open_integrations" && (
              <Button size="sm" variant="secondary" onClick={() => (window.location.hash = "/integrations")}>
                Open integrations
              </Button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function AlertDetail({ alert }: { alert: SentinelAlert }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState(alert.status);
  const [notes, setNotes] = useState(alert.analyst_notes);
  useEffect(() => {
    setStatus(alert.status);
    setNotes(alert.analyst_notes);
  }, [alert.id, alert.status, alert.analyst_notes]);

  const timeline = useQuery({
    queryKey: ["telemetry-events", "session", alert.session_id],
    queryFn: () => apiFetch<TelemetryEvent[]>(`/telemetry/events?session_id=${encodeURIComponent(alert.session_id)}&limit=100`),
  });
  const save = useMutation({
    mutationFn: () =>
      apiFetch(`/sentinel/alerts/${alert.id}`, { method: "PATCH", body: JSON.stringify({ status, analyst_notes: notes }) }),
    meta: { successMessage: "Triage saved", errorMessage: "Couldn't save triage" },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sentinel-alerts"] }),
  });
  const dirty = status !== alert.status || notes !== alert.analyst_notes;
  const attribution = alert.agent_attribution;
  const events = [...(timeline.data ?? [])].sort((a, b) => apiTime(a.occurred_at) - apiTime(b.occurred_at));

  function exportJson() {
    const bundle = { exported_at: new Date().toISOString(), alert, session_events: events };
    const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `decoyntra-${alert.rule_id}-${alert.session_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-[12.5px] text-[var(--text-muted)]">
            <Badge variant={severityVariant(alert.severity)} className="capitalize">
              {alert.severity}
            </Badge>
            <span className="font-mono">{alert.rule_id}</span>
            <span title={formatDateTime(alert.created_at)}>{timeAgo(alert.created_at)}</span>
          </div>
          <h2 className="mt-2 text-[18px] leading-6 font-semibold">{alert.title}</h2>
          <p className="mt-1 max-w-[72ch] text-[13.5px] text-[var(--text-muted)]">{alert.explanation}</p>
        </div>
        <Button size="sm" variant="secondary" onClick={exportJson} title="Download alert and session timeline as JSON">
          <Download className="h-3.5 w-3.5" /> Export
        </Button>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <Metric label="Risk" value={String(alert.risk_score)} hint="How dangerous the activity is" color={riskColor(alert.risk_score)} />
        <Metric label="Detection confidence" value={`${Math.round(alert.confidence * 100)}%`} hint="That this is hostile activity" />
        <Metric
          label="Tool attribution"
          value={attribution?.attributed_framework ? `${Math.round(attribution.confidence * 100)}%` : "—"}
          hint={attribution?.attributed_framework ? `${attribution.attributed_framework}, ${attribution.best_tier} evidence` : "No framework-exclusive evidence"}
        />
      </div>

      {alert.recommended_adaptations && alert.recommended_adaptations.length > 0 && <AdaptationPanel items={alert.recommended_adaptations} />}
      {alert.behavior && <BehaviorPanel profile={alert.behavior} />}

      {attribution && (
        <div className="rounded-[var(--radius-inner)] border border-[color-mix(in_srgb,var(--heat-2)_30%,transparent)] bg-[var(--heat-soft)] p-4">
          <div className="flex flex-wrap items-center gap-2">
            <Crosshair className="h-4 w-4 text-[var(--heat-2)]" />
            <h3 className="text-[13.5px] font-semibold">
              {attribution.attributed_framework ? (
                <>
                  Offensive AI agent: <span className="heat-text">{attribution.attributed_framework}</span>
                </>
              ) : (
                "Offensive AI agent technique"
              )}
            </h3>
            {attribution.best_tier && <TierBadge tier={attribution.best_tier} />}
            <span className="text-[12.5px] text-[var(--text-muted)]">
              {attribution.hit_count} fingerprint{attribution.hit_count === 1 ? "" : "s"}, {Math.round(attribution.confidence * 100)}% confidence
            </span>
          </div>
          <p className="mt-1.5 text-[13px] text-[var(--text-muted)]">
            {attribution.attributed_framework
              ? "Named from a literal only this framework emits. Who operates it remains unverified."
              : "Markers shared by several agent tools matched; no single framework is claimed."}
          </p>
          <div className="mt-3 space-y-1.5">
            {attribution.candidate_frameworks.map((c) => (
              <div key={c.framework} className="flex items-center gap-2 text-[12.5px]">
                <span className="w-32 truncate">{c.framework}</span>
                <div className="h-1.5 flex-1 rounded-full bg-[var(--bg-elevated)]">
                  <div className="heat-gradient h-1.5 rounded-full" style={{ width: `${c.score * 100}%` }} />
                </div>
                <span className="tabular w-10 text-right text-[var(--text-muted)]">{Math.round(c.score * 100)}%</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-5 md:grid-cols-2">
        <section>
          <h3 className="mb-2 text-[13px] font-semibold">What happened</h3>
          <ul className="space-y-1.5 text-[13px]">
            {alert.observed_facts.map((f, i) => (
              <li key={i} className="flex gap-2">
                <span className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-[var(--ok)]" />
                <span className="break-words">{f}</span>
              </li>
            ))}
          </ul>
        </section>
        <section>
          <h3 className="mb-2 text-[13px] font-semibold">What it might mean</h3>
          <div className="space-y-2.5 text-[13px]">
            {alert.inferred_objectives.map((inf, i) => (
              <div key={i}>
                <div className="font-medium">
                  {inf.hypothesis} <span className="font-normal text-[var(--text-muted)]">({inf.confidence} confidence)</span>
                </div>
                <div className="text-[12.5px] text-[var(--text-muted)]">{inf.note}</div>
              </div>
            ))}
          </div>
          {alert.mitre_mappings.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-1.5">
              {alert.mitre_mappings.map((m) => (
                <a key={m} href={`https://attack.mitre.org/techniques/${m.replace(".", "/")}/`} target="_blank" rel="noreferrer">
                  <Badge variant="accent" className="font-mono hover:underline">
                    {m}
                  </Badge>
                </a>
              ))}
            </div>
          )}
        </section>
      </div>

      <section>
        <h3 className="mb-3 text-[13px] font-semibold">
          Session timeline <span className="font-mono font-normal text-[var(--text-muted)]">{alert.session_id}</span>
        </h3>
        {timeline.isLoading ? (
          <Skeleton className="h-24" />
        ) : events.length === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">No events recorded for this session.</p>
        ) : (
          <ol className="relative ml-1.5 space-y-3 border-l border-[var(--border-subtle)] pl-4">
            {events.map((ev) => (
              <li key={ev.event_id} className="relative text-[13px]">
                <span
                  className="absolute top-1.5 -left-[21px] h-2 w-2 rounded-full ring-4 ring-[var(--bg-surface)]"
                  style={{
                    background:
                      ev.severity === "critical" ? "var(--heat-3)" : ev.severity === "high" ? "var(--heat-2)" : ev.severity === "medium" ? "var(--heat-1)" : "var(--border-strong)",
                  }}
                />
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[12.5px]">
                    {String(ev.redacted_payload?.method ?? "")} {String(ev.redacted_payload?.path ?? ev.event_action)}
                  </span>
                  {(ev.agent_signature_hits?.length ?? 0) > 0 && (
                    <Badge variant="critical">
                      <Crosshair className="h-3 w-3" /> {ev.agent_signature_hits!.length} fingerprint
                      {ev.agent_signature_hits!.length === 1 ? "" : "s"}
                    </Badge>
                  )}
                </div>
                <div className="text-[12px] text-[var(--text-muted)]">
                  {formatDateTime(ev.occurred_at)} from <span className="font-mono">{ev.source_ip}</span>
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>

      <section className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-4">
        <h3 className="mb-3 text-[13px] font-semibold">Triage</h3>
        <div className="grid gap-2 sm:grid-cols-[180px_1fr_auto]">
          <Select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            {Object.entries(STATUS_LABEL).map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </Select>
          <Input
            placeholder="Add a note for the next analyst"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            aria-label="Analyst note"
          />
          <Button onClick={() => save.mutate()} disabled={!dirty || save.isPending}>
            {save.isPending ? "Saving…" : "Save triage"}
          </Button>
        </div>
      </section>
    </div>
  );
}

export function AdversaryIntelPage() {
  const [queue, setQueue] = useState<Queue>("open");
  const [agentsOnly, setAgentsOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const alertsQ = useQuery({ queryKey: ["sentinel-alerts"], queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts") });
  const sessionsQ = useQuery({ queryKey: ["sentinel-sessions"], queryFn: () => apiFetch<Session[]>("/sentinel/sessions") });
  const alerts = alertsQ.data ?? [];

  const counts = useMemo(
    () => ({
      open: alerts.filter((a) => a.status === "open").length,
      investigating: alerts.filter((a) => a.status === "investigating").length,
      closed: alerts.filter((a) => CLOSED.has(a.status)).length,
      all: alerts.length,
    }),
    [alerts]
  );
  const visibleAlerts = alerts
    .filter((a) => queue === "all" || (queue === "closed" ? CLOSED.has(a.status) : a.status === queue))
    .filter((a) => !agentsOnly || a.rule_id.startsWith("SENTINEL-AGENT") || a.rule_id.startsWith("SENTINEL-BEHAV") || a.behavior?.label === "llm_agent_likely");
  // One investigation per session: repeated detections collapse into a single row with a count.
  const investigations = useMemo(() => {
    const m = new Map<string, SentinelAlert[]>();
    for (const a of visibleAlerts) m.set(a.session_id, [...(m.get(a.session_id) ?? []), a]);
    return [...m.entries()]
      .map(([session, list]) => {
        const sorted = [...list].sort((x, y) => y.risk_score - x.risk_score || apiTime(y.created_at) - apiTime(x.created_at));
        return { session, alerts: sorted, lead: sorted[0], last: Math.max(...list.map((x) => apiTime(x.created_at))) };
      })
      .sort((a, b) => b.lead.risk_score - a.lead.risk_score || b.last - a.last);
  }, [visibleAlerts]);
  const selectedInv = investigations.find((i) => i.alerts.some((a) => a.id === selectedId)) ?? investigations[0] ?? null;
  const selected = selectedInv?.alerts.find((a) => a.id === selectedId) ?? selectedInv?.lead ?? null;
  const visible = investigations;

  return (
    <div className="space-y-5">
      {alertsQ.error && <ErrorState error={alertsQ.error} onRetry={() => alertsQ.refetch()} />}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(320px,400px)_1fr]">
        <Card className="flex max-h-[380px] flex-col overflow-hidden xl:sticky xl:top-[120px] xl:max-h-[calc(100vh-170px)]">
          <div className="space-y-3 border-b border-[var(--border-subtle)] p-4">
            <Segmented
              label="Detection queue"
              value={queue}
              onChange={setQueue}
              options={[
                { value: "open", label: "Open", count: counts.open },
                { value: "investigating", label: "In progress", count: counts.investigating },
                { value: "closed", label: "Closed", count: counts.closed },
                { value: "all", label: "All", count: counts.all },
              ]}
            />
            <label className="flex items-center gap-2 text-[13px] text-[var(--text-muted)]">
              <input type="checkbox" checked={agentsOnly} onChange={(e) => setAgentsOnly(e.target.checked)} />
              Only offensive AI agents
            </label>
          </div>
          <ul className="flex-1 divide-y divide-[var(--border-subtle)] overflow-y-auto" role="listbox" aria-label="Detections">
            {alertsQ.isLoading &&
              Array.from({ length: 6 }, (_, i) => (
                <li key={i} className="p-4">
                  <Skeleton className="h-10" />
                </li>
              ))}
            {!alertsQ.isLoading && visible.length === 0 && (
              <li className="p-4">
                <EmptyState icon={ShieldAlert} title={alerts.length ? "Nothing in this queue" : "No detections yet"}>
                  {alerts.length
                    ? "Switch queues or clear the agent filter."
                    : "Detections appear here the moment something touches a deployed lure."}
                </EmptyState>
              </li>
            )}
            {visible.map((inv) => {
              const al = inv.lead;
              const active = selectedInv?.session === inv.session;
              return (
                <li key={inv.session}>
                  <button
                    role="option"
                    aria-selected={active}
                    onClick={() => setSelectedId(al.id)}
                    className={cn(
                      "flex w-full cursor-pointer gap-3 px-4 py-3 text-left transition-colors",
                      active ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-elevated)]/60"
                    )}
                  >
                    <span className="mt-1 h-9 w-1 shrink-0 rounded-full" style={{ background: riskColor(al.risk_score) }} />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center justify-between gap-2">
                        <span className="truncate text-[13.5px] font-medium">{al.title}</span>
                        <span className="shrink-0 text-[12px] text-[var(--text-muted)]">{timeAgo(new Date(inv.last).toISOString())}</span>
                      </span>
                      <span className="mt-0.5 block truncate font-mono text-[11.5px] text-[var(--text-muted)]">
                        {inv.session}
                        {inv.alerts.length > 1 && <span className="font-sans">, {inv.alerts.length} detections</span>}
                      </span>
                      <span className="mt-1 flex flex-wrap items-center gap-1.5 text-[12px] text-[var(--text-muted)]">
                        <Badge variant={severityVariant(al.severity)} className="capitalize">
                          {al.severity}
                        </Badge>
                        {al.rule_id.startsWith("SENTINEL-AGENT") && (
                          <Badge variant={al.agent_framework ? "critical" : "warning"}>
                            <Crosshair className="h-3 w-3" /> {al.agent_framework ?? "agent technique"}
                          </Badge>
                        )}
                        {al.behavior && al.behavior.label !== "inconclusive" && (
                          <Badge variant={BEHAVIOR_TONE[al.behavior.label]}>{al.behavior.label_text}</Badge>
                        )}
                        {al.status !== "open" && <span>{STATUS_LABEL[al.status] ?? al.status}</span>}
                      </span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </Card>

        <Card className="p-6">
          {selected ? (
            <>
              {selectedInv && selectedInv.alerts.length > 1 && (
                <div className="-mt-1 mb-4 flex flex-wrap items-center gap-1.5 border-b border-[var(--border-subtle)] pb-3">
                  <span className="mr-1 text-[12.5px] text-[var(--text-muted)]">{selectedInv.alerts.length} detections in this session</span>
                  {selectedInv.alerts.map((a) => (
                    <button
                      key={a.id}
                      onClick={() => setSelectedId(a.id)}
                      className={cn(
                        "cursor-pointer rounded-[var(--radius-chip)] border px-2 py-0.5 font-mono text-[11.5px]",
                        a.id === selected.id ? "border-[var(--accent-primary)] bg-[var(--accent-soft)]" : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                      )}
                      title={`${a.title} (${timeAgo(a.created_at)})`}
                    >
                      {a.rule_id.replace("SENTINEL-", "")}
                    </button>
                  ))}
                </div>
              )}
              <AlertDetail alert={selected} />
            </>
          ) : (
            <EmptyState icon={ShieldAlert} title="Select a detection" className="border-0">
              The evidence, agent attribution and session timeline appear here.
            </EmptyState>
          )}
        </Card>
      </div>

      <Card className="p-5">
        <CardHeader title="Adversarial sessions" description="Interactions grouped by session, riskiest first." />
        {sessionsQ.isLoading ? (
          <Skeleton className="h-24" />
        ) : (sessionsQ.data?.length ?? 0) === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">No sessions yet.</p>
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12.5px] whitespace-nowrap text-[var(--text-muted)]">
                  <th className="px-5 py-2 font-medium">Risk</th>
                  <th className="px-3 py-2 font-medium">Session</th>
                  <th className="px-3 py-2 font-medium">Source</th>
                  <th className="px-3 py-2 text-right font-medium">Events</th>
                  <th className="px-3 py-2 text-right font-medium">Detections</th>
                  <th className="px-3 py-2 font-medium">ATT&amp;CK</th>
                  <th className="px-5 py-2 font-medium">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {sessionsQ.data!.map((s) => (
                  <tr key={s.session_id}>
                    <td className="tabular px-5 py-2.5 font-semibold" style={{ color: riskColor(s.max_risk_score) }}>
                      {s.max_risk_score}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12.5px]">{s.session_id}</td>
                    <td className="px-3 py-2.5 font-mono text-[12.5px]">{s.source_ips.join(", ") || "—"}</td>
                    <td className="tabular px-3 py-2.5 text-right">{s.event_count}</td>
                    <td className="tabular px-3 py-2.5 text-right">{s.alert_count}</td>
                    <td className="px-3 py-2.5 font-mono text-[12px] text-[var(--text-muted)]">{s.mitre_techniques.join(", ") || "—"}</td>
                    <td className="px-5 py-2.5 text-[var(--text-muted)]">{timeAgo(s.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
