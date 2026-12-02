import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, CheckCircle2, Crosshair, Hourglass, Layers, ShieldAlert, Target } from "lucide-react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../lib/api";
import { apiTime, formatDateTime, timeAgo } from "../lib/time";
import type { AttributionSummary, CommandCenterMetrics, ModuleStatusItem, SentinelAlert, TelemetryEvent } from "../types";
import type { NavRoute } from "../routes";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Skeleton, Stat, severityVariant } from "../components/ui/primitives";

type Session = { session_id: string; event_count: number; alert_count: number; max_risk_score: number; source_ips: string[]; last_seen: string };

const SEVERITIES = ["low", "medium", "high", "critical"] as const;
const SEVERITY_COLOR: Record<(typeof SEVERITIES)[number], string> = {
  low: "var(--border-strong)",
  medium: "var(--heat-1)",
  high: "var(--heat-2)",
  critical: "var(--heat-3)",
};

function agentHitCount(ev: TelemetryEvent) {
  return ev.agent_signature_hits?.length ?? 0;
}

export function CommandCenterPage({ liveEvents, onNavigate }: { liveEvents: TelemetryEvent[]; onNavigate: (r: NavRoute) => void }) {
  const metricsQ = useQuery({
    queryKey: ["command-center"],
    queryFn: () => apiFetch<CommandCenterMetrics>("/metrics/command-center"),
    refetchInterval: 15_000,
  });
  const eventsQ = useQuery({
    queryKey: ["telemetry-events", "command-center"],
    queryFn: () => apiFetch<TelemetryEvent[]>("/telemetry/events?limit=200"),
    refetchInterval: 15_000,
  });
  const alertsQ = useQuery({ queryKey: ["sentinel-alerts"], queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts") });
  const sessionsQ = useQuery({ queryKey: ["sentinel-sessions"], queryFn: () => apiFetch<Session[]>("/sentinel/sessions") });
  const agentsQ = useQuery({
    queryKey: ["intel-attribution-summary"],
    queryFn: () => apiFetch<AttributionSummary>("/intel/agent-attribution/summary"),
  });
  const roadmapQ = useQuery({ queryKey: ["modules-roadmap"], queryFn: () => apiFetch<ModuleStatusItem[]>("/modules/roadmap"), staleTime: Infinity });

  const kpis = metricsQ.data?.kpis;
  const events = useMemo(() => {
    const seen = new Set<string>();
    return [...liveEvents, ...(eventsQ.data ?? [])].filter((e) => !seen.has(e.event_id) && seen.add(e.event_id));
  }, [liveEvents, eventsQ.data]);

  // Hostile activity by severity, bucketed over the span of observed events (max 24 buckets).
  const series = useMemo(() => {
    if (events.length === 0) return [];
    const times = events.map((e) => apiTime(e.occurred_at));
    const min = Math.min(...times);
    const max = Math.max(...times, min + 60_000);
    const buckets = 24;
    const step = Math.max(60_000, Math.ceil((max - min) / buckets));
    const rows = Array.from({ length: Math.ceil((max - min) / step) + 1 }, (_, i) => ({
      t: min + i * step,
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
    }));
    for (const e of events) {
      const row = rows[Math.floor((apiTime(e.occurred_at) - min) / step)];
      if (row) row[e.severity] += 1;
    }
    return rows.map((r) => ({ ...r, label: new Date(r.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) }));
  }, [events]);

  const agentFrameworks = (agentsQ.data?.frameworks ?? []).filter((f) => f.framework !== "unattributed-agent-technique");
  const topSessions = [...(sessionsQ.data ?? [])].sort((a, b) => b.max_risk_score - a.max_risk_score).slice(0, 5);
  const fingerprinted = events.filter((e) => agentHitCount(e) > 0).length;

  return (
    <div className="space-y-5">
      {metricsQ.error && <ErrorState error={metricsQ.error} onRetry={() => metricsQ.refetch()} />}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat
          label="Live lures"
          icon={Layers}
          loading={metricsQ.isLoading}
          value={kpis?.active_deception_assets ?? 0}
          hint={`${kpis?.total_deception_assets ?? 0} provisioned${kpis?.assets_requiring_attention ? `, ${kpis.assets_requiring_attention} need attention` : ""}`}
        />
        <Stat
          label="Interactions"
          icon={Activity}
          loading={metricsQ.isLoading}
          value={kpis?.deception_interactions ?? 0}
          hint={`${kpis?.suspicious_sessions ?? 0} adversarial sessions`}
        />
        <Stat
          label="High-confidence detections"
          icon={ShieldAlert}
          tone="heat"
          loading={metricsQ.isLoading}
          value={kpis?.high_confidence_detections ?? 0}
          hint={fingerprinted ? `${fingerprinted} events carried an AI agent fingerprint` : "No AI agent fingerprints yet"}
        />
        <Stat
          label="Awaiting your approval"
          icon={Hourglass}
          loading={metricsQ.isLoading}
          value={kpis?.pending_defensive_approvals ?? 0}
          hint={
            <button onClick={() => onNavigate("defensive-agents")} className="cursor-pointer text-[var(--accent-primary)] hover:underline">
              Review defensive actions
            </button>
          }
        />
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <Card className="p-5 xl:col-span-2">
          <CardHeader
            title="Hostile activity"
            description="Interactions with your lures, by severity. Every one is hostile: legitimate users have no reason to touch them."
            actions={
              <Button size="sm" variant="secondary" onClick={() => onNavigate("deception-fabric")}>
                Manage lures
              </Button>
            }
          />
          {eventsQ.isLoading ? (
            <Skeleton className="h-56 w-full" />
          ) : series.length === 0 ? (
            <EmptyState
              icon={Target}
              title="Nothing has touched your lures yet"
              action={
                <Button size="sm" onClick={() => onNavigate("deception-fabric")}>
                  Deploy a lure
                </Button>
              }
            >
              Deploy a lure in the deception fabric. The first interaction shows up here within seconds.
            </EmptyState>
          ) : (
            <>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={series} margin={{ top: 4, right: 4, bottom: 0, left: -24 }}>
                    <CartesianGrid vertical={false} stroke="var(--border-subtle)" strokeDasharray="2 4" />
                    <XAxis dataKey="label" tick={{ fill: "var(--text-muted)", fontSize: 11 }} tickLine={false} axisLine={false} minTickGap={24} />
                    <YAxis tick={{ fill: "var(--text-muted)", fontSize: 11 }} tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip
                      cursor={{ stroke: "var(--border-strong)" }}
                      contentStyle={{
                        background: "var(--bg-surface)",
                        border: "1px solid var(--border-strong)",
                        borderRadius: 10,
                        fontSize: 12,
                        color: "var(--text-primary)",
                      }}
                    />
                    {SEVERITIES.map((s) => (
                      <Area
                        key={s}
                        type="monotone"
                        dataKey={s}
                        stackId="sev"
                        stroke={SEVERITY_COLOR[s]}
                        fill={SEVERITY_COLOR[s]}
                        fillOpacity={s === "low" ? 0.25 : 0.35}
                        strokeWidth={1.5}
                        isAnimationActive={false}
                      />
                    ))}
                  </AreaChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-3 flex flex-wrap gap-4 text-[12.5px] text-[var(--text-muted)]">
                {SEVERITIES.map((s) => (
                  <span key={s} className="flex items-center gap-1.5 capitalize">
                    <span className="h-2 w-2 rounded-full" style={{ background: SEVERITY_COLOR[s] }} />
                    {s}
                  </span>
                ))}
              </div>
            </>
          )}
        </Card>

        <Card className="p-5">
          <CardHeader
            title="Who is attacking"
            description="Agent frameworks attributed from fingerprints, and the riskiest sessions."
          />
          {agentsQ.isLoading || sessionsQ.isLoading ? (
            <div className="space-y-2">
              {Array.from({ length: 5 }, (_, i) => (
                <Skeleton key={i} className="h-8" />
              ))}
            </div>
          ) : (
            <div className="space-y-5">
              <div>
                <div className="mb-2 text-[12.5px] text-[var(--text-muted)]">AI agent frameworks</div>
                {agentFrameworks.length === 0 ? (
                  <p className="text-[13px] text-[var(--text-muted)]">None attributed so far.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {agentFrameworks.slice(0, 5).map((f) => (
                      <li key={f.framework}>
                        <button
                          onClick={() => onNavigate("offensive-agents")}
                          className="flex w-full cursor-pointer items-center gap-2.5 rounded-[var(--radius-inner)] px-2 py-1.5 text-left text-[13.5px] hover:bg-[var(--bg-elevated)]"
                        >
                          <Crosshair className="h-3.5 w-3.5 text-[var(--heat-2)]" />
                          <span className="flex-1 truncate font-medium">{f.framework}</span>
                          <span className="tabular text-[12.5px] text-[var(--text-muted)]">
                            {f.alerts} alert{f.alerts === 1 ? "" : "s"}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <div className="mb-2 text-[12.5px] text-[var(--text-muted)]">Riskiest sessions</div>
                {topSessions.length === 0 ? (
                  <p className="text-[13px] text-[var(--text-muted)]">No sessions yet.</p>
                ) : (
                  <ul className="space-y-1">
                    {topSessions.map((s) => (
                      <li key={s.session_id} className="flex items-center gap-2.5 px-2 py-1 text-[13px]">
                        <span
                          className="tabular w-8 shrink-0 text-right font-semibold"
                          style={{ color: s.max_risk_score >= 90 ? "var(--heat-3)" : s.max_risk_score >= 75 ? "var(--heat-2)" : "var(--heat-1)" }}
                        >
                          {s.max_risk_score}
                        </span>
                        <span className="flex-1 truncate font-mono text-[12px]">{s.source_ips[0] ?? s.session_id}</span>
                        <span className="text-[12px] text-[var(--text-muted)]">{timeAgo(s.last_seen)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <Card className="p-5 xl:col-span-2">
          <CardHeader
            title="Live feed"
            description={`${alertsQ.data?.length ?? 0} detections so far. New interactions stream in as sensors report them.`}
            actions={
              <Button size="sm" variant="secondary" onClick={() => onNavigate("adversary-intelligence")}>
                Open detections
              </Button>
            }
          />
          {eventsQ.error ? (
            <ErrorState error={eventsQ.error} onRetry={() => eventsQ.refetch()} />
          ) : events.length === 0 ? (
            <p className="py-8 text-center text-[13px] text-[var(--text-muted)]">Waiting for sensor telemetry.</p>
          ) : (
            <ul className="-mx-2 max-h-[420px] divide-y divide-[var(--border-subtle)] overflow-y-auto">
              {events.slice(0, 25).map((ev) => (
                <li key={ev.event_id} className="flex items-center gap-3 px-2 py-2.5 text-[13px]">
                  <Badge variant={severityVariant(ev.severity)} className="w-[62px] justify-center capitalize">
                    {ev.severity}
                  </Badge>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-mono text-[12.5px]">
                        {String(ev.redacted_payload?.method ?? "")} {String(ev.redacted_payload?.path ?? ev.event_action)}
                      </span>
                      {agentHitCount(ev) > 0 && (
                        <Badge variant="critical" className="shrink-0" title="Matched known offensive AI agent fingerprints">
                          <Crosshair className="h-3 w-3" /> AI agent
                        </Badge>
                      )}
                    </div>
                    <div className="mt-0.5 truncate text-[12px] text-[var(--text-muted)]">
                      from <span className="font-mono">{ev.source_ip}</span> on {ev.asset_name ?? "a lure"}
                    </div>
                  </div>
                  <span className="shrink-0 text-[12px] text-[var(--text-muted)]" title={formatDateTime(ev.occurred_at)}>
                    {timeAgo(ev.occurred_at)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <div className="space-y-5">
          <Card className="p-5">
            <CardHeader
              title="Adversarial friction"
              description="How much effort the fabric costs an attacker. Experimental."
              actions={
                <Button size="sm" variant="ghost" onClick={() => onNavigate("validation")}>
                  Details
                </Button>
              }
            />
            {metricsQ.isLoading ? (
              <Skeleton className="h-10 w-24" />
            ) : (
              <div className="flex items-baseline gap-2">
                <span className="tabular text-[28px] font-semibold tracking-tight">
                  {metricsQ.data?.afi.overall_score ?? "—"}
                </span>
                <span className="text-[13px] text-[var(--text-muted)]">
                  of 100, {Math.round((metricsQ.data?.afi.measurement_confidence ?? 0) * 100)}% measured
                </span>
              </div>
            )}
            <div className="mt-3 space-y-2">
              {metricsQ.data?.afi.dimensions.map((d) => (
                <div key={d.key} className="text-[12.5px]">
                  <div className="flex justify-between text-[var(--text-muted)]">
                    <span>{d.label}</span>
                    <span className="tabular">{d.status === "measured" ? d.score : "not measured"}</span>
                  </div>
                  <div className="mt-1 h-1 rounded-full bg-[var(--bg-elevated)]">
                    {d.score !== null && (
                      <div className="h-1 rounded-full bg-[var(--accent-primary)]" style={{ width: `${d.score}%` }} />
                    )}
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card className="p-5">
            <CardHeader title="Sensors and modules" />
            <ul className="space-y-2">
              {metricsQ.data?.sensors.map((s) => (
                <li key={s.sensor_id} className="flex items-center justify-between gap-2 text-[13px]">
                  <span className="min-w-0">
                    <span className="block truncate font-mono text-[12.5px]">{s.sensor_id}</span>
                    <span className="block text-[12px] text-[var(--text-muted)]">{s.isolation}</span>
                  </span>
                  <Badge variant={s.status === "healthy" ? "success" : "neutral"}>{s.status}</Badge>
                </li>
              ))}
            </ul>
            <div className="mt-4 flex flex-wrap gap-1.5">
              {roadmapQ.data?.map((m) => (
                <Badge
                  key={m.code}
                  variant={m.status === "active" ? "neutral" : "planned"}
                  title={`${m.module}: ${m.status}`}
                  className="capitalize"
                >
                  {m.status === "active" && <CheckCircle2 className="h-3 w-3 text-[var(--ok)]" />}
                  {m.module.toLowerCase()}
                </Badge>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
