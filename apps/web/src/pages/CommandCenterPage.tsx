import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, CheckCircle2, Crosshair, Layers, ShieldAlert, Target } from "lucide-react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../lib/api";
import type { CommandCenterMetrics, ModuleStatusItem, SentinelAlert, TelemetryEvent } from "../types";
import type { NavRoute } from "../components/layout/SidebarLayout";
import { Badge, Button, Card } from "../components/ui/primitives";

export function CommandCenterPage({
  liveEvents,
  onNavigate,
}: {
  liveEvents: TelemetryEvent[];
  onNavigate: (r: NavRoute) => void;
}) {
  const { data: metrics } = useQuery({
    queryKey: ["command-center"],
    queryFn: () => apiFetch<CommandCenterMetrics>("/metrics/command-center"),
    refetchInterval: 8000,
  });

  const { data: events = [] } = useQuery({
    queryKey: ["telemetry-events"],
    queryFn: () => apiFetch<TelemetryEvent[]>("/telemetry/events?limit=30"),
    refetchInterval: 8000,
  });

  const { data: alerts = [] } = useQuery({
    queryKey: ["sentinel-alerts"],
    queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts"),
    refetchInterval: 8000,
  });

  const { data: roadmap = [] } = useQuery({
    queryKey: ["modules-roadmap"],
    queryFn: () => apiFetch<ModuleStatusItem[]>("/modules/roadmap"),
  });

  const mergedEvents = [...liveEvents, ...events].filter(
    (item, idx, arr) => arr.findIndex((x) => x.event_id === item.event_id) === idx
  );

  // Build real timeline series from observed events only
  const timelineBuckets = mergedEvents.reduce<Record<string, number>>((acc, ev) => {
    const label = new Date(ev.occurred_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    acc[label] = (acc[label] || 0) + 1;
    return acc;
  }, {});
  const chartData = Object.entries(timelineBuckets)
    .slice(0, 12)
    .reverse()
    .map(([time, interactions]) => ({ time, interactions }));

  const kpis = metrics?.kpis;

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
            <span>Active Deception Assets</span>
            <Layers className="h-4 w-4 text-[var(--accent-primary)]" />
          </div>
          <div className="mt-2 text-2xl font-bold">{kpis?.active_deception_assets ?? 0}</div>
          <div className="mt-1 text-xs text-[var(--text-muted)]">
            {kpis?.total_deception_assets ?? 0} total provisioned · {kpis?.assets_requiring_attention ?? 0} attention
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
            <span>Deception Interactions</span>
            <Activity className="h-4 w-4 text-[var(--accent-primary)]" />
          </div>
          <div className="mt-2 text-2xl font-bold">{kpis?.deception_interactions ?? 0}</div>
          <div className="mt-1 text-xs text-[var(--text-muted)]">
            {kpis?.suspicious_sessions ?? 0} tracked adversarial session(s)
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
            <span>High-Confidence Detections</span>
            <ShieldAlert className="h-4 w-4 text-rose-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{kpis?.high_confidence_detections ?? 0}</div>
          <div className="mt-1 text-xs text-[var(--text-muted)]">
            {kpis?.active_campaigns ?? 0} active campaign(s)
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
            <span>Pending Approvals</span>
            <AlertTriangle className="h-4 w-4 text-amber-500" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold">{kpis?.pending_defensive_approvals ?? 0}</span>
            <span className="text-xs text-[var(--text-muted)]">human-in-the-loop</span>
          </div>
          <button
            onClick={() => onNavigate("defensive-agents")}
            className="mt-1 text-xs font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
          >
            Review approval queue →
          </button>
        </Card>
      </div>

      {/* Main Grid: Event Timeline + Experimental AFI */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold">Deception Telemetry Timeline</h2>
              <p className="text-xs text-[var(--text-muted)]">
                Verified interaction volume across isolated synthetic sensors
              </p>
            </div>
            <Button size="sm" variant="secondary" onClick={() => onNavigate("deception-fabric")}>
              Manage Fabric
            </Button>
          </div>

          {chartData.length === 0 ? (
            <div className="flex h-52 flex-col items-center justify-center rounded-lg border border-dashed border-[var(--border-subtle)] text-center">
              <Target className="mb-2 h-6 w-6 text-[var(--text-muted)]" />
              <p className="text-sm font-medium">No deception interactions recorded yet</p>
              <p className="mt-1 max-w-sm text-xs text-[var(--text-muted)]">
                Deploy a synthetic deception asset in Deception Fabric and trigger a benign probe to observe live telemetry.
              </p>
            </div>
          ) : (
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "var(--bg-surface)",
                      borderColor: "var(--border-subtle)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="interactions"
                    stroke="var(--accent-primary)"
                    fill="var(--accent-soft)"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>

        {/* Experimental AFI Card */}
        <Card className="p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Adversarial Friction Index</h2>
            <Badge variant="warning">Experimental v0.1</Badge>
          </div>
          <div className="mb-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold">
              {metrics?.afi.overall_score !== null && metrics?.afi.overall_score !== undefined
                ? metrics.afi.overall_score
                : "Unknown"}
            </span>
            <span className="text-xs text-[var(--text-muted)]">
              / 100 · Confidence {Math.round((metrics?.afi.measurement_confidence ?? 0) * 100)}%
            </span>
          </div>
          <div className="space-y-2 text-xs">
            {metrics?.afi.dimensions.map((d) => (
              <div key={d.key} className="flex items-center justify-between border-b border-[var(--border-subtle)] pb-1.5 last:border-0">
                <span className="text-[var(--text-muted)]">
                  {d.label} ({d.weight_pct}%)
                </span>
                <span className="font-mono font-medium">
                  {d.status === "measured" ? `${d.score}` : "unknown"}
                </span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Live Feed + Module & Sensor Health */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="p-5 lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold">Live Telemetry &amp; SENTINEL Alerts</h2>
            <span className="text-xs text-[var(--text-muted)]">{alerts.length} alert(s)</span>
          </div>
          <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
            {mergedEvents.length === 0 ? (
              <p className="text-xs text-[var(--text-muted)]">Waiting for sensor telemetry events...</p>
            ) : (
              mergedEvents.slice(0, 12).map((ev) => (
                <div
                  key={ev.event_id}
                  className="flex items-center justify-between rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <Badge
                        variant={
                          ev.severity === "critical"
                            ? "critical"
                            : ev.severity === "high"
                              ? "warning"
                              : "accent"
                        }
                      >
                        {ev.severity}
                      </Badge>
                      <span className="font-mono font-medium truncate">{ev.event_action}</span>
                      {(ev.agent_signature_hits?.length ?? 0) > 0 && (
                        <Badge variant="critical" className="shrink-0">
                          <Crosshair className="h-3 w-3" /> agent fingerprint
                        </Badge>
                      )}
                    </div>
                    <div className="mt-1 text-[11px] text-[var(--text-muted)]">
                      Session <span className="font-mono">{ev.session_id}</span> · Source {ev.source_ip}
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-[var(--text-muted)]">
                    {new Date(ev.occurred_at).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </Card>

        <Card className="p-5">
          <h2 className="mb-3 text-sm font-semibold">Sensor &amp; Module Health</h2>
          <div className="mb-4 space-y-2">
            {metrics?.sensors.map((s) => (
              <div
                key={s.sensor_id}
                className="flex items-center justify-between rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-mono font-medium">{s.sensor_id}</div>
                  <div className="text-[11px] text-[var(--text-muted)]">{s.isolation}</div>
                </div>
                <Badge variant={s.status === "healthy" ? "success" : "neutral"}>{s.status}</Badge>
              </div>
            ))}
          </div>

          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Platform Modules
          </h3>
          <div className="grid grid-cols-2 gap-1.5 text-[11px]">
            {roadmap.map((m) => (
              <div
                key={m.code}
                className="flex items-center justify-between rounded border border-[var(--border-subtle)] px-2 py-1"
              >
                <span className="font-medium">{m.module}</span>
                {m.status === "active" ? (
                  <CheckCircle2 className="h-3 w-3 text-emerald-500" />
                ) : m.status === "experimental" ? (
                  <span className="text-amber-500">Exp</span>
                ) : (
                  <span className="text-[var(--text-muted)]">Planned</span>
                )}
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
