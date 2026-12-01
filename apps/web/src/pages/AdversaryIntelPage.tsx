import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair, Download, ShieldAlert } from "lucide-react";
import { apiFetch } from "../lib/api";
import { formatDateTime } from "../lib/time";
import type { SentinelAlert, TelemetryEvent } from "../types";
import { Badge, Button, Card, Input, Select } from "../components/ui/primitives";
import { TierBadge } from "./OffensiveAgentsPage";

export function AdversaryIntelPage() {
  const queryClient = useQueryClient();
  const [selectedAlert, setSelectedAlert] = useState<SentinelAlert | null>(null);
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState("investigating");

  const { data: alerts = [] } = useQuery({
    queryKey: ["sentinel-alerts"],
    queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts"),
  });

  const { data: sessions = [] } = useQuery({
    queryKey: ["sentinel-sessions"],
    queryFn: () =>
      apiFetch<
        Array<{
          session_id: string;
          event_count: number;
          alert_count: number;
          max_risk_score: number;
          source_ips: string[];
          mitre_techniques: string[];
          last_seen: string;
        }>
      >("/sentinel/sessions"),
  });

  const { data: events = [] } = useQuery({
    queryKey: ["telemetry-events", selectedAlert?.session_id],
    queryFn: () =>
      apiFetch<TelemetryEvent[]>(
        selectedAlert ? `/telemetry/events?session_id=${encodeURIComponent(selectedAlert.session_id)}` : "/telemetry/events?limit=20"
      ),
  });

  const updateAlertMutation = useMutation({
    mutationFn: ({ id, newStatus, analystNotes }: { id: string; newStatus: string; analystNotes: string }) =>
      apiFetch(`/sentinel/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status: newStatus, analyst_notes: analystNotes }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["sentinel-alerts"] });
    },
  });

  function exportInvestigationJson() {
    const bundle = { exported_at: new Date().toISOString(), alert: selectedAlert, session_events: events };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `decoyntra-investigation-${selectedAlert?.session_id || "all"}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Alerts & Sessions */}
        <Card className="p-5 lg:col-span-1">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold">SENTINEL Detections ({alerts.length})</h2>
            <ShieldAlert className="h-4 w-4 text-[var(--heat-2)]" />
          </div>
          <div className="space-y-2 max-h-[520px] overflow-y-auto pr-1">
            {alerts.map((al) => (
              <button
                key={al.id}
                onClick={() => {
                  setSelectedAlert(al);
                  setNotes(al.analyst_notes);
                  setStatus(al.status);
                }}
                className={`w-full rounded-lg border p-3 text-left text-xs transition-colors cursor-pointer ${
                  selectedAlert?.id === al.id
                    ? "border-[var(--accent-primary)] bg-[var(--accent-soft)]"
                    : "border-[var(--border-subtle)] bg-[var(--bg-canvas)] hover:border-[var(--accent-primary)]/40"
                }`}
              >
                <div className="flex items-center justify-between">
                  <Badge variant={al.severity === "critical" ? "critical" : al.severity === "high" ? "warning" : "accent"}>
                    {al.severity} · Risk {al.risk_score}
                  </Badge>
                  <span className="font-mono text-[10px] text-[var(--text-muted)]">{al.rule_id}</span>
                </div>
                <div className="mt-1.5 font-semibold">{al.title}</div>
                {al.rule_id.startsWith("SENTINEL-AGENT") && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    <Badge variant={al.agent_framework ? "critical" : "warning"}>
                      <Crosshair className="h-3 w-3" /> {al.agent_framework ?? "agent technique"}
                    </Badge>
                    {al.agent_attribution?.best_tier && <TierBadge tier={al.agent_attribution.best_tier} />}
                  </div>
                )}
                <div className="mt-1 font-mono text-[11px] text-[var(--text-muted)]">
                  {al.session_id} · {Math.round(al.confidence * 100)}% conf
                </div>
              </button>
            ))}
            {alerts.length === 0 && (
              <p className="py-8 text-center text-xs text-[var(--text-muted)]">
                No SENTINEL detections yet. Probe a deployed asset in Deception Fabric.
              </p>
            )}
          </div>
        </Card>

        {/* Evidence Detail */}
        <Card className="p-5 lg:col-span-2">
          {selectedAlert ? (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border-subtle)] pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <Badge variant="accent">{selectedAlert.rule_id}</Badge>
                    <Badge variant="neutral">{selectedAlert.status}</Badge>
                  </div>
                  <h2 className="mt-2 text-base font-semibold">{selectedAlert.title}</h2>
                  <p className="mt-1 text-xs text-[var(--text-muted)]">{selectedAlert.explanation}</p>
                </div>
                <Button size="sm" variant="secondary" onClick={exportInvestigationJson}>
                  <Download className="h-3.5 w-3.5" /> Export JSON
                </Button>
              </div>

              {selectedAlert.agent_attribution && (
                <div className="rounded-lg border border-[color-mix(in_srgb,var(--heat-2)_30%,transparent)] bg-[var(--heat-soft)] p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Crosshair className="h-4 w-4 text-[var(--heat-2)]" />
                    <h3 className="text-xs font-semibold text-[var(--heat-2)]">Offensive AI agent attribution</h3>
                    {selectedAlert.agent_attribution.best_tier && <TierBadge tier={selectedAlert.agent_attribution.best_tier} />}
                    <span className="text-[11px] text-[var(--text-muted)]">
                      {selectedAlert.agent_attribution.hit_count} fingerprint(s) ·{" "}
                      {Math.round(selectedAlert.agent_attribution.confidence * 100)}% confidence
                    </span>
                  </div>
                  <p className="mt-2 text-xs">
                    {selectedAlert.agent_attribution.attributed_framework ? (
                      <>
                        Tooling attributed to <span className="font-semibold">{selectedAlert.agent_attribution.attributed_framework}</span>{" "}
                        from framework-exclusive (T1) evidence. Operator identity remains unverified.
                      </>
                    ) : (
                      "Agent-tooling markers matched, but none is exclusive to one framework — no attribution claimed."
                    )}
                  </p>
                  <div className="mt-2 space-y-1">
                    {selectedAlert.agent_attribution.candidate_frameworks.map((c) => (
                      <div key={c.framework} className="flex items-center gap-2 text-[11px]">
                        <span className="w-32 truncate">{c.framework}</span>
                        <div className="h-1.5 flex-1 rounded-full bg-[var(--bg-elevated)]">
                          <div className="h-1.5 rounded-full bg-[var(--heat-2)]" style={{ width: `${c.score * 100}%` }} />
                        </div>
                        <span className="w-10 text-right tabular-nums text-[var(--text-muted)]">{Math.round(c.score * 100)}%</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
                  <h3 className="mb-2 text-xs font-semibold text-[var(--ok)]">
                    Observed Facts (Verified)
                  </h3>
                  <ul className="space-y-1.5 text-xs text-[var(--text-primary)]">
                    {selectedAlert.observed_facts.map((f, i) => (
                      <li key={i}>• {f}</li>
                    ))}
                  </ul>
                </div>

                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
                  <h3 className="mb-2 text-xs font-semibold text-[var(--heat-1)]">
                    Inferred Objectives (Hypothetical)
                  </h3>
                  <div className="space-y-2 text-xs">
                    {selectedAlert.inferred_objectives.map((inf, i) => (
                      <div key={i}>
                        <div className="font-medium">
                          {inf.hypothesis}{" "}
                          <span className="text-[11px] text-[var(--text-muted)]">({inf.confidence} confidence)</span>
                        </div>
                        <div className="text-[11px] text-[var(--text-muted)]">{inf.note}</div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div>
                <h3 className="mb-2 text-xs font-semibold text-[var(--text-muted)]">MITRE ATT&amp;CK Mappings</h3>
                <div className="flex flex-wrap gap-1.5">
                  {selectedAlert.mitre_mappings.map((m) => (
                    <Badge key={m} variant="accent">
                      {m}
                    </Badge>
                  ))}
                </div>
              </div>

              {/* Analyst Triage */}
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
                <h3 className="mb-2 text-xs font-semibold">Analyst Investigation Notes</h3>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
                  <Select value={status} onChange={(e) => setStatus(e.target.value)}>
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="contained">Contained</option>
                    <option value="resolved">Resolved</option>
                    <option value="false_positive">False Positive</option>
                  </Select>
                  <Input
                    className="sm:col-span-2"
                    placeholder="Add behavioral triage note..."
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                  <Button
                    size="sm"
                    onClick={() =>
                      updateAlertMutation.mutate({ id: selectedAlert.id, newStatus: status, analystNotes: notes })
                    }
                  >
                    Save Triage
                  </Button>
                </div>
              </div>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center text-xs text-[var(--text-muted)]">
              Select a SENTINEL detection on the left to inspect observed facts, inferred hypotheses, and session timeline.
            </div>
          )}
        </Card>
      </div>

      {/* Correlated Sessions */}
      <Card className="p-5">
        <h2 className="mb-3 text-sm font-semibold">Correlated Adversarial Sessions ({sessions.length})</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                <th className="pb-2">Session ID</th>
                <th className="pb-2">Max Risk</th>
                <th className="pb-2">Events</th>
                <th className="pb-2">Alerts</th>
                <th className="pb-2">ATT&amp;CK</th>
                <th className="pb-2">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {sessions.map((s) => (
                <tr key={s.session_id}>
                  <td className="py-2 font-mono">{s.session_id}</td>
                  <td className="py-2 font-semibold">{s.max_risk_score}</td>
                  <td className="py-2">{s.event_count}</td>
                  <td className="py-2">{s.alert_count}</td>
                  <td className="py-2 font-mono">{s.mitre_techniques.join(", ") || "—"}</td>
                  <td className="py-2 text-[var(--text-muted)]">{formatDateTime(s.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
