import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, FileDown, FileSpreadsheet, Play, Trash2 } from "lucide-react";
import { apiFetch, getStoredToken } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import { Button, Card, CardHeader, ConfirmDialog, Field, Input, Modal, Select } from "./ui/primitives";

interface Schedule { id: string; name: string; cadence: "weekly" | "monthly"; period_days: number; connector_ids: string[]; next_run_at: string; last_run_at: string | null }
interface Run { id: string; schedule_id: string | null; period_days: number; created_at: string; has_pdf: boolean; error: string;
  headline: { detections: number; critical: number } | null; delivered: Array<{ connector_id: string; ok: boolean; detail: string }> }
const DATASETS: Array<[string, string]> = [["detections", "Detections"], ["sessions", "Sessions"], ["adaptations", "Adaptations"],
  ["autopilot", "Autopilot"], ["honeytokens", "Honeytokens"], ["sensors", "Sensors"]];
const MESSAGE_TYPES = new Set(["slack", "teams", "webhook", "pagerduty", "jira", "elastic", "splunk_hec", "microsoft_sentinel"]);

export async function download(path: string, fallbackName: string) {
  const resp = await fetch(`/api/v1${path}`, { headers: { Authorization: `Bearer ${getStoredToken()}` } });
  if (!resp.ok) {
    const detail = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
    return toast.error("Couldn't download", String(detail.detail ?? resp.status));
  }
  const name = /filename="([^"]+)"/.exec(resp.headers.get("content-disposition") ?? "")?.[1] ?? fallbackName;
  const href = URL.createObjectURL(await resp.blob());
  Object.assign(document.createElement("a"), { href, download: name }).click();
  URL.revokeObjectURL(href);
}

/** Downloadable reports (PDF rendered by Typst, CSV per dataset) and scheduled delivery. */
export function ReportsCenter() {
  const qc = useQueryClient();
  const [days, setDays] = useState(30);
  const [busy, setBusy] = useState<string | null>(null);
  const caps = useQuery({ queryKey: ["report-caps"], queryFn: () => apiFetch<{ pdf: boolean }>("/reports/capabilities"), staleTime: Infinity });
  const sched = useQuery({ queryKey: ["report-schedules"], queryFn: () => apiFetch<{ schedules: Schedule[]; runs: Run[] }>("/reports/schedules") });
  const conns = useQuery({ queryKey: ["connectors"], queryFn: () => apiFetch<Array<{ id: string; name: string; connector_type: string }>>("/connectors") });
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<Schedule | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["report-schedules"] });
  const targets = (conns.data ?? []).filter((c) => MESSAGE_TYPES.has(c.connector_type));
  const connName = (id: string) => (conns.data ?? []).find((c) => c.id === id)?.name ?? "removed connector";

  const get = async (key: string, path: string, name: string) => {
    setBusy(key);
    try { await download(path, name); } finally { setBusy(null); }
  };
  const runNow = useMutation({
    mutationFn: (s: Schedule) => apiFetch<Run>(`/reports/schedules/${s.id}/run`, { method: "POST" }),
    meta: { errorMessage: "Couldn't run the report" },
    onSuccess: (r, s) => {
      const failed = r.delivered.filter((d) => !d.ok).length;
      toast.success(`${s.name} generated`, failed ? `${failed} destination(s) failed` : r.delivered.length ? "Delivered" : "Stored under recent reports");
      refresh();
    },
  });
  const remove = useMutation({
    mutationFn: (s: Schedule) => apiFetch(`/reports/schedules/${s.id}`, { method: "DELETE" }),
    meta: { errorMessage: "Couldn't delete the schedule" },
    onSuccess: () => { setDeleting(null); refresh(); },
  });

  return (
    <Card className="p-5 print:hidden">
      <CardHeader title="Reports" description="Activity report as PDF, laid out by Typst from the same data the API returns, and raw data as CSV." />
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Period">
          <Select value={days} onChange={(e) => setDays(Number(e.target.value))} className="w-44">
            {[7, 30, 90].map((d) => <option key={d} value={d}>Last {d} days</option>)}
          </Select>
        </Field>
        <Button onClick={() => get("pdf", `/reports/executive?days=${days}&format=pdf`, "decoyntra-report.pdf")}
          disabled={!caps.data?.pdf || busy === "pdf"} title={caps.data && !caps.data.pdf ? "Typst is not installed on the server" : undefined}>
          <FileDown className="h-4 w-4" /> {busy === "pdf" ? "Rendering…" : "Download PDF"}
        </Button>
        <div className="flex flex-wrap gap-1.5">
          {DATASETS.map(([k, label]) => (
            <Button key={k} size="sm" variant="secondary" disabled={busy === k}
              onClick={() => get(k, `/reports/export/${k}?days=${days}`, `decoyntra-${k}.csv`)}>
              <FileSpreadsheet className="h-3.5 w-3.5" /> {label}
            </Button>
          ))}
        </div>
      </div>

      <div className="mt-5 border-t border-[var(--border-subtle)] pt-4">
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-[13.5px] font-semibold">Scheduled reports</h3>
          <Button size="sm" variant="secondary" onClick={() => setCreating(true)}><CalendarClock className="h-3.5 w-3.5" /> New schedule</Button>
        </div>
        {(sched.data?.schedules ?? []).length === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">None yet. A schedule generates the PDF on a cadence and posts a summary to Slack, Teams or a webhook.</p>
        ) : (
          <ul className="divide-y divide-[var(--border-subtle)]">
            {sched.data!.schedules.map((s) => (
              <li key={s.id} className="grid grid-cols-[1fr_auto] items-center gap-3 py-2.5 text-[13px]">
                <div className="min-w-0">
                  <span className="font-medium">{s.name}</span>
                  <span className="ml-2 text-[var(--text-muted)]">
                    {s.cadence}, last {s.period_days} days, next {formatDateTime(s.next_run_at)}
                    {s.connector_ids.length > 0 && `, to ${s.connector_ids.map(connName).join(", ")}`}
                  </span>
                </div>
                <div className="flex gap-1">
                  <Button size="sm" variant="ghost" onClick={() => runNow.mutate(s)} disabled={runNow.isPending}><Play className="h-3.5 w-3.5" /> Run now</Button>
                  <Button size="sm" variant="ghost" aria-label={`Delete ${s.name}`} onClick={() => setDeleting(s)}><Trash2 className="h-3.5 w-3.5" /></Button>
                </div>
              </li>
            ))}
          </ul>
        )}
        {(sched.data?.runs ?? []).length > 0 && (
          <>
            <h3 className="mt-4 mb-1.5 text-[12.5px] text-[var(--text-muted)]">Recent reports</h3>
            <ul className="divide-y divide-[var(--border-subtle)]">
              {sched.data!.runs.slice(0, 6).map((r) => (
                <li key={r.id} className="grid grid-cols-[1fr_auto] items-center gap-3 py-2 text-[13px]">
                  <span>
                    {timeAgo(r.created_at)}, {r.period_days} days
                    <span className="ml-2 text-[var(--text-muted)]">
                      {r.headline && `${r.headline.detections} detections, ${r.headline.critical} critical`}
                      {r.delivered.length > 0 && `, delivered ${r.delivered.filter((d) => d.ok).length}/${r.delivered.length}`}
                      {r.error && ", PDF unavailable"}
                    </span>
                  </span>
                  {r.has_pdf && (
                    <Button size="sm" variant="ghost" onClick={() => get(r.id, `/reports/runs/${r.id}/pdf`, "decoyntra-report.pdf")}>
                      <FileDown className="h-3.5 w-3.5" /> PDF
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
      </div>

      {creating && <ScheduleModal targets={targets} onClose={() => setCreating(false)} onDone={() => { setCreating(false); refresh(); }} />}
      <ConfirmDialog open={!!deleting} onClose={() => setDeleting(null)} onConfirm={() => deleting && remove.mutate(deleting)}
        title={`Delete ${deleting?.name}?`} confirmLabel="Delete" tone="danger" busy={remove.isPending}>
        No more reports will be generated on this schedule. Reports already generated stay available.
      </ConfirmDialog>
    </Card>
  );
}

function ScheduleModal({ targets, onClose, onDone }: { targets: Array<{ id: string; name: string; connector_type: string }>; onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ name: "Weekly deception report", cadence: "weekly", period_days: 7, connector_ids: [] as string[] });
  const save = useMutation({
    mutationFn: () => apiFetch("/reports/schedules", { method: "POST", body: JSON.stringify(f) }),
    meta: { errorMessage: "Couldn't create the schedule" },
    onSuccess: () => { toast.success("Schedule created", f.name); onDone(); },
  });
  return (
    <Modal open onClose={onClose} title="New scheduled report"
      footer={<><Button variant="secondary" onClick={onClose}>Cancel</Button>
        <Button onClick={() => save.mutate()} disabled={f.name.trim().length < 2 || save.isPending}>Create schedule</Button></>}>
      <div className="space-y-3">
        <Field label="Name"><Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Cadence">
            <Select value={f.cadence} onChange={(e) => setF({ ...f, cadence: e.target.value, period_days: e.target.value === "weekly" ? 7 : 30 })}>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
            </Select>
          </Field>
          <Field label="Covers the last">
            <Select value={f.period_days} onChange={(e) => setF({ ...f, period_days: Number(e.target.value) })}>
              {[7, 14, 30, 90].map((d) => <option key={d} value={d}>{d} days</option>)}
            </Select>
          </Field>
        </div>
        <fieldset>
          <legend className="mb-1.5 text-[12.5px] font-medium">Announce to</legend>
          {targets.length === 0 ? (
            <p className="text-[12.5px] text-[var(--text-muted)]">No message connectors yet; reports are still stored here. Add Slack, Teams or a webhook under Integrations.</p>
          ) : targets.map((c) => (
            <label key={c.id} className="flex items-center gap-2 text-[13px]">
              <input type="checkbox" checked={f.connector_ids.includes(c.id)}
                onChange={() => setF({ ...f, connector_ids: f.connector_ids.includes(c.id) ? f.connector_ids.filter((x) => x !== c.id) : [...f.connector_ids, c.id] })} />
              {c.name} <span className="text-[var(--text-muted)]">({c.connector_type})</span>
            </label>
          ))}
        </fieldset>
      </div>
    </Modal>
  );
}
