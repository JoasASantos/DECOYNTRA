import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Plus, Radio } from "lucide-react";
import { apiFetch } from "../lib/api";
import { timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import { Badge, Button, Card, CardHeader, ConfirmDialog, Field, Input, Modal } from "./ui/primitives";

interface SensorRow {
  id: string;
  name: string;
  status: "active" | "revoked";
  created_at: string;
  rotated_at: string | null;
  previous_valid_until: string | null;
  last_seen_at: string | null;
  last_ip: string | null;
  events_received: number;
  rejected: number;
}
interface Issued { sensor: SensorRow; secret: string; env: string }

/** Enrolled sensors: each signs its events with its own secret and can only report for this workspace. */
export function SensorsCard() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["sensors"], queryFn: () => apiFetch<{ items: SensorRow[]; shared_token_allowed: boolean }>("/sensors"), refetchInterval: 30_000 });
  const [enrolling, setEnrolling] = useState(false);
  const [name, setName] = useState("");
  const [issued, setIssued] = useState<{ title: string; data: Issued } | null>(null);
  const [confirm, setConfirm] = useState<{ s: SensorRow; action: "rotate" | "revoke" } | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["sensors"] });

  const enroll = useMutation({
    mutationFn: () => apiFetch<Issued>("/sensors", { method: "POST", body: JSON.stringify({ name: name.trim() }) }),
    meta: { errorMessage: "Couldn't enrol the sensor (administrators only)" },
    onSuccess: (d) => {
      setEnrolling(false);
      setName("");
      setIssued({ title: `Sensor ${d.sensor.name} enrolled`, data: d });
      refresh();
    },
  });
  const act = useMutation({
    mutationFn: ({ s, action }: { s: SensorRow; action: "rotate" | "revoke" }) =>
      apiFetch<Issued | SensorRow>(`/sensors/${s.id}/${action}`, { method: "POST" }),
    meta: { errorMessage: "Couldn't update the sensor (administrators only)" },
    onSuccess: (d, v) => {
      setConfirm(null);
      if (v.action === "rotate") setIssued({ title: `New secret for ${v.s.name}`, data: d as Issued });
      else toast.success("Sensor revoked", `${v.s.name} can no longer send events.`);
      refresh();
    },
  });

  const items = q.data?.items ?? [];
  return (
    <Card className="p-5">
      <CardHeader
        title="Sensors"
        description="Each enrolled sensor signs every event with its own secret and can only report for this workspace. Revoke one and its events are rejected at once."
        actions={<Button onClick={() => setEnrolling(true)}><Plus className="h-4 w-4" /> Enrol sensor</Button>}
      />
      {q.data && (
        <p className="mb-3 text-[12.5px] text-[var(--text-muted)]">
          Shared sensor token (platform runtime): {q.data.shared_token_allowed ? "allowed in this environment" : "disabled"}.
        </p>
      )}
      {items.length === 0 ? (
        <p className="text-[13px] text-[var(--text-muted)]">No enrolled sensors. Enrol one for each runtime you deploy in your own network.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-[13px]">
            <thead>
              <tr className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                <th className="py-2 pr-3 font-medium">Sensor</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Last seen</th>
                <th className="px-3 py-2 text-right font-medium">Events</th>
                <th className="px-3 py-2 text-right font-medium">Rejected</th>
                <th className="sticky right-0 bg-[var(--bg-surface)] py-2 pl-3" />
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {items.map((s) => (
                <tr key={s.id}>
                  <td className="py-2.5 pr-3">
                    <div className="flex items-center gap-1.5 font-medium"><Radio className="h-3.5 w-3.5 text-[var(--text-muted)]" />{s.name}</div>
                    <div className="font-mono text-[11.5px] text-[var(--text-muted)]">{s.id}</div>
                  </td>
                  <td className="px-3 py-2.5">
                    <Badge variant={s.status === "active" ? (s.last_seen_at ? "success" : "neutral") : "critical"}>
                      {s.status === "revoked" ? "Revoked" : s.last_seen_at ? "Reporting" : "Never seen"}
                    </Badge>
                    {s.previous_valid_until && new Date(s.previous_valid_until) > new Date() && (
                      <div className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">old secret valid {timeAgo(s.previous_valid_until).replace(" ago", "")} more</div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-[12.5px]">
                    {s.last_seen_at ? <>{timeAgo(s.last_seen_at)} <span className="text-[var(--text-muted)]">from {s.last_ip}</span></> : "—"}
                  </td>
                  <td className="tabular px-3 py-2.5 text-right">{s.events_received}</td>
                  <td className={"tabular px-3 py-2.5 text-right " + (s.rejected ? "text-[var(--heat-2)]" : "text-[var(--text-muted)]")}>{s.rejected}</td>
                  <td className="sticky right-0 bg-[var(--bg-surface)] py-2.5 pl-3 text-right whitespace-nowrap">
                    {s.status === "active" && (
                      <>
                        <Button size="sm" variant="ghost" onClick={() => setConfirm({ s, action: "rotate" })}>Rotate</Button>
                        <Button size="sm" variant="ghost" onClick={() => setConfirm({ s, action: "revoke" })}>Revoke</Button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {enrolling && (
        <Modal open onClose={() => setEnrolling(false)} title="Enrol a sensor" description="Name it after where it runs. The secret is shown once."
          footer={<><Button variant="secondary" onClick={() => setEnrolling(false)}>Cancel</Button>
            <Button onClick={() => enroll.mutate()} disabled={name.trim().length < 2 || enroll.isPending}>Enrol sensor</Button></>}>
          <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="edge-eu-west-1" autoFocus /></Field>
        </Modal>
      )}
      {issued && (
        <Modal open onClose={() => setIssued(null)} size="lg" title={issued.title}
          description="Copy this into the sensor's environment now. The secret is not stored in readable form and will not be shown again."
          footer={<Button onClick={async () => {
            try { await navigator.clipboard.writeText(issued.data.env); toast.success("Copied"); } catch { toast.error("Couldn't copy", "Select the text and copy it."); }
          }}><Copy className="h-3.5 w-3.5" /> Copy</Button>}>
          <pre className="overflow-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono text-[12px] whitespace-pre-wrap break-all">{issued.data.env}</pre>
        </Modal>
      )}
      <ConfirmDialog
        open={!!confirm}
        onClose={() => setConfirm(null)}
        onConfirm={() => confirm && act.mutate(confirm)}
        title={confirm?.action === "rotate" ? `Rotate the secret of ${confirm?.s.name}?` : `Revoke ${confirm?.s.name}?`}
        confirmLabel={confirm?.action === "rotate" ? "Rotate" : "Revoke"}
        tone={confirm?.action === "revoke" ? "danger" : "default"}
        busy={act.isPending}
      >
        {confirm?.action === "rotate"
          ? "A new secret is issued. The current one keeps working for 24 hours so you can update the sensor without losing events."
          : "Everything this sensor sends is rejected from now on. Use this if its host may be compromised. It cannot be undone; enrol a new sensor instead."}
      </ConfirmDialog>
    </Card>
  );
}
