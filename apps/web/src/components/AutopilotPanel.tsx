import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Settings2 } from "lucide-react";
import { apiFetch } from "../lib/api";
import { PendingChangeNote, announceIfRequested } from "./ChangeRequests";
import { timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { AutopilotDecisionKind, AutopilotMode, AutopilotPolicy, AutopilotState, DeceptionAsset } from "../types";
import { Badge, type BadgeVariant, Button, Card, ConfirmDialog, Field, Input, Modal, Segmented, Select, Skeleton, cn } from "./ui/primitives";

const MODES: Array<{ value: AutopilotMode; label: string }> = [
  { value: "off", label: "Off" },
  { value: "dry_run", label: "Dry run" },
  { value: "auto", label: "Auto" },
];

const MODE_TEXT: Record<AutopilotMode, string> = {
  off: "Every change waits for an operator.",
  dry_run: "Records what it would change. Nothing is applied.",
  auto: "Applies eligible changes on its own, within the guardrails.",
};

const DECISION: Record<AutopilotDecisionKind, { label: string; variant: BadgeVariant }> = {
  applied: { label: "Applied", variant: "accent" },
  would_apply: { label: "Would apply", variant: "planned" },
  skipped: { label: "Skipped", variant: "neutral" },
  kept: { label: "Kept", variant: "success" },
  auto_reverted: { label: "Auto-reverted", variant: "warning" },
};

type Editable = Omit<AutopilotPolicy, "updated_by" | "updated_at">;

function editable(p: AutopilotPolicy): Editable {
  const { updated_by: _u, updated_at: _t, ...rest } = p;
  return rest;
}

export function AutopilotPanel({ assets }: { assets: DeceptionAsset[] }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["autopilot"], queryFn: () => apiFetch<AutopilotState>("/autopilot"), refetchInterval: 30_000 });
  const [confirmAuto, setConfirmAuto] = useState(false);
  const [editing, setEditing] = useState(false);

  const save = useMutation({
    mutationFn: (p: Editable) => apiFetch<AutopilotPolicy>("/autopilot/policy", { method: "PUT", body: JSON.stringify(p) }),
    meta: { errorMessage: "Couldn't update the autopilot (administrators only)" },
    onSuccess: (p) => {
      if (!announceIfRequested(p)) toast.success(p.mode === "auto" ? "Autopilot on" : p.mode === "dry_run" ? "Autopilot in dry run" : "Autopilot off");
      qc.invalidateQueries({ queryKey: ["change-requests"] });
      setConfirmAuto(false);
      setEditing(false);
      ["autopilot", "adaptations", "mirage-assets"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  if (q.isLoading || !q.data) return <Card className="p-5"><Skeleton className="h-24" /></Card>;
  const { policy, eligible, stats, decisions } = q.data;
  const setMode = (mode: AutopilotMode) => {
    if (mode === policy.mode) return;
    if (mode === "auto") setConfirmAuto(true);
    else save.mutate({ ...editable(policy), mode });
  };
  const guardrails = [
    `${policy.allowed.length} of ${eligible.length} change types`,
    `confidence ≥ ${Math.round(policy.min_confidence * 100)}%`,
    `1 change per lure per ${policy.cooldown_hours} h`,
    `${stats.applied_24h}/${policy.daily_budget} today`,
    policy.auto_revert_on_worse ? "reverts if worse" : "no auto-revert",
  ];

  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex min-w-0 items-start gap-3">
          <div className={cn("grid h-9 w-9 shrink-0 place-items-center rounded-[var(--radius-inner)] border",
            policy.mode === "auto" ? "border-[var(--accent-primary)] text-[var(--accent-primary)]" : "border-[var(--border-subtle)] text-[var(--text-muted)]")}>
            <Bot className="h-4.5 w-4.5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold">Autopilot</h2>
            <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">{MODE_TEXT[policy.mode]}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Segmented label="Autopilot mode" value={policy.mode} onChange={setMode} options={MODES} />
          <Button size="sm" variant="ghost" onClick={() => setEditing(true)} aria-label="Autopilot policy">
            <Settings2 className="h-3.5 w-3.5" /> Policy
          </Button>
        </div>
      </div>

      <PendingChangeNote kind="autopilot_auto" />
      <div className="mt-3 flex flex-wrap gap-1.5">
        {guardrails.map((g) => (
          <span key={g} className="rounded-full border border-[var(--border-subtle)] px-2.5 py-0.5 text-[12px] text-[var(--text-muted)]">{g}</span>
        ))}
      </div>

      {decisions.length === 0 ? (
        <p className="mt-4 text-[13px] text-[var(--text-muted)]">
          {policy.mode === "off" ? "No decisions yet. Try dry run to see what the autopilot would change." : "No decisions yet. They appear as new detections arrive."}
        </p>
      ) : (
        <ul className="mt-4 divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
          {decisions.slice(0, 8).map((d) => (
            <li key={d.id} className="grid grid-cols-[auto_1fr_auto] items-start gap-x-3 py-2.5">
              <Badge variant={DECISION[d.decision].variant} className="mt-0.5 w-[92px] justify-center">{DECISION[d.decision].label}</Badge>
              <div className="min-w-0">
                <div className="truncate text-[13px] font-medium">
                  {d.recommendation} <span className="font-normal text-[var(--text-muted)]">on {d.asset_name ?? "a removed lure"}</span>
                </div>
                <p className="mt-0.5 line-clamp-2 text-[12.5px] text-[var(--text-muted)]" title={d.reason}>{d.reason}</p>
              </div>
              <span className="whitespace-nowrap text-[12px] text-[var(--text-muted)]">{timeAgo(d.created_at)}</span>
            </li>
          ))}
        </ul>
      )}

      <ConfirmDialog
        open={confirmAuto}
        onClose={() => setConfirmAuto(false)}
        onConfirm={() => save.mutate({ ...editable(policy), mode: "auto" })}
        title="Turn on the autopilot?"
        confirmLabel="Turn on"
        busy={save.isPending}
      >
        Lures will change without approval when a detection calls for it: {policy.allowed.length} change type
        {policy.allowed.length === 1 ? "" : "s"}, at most one per lure every {policy.cooldown_hours} h and {policy.daily_budget} a day.
        Each change is measured and {policy.auto_revert_on_worse ? "reverted automatically if it makes things worse" : "kept even if measured as worse"}.
        Changes an operator reverted are never re-applied.
      </ConfirmDialog>

      {editing && (
        <PolicyModal policy={policy} eligible={eligible} assets={assets} busy={save.isPending}
          onClose={() => setEditing(false)} onSave={(p) => save.mutate(p)} />
      )}
    </Card>
  );
}

function PolicyModal({
  policy, eligible, assets, busy, onClose, onSave,
}: {
  policy: AutopilotPolicy;
  eligible: Array<{ id: string; title: string }>;
  assets: DeceptionAsset[];
  busy: boolean;
  onClose: () => void;
  onSave: (p: Editable) => void;
}) {
  const [p, setP] = useState<Editable>(editable(policy));
  useEffect(() => setP(editable(policy)), [policy]);
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  const num = (k: keyof Editable) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setP({ ...p, [k]: Number(e.target.value) });

  return (
    <Modal
      open
      onClose={onClose}
      title="Autopilot policy"
      description="What may change without approval. Only administrators can save."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>Cancel</Button>
          <Button onClick={() => onSave(p)} disabled={busy || p.allowed.length === 0}>Save policy</Button>
        </>
      }
    >
      <div className="space-y-4">
        <fieldset>
          <legend className="mb-1.5 text-[12.5px] font-medium">Changes it may make</legend>
          <div className="space-y-1.5">
            {eligible.map((e) => (
              <label key={e.id} className="flex items-center gap-2 text-[13px]">
                <input type="checkbox" checked={p.allowed.includes(e.id)} onChange={() => setP({ ...p, allowed: toggle(p.allowed, e.id) })} />
                {e.title}
              </label>
            ))}
          </div>
        </fieldset>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Minimum detection confidence">
            <Select value={p.min_confidence} onChange={num("min_confidence")}>
              {[0.5, 0.6, 0.7, 0.8, 0.9].map((v) => <option key={v} value={v}>{Math.round(v * 100)}%</option>)}
            </Select>
          </Field>
          <Field label="Cooldown per lure (hours)">
            <Input type="number" min={1} max={336} value={p.cooldown_hours} onChange={num("cooldown_hours")} />
          </Field>
          <Field label="Daily budget (changes)">
            <Input type="number" min={1} max={50} value={p.daily_budget} onChange={num("daily_budget")} />
          </Field>
          <Field label="Measurement window (hours)">
            <Input type="number" min={1} max={336} value={p.window_hours} onChange={num("window_hours")} />
          </Field>
        </div>
        <label className="flex items-center gap-2 text-[13px]">
          <input type="checkbox" checked={p.auto_revert_on_worse} onChange={(e) => setP({ ...p, auto_revert_on_worse: e.target.checked })} />
          Revert automatically when a change is measured as worse
        </label>
        {assets.length > 0 && (
          <fieldset>
            <legend className="mb-1.5 text-[12.5px] font-medium">Never touch these lures</legend>
            <div className="grid max-h-36 grid-cols-2 gap-1.5 overflow-y-auto">
              {assets.map((a) => (
                <label key={a.id} className="flex items-center gap-2 truncate text-[13px]">
                  <input type="checkbox" checked={p.excluded_asset_ids.includes(a.id)}
                    onChange={() => setP({ ...p, excluded_asset_ids: toggle(p.excluded_asset_ids, a.id) })} />
                  <span className="truncate">{a.name}</span>
                </label>
              ))}
            </div>
          </fieldset>
        )}
      </div>
    </Modal>
  );
}
