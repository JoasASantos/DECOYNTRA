import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleDashed, CircleHelp, FileDown, Pause, Play, Plus, Target, Trash2, X, XCircle } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { formatDateTime, timeAgo } from "../../lib/time";
import { toast } from "../../lib/toast";
import type {
  CampaignCriterion, CampaignDetail, CampaignOptions, CampaignReport, DeceptionAsset, DeceptionCampaign, DeceptionTemplate,
} from "../../types";
import { download } from "../ReportsCenter";
import {
  Badge, Button, Card, CardHeader, Drawer, EmptyState, ErrorState, Field, Input, Modal, Segmented, Select, Skeleton, Textarea, cn,
} from "../ui/primitives";

const INVALIDATE = ["mirage-campaigns", "mirage-campaign", "mirage-assets", "command-center", "studio-templates"];
const STATUS: Record<string, { label: string; variant: "success" | "warning" | "neutral" | "accent" }> = {
  draft: { label: "Draft", variant: "neutral" },
  active: { label: "Active", variant: "success" },
  paused: { label: "Paused", variant: "warning" },
  completed: { label: "Completed", variant: "accent" },
};

const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "—");
const isoDate = (d: Date) => d.toISOString().slice(0, 10);

function StatusBadge({ c }: { c: DeceptionCampaign }) {
  const s = STATUS[c.status] ?? { label: c.status, variant: "neutral" as const };
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <Badge variant={s.variant}>{s.label}</Badge>
      {c.period_ended && <Badge variant="warning">Period ended</Badge>}
    </span>
  );
}

/** Deception campaigns: objective, scope, period and success criteria, with a report that says what was and wasn't measured. */
export function CampaignsView() {
  const [wizard, setWizard] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [filter, setFilter] = useState<"running" | "all" | "completed">("running");
  const campaignsQ = useQuery({ queryKey: ["mirage-campaigns"], queryFn: () => apiFetch<DeceptionCampaign[]>("/mirage/campaigns") });
  const all = campaignsQ.data ?? [];
  const visible = all.filter((c) => filter === "all" || (filter === "completed" ? c.status === "completed" : c.status !== "completed"));

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <CardHeader
          title="Campaigns"
          description="A campaign groups lures around one detection objective, for a set scope and period, and checks the result against success criteria you choose."
          actions={
            <Button onClick={() => setWizard(true)}>
              <Plus className="h-4 w-4" /> New campaign
            </Button>
          }
        />
        {campaignsQ.error ? (
          <ErrorState error={campaignsQ.error} onRetry={() => campaignsQ.refetch()} />
        ) : campaignsQ.isLoading ? (
          <div className="space-y-2">
            <Skeleton className="h-14" />
            <Skeleton className="h-14" />
          </div>
        ) : all.length === 0 ? (
          <EmptyState
            icon={Target}
            title="No campaigns yet"
            action={
              <Button onClick={() => setWizard(true)}>
                <Plus className="h-4 w-4" /> Create a campaign
              </Button>
            }
          >
            For example: "Catch credential theft in the finance zone for 30 days", with the lures that serve it and what counts as success.
          </EmptyState>
        ) : (
          <>
            <div className="mb-4">
              <Segmented
                label="Filter campaigns"
                value={filter}
                onChange={setFilter}
                options={[
                  { value: "running", label: "Running", count: all.filter((c) => c.status !== "completed").length },
                  { value: "completed", label: "Completed", count: all.filter((c) => c.status === "completed").length },
                  { value: "all", label: "All", count: all.length },
                ]}
              />
            </div>
            {visible.length === 0 ? (
              <p className="py-8 text-center text-[13px] text-[var(--text-muted)]">No campaigns in this view.</p>
            ) : (
              <div className="-mx-5 overflow-x-auto">
                <table className="w-full min-w-[780px] text-left text-[13px]">
                  <thead>
                    <tr className="border-y border-[var(--border-subtle)] text-[12.5px] whitespace-nowrap text-[var(--text-muted)]">
                      <th className="px-5 py-2 font-medium">Campaign</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium">Period</th>
                      <th className="px-3 py-2 text-right font-medium" title="Live lures / all lures">Lures</th>
                      <th className="px-3 py-2 text-right font-medium">Sessions</th>
                      <th className="px-3 py-2 text-right font-medium">Detections</th>
                      <th className="px-5 py-2 text-right font-medium">Effectiveness</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {visible.map((c) => (
                      <tr key={c.id} className="cursor-pointer hover:bg-[var(--bg-elevated)]/40" onClick={() => setOpen(c.id)}>
                        <td className="max-w-[340px] px-5 py-3">
                          <button className="cursor-pointer text-left font-medium hover:underline" onClick={() => setOpen(c.id)}>
                            {c.name}
                          </button>
                          <div className="mt-0.5 truncate text-[12px] text-[var(--text-muted)]">{c.objective}</div>
                        </td>
                        <td className="px-3 py-3">
                          <StatusBadge c={c} />
                        </td>
                        <td className="px-3 py-3 whitespace-nowrap text-[var(--text-muted)]">
                          {day(c.starts_at ?? c.launched_at ?? c.created_at)} – {c.closed_at ? day(c.closed_at) : c.ends_at ? day(c.ends_at) : "open"}
                        </td>
                        <td className="tabular px-3 py-3 text-right">
                          {c.summary?.live_lures ?? 0}
                          <span className="text-[var(--text-muted)]"> / {c.summary?.lures ?? 0}</span>
                        </td>
                        <td className="tabular px-3 py-3 text-right">{c.summary?.sessions ?? 0}</td>
                        <td className="tabular px-3 py-3 text-right">{c.summary?.detections ?? 0}</td>
                        <td className="tabular px-5 py-3 text-right">{c.status === "completed" ? `${c.effectiveness_score}%` : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </Card>
      {wizard && (
        <CampaignWizard
          onClose={() => setWizard(false)}
          onCreated={(id) => {
            setWizard(false);
            setOpen(id);
          }}
        />
      )}
      {open && <CampaignDrawer key={open} id={open} onClose={() => setOpen(null)} />}
    </div>
  );
}

// ------------------------------------------------------------------------------------------------------------ wizard
interface DraftLure {
  template_id: string;
  name: string;
  zone: string;
}

const DEFAULT_CRITERIA: CampaignCriterion[] = [
  { metric: "sessions_detected", target: 1 },
  { metric: "false_positive_rate_pct", target: 10 },
];

function CampaignWizard({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const qc = useQueryClient();
  const optsQ = useQuery({ queryKey: ["campaign-options"], queryFn: () => apiFetch<CampaignOptions>("/mirage/campaigns/options"), staleTime: Infinity });
  const templatesQ = useQuery({ queryKey: ["mirage-templates"], queryFn: () => apiFetch<DeceptionTemplate[]>("/mirage/templates"), staleTime: 60_000 });
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });
  const invQ = useQuery({
    queryKey: ["inventory"],
    queryFn: () => apiFetch<{ items: Array<{ zone: string }> }>("/inventory"),
    staleTime: 60_000,
  });

  const [step, setStep] = useState(1);
  const [name, setName] = useState("");
  const [objective, setObjective] = useState("");
  const [goals, setGoals] = useState<string[]>([]);
  const [owner, setOwner] = useState("");
  const [zones, setZones] = useState<string[]>([]);
  const [zoneInput, setZoneInput] = useState("");
  const [startsAt, setStartsAt] = useState(isoDate(new Date()));
  const [endsAt, setEndsAt] = useState(isoDate(new Date(Date.now() + 30 * 86_400_000)));
  const [lures, setLures] = useState<DraftLure[]>([]);
  const [attach, setAttach] = useState<string[]>([]);
  const [criteria, setCriteria] = useState<CampaignCriterion[]>(DEFAULT_CRITERIA);
  const [launch, setLaunch] = useState(true);

  const templates = (templatesQ.data ?? []).filter((t) => !t.parameters?.length);
  const unassigned = (assetsQ.data ?? []).filter((a) => !a.campaign_id && a.lifecycle_status !== "retired");
  const zoneSuggestions = useMemo(
    () => [...new Set([...(invQ.data?.items ?? []).map((i) => i.zone), ...(assetsQ.data ?? []).map((a) => a.deployment_location)])].filter(Boolean).sort(),
    [invQ.data, assetsQ.data]
  );
  const metricLabel = (id: string) => optsQ.data?.metrics.find((m) => m.id === id);
  const addZone = (z: string) => {
    const v = z.trim();
    if (v && !zones.includes(v)) setZones([...zones, v]);
    setZoneInput("");
  };

  const create = useMutation({
    mutationFn: () =>
      apiFetch<DeceptionCampaign>("/mirage/campaigns", {
        method: "POST",
        body: JSON.stringify({
          name,
          objective,
          goals,
          owner,
          scope: { zones },
          starts_at: startsAt ? new Date(startsAt).toISOString() : null,
          ends_at: endsAt ? new Date(endsAt + "T23:59:59").toISOString() : null,
          success_criteria: criteria,
          lures: lures.map((l) => ({ ...l, zone: l.zone || "isolated-deception-net" })),
          attach_asset_ids: attach,
          launch,
        }),
      }),
    meta: { errorMessage: "Couldn't create the campaign" },
    onSuccess: (c) => {
      toast.success(launch ? `Launched ${c.name}` : `Saved ${c.name} as a draft`);
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      onCreated(c.id);
    },
  });

  const steps = ["Objective", "Scope", "Lures", "Success", "Review"];
  const canNext =
    step === 1 ? name.trim().length >= 2 && objective.trim().length >= 4 : step === 2 ? !endsAt || !startsAt || endsAt > startsAt : true;
  const lureCount = lures.length + attach.length;

  return (
    <Drawer
      open
      onClose={onClose}
      width="max-w-xl"
      title="New campaign"
      description="Five short steps. Everything except the name and objective can be changed later."
      footer={
        <>
          {step > 1 ? (
            <Button variant="secondary" onClick={() => setStep(step - 1)}>
              Back
            </Button>
          ) : (
            <Button variant="secondary" onClick={onClose}>
              Cancel
            </Button>
          )}
          {step < steps.length ? (
            <Button onClick={() => setStep(step + 1)} disabled={!canNext}>
              Next
            </Button>
          ) : (
            <Button onClick={() => create.mutate()} disabled={create.isPending}>
              {create.isPending ? "Creating…" : launch ? "Launch campaign" : "Save as draft"}
            </Button>
          )}
        </>
      }
    >
      <ol className="mb-5 flex flex-wrap items-center gap-2 text-[12.5px]" aria-label="Steps">
        {steps.map((label, i) => (
          <li key={label} className="flex items-center gap-2">
            <span
              aria-current={step === i + 1 ? "step" : undefined}
              className={cn(
                "flex h-5 w-5 items-center justify-center rounded-full border text-[11px] tabular",
                step === i + 1
                  ? "border-[var(--accent-primary)] bg-[var(--accent-primary)] text-[var(--accent-contrast)]"
                  : step > i + 1
                    ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                    : "border-[var(--border-strong)] text-[var(--text-muted)]"
              )}
            >
              {i + 1}
            </span>
            <span className={step === i + 1 ? "font-medium" : "text-[var(--text-muted)]"}>{label}</span>
            {i < steps.length - 1 && <span className="h-px w-4 bg-[var(--border-subtle)]" />}
          </li>
        ))}
      </ol>

      {step === 1 && (
        <div className="space-y-4">
          <Field label="Name">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Finance credential trap" />
          </Field>
          <Field label="Objective" hint="What adversary behaviour should this campaign detect, and where?">
            <Textarea rows={3} value={objective} onChange={(e) => setObjective(e.target.value)} placeholder="Detect credential theft and reuse against finance systems" />
          </Field>
          <div>
            <div className="mb-2 text-[13px] font-medium">What it should detect</div>
            <div className="flex flex-wrap gap-2">
              {(optsQ.data?.goals ?? []).map((g) => {
                const on = goals.includes(g.id);
                return (
                  <button
                    key={g.id}
                    aria-pressed={on}
                    onClick={() => setGoals(on ? goals.filter((x) => x !== g.id) : [...goals, g.id])}
                    className={cn(
                      "cursor-pointer rounded-[var(--radius-chip)] border px-2.5 py-1 text-[12.5px] transition-colors",
                      on ? "border-[var(--accent-primary)] bg-[var(--accent-soft)]" : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                    )}
                  >
                    {g.label}
                  </button>
                );
              })}
            </div>
          </div>
          <Field label="Owner" hint="Optional. Who answers for this campaign.">
            <Input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="SOC team" />
          </Field>
        </div>
      )}

      {step === 2 && (
        <div className="space-y-4">
          <Field label="Zones in scope" hint="The report checks each one has a live lure. Press Enter to add.">
            <div className="flex gap-2">
              <Input
                list="campaign-zones"
                value={zoneInput}
                onChange={(e) => setZoneInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    addZone(zoneInput);
                  }
                }}
                placeholder="finance"
              />
              <Button variant="secondary" onClick={() => addZone(zoneInput)} disabled={!zoneInput.trim()}>
                Add
              </Button>
            </div>
            <datalist id="campaign-zones">
              {zoneSuggestions.map((z) => (
                <option key={z} value={z} />
              ))}
            </datalist>
          </Field>
          {zones.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {zones.map((z) => (
                <span key={z} className="inline-flex items-center gap-1 rounded-[var(--radius-chip)] border border-[var(--border-subtle)] px-2 py-0.5 text-[12.5px]">
                  {z}
                  <button aria-label={`Remove ${z}`} className="cursor-pointer text-[var(--text-muted)] hover:text-[var(--text-primary)]" onClick={() => setZones(zones.filter((x) => x !== z))}>
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          )}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Starts">
              <Input type="date" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} />
            </Field>
            <Field label="Ends" hint="Leave empty for an open-ended campaign.">
              <Input type="date" value={endsAt} min={startsAt} onChange={(e) => setEndsAt(e.target.value)} />
            </Field>
          </div>
          {!canNext && <p className="text-[12.5px] text-[var(--heat-2)]">The campaign must end after it starts.</p>}
        </div>
      )}

      {step === 3 && (
        <div className="space-y-5">
          <div>
            <div className="mb-2 flex items-center justify-between">
              <div className="text-[13px] font-medium">New lures</div>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setLures([...lures, { template_id: templates[0]?.template_id ?? "", name: "", zone: zones[0] ?? "" }])}
                disabled={templates.length === 0}
              >
                <Plus className="h-3.5 w-3.5" /> Add lure
              </Button>
            </div>
            {lures.length === 0 ? (
              <p className="text-[12.5px] text-[var(--text-muted)]">None yet. Add lures here or attach existing ones below.</p>
            ) : (
              <div className="space-y-2">
                {lures.map((l, i) => (
                  <div key={i} className="grid grid-cols-[1.4fr_1fr_0.9fr_auto] items-center gap-2">
                    <Select
                      aria-label="Template"
                      value={l.template_id}
                      onChange={(e) => setLures(lures.map((x, j) => (j === i ? { ...x, template_id: e.target.value } : x)))}
                    >
                      {templates.map((t) => (
                        <option key={t.template_id} value={t.template_id}>
                          {t.name}
                        </option>
                      ))}
                    </Select>
                    <Input
                      aria-label="Lure name"
                      value={l.name}
                      onChange={(e) => setLures(lures.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))}
                      placeholder="Lure name"
                    />
                    <Input
                      aria-label="Zone"
                      list="campaign-zones"
                      value={l.zone}
                      onChange={(e) => setLures(lures.map((x, j) => (j === i ? { ...x, zone: e.target.value } : x)))}
                      placeholder="Zone"
                    />
                    <Button size="sm" variant="ghost" aria-label="Remove lure" onClick={() => setLures(lures.filter((_, j) => j !== i))}>
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                ))}
                <datalist id="campaign-zones">
                  {[...new Set([...zones, ...zoneSuggestions])].map((z) => (
                    <option key={z} value={z} />
                  ))}
                </datalist>
                <p className="text-[12px] text-[var(--text-muted)]">Templates with parameters are set up from the Lures tab, then attached.</p>
              </div>
            )}
          </div>
          <div>
            <div className="mb-2 text-[13px] font-medium">Attach existing lures</div>
            {unassigned.length === 0 ? (
              <p className="text-[12.5px] text-[var(--text-muted)]">Every lure already belongs to a campaign.</p>
            ) : (
              <ul className="max-h-56 divide-y divide-[var(--border-subtle)] overflow-y-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
                {unassigned.map((a) => (
                  <li key={a.id}>
                    <label className="flex cursor-pointer items-center gap-2 px-3 py-2 text-[13px]">
                      <input
                        type="checkbox"
                        checked={attach.includes(a.id)}
                        onChange={(e) => setAttach(e.target.checked ? [...attach, a.id] : attach.filter((x) => x !== a.id))}
                      />
                      <span className="flex-1">{a.name}</span>
                      <span className="text-[12px] text-[var(--text-muted)]">{a.deployment_location}</span>
                    </label>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {step === 4 && (
        <div className="space-y-3">
          <p className="text-[12.5px] text-[var(--text-muted)]">
            The report marks each criterion met, not met, or unknown when the data can't show it (for example, a false-positive rate before anyone
            triages).
          </p>
          {criteria.map((c, i) => {
            const m = metricLabel(c.metric);
            return (
              <div key={i} className="grid grid-cols-[1fr_auto_90px_auto] items-center gap-2">
                <Select
                  aria-label="Metric"
                  value={c.metric}
                  onChange={(e) => setCriteria(criteria.map((x, j) => (j === i ? { ...x, metric: e.target.value } : x)))}
                >
                  {(optsQ.data?.metrics ?? []).map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.label}
                    </option>
                  ))}
                </Select>
                <span className="text-[13px] text-[var(--text-muted)]">{m?.direction === "max" ? "at most" : "at least"}</span>
                <Input
                  aria-label="Target"
                  type="number"
                  min={0}
                  value={c.target}
                  onChange={(e) => setCriteria(criteria.map((x, j) => (j === i ? { ...x, target: Number(e.target.value) } : x)))}
                />
                <Button size="sm" variant="ghost" aria-label="Remove criterion" onClick={() => setCriteria(criteria.filter((_, j) => j !== i))}>
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            );
          })}
          <Button
            size="sm"
            variant="secondary"
            onClick={() => setCriteria([...criteria, { metric: optsQ.data?.metrics.find((m) => !criteria.some((c) => c.metric === m.id))?.id ?? "sessions_detected", target: 1 }])}
            disabled={criteria.length >= 10}
          >
            <Plus className="h-3.5 w-3.5" /> Add criterion
          </Button>
        </div>
      )}

      {step === 5 && (
        <div className="space-y-4 text-[13px]">
          <dl className="grid grid-cols-[120px_1fr] gap-x-3 gap-y-2">
            <dt className="text-[var(--text-muted)]">Campaign</dt>
            <dd className="font-medium">{name}</dd>
            <dt className="text-[var(--text-muted)]">Objective</dt>
            <dd>{objective}</dd>
            <dt className="text-[var(--text-muted)]">Detects</dt>
            <dd>{goals.length ? goals.map((g) => optsQ.data?.goals.find((x) => x.id === g)?.label ?? g).join(", ") : "Not specified"}</dd>
            <dt className="text-[var(--text-muted)]">Scope</dt>
            <dd>{zones.length ? zones.join(", ") : "No zones (coverage is not checked)"}</dd>
            <dt className="text-[var(--text-muted)]">Period</dt>
            <dd>
              {startsAt || "now"} to {endsAt || "open-ended"}
            </dd>
            <dt className="text-[var(--text-muted)]">Lures</dt>
            <dd>
              {lures.length} new, {attach.length} attached
            </dd>
            <dt className="text-[var(--text-muted)]">Success</dt>
            <dd>
              {criteria.length
                ? criteria.map((c) => `${metricLabel(c.metric)?.label ?? c.metric} ${metricLabel(c.metric)?.direction === "max" ? "≤" : "≥"} ${c.target}`).join("; ")
                : "No criteria"}
            </dd>
          </dl>
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={launch} onChange={(e) => setLaunch(e.target.checked)} />
            <span>
              Launch now: deploy the campaign's draft lures to the isolated runtime and start measuring.
              {lureCount === 0 && <span className="block text-[12.5px] text-[var(--heat-1)]">It has no lures yet, so it will observe nothing until you add some.</span>}
            </span>
          </label>
        </div>
      )}
    </Drawer>
  );
}

// ------------------------------------------------------------------------------------------------------------ detail
function CriterionIcon({ status }: { status: string }) {
  if (status === "met") return <CheckCircle2 className="h-4 w-4 shrink-0 text-[var(--ok)]" aria-label="Met" />;
  if (status === "not_met") return <XCircle className="h-4 w-4 shrink-0 text-[var(--heat-2)]" aria-label="Not met" />;
  if (status === "pending") return <CircleDashed className="h-4 w-4 shrink-0 text-[var(--text-muted)]" aria-label="Not met yet" />;
  return <CircleHelp className="h-4 w-4 shrink-0 text-[var(--text-muted)]" aria-label="Unknown" />;
}

function CampaignDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<"overview" | "lures" | "report">("overview");
  const [completing, setCompleting] = useState(false);
  const q = useQuery({ queryKey: ["mirage-campaign", id], queryFn: () => apiFetch<CampaignDetail>(`/mirage/campaigns/${id}`) });
  const c = q.data;
  const act = useMutation({
    mutationFn: ({ action }: { action: "activate" | "pause"; done: string }) => apiFetch(`/mirage/campaigns/${id}/${action}`, { method: "POST" }),
    meta: { errorMessage: "That action failed" },
    onSuccess: (_r, v) => {
      toast.success(v.done);
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  const closed = c?.status === "completed";
  return (
    <Drawer
      open
      onClose={onClose}
      width="max-w-2xl"
      title={c?.name ?? "Campaign"}
      description={c?.objective}
      footer={
        c && (
          <>
            {!closed && (
              <Button variant="secondary" onClick={() => setCompleting(true)}>
                Complete campaign
              </Button>
            )}
            <span className="flex-1" />
            {c.status === "active" && (
              <Button variant="secondary" onClick={() => act.mutate({ action: "pause", done: `Paused ${c.name}: its live lures stopped serving` })} disabled={act.isPending}>
                <Pause className="h-4 w-4" /> Pause
              </Button>
            )}
            {(c.status === "draft" || c.status === "paused") && (
              <Button onClick={() => act.mutate({ action: "activate", done: `${c.status === "draft" ? "Launched" : "Resumed"} ${c.name}` })} disabled={act.isPending}>
                <Play className="h-4 w-4" /> {c.status === "draft" ? "Launch" : "Resume"}
              </Button>
            )}
            {closed && (
              <Button variant="secondary" onClick={onClose}>
                Close
              </Button>
            )}
          </>
        )
      }
    >
      {q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : !c ? (
        <div className="space-y-3">
          <Skeleton className="h-10" />
          <Skeleton className="h-40" />
        </div>
      ) : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Segmented
              label="Campaign"
              value={tab}
              onChange={setTab}
              options={[
                { value: "overview", label: "Overview" },
                { value: "lures", label: "Lures", count: c.lures.length },
                { value: "report", label: closed ? "Final report" : "Report" },
              ]}
            />
            <StatusBadge c={c} />
          </div>
          {tab === "overview" && <Overview c={c} />}
          {tab === "lures" && <LuresTab c={c} />}
          {tab === "report" && <ReportTab c={c} />}
        </div>
      )}
      {completing && c && <CompleteModal c={c} onClose={() => setCompleting(false)} onDone={() => setTab("report")} />}
    </Drawer>
  );
}

function Overview({ c }: { c: CampaignDetail }) {
  const r = c.report;
  const optsQ = useQuery({ queryKey: ["campaign-options"], queryFn: () => apiFetch<CampaignOptions>("/mirage/campaigns/options"), staleTime: Infinity });
  return (
    <div className="space-y-5">
      <dl className="grid grid-cols-[120px_1fr] gap-x-3 gap-y-2 text-[13px]">
        <dt className="text-[var(--text-muted)]">Detects</dt>
        <dd>{c.goals?.length ? c.goals.map((g) => optsQ.data?.goals.find((x) => x.id === g)?.label ?? g).join(", ") : "Not specified"}</dd>
        <dt className="text-[var(--text-muted)]">Scope</dt>
        <dd>{c.scope?.zones?.length ? c.scope.zones.join(", ") : "No zones set"}</dd>
        <dt className="text-[var(--text-muted)]">Period</dt>
        <dd>
          {day(c.starts_at ?? c.launched_at)} to {c.ends_at ? day(c.ends_at) : "open-ended"}
          {c.period_ended && <span className="text-[var(--heat-1)]"> · period ended, complete it to freeze the report</span>}
        </dd>
        {c.owner && (
          <>
            <dt className="text-[var(--text-muted)]">Owner</dt>
            <dd>{c.owner}</dd>
          </>
        )}
        {c.launched_at && (
          <>
            <dt className="text-[var(--text-muted)]">Launched</dt>
            <dd title={formatDateTime(c.launched_at)}>{timeAgo(c.launched_at)}</dd>
          </>
        )}
      </dl>

      <section>
        <h3 className="mb-2 text-[13.5px] font-semibold">Success criteria</h3>
        {r.criteria.length === 0 ? (
          <p className="text-[12.5px] text-[var(--text-muted)]">None set. The report still shows what was observed.</p>
        ) : (
          <ul className="divide-y divide-[var(--border-subtle)] rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
            {r.criteria.map((k) => (
              <li key={k.metric} className="flex items-center gap-3 px-3 py-2.5 text-[13px]">
                <CriterionIcon status={k.status} />
                <span className="flex-1">{k.label}</span>
                <span className="tabular text-[var(--text-muted)]">
                  {k.direction === "min" ? "≥" : "≤"} {k.target}
                  {k.unit === "%" ? "%" : ` ${k.unit}`}
                </span>
                <span className="tabular w-28 text-right font-medium">
                  {k.observed === null ? <span className="font-normal text-[var(--text-muted)]">unknown</span> : `${k.observed}${k.unit === "%" ? "%" : ""}`}
                  {k.status === "pending" && <span className="block text-[11.5px] font-normal text-[var(--text-muted)]">not yet</span>}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function LuresTab({ c }: { c: CampaignDetail }) {
  const qc = useQueryClient();
  const [adding, setAdding] = useState("");
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });
  const unassigned = (assetsQ.data ?? []).filter((a) => !a.campaign_id && a.lifecycle_status !== "retired");
  const sessions = Object.fromEntries(c.report.lures.map((l) => [l.id, l.sessions]));
  const closed = c.status === "completed";
  const mut = useMutation({
    mutationFn: ({ method, path, body }: { method: string; path: string; body?: unknown; done: string }) =>
      apiFetch(`/mirage/campaigns/${c.id}${path}`, { method, body: body ? JSON.stringify(body) : undefined }),
    meta: { errorMessage: "Couldn't update the campaign's lures" },
    onSuccess: (_r, v) => {
      toast.success(v.done);
      setAdding("");
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  return (
    <div className="space-y-4">
      {c.lures.length === 0 ? (
        <p className="text-[13px] text-[var(--text-muted)]">No lures yet. Attach one below or create lures from Deception fabric with this campaign selected.</p>
      ) : (
        <ul className="divide-y divide-[var(--border-subtle)] rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
          {c.lures.map((a) => (
            <li key={a.id} className="flex items-center gap-3 px-3 py-2.5 text-[13px]">
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{a.name}</span>
                <span className="block truncate font-mono text-[12px] text-[var(--text-muted)]">{a.endpoint_path}</span>
              </span>
              <span className="text-[12px] text-[var(--text-muted)]">{a.deployment_location}</span>
              <Badge variant={a.lifecycle_status === "deployed" ? "success" : "neutral"} className="capitalize">
                {a.lifecycle_status === "deployed" ? "Live" : a.lifecycle_status}
              </Badge>
              <span className="tabular w-20 text-right text-[12.5px]">
                {sessions[a.id] ?? 0} session{(sessions[a.id] ?? 0) === 1 ? "" : "s"}
              </span>
              {!closed && (
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Remove ${a.name} from the campaign`}
                  title="Remove from campaign (the lure keeps running)"
                  onClick={() => mut.mutate({ method: "DELETE", path: `/lures/${a.id}`, done: `Removed ${a.name} from the campaign` })}
                >
                  <X className="h-3.5 w-3.5" />
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {!closed && unassigned.length > 0 && (
        <div className="flex gap-2">
          <Select value={adding} onChange={(e) => setAdding(e.target.value)} aria-label="Lure to attach">
            <option value="">Attach an existing lure…</option>
            {unassigned.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.deployment_location})
              </option>
            ))}
          </Select>
          <Button
            variant="secondary"
            disabled={!adding || mut.isPending}
            onClick={() => mut.mutate({ method: "POST", path: "/lures", body: { asset_ids: [adding] }, done: "Lure attached" })}
          >
            Attach
          </Button>
        </div>
      )}
      {c.status === "active" && (
        <p className="text-[12px] text-[var(--text-muted)]">Attached draft lures are deployed the next time the campaign is launched or resumed.</p>
      )}
    </div>
  );
}

function Stat2({ label, value, hint }: { label: string; value: React.ReactNode; hint?: string }) {
  return (
    <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
      <div className="tabular text-[20px] font-semibold">{value}</div>
      <div className="text-[12px] text-[var(--text-muted)]">{label}</div>
      {hint && <div className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">{hint}</div>}
    </div>
  );
}

function ReportTab({ c }: { c: CampaignDetail }) {
  const r: CampaignReport = c.report;
  const h = r.headline;
  const [busy, setBusy] = useState(false);
  const sev = r.detections.by_severity;
  const maxSev = Math.max(1, ...Object.values(sev));
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px] text-[var(--text-muted)]">
        <span>
          {r.report.final ? "Final report, frozen when the campaign was completed" : "Live figures for the period so far"} · {day(r.report.start)} to{" "}
          {day(r.report.end)}
        </span>
        <span className="flex gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              await download(`/mirage/campaigns/${c.id}/report?format=pdf`, "campaign-report.pdf");
              setBusy(false);
            }}
          >
            <FileDown className="h-3.5 w-3.5" /> {busy ? "Rendering…" : "PDF"}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => download(`/mirage/campaigns/${c.id}/report?format=json`, "campaign-report.json")}>
            JSON
          </Button>
        </span>
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat2 label="Adversary sessions" value={h.sessions} hint={`${h.interactions} interactions`} />
        <Stat2 label="Detections" value={h.detections} hint={`${h.high_confidence} high confidence`} />
        <Stat2 label="To first detection" value={h.time_to_first_detection_hours === null ? "—" : `${h.time_to_first_detection_hours} h`} />
        <Stat2 label="Lures live" value={`${h.live_lures}/${h.lures}`} />
      </div>

      <div className="grid gap-5 sm:grid-cols-2">
        <section>
          <h3 className="mb-2 text-[13.5px] font-semibold">Detections by severity</h3>
          <div className="space-y-1.5">
            {(["critical", "high", "medium", "low"] as const).map((k) => (
              <div key={k} className="grid grid-cols-[64px_1fr_28px] items-center gap-2 text-[12.5px]">
                <span className="capitalize text-[var(--text-muted)]">{k}</span>
                <div className="h-1.5 rounded-full bg-[var(--bg-elevated)]">
                  {sev[k] > 0 && <div className="heat-gradient h-1.5 rounded-full" style={{ width: `${(sev[k] / maxSev) * 100}%` }} />}
                </div>
                <span className="tabular text-right">{sev[k]}</span>
              </div>
            ))}
          </div>
          <p className="mt-2 text-[12.5px] text-[var(--text-muted)]">
            {r.detections.triaged} triaged, {r.detections.false_positives} false positive{r.detections.false_positives === 1 ? "" : "s"}
            {r.detections.false_positive_rate_pct !== null ? ` (${r.detections.false_positive_rate_pct}%)` : ""}.
          </p>
        </section>
        <section>
          <h3 className="mb-2 text-[13.5px] font-semibold">Correlation</h3>
          <ul className="space-y-1 text-[12.5px]">
            <li className="flex justify-between gap-2">
              <span className="text-[var(--text-muted)]">Sessions on more than one lure</span>
              <span className="tabular">{r.correlation.sessions_on_multiple_lures}</span>
            </li>
            <li className="flex justify-between gap-2">
              <span className="text-[var(--text-muted)]">Sessions that reused a bait</span>
              <span className="tabular">{r.correlation.sessions_reusing_bait}</span>
            </li>
            <li className="flex justify-between gap-2">
              <span className="text-[var(--text-muted)]">Sessions engaged by counter-agent</span>
              <span className="tabular">{r.correlation.sessions_engaged_by_counter_agent}</span>
            </li>
          </ul>
          {r.coverage.scope_zones.length > 0 && (
            <p className="mt-2 text-[12.5px]">
              {r.coverage.covered_zones.length} of {r.coverage.scope_zones.length} scope zones covered
              {r.coverage.missing_zones.length > 0 && <span className="text-[var(--heat-1)]"> · missing {r.coverage.missing_zones.join(", ")}</span>}
            </p>
          )}
        </section>
      </div>

      {(r.signals.rules.length > 0 || r.signals.techniques.length > 0) && (
        <section>
          <h3 className="mb-2 text-[13.5px] font-semibold">Signals</h3>
          <ul className="space-y-1 text-[12.5px]">
            {r.signals.rules.map((x) => (
              <li key={x.rule_id} className="flex gap-2">
                <span className="w-36 shrink-0 font-mono text-[var(--text-muted)]">{x.rule_id}</span>
                <span className="flex-1">{x.title}</span>
                <span className="tabular">{x.count}</span>
              </li>
            ))}
          </ul>
          {r.signals.techniques.length > 0 && (
            <p className="mt-2 text-[12.5px] text-[var(--text-muted)]">
              ATT&CK: <span className="font-mono">{r.signals.techniques.map((t) => `${t.technique_id} ×${t.count}`).join(", ")}</span>
            </p>
          )}
        </section>
      )}

      <section>
        <h3 className="mb-2 text-[13.5px] font-semibold">Limitations</h3>
        <ul className="list-disc space-y-1 pl-5 text-[12.5px] text-[var(--text-muted)]">
          {r.limitations.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </section>
      {c.closing_note && (
        <section>
          <h3 className="mb-1 text-[13.5px] font-semibold">Closing note</h3>
          <p className="text-[13px]">{c.closing_note}</p>
        </section>
      )}
    </div>
  );
}

function CompleteModal({ c, onClose, onDone }: { c: CampaignDetail; onClose: () => void; onDone: () => void }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const [retire, setRetire] = useState(true);
  const live = c.lures.filter((a) => a.lifecycle_status === "deployed").length;
  const done = useMutation({
    mutationFn: () => apiFetch(`/mirage/campaigns/${c.id}/complete`, { method: "POST", body: JSON.stringify({ closing_note: note, retire_lures: retire }) }),
    meta: { errorMessage: "Couldn't complete the campaign" },
    onSuccess: () => {
      toast.success(`Completed ${c.name}`, "The final report is frozen.");
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      onClose();
      onDone();
    },
  });
  return (
    <Modal
      open
      onClose={onClose}
      title={`Complete ${c.name}?`}
      description="The report is frozen as the final record and the campaign can no longer be edited."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => done.mutate()} disabled={done.isPending}>
            {done.isPending ? "Completing…" : "Complete campaign"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Closing note" hint="Outcome, decisions and follow-ups. Included in the report.">
          <Textarea rows={3} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
        </Field>
        {live > 0 && (
          <label className="flex items-center gap-2 text-[13.5px]">
            <input type="checkbox" checked={retire} onChange={(e) => setRetire(e.target.checked)} />
            Retire its {live} live lure{live === 1 ? "" : "s"}
          </label>
        )}
      </div>
    </Modal>
  );
}
