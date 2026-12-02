import { CoverageView } from "./CoverageView";
import { HoneytokensView } from "./HoneytokensView";
import { SensorSync } from "../components/SensorSync";
import { TemplateStudio } from "../components/deception/TemplateStudio";
import { EdgeView } from "../components/deception/EdgeView";
import { ASSET_TYPES, assetTypeOf } from "../components/deception/templateMeta";
import type { NavRoute } from "../routes";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair, Layers, Lightbulb, Play, Plus, Radio, RotateCcw, Search, ShieldCheck, Trash2 } from "lucide-react";
import { apiFetch } from "../lib/api";
import { timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { CounterAgentConfig, DeceptionAsset, DeceptionCampaign, DeceptionTemplate } from "../types";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  Input,
  Modal,
  Segmented,
  Select,
  Skeleton,
  StatusDot,
  cn,
} from "../components/ui/primitives";

type Lifecycle = "all" | "deployed" | "draft" | "retired";
type Recommendation = { action_type: string; title: string; rationale: string; target_template_id: string; confidence: number };

const INVALIDATE = ["mirage-assets", "command-center", "telemetry-events", "sentinel-alerts"];

function lifecycleDot(a: DeceptionAsset) {
  if (a.lifecycle_status === "deployed") return <StatusDot tone="ok" label="Live" />;
  if (a.lifecycle_status === "retired") return <StatusDot tone="off" label="Retired" />;
  return <StatusDot tone="idle" label="Draft" />;
}

const DEFAULT_CA: CounterAgentConfig = {
  mode: "engage", trigger_tier: "T1", tarpit: true, tarpit_base_ms: 600, tarpit_max_ms: 6000, maze: true, canaries: true,
  behavior_trigger: false, workers: true, divert: true, divert_ttl_minutes: 360,
};

function CounterAgentModal({ asset, onClose }: { asset: DeceptionAsset; onClose: () => void }) {
  const qc = useQueryClient();
  const [cfg, setCfg] = useState<CounterAgentConfig>({ ...DEFAULT_CA, ...(asset.counter_agent ?? {}) });
  const save = useMutation({
    mutationFn: () => apiFetch(`/mirage/assets/${asset.id}/counter-agent`, { method: "PUT", body: JSON.stringify(cfg) }),
    meta: { successMessage: "Counter-agent settings saved", errorMessage: "Couldn't save counter-agent settings" },
    onSuccess: () => {
      ["mirage-assets", "adaptations"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      onClose();
    },
  });
  const engage = cfg.mode === "engage";
  const toggle = (k: "tarpit" | "maze" | "canaries" | "workers" | "divert", label: string, hint: string) => (
    <label className={cn("flex items-start gap-2.5 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3", !engage && "opacity-50")}>
      <input type="checkbox" className="mt-0.5" checked={cfg[k] !== false} disabled={!engage} onChange={(e) => setCfg({ ...cfg, [k]: e.target.checked })} />
      <span>
        <span className="block text-[13px] font-medium">{label}</span>
        <span className="block text-[12px] text-[var(--text-muted)]">{hint}</span>
      </span>
    </label>
  );
  return (
    <Modal
      open
      onClose={onClose}
      size="md"
      title={`Counter-agent: ${asset.name}`}
      description="What this lure does once it recognises an offensive AI agent. Only synthetic responses change."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending}>
            {save.isPending ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <Segmented
          label="Mode"
          value={cfg.mode}
          onChange={(mode) => setCfg({ ...cfg, mode })}
          options={[
            { value: "engage", label: "Engage agents" },
            { value: "observe", label: "Observe only" },
          ]}
        />
        <label className={cn("flex items-center justify-between gap-3 text-[13px]", !engage && "opacity-50")}>
          <span>Engage when the fingerprint is at least</span>
          <Select
            value={cfg.trigger_tier}
            disabled={!engage}
            onChange={(e) => setCfg({ ...cfg, trigger_tier: e.target.value as "T1" | "T2" })}
            className="h-8 w-40"
          >
            <option value="T1">T1 (framework)</option>
            <option value="T2">T2 (technique)</option>
          </Select>
        </label>
        <label className={cn("flex items-start gap-2.5 text-[13px]", !engage && "opacity-50")}>
          <input
            type="checkbox"
            className="mt-0.5"
            disabled={!engage}
            checked={!!cfg.behavior_trigger}
            onChange={(e) => setCfg({ ...cfg, behavior_trigger: e.target.checked })}
          />
          <span>
            Also engage by behaviour
            <span className="block text-[12px] text-[var(--text-muted)]">
              Non-browser clients pacing like an agent are engaged without a fingerprint. Catches customised agents.
            </span>
          </span>
        </label>
        <div className="grid gap-2 sm:grid-cols-3">
          {toggle("tarpit", "Tarpit", "Slow every response to burn the agent's time.")}
          {toggle("maze", "Maze", "Unknown paths lead to endless synthetic APIs.")}
          {toggle("canaries", "Canaries", "Plant session-unique keys that expose reuse.")}
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          {toggle("workers", "Let exploits succeed", "Answer SQLi, traversal, SSTI, SSRF and other probes like a vulnerable system, with canaries in the loot.")}
          {toggle("divert", "Hold in the honeypot", "Once a known agent is caught, every request it makes to this sensor, on any path, stays inside this lure.")}
        </div>
        {engage && cfg.divert !== false && (
          <label className="flex items-center justify-between gap-3 text-[13px]">
            <span>Keep it held for (minutes)</span>
            <Input type="number" min={5} max={1440} step={30} className="h-8 w-28" value={cfg.divert_ttl_minutes ?? 360}
              onChange={(e) => setCfg({ ...cfg, divert_ttl_minutes: Math.min(1440, Math.max(5, Number(e.target.value))) })} />
          </label>
        )}
        {engage && cfg.tarpit && (
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[12.5px] text-[var(--text-muted)]">First delay (ms)</span>
              <Input type="number" min={0} max={3000} step={100} value={cfg.tarpit_base_ms}
                onChange={(e) => setCfg({ ...cfg, tarpit_base_ms: Math.min(3000, Math.max(0, Number(e.target.value))) })} />
            </label>
            <label className="space-y-1">
              <span className="text-[12.5px] text-[var(--text-muted)]">Maximum delay (ms)</span>
              <Input type="number" min={0} max={15000} step={500} value={cfg.tarpit_max_ms}
                onChange={(e) => setCfg({ ...cfg, tarpit_max_ms: Math.min(15000, Math.max(0, Number(e.target.value))) })} />
            </label>
          </div>
        )}
      </div>
    </Modal>
  );
}

function NewLureDrawer({
  open,
  onClose,
  templates,
  campaigns,
  initialTemplate,
}: {
  open: boolean;
  onClose: () => void;
  templates: DeceptionTemplate[];
  campaigns: DeceptionCampaign[];
  initialTemplate?: string;
}) {
  const qc = useQueryClient();
  const initial = templates.find((t) => t.template_id === initialTemplate);
  const [step, setStep] = useState<1 | 2 | 3>(initial ? 3 : 1);
  const [assetType, setAssetType] = useState(initial ? (initial.asset_type ?? assetTypeOf(initial.category)) : "");
  const [templateId, setTemplateId] = useState(initialTemplate ?? "");
  const [name, setName] = useState("");
  const [campaignId, setCampaignId] = useState("");
  const [zone, setZone] = useState("");
  const [riskContext, setRiskContext] = useState("");
  const [params, setParams] = useState<Record<string, string>>({});
  const [deployNow, setDeployNow] = useState(true);
  const [engageAgents, setEngageAgents] = useState(true);
  const selected = templates.find((t) => t.template_id === templateId);
  const typeOf = (t: DeceptionTemplate) => t.asset_type ?? assetTypeOf(t.category);
  const ofType = templates.filter((t) => typeOf(t) === assetType);

  const create = useMutation({
    mutationFn: async () => {
      const asset = await apiFetch<DeceptionAsset>("/mirage/assets", {
        method: "POST",
        body: JSON.stringify({
          name: name || selected?.name,
          template_id: selected?.template_id,
          campaign_id: campaignId || null,
          deployment_location: zone.trim() || undefined,
          risk_context: riskContext || "Internal perimeter lure",
          counter_agent: { ...DEFAULT_CA, mode: engageAgents ? "engage" : "observe" },
          template_params: selected?.parameters?.length ? params : undefined,
        }),
      });
      if (deployNow) await apiFetch(`/mirage/assets/${asset.id}/deploy`, { method: "POST" });
      return asset;
    },
    meta: { errorMessage: "Couldn't create the lure" },
    onSuccess: (asset) => {
      toast.success(deployNow ? `Deployed ${asset.name}` : `Created ${asset.name} as a draft`);
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      ["studio-templates"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      onClose();
    },
  });

  const steps = ["Type", "Template", "Details"];
  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="New lure"
      description="A synthetic service that runs isolated, holds no real credentials and reports every touch."
      width="max-w-lg"
      footer={
        <>
          {step > 1 ? (
            <Button variant="secondary" onClick={() => setStep((s) => (s - 1) as 1 | 2)}>
              Back
            </Button>
          ) : (
            <Button variant="secondary" onClick={onClose}>
              Cancel
            </Button>
          )}
          {step < 3 ? (
            <Button onClick={() => setStep((s) => (s + 1) as 2 | 3)} disabled={(step === 1 && !assetType) || (step === 2 && !selected)}>
              Next
            </Button>
          ) : (
            <Button onClick={() => create.mutate()} disabled={create.isPending || !selected}>
              {create.isPending ? "Creating…" : deployNow ? "Create and deploy" : "Create draft"}
            </Button>
          )}
        </>
      }
    >
      <ol className="mb-5 flex items-center gap-2 text-[12.5px]" aria-label="Steps">
        {steps.map((label, i) => (
          <li key={label} className="flex items-center gap-2">
            <span
              className={cn(
                "flex h-5 w-5 items-center justify-center rounded-full border text-[11px] tabular",
                step === i + 1
                  ? "border-[var(--accent-primary)] bg-[var(--accent-primary)] text-[var(--accent-contrast)]"
                  : step > i + 1
                    ? "border-[var(--accent-primary)] text-[var(--accent-primary)]"
                    : "border-[var(--border-strong)] text-[var(--text-muted)]"
              )}
              aria-current={step === i + 1 ? "step" : undefined}
            >
              {i + 1}
            </span>
            <span className={step === i + 1 ? "font-medium" : "text-[var(--text-muted)]"}>{label}</span>
            {i < steps.length - 1 && <span className="h-px w-6 bg-[var(--border-subtle)]" />}
          </li>
        ))}
      </ol>

      {step === 1 && (
        <div className="grid gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Asset type">
          {ASSET_TYPES.map((a) => {
            const n = templates.filter((t) => typeOf(t) === a.id).length;
            const active = assetType === a.id;
            return (
              <button
                key={a.id}
                role="radio"
                aria-checked={active}
                disabled={n === 0}
                onClick={() => {
                  setAssetType(a.id);
                  const only = templates.filter((t) => typeOf(t) === a.id);
                  setTemplateId(only.length === 1 ? only[0].template_id : "");
                }}
                className={cn(
                  "flex cursor-pointer gap-3 rounded-[var(--radius-inner)] border p-3 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50",
                  active ? "border-[var(--accent-primary)] bg-[var(--accent-soft)]" : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                )}
              >
                <a.icon className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent-primary)]" />
                <span className="min-w-0">
                  <span className="block text-[13.5px] font-medium">{a.label}</span>
                  <span className="block text-[12px] text-[var(--text-muted)]">
                    {a.hint} · {n} template{n === 1 ? "" : "s"}
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      )}

      {step === 2 && (
        <div className="grid gap-2" role="radiogroup" aria-label="Template">
          {ofType.map((t) => {
            const active = selected?.template_id === t.template_id;
            return (
              <button
                key={t.template_id}
                role="radio"
                aria-checked={active}
                onClick={() => setTemplateId(t.template_id)}
                className={cn(
                  "cursor-pointer rounded-[var(--radius-inner)] border p-3 text-left transition-colors",
                  active ? "border-[var(--accent-primary)] bg-[var(--accent-soft)]" : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13.5px] font-medium">{t.name}</span>
                  <span className="flex gap-1">
                    {t.source === "custom" ? <Badge variant="accent">Yours {t.version}</Badge> : <Badge>Built-in</Badge>}
                  </span>
                </div>
                <p className="mt-1 text-[12.5px] text-[var(--text-muted)]">{t.description}</p>
                {t.mitre_lures.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {t.mitre_lures.slice(0, 5).map((m) => (
                      <span key={m} className="font-mono text-[11px] text-[var(--text-muted)]">
                        {m}
                      </span>
                    ))}
                  </div>
                )}
              </button>
            );
          })}
          <p className="text-[12px] text-[var(--text-muted)]">Need something else? Build your own under Deception fabric → Templates.</p>
        </div>
      )}

      {step === 3 && selected && (
        <div className="space-y-5">
          <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-3 py-2 text-[13px]">
            <span className="text-[var(--text-muted)]">Template </span>
            <span className="font-medium">{selected.name}</span>
            {selected.source === "custom" && <span className="text-[var(--text-muted)]"> {selected.version}</span>}
          </div>
          <Field label="Name" hint="What analysts will see in alerts. Also becomes the last part of the lure's path.">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder={selected.name} />
          </Field>
          {(selected.parameters ?? []).map((p) => (
            <Field key={p.key} label={p.label || p.key} hint={`Up to ${p.max_length} characters. Synthetic values only.`}>
              <Input
                value={params[p.key] ?? p.default}
                maxLength={p.max_length}
                onChange={(e) => setParams({ ...params, [p.key]: e.target.value })}
              />
            </Field>
          ))}
          <Field label="Campaign" hint="Optional. Groups lures around one detection objective.">
            <Select value={campaignId} onChange={(e) => setCampaignId(e.target.value)}>
              <option value="">No campaign</option>
              {campaigns
                .filter((c) => c.status !== "completed")
                .map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
            </Select>
          </Field>
          <Field label="Zone" hint="Where it sits, e.g. dmz, finance or prod-k8s. Used for coverage.">
            <Input value={zone} onChange={(e) => setZone(e.target.value)} placeholder="isolated-deception-net" />
          </Field>
          <Field label="What should this lure catch?" hint="Shown to analysts as context on every detection.">
            <Input value={riskContext} onChange={(e) => setRiskContext(e.target.value)} placeholder="e.g. Lateral recon against internal SSO" />
          </Field>
          <label className="flex items-center gap-2 text-[13.5px]">
            <input type="checkbox" checked={engageAgents} onChange={(e) => setEngageAgents(e.target.checked)} />
            Trap recognised AI agents (tarpit, maze, canaries)
          </label>
          <label className="flex items-center gap-2 text-[13.5px]">
            <input type="checkbox" checked={deployNow} onChange={(e) => setDeployNow(e.target.checked)} />
            Deploy to the isolated runtime right away
          </label>
        </div>
      )}
    </Drawer>
  );
}

function LuresView() {
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<Lifecycle>("all");
  const [drawer, setDrawer] = useState<{ open: boolean; template?: string }>({ open: false });
  const [retiring, setRetiring] = useState<DeceptionAsset | null>(null);
  const [tuning, setTuning] = useState<DeceptionAsset | null>(null);

  const templatesQ = useQuery({ queryKey: ["mirage-templates"], queryFn: () => apiFetch<DeceptionTemplate[]>("/mirage/templates"), staleTime: 60_000 });
  const campaignsQ = useQuery({ queryKey: ["mirage-campaigns"], queryFn: () => apiFetch<DeceptionCampaign[]>("/mirage/campaigns") });
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });
  const recsQ = useQuery({ queryKey: ["mirage-recommendations"], queryFn: () => apiFetch<Recommendation[]>("/mirage/recommendations") });

  const assets = assetsQ.data ?? [];
  const templateName = (id: string) => templatesQ.data?.find((t) => t.template_id === id)?.name ?? id;
  const campaignName = (id: string | null) => (id ? campaignsQ.data?.find((c) => c.id === id)?.name : null);

  const counts = useMemo(
    () => ({
      all: assets.length,
      deployed: assets.filter((a) => a.lifecycle_status === "deployed").length,
      draft: assets.filter((a) => a.lifecycle_status === "draft").length,
      retired: assets.filter((a) => a.lifecycle_status === "retired").length,
    }),
    [assets]
  );
  const maxHits = Math.max(1, ...assets.map((a) => a.interaction_count));
  const visible = assets
    .filter((a) => filter === "all" || a.lifecycle_status === filter)
    .filter((a) => {
      const q = search.toLowerCase();
      return !q || a.name.toLowerCase().includes(q) || a.endpoint_path.toLowerCase().includes(q);
    })
    .sort((a, b) => b.interaction_count - a.interaction_count);

  const latestVersion = (id: string) => Number((templatesQ.data?.find((t) => t.template_id === id)?.version ?? "v0").replace("v", "")) || 0;
  const upgrade = useMutation({
    mutationFn: (a: DeceptionAsset) => apiFetch<DeceptionAsset>(`/mirage/assets/${a.id}/upgrade-template`, { method: "POST" }),
    meta: { errorMessage: "Couldn't upgrade the lure" },
    onSuccess: (a) => {
      toast.success(`${a.name} now uses template v${a.template_version}`, a.lifecycle_status === "deployed" ? "Re-pushed to the runtime." : undefined);
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  const lifecycle = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "deploy" | "retire" | "rollback" | "benign-probe"; name: string }) =>
      apiFetch(`/mirage/assets/${id}/${action}`, { method: "POST" }),
    meta: { errorMessage: "That lifecycle action failed" },
    onSuccess: (_r, v) => {
      const verb = { deploy: "Deployed", retire: "Retired", rollback: "Rolled back", "benign-probe": "Sent a test probe to" }[v.action];
      toast.success(`${verb} ${v.name}`);
      INVALIDATE.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <CardHeader
          title="Lures"
          description="Synthetic services in an isolated runtime with no outbound network and no real secrets. Anything that touches one is hostile."
          actions={
            <div className="flex flex-wrap items-center gap-3">
              <SensorSync />
              <Button onClick={() => setDrawer({ open: true })}>
                <Plus className="h-4 w-4" /> New lure
              </Button>
            </div>
          }
        />
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <Segmented
            label="Filter lures by state"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "deployed", label: "Live", count: counts.deployed },
              { value: "draft", label: "Draft", count: counts.draft },
              { value: "retired", label: "Retired", count: counts.retired },
            ]}
          />
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
            <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search name or path" className="pl-8" />
          </div>
        </div>

        {assetsQ.error ? (
          <ErrorState error={assetsQ.error} onRetry={() => assetsQ.refetch()} />
        ) : assetsQ.isLoading ? (
          <div className="space-y-2">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-14" />
            ))}
          </div>
        ) : assets.length === 0 ? (
          <EmptyState
            icon={Layers}
            title="No lures yet"
            action={
              <Button onClick={() => setDrawer({ open: true })}>
                <Plus className="h-4 w-4" /> Create your first lure
              </Button>
            }
          >
            Pick a template such as a fake admin portal or cloud metadata endpoint, deploy it, and every touch becomes a detection.
          </EmptyState>
        ) : visible.length === 0 ? (
          <p className="py-8 text-center text-[13px] text-[var(--text-muted)]">No lures match this filter.</p>
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12.5px] whitespace-nowrap text-[var(--text-muted)]">
                  <th className="px-5 py-2 font-medium">Lure</th>
                  <th className="px-3 py-2 font-medium">State</th>
                  <th className="px-3 py-2 font-medium">Counter-agent</th>
                  <th className="w-44 px-3 py-2 font-medium">Touches</th>
                  <th className="px-3 py-2 font-medium">Last touched</th>
                  <th className="px-5 py-2 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {visible.map((a) => (
                  <tr key={a.id} className="group hover:bg-[var(--bg-elevated)]/40">
                    <td className="px-5 py-3">
                      <div className="font-medium">{a.name}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[12px] text-[var(--text-muted)]">
                        <span className="font-mono">{a.endpoint_path}</span>
                        <span>{templateName(a.template_id)}</span>
                        {campaignName(a.campaign_id) && <span>in {campaignName(a.campaign_id)}</span>}
                        {a.config_version > 1 && <span>config v{a.config_version}</span>}
                        {a.template_version && (
                          <span>
                            template v{a.template_version}
                            {latestVersion(a.template_id) > a.template_version && (
                              <button
                                className="ml-1 cursor-pointer text-[var(--accent-primary)] hover:underline"
                                onClick={() => upgrade.mutate(a)}
                                title={`Move this lure to template v${latestVersion(a.template_id)}`}
                              >
                                upgrade to v{latestVersion(a.template_id)}
                              </button>
                            )}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div>{lifecycleDot(a)}</div>
                      {a.lifecycle_status === "deployed" && (
                        <div className="mt-0.5 inline-flex items-center gap-1 text-[12px] text-[var(--text-muted)]" title={`Isolation ${a.isolation_status}`}>
                          <ShieldCheck className="h-3 w-3 text-[var(--ok)]" /> isolated
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <button
                        onClick={() => setTuning(a)}
                        className="cursor-pointer rounded-[var(--radius-chip)] hover:opacity-80"
                        title="Change how this lure answers AI agents"
                      >
                        {a.counter_agent?.mode === "observe" ? (
                          <Badge>Observe</Badge>
                        ) : (
                          <Badge variant="critical">
                            <Crosshair className="h-3 w-3" /> Engage {a.counter_agent?.trigger_tier ?? "T1"}
                          </Badge>
                        )}
                      </button>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex items-center gap-2">
                        <span className={cn("tabular w-8 text-right font-semibold", a.interaction_count === 0 && "text-[var(--text-muted)]")}>
                          {a.interaction_count}
                        </span>
                        <div className="h-1.5 flex-1 rounded-full bg-[var(--bg-elevated)]">
                          {a.interaction_count > 0 && (
                            <div className="heat-gradient h-1.5 rounded-full" style={{ width: `${(a.interaction_count / maxHits) * 100}%` }} />
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-3 text-[var(--text-muted)]">{a.last_interaction_at ? timeAgo(a.last_interaction_at) : "Never"}</td>
                    <td className="px-5 py-3">
                      <div className="flex justify-end gap-1">
                        {a.lifecycle_status !== "deployed" ? (
                          <Button size="sm" variant="secondary" onClick={() => lifecycle.mutate({ id: a.id, action: "deploy", name: a.name })}>
                            <Play className="h-3.5 w-3.5" /> Deploy
                          </Button>
                        ) : (
                          <>
                            <Button
                              size="sm"
                              variant="ghost"
                              title="Send a harmless request to confirm the lure reports telemetry"
                              onClick={() => lifecycle.mutate({ id: a.id, action: "benign-probe", name: a.name })}
                            >
                              <Radio className="h-3.5 w-3.5" /> Test
                            </Button>
                            {a.config_version > 1 && (
                              <Button
                                size="sm"
                                variant="ghost"
                                title={`Restore configuration v${a.config_version - 1}`}
                                onClick={() => lifecycle.mutate({ id: a.id, action: "rollback", name: a.name })}
                              >
                                <RotateCcw className="h-3.5 w-3.5" /> Roll back
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="ghost"
                              aria-label={`Retire ${a.name}`}
                              title="Retire: stop serving this lure"
                              onClick={() => setRetiring(a)}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {(recsQ.data?.length ?? 0) > 0 && (
        <Card className="p-5">
          <CardHeader title="Suggested lures" description="Based on what adversaries have been probing in your fabric." />
          <ul className="grid gap-3 md:grid-cols-2">
            {recsQ.data!.map((rec, i) => (
              <li key={i} className="flex gap-3 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
                <Lightbulb className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent-primary)]" />
                <div className="min-w-0 flex-1">
                  <div className="text-[13.5px] font-medium">{rec.title}</div>
                  <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">{rec.rationale}</p>
                  <div className="mt-2 flex items-center gap-2">
                    <Button size="sm" variant="secondary" onClick={() => setDrawer({ open: true, template: rec.target_template_id })}>
                      {rec.action_type.includes("rotate") ? "Deploy a fresh variant" : "Use this template"}
                    </Button>
                    <span className="text-[12px] text-[var(--text-muted)]">{Math.round(rec.confidence * 100)}% confidence</span>
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {tuning && <CounterAgentModal asset={tuning} onClose={() => setTuning(null)} />}
      <ConfirmDialog
        open={!!retiring}
        onClose={() => setRetiring(null)}
        busy={lifecycle.isPending}
        tone="danger"
        title={`Retire ${retiring?.name ?? ""}?`}
        confirmLabel="Retire"
        onConfirm={() => {
          if (retiring) lifecycle.mutate({ id: retiring.id, action: "retire", name: retiring.name }, { onSettled: () => setRetiring(null) });
        }}
      >
        It stops serving immediately. Past detections and telemetry are kept.
      </ConfirmDialog>

      <NewLureDrawer
        key={drawer.template ?? "new"}
        open={drawer.open}
        onClose={() => setDrawer({ open: false })}
        templates={templatesQ.data ?? []}
        campaigns={campaignsQ.data ?? []}
        initialTemplate={drawer.template}
      />
    </div>
  );
}

export function DeceptionFabricPage({ onNavigate }: { onNavigate?: (r: NavRoute) => void }) {
  const [tab, setTab] = useState<"lures" | "templates" | "edge" | "honeytokens" | "coverage">("lures");
  return (
    <div className="space-y-5">
      <Segmented
        label="Deception fabric"
        value={tab}
        onChange={setTab}
        options={[
          { value: "lures", label: "Lures" },
          { value: "templates", label: "Templates" },
          { value: "edge", label: "Edge" },
          { value: "honeytokens", label: "Honeytokens" },
          { value: "coverage", label: "Coverage" },
        ]}
      />
      {tab === "lures" ? <LuresView /> : tab === "templates" ? <TemplateStudio /> : tab === "edge" ? <EdgeView /> : tab === "honeytokens" ? <HoneytokensView /> : <CoverageView onNavigate={onNavigate} />}
    </div>
  );
}
