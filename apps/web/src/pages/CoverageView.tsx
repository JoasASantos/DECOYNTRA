import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Code2, Globe, Pencil, Plus, RefreshCw, Target, Trash2, Upload } from "lucide-react";
import { apiFetch } from "../lib/api";
import { toast } from "../lib/toast";
import type { NavRoute } from "../routes";
import type { InventoryAsset, InventoryKind, Placement, PlacementAsset, PlacementPlan } from "../types";
import {
  Badge, type BadgeVariant, Button, Card, CardHeader, ConfirmDialog, EmptyState, Field, Input, Modal, Segmented, Select, Skeleton, Textarea, cn,
} from "../components/ui/primitives";

const KIND: Record<InventoryKind, string> = {
  web_app: "Web app",
  api: "API",
  identity: "Identity",
  database: "Database",
  secrets_store: "Secrets store",
  cloud_account: "Cloud account",
  ai_service: "AI / MCP service",
  docs: "Docs",
  repository: "Repository",
};
const STATUS: Record<PlacementAsset["status"], { label: string; variant: BadgeVariant }> = {
  covered: { label: "Covered", variant: "success" },
  partial: { label: "On path", variant: "warning" },
  exposed: { label: "Exposed", variant: "critical" },
};
const CRIT: Record<InventoryAsset["criticality"], BadgeVariant> = { critical: "critical", high: "heat", medium: "neutral", low: "neutral" };
const SOURCE: Record<string, string> = { digital_twin: "Twin", exposure_scan: "Exposures", github: "GitHub", import: "Import", manual: "Manual" };

const CSV_EXAMPLE = `name,kind,environment,zone,criticality,internet_facing,links
shop.example.com,web_app,production,dmz,high,yes,payments-api
payments-api,api,production,app,critical,no,ledger-db
ledger-db,database,production,data,critical,no,`;

function invalidate(qc: ReturnType<typeof useQueryClient>) {
  ["inventory", "placement", "mirage-assets"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
}

export function CoverageView({ onNavigate }: { onNavigate?: (r: NavRoute) => void }) {
  const qc = useQueryClient();
  const [budget, setBudget] = useState(5);
  const [importing, setImporting] = useState(false);
  const [editing, setEditing] = useState<InventoryAsset | "new" | null>(null);
  const [deploying, setDeploying] = useState<Placement | null>(null);
  const [deleting, setDeleting] = useState<InventoryAsset | null>(null);

  const invQ = useQuery({ queryKey: ["inventory"], queryFn: () => apiFetch<{ items: InventoryAsset[] }>("/inventory") });
  const planQ = useQuery({ queryKey: ["placement", budget], queryFn: () => apiFetch<PlacementPlan>(`/placement?budget=${budget}`) });
  const byId = useMemo(() => Object.fromEntries((invQ.data?.items ?? []).map((a) => [a.id, a])), [invQ.data]);

  const sync = useMutation({
    mutationFn: () => apiFetch<{ twin: number; exposures: number; repositories: number; created: number }>("/inventory/sync", { method: "POST" }),
    meta: { errorMessage: "Couldn't sync the inventory" },
    onSuccess: (r) => {
      toast.success("Inventory synced", `${r.created} new, from ${r.twin} twin nodes, ${r.exposures} exposure targets and ${r.repositories} repositories`);
      invalidate(qc);
    },
  });
  const deploy = useMutation({
    mutationFn: async (p: Placement) => {
      const lure = await apiFetch<{ id: string }>("/mirage/assets", {
        method: "POST",
        body: JSON.stringify({
          name: `Decoy for ${p.asset_name}`.slice(0, 160),
          template_id: p.template_id,
          deployment_location: p.zone,
          risk_context: p.reasons[0] ?? "Placement recommendation",
          tags: ["placement", `covers:${p.asset_id}`],
        }),
      });
      await apiFetch(`/mirage/assets/${lure.id}/deploy`, { method: "POST" });
    },
    meta: { errorMessage: "Couldn't deploy the lure" },
    onSuccess: (_r, p) => {
      toast.success("Lure deployed", `Covering ${p.asset_name} in ${p.zone}`);
      setDeploying(null);
      invalidate(qc);
    },
  });
  const remove = useMutation({
    mutationFn: (a: InventoryAsset) => apiFetch(`/inventory/${a.id}`, { method: "DELETE" }),
    meta: { errorMessage: "Couldn't remove the asset" },
    onSuccess: (_r, a) => {
      toast.success("Asset removed", a.name);
      setDeleting(null);
      invalidate(qc);
    },
  });

  const plan = planQ.data;
  const empty = (invQ.data?.items.length ?? 0) === 0;

  return (
    <div className="space-y-5">
      {/* Coverage headline */}
      <Card className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-[260px] flex-1">
            <div className="text-[13px] text-[var(--text-muted)]">Risk covered by deception</div>
            <div className="mt-1 flex items-baseline gap-3">
              <span className="tabular text-[34px] font-semibold leading-none">{plan ? `${plan.coverage.before_pct}%` : "—"}</span>
              {plan && plan.placements.length > 0 && (
                <span className="text-[13px] text-[var(--text-muted)]">
                  <span className="tabular font-medium text-[var(--ok)]">{plan.coverage.after_pct}%</span> with {plan.placements.length} suggested lure
                  {plan.placements.length === 1 ? "" : "s"}
                </span>
              )}
            </div>
            <div className="relative mt-3 h-2 max-w-[520px] rounded-full bg-[var(--bg-elevated)]" aria-hidden>
              {plan && (
                <>
                  <div className="absolute inset-y-0 left-0 rounded-full bg-[var(--ok)]/30" style={{ width: `${plan.coverage.after_pct}%` }} />
                  <div className="absolute inset-y-0 left-0 rounded-full bg-[var(--ok)]" style={{ width: `${plan.coverage.before_pct}%` }} />
                </>
              )}
            </div>
            {plan && (
              <div className="mt-3 flex flex-wrap gap-4 text-[12.5px]">
                <span><b className="tabular">{plan.coverage.assets}</b> <span className="text-[var(--text-muted)]">assets</span></span>
                <span><b className="tabular text-[var(--heat-2)]">{plan.coverage.exposed}</b> <span className="text-[var(--text-muted)]">exposed</span></span>
                <span><b className="tabular">{plan.coverage.partial}</b> <span className="text-[var(--text-muted)]">on an attack path</span></span>
                <span><b className="tabular text-[var(--ok)]">{plan.coverage.covered}</b> <span className="text-[var(--text-muted)]">covered</span></span>
              </div>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" size="sm" onClick={() => sync.mutate()} disabled={sync.isPending}>
              <RefreshCw className={cn("h-3.5 w-3.5", sync.isPending && "animate-spin")} /> Sync from platform
            </Button>
            <Button variant="secondary" size="sm" onClick={() => setImporting(true)}>
              <Upload className="h-3.5 w-3.5" /> Import
            </Button>
            <Button size="sm" onClick={() => setEditing("new")}>
              <Plus className="h-3.5 w-3.5" /> Add asset
            </Button>
          </div>
        </div>
      </Card>

      {invQ.isLoading || planQ.isLoading ? (
        <Skeleton className="h-64" />
      ) : empty ? (
        <Card className="p-5">
          <EmptyState icon={Target} title="Tell DECOYNTRA what to protect">
            Sync the assets the platform already knows, or import a CSV. Placement recommends where lures cover the most risk.
          </EmptyState>
        </Card>
      ) : (
        <>
          {/* Placements */}
          <Card className="p-5">
            <CardHeader
              title="Recommended placements"
              description={plan?.method}
              actions={
                <Select aria-label="Lure budget" value={budget} onChange={(e) => setBudget(Number(e.target.value))} className="h-8 w-auto">
                  {[3, 5, 10].map((b) => <option key={b} value={b}>Budget: {b} lures</option>)}
                </Select>
              }
            />
            {!plan || plan.placements.length === 0 ? (
              <p className="text-[13px] text-[var(--text-muted)]">Every asset is already covered. New assets or exposures update this list.</p>
            ) : (
              <ol className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
                {plan.placements.map((p) => (
                  <li key={p.asset_id} className="grid grid-cols-[28px_1fr_auto] items-start gap-3 py-3">
                    <span className="tabular mt-0.5 text-[13px] text-[var(--text-muted)]">{p.rank}</span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[14px] font-medium">{p.asset_name}</span>
                        <Badge>{KIND[p.asset_kind]}</Badge>
                        <span className="text-[12px] text-[var(--text-muted)]">zone {p.zone}</span>
                      </div>
                      <div className="mt-1 text-[12.5px]">
                        {p.action === "code_decoy" ? "Plant a code decoy in this repository" : <>Deploy <span className="font-medium">{p.template_name}</span></>}
                        <span className="tabular ml-2 font-medium text-[var(--ok)]">+{p.gain_pct}% coverage</span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {p.reasons.map((r) => (
                          <span key={r} className="rounded-full border border-[var(--border-subtle)] px-2 py-0.5 text-[11.5px] text-[var(--text-muted)]">{r}</span>
                        ))}
                      </div>
                    </div>
                    {p.action === "code_decoy" ? (
                      <Button size="sm" variant="secondary" onClick={() => onNavigate?.("code-deception")}>
                        <Code2 className="h-3.5 w-3.5" /> Code decoys
                      </Button>
                    ) : (
                      <Button size="sm" onClick={() => setDeploying(p)}>Deploy lure</Button>
                    )}
                  </li>
                ))}
              </ol>
            )}
          </Card>

          {/* Inventory */}
          <Card className="overflow-hidden">
            <div className="px-5 pt-5">
              <h2 className="text-[15px] font-semibold">Inventory</h2>
              <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">What the fabric protects, ranked by risk.</p>
            </div>
            <div className="overflow-x-auto">
              <table className="mt-3 w-full min-w-[820px] text-left text-[13px]">
                <thead>
                  <tr className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                    <th className="px-5 py-2 font-medium">Asset</th>
                    <th className="px-3 py-2 font-medium">Kind</th>
                    <th className="px-3 py-2 font-medium">Zone</th>
                    <th className="px-3 py-2 font-medium">Criticality</th>
                    <th className="px-3 py-2 text-right font-medium">Risk</th>
                    <th className="px-3 py-2 font-medium">Coverage</th>
                    <th className="px-3 py-2 font-medium">Source</th>
                    <th className="sticky right-0 bg-[var(--bg-surface)] px-5 py-2" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {(plan?.assets ?? []).map((a) => {
                    const full = byId[a.id];
                    return (
                      <tr key={a.id} className="hover:bg-[var(--bg-elevated)]/50">
                        <td className="px-5 py-2.5">
                          <div className="flex items-center gap-1.5 font-medium">
                            {a.internet_facing && <Globe className="h-3.5 w-3.5 text-[var(--heat-1)]" aria-label="Internet-facing" />}
                            {a.name}
                          </div>
                          <div className="text-[11.5px] text-[var(--text-muted)] capitalize">{a.environment}</div>
                        </td>
                        <td className="px-3 py-2.5">{KIND[a.kind]}</td>
                        <td className="px-3 py-2.5 text-[var(--text-muted)]">{a.zone}</td>
                        <td className="px-3 py-2.5"><Badge variant={CRIT[a.criticality]} className="capitalize">{a.criticality}</Badge></td>
                        <td className="tabular px-3 py-2.5 text-right">{a.risk}</td>
                        <td className="px-3 py-2.5">
                          <Badge variant={STATUS[a.status].variant} title={a.covered_by.join(", ") || undefined}>{STATUS[a.status].label}</Badge>
                        </td>
                        <td className="px-3 py-2.5 text-[12px] text-[var(--text-muted)]">
                          {[...new Set(a.sources.map((s) => SOURCE[s.source] ?? s.source))].join(", ")}
                        </td>
                        <td className="sticky right-0 bg-[var(--bg-surface)] px-5 py-2.5 text-right whitespace-nowrap shadow-[-8px_0_8px_-8px_rgba(0,0,0,0.25)]">
                          {full && (
                            <>
                              <Button size="sm" variant="ghost" aria-label={`Edit ${a.name}`} onClick={() => setEditing(full)}>
                                <Pencil className="h-3.5 w-3.5" />
                              </Button>
                              <Button size="sm" variant="ghost" aria-label={`Remove ${a.name}`} onClick={() => setDeleting(full)}>
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}

      <ConfirmDialog
        open={!!deploying}
        onClose={() => setDeploying(null)}
        onConfirm={() => deploying && deploy.mutate(deploying)}
        title="Deploy this lure?"
        confirmLabel="Deploy lure"
        busy={deploy.isPending}
      >
        {deploying && (
          <>
            Creates <b>{deploying.template_name}</b> in zone <b>{deploying.zone}</b>, linked to {deploying.asset_name}, and deploys it to the
            isolated runtime. Expected coverage gain: +{deploying.gain_pct}%.
          </>
        )}
      </ConfirmDialog>
      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={() => deleting && remove.mutate(deleting)}
        title="Remove this asset?"
        confirmLabel="Remove"
        tone="danger"
        busy={remove.isPending}
      >
        {deleting?.name} leaves the inventory. Lures stay deployed; a later sync may add it back if a source still reports it.
      </ConfirmDialog>
      {importing && <ImportModal onClose={() => setImporting(false)} onDone={() => invalidate(qc)} />}
      {editing && <AssetModal asset={editing === "new" ? null : editing} onClose={() => setEditing(null)} onDone={() => invalidate(qc)} />}
    </div>
  );
}

function ImportModal({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [format, setFormat] = useState<"csv" | "json">("csv");
  const [content, setContent] = useState("");
  const imp = useMutation({
    mutationFn: () =>
      apiFetch<{ created: number; updated: number; error_count: number; errors: Array<{ row: number; name: string; error: string }> }>(
        "/inventory/import",
        { method: "POST", body: JSON.stringify({ format, content }) }
      ),
    meta: { errorMessage: "Couldn't import the assets" },
    onSuccess: (r) => {
      toast.success("Assets imported", `${r.created} new, ${r.updated} updated${r.error_count ? `, ${r.error_count} rejected` : ""}`);
      onDone();
      if (!r.error_count) onClose();
    },
  });
  const onFile = async (f: File | undefined) => {
    if (!f) return;
    setFormat(f.name.toLowerCase().endsWith(".json") ? "json" : "csv");
    setContent(await f.text());
  };
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title="Import assets"
      description="Matching names update existing assets. Kinds: web_app, api, identity, database, secrets_store, cloud_account, ai_service, docs, repository."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>Close</Button>
          <Button onClick={() => imp.mutate()} disabled={!content.trim() || imp.isPending}>Import</Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Segmented label="Format" value={format} onChange={setFormat} options={[{ value: "csv", label: "CSV" }, { value: "json", label: "JSON" }]} />
          <label className="cursor-pointer text-[13px] text-[var(--accent-primary)] hover:underline">
            Choose a file
            <input type="file" accept=".csv,.json,text/csv,application/json" className="sr-only" onChange={(e) => onFile(e.target.files?.[0])} />
          </label>
        </div>
        <Textarea rows={9} value={content} onChange={(e) => setContent(e.target.value)} placeholder={format === "csv" ? CSV_EXAMPLE : '[{"name": "payments-api", "kind": "api", "criticality": "critical"}]'} className="font-mono text-[12px]" />
        {imp.data && imp.data.error_count > 0 && (
          <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3 text-[12.5px]">
            <div className="font-medium">{imp.data.error_count} rows rejected</div>
            <ul className="mt-1 space-y-0.5 text-[var(--text-muted)]">
              {imp.data.errors.slice(0, 8).map((e) => <li key={e.row}>Row {e.row} {e.name && `(${e.name})`}: {e.error}</li>)}
            </ul>
          </div>
        )}
      </div>
    </Modal>
  );
}

function AssetModal({ asset, onClose, onDone }: { asset: InventoryAsset | null; onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({
    name: asset?.name ?? "",
    kind: asset?.kind ?? ("web_app" as InventoryKind),
    environment: asset?.environment ?? "production",
    zone: asset?.zone ?? "default",
    criticality: asset?.criticality ?? "medium",
    internet_facing: asset?.internet_facing ?? false,
    owner: asset?.owner ?? "",
    links: (asset?.links ?? []).join(", "),
  });
  const save = useMutation({
    mutationFn: () => {
      const body = JSON.stringify({ ...f, links: f.links.split(/[,;]/).map((s) => s.trim()).filter(Boolean), tags: asset?.tags ?? [] });
      return asset ? apiFetch(`/inventory/${asset.id}`, { method: "PUT", body }) : apiFetch("/inventory", { method: "POST", body });
    },
    meta: { errorMessage: "Couldn't save the asset" },
    onSuccess: () => {
      toast.success(asset ? "Asset saved" : "Asset added", f.name);
      onDone();
      onClose();
    },
  });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <Modal
      open
      onClose={onClose}
      title={asset ? "Edit asset" : "Add asset"}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={!f.name.trim() || save.isPending}>{asset ? "Save asset" : "Add asset"}</Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <div className="col-span-2"><Field label="Name or hostname"><Input value={f.name} onChange={set("name")} disabled={!!asset} /></Field></div>
        <Field label="Kind">
          <Select value={f.kind} onChange={set("kind")}>
            {Object.entries(KIND).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
        </Field>
        <Field label="Criticality">
          <Select value={f.criticality} onChange={set("criticality")}>
            {["low", "medium", "high", "critical"].map((c) => <option key={c} value={c} className="capitalize">{c}</option>)}
          </Select>
        </Field>
        <Field label="Zone"><Input value={f.zone} onChange={set("zone")} /></Field>
        <Field label="Environment">
          <Select value={f.environment} onChange={set("environment")}>
            {["production", "staging", "development"].map((c) => <option key={c} value={c}>{c}</option>)}
          </Select>
        </Field>
        <div className="col-span-2">
          <Field label="Reaches (names, comma separated)" hint="Assets an attacker can get to from this one.">
            <Input value={f.links} onChange={set("links")} placeholder="payments-api, ledger-db" />
          </Field>
        </div>
        <Field label="Owner"><Input value={f.owner} onChange={set("owner")} /></Field>
        <label className="mt-6 flex items-center gap-2 text-[13px]">
          <input type="checkbox" checked={f.internet_facing} onChange={(e) => setF({ ...f, internet_facing: e.target.checked })} />
          Internet-facing
        </label>
      </div>
    </Modal>
  );
}
