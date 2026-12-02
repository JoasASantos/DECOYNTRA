import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Cloud, Copy, Download, FlaskConical, KeyRound, Plus, Rabbit, Trash2, UploadCloud } from "lucide-react";
import { apiFetch } from "../../lib/api";
import { timeAgo } from "../../lib/time";
import { toast } from "../../lib/toast";
import { download } from "../ReportsCenter";
import {
  Badge,
  type BadgeVariant,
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
  Textarea,
  cn,
} from "../ui/primitives";

type Tier = "T1" | "T2";
interface EdgeOptions {
  divert_tiers: Tier[];
  ttl_minutes: number;
  inspect_body: boolean;
  exclude_paths: string[];
  allowlist: string[];
  route: string;
  zone_name: string;
}
interface EdgeWorker {
  id: string;
  name: string;
  asset_id: string;
  asset_name: string | null;
  lure_prefix: string | null;
  lure_live: boolean;
  protected_site: string;
  honeypot_origin: string;
  mode: "divert" | "observe";
  options: EdgeOptions;
  connector_id: string | null;
  connector_name: string | null;
  status: "generated" | "deployed" | "outdated" | "failed";
  last_error: string;
  deployed_at: string | null;
  rules: number;
  edge_key?: string;
}
interface EdgeOptionsResponse {
  lures: { id: string; name: string; endpoint_path: string; live: boolean; has_worker: boolean }[];
  connectors: { id: string; name: string; enabled: boolean }[];
  rules: Record<Tier, number>;
}
interface Coverage {
  workers: { id: string; label: string; answers: string; signatures: number }[];
  tools: { framework: string; workers: string[]; signatures: number }[];
  fallback: string;
}
interface SimResult {
  decision: "divert" | "origin";
  framework: string | null;
  best_tier: string | null;
  hits: { signature_id: string; tier: string; frameworks: string[]; field: string; description: string; diverts: boolean }[];
}

const STATUS: Record<EdgeWorker["status"], { label: string; variant: BadgeVariant }> = {
  generated: { label: "Not deployed", variant: "neutral" },
  deployed: { label: "Deployed", variant: "success" },
  outdated: { label: "Redeploy needed", variant: "warning" },
  failed: { label: "Deploy failed", variant: "critical" },
};
const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

function KeyModal({ worker, onClose }: { worker: EdgeWorker; onClose: () => void }) {
  const key = worker.edge_key ?? "";
  const copy = () => navigator.clipboard.writeText(key).then(() => toast.success("Edge key copied"));
  return (
    <Modal open onClose={onClose} size="md" title="Save the edge key now"
      description="It signs what the Worker sends to the honeypot. It is shown only this once; rotate it if it is lost."
      footer={<Button onClick={onClose}>I saved it</Button>}>
      <div className="space-y-3 text-[13px]">
        <div className="flex items-center gap-2">
          <code className="min-w-0 flex-1 truncate rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-2.5 py-2 font-mono text-[12.5px]">{key}</code>
          <Button variant="secondary" onClick={copy}><Copy className="h-3.5 w-3.5" /> Copy</Button>
        </div>
        <p className="text-[var(--text-muted)]">
          {worker.connector_id
            ? "Deploy from this page and the key is bound to the Worker for you."
            : "To deploy by hand, download worker.js and wrangler.toml, then:"}
        </p>
        {!worker.connector_id && (
          <pre className="overflow-x-auto rounded-[var(--radius-inner)] bg-[var(--bg-subtle)] p-3 font-mono text-[12px] leading-5">
{`wrangler secret put EDGE_SECRET   # paste the key
wrangler deploy`}
          </pre>
        )}
      </div>
    </Modal>
  );
}

function NewEdgeDrawer({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (w: EdgeWorker) => void }) {
  const qc = useQueryClient();
  const opts = useQuery({ queryKey: ["edge-options"], queryFn: () => apiFetch<EdgeOptionsResponse>("/mirage/edge/options"), enabled: open });
  const [form, setForm] = useState({
    asset_id: "", name: "", protected_site: "", honeypot_origin: "", mode: "divert" as "divert" | "observe", connector_id: "",
    t2: false, ttl: 360, inspect_body: true, exclude: "", allow: "", route: "", zone: "",
  });
  const set = (patch: Partial<typeof form>) => setForm((f) => ({ ...f, ...patch }));
  const create = useMutation({
    mutationFn: () => apiFetch<EdgeWorker>("/mirage/edge", {
      method: "POST",
      body: JSON.stringify({
        asset_id: form.asset_id, name: form.name, protected_site: form.protected_site, honeypot_origin: form.honeypot_origin,
        mode: form.mode, connector_id: form.connector_id || null,
        options: { divert_tiers: form.t2 ? ["T1", "T2"] : ["T1"], ttl_minutes: form.ttl, inspect_body: form.inspect_body,
          exclude_paths: lines(form.exclude), allowlist: lines(form.allow), route: form.route, zone_name: form.zone },
      }),
    }),
    meta: { errorMessage: "Couldn't create the edge Worker" },
    onSuccess: (w) => {
      ["edge-workers", "edge-options"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      onCreated(w);
      onClose();
    },
  });
  const lures = (opts.data?.lures ?? []).filter((l) => !l.has_worker);
  const ready = form.asset_id && /^[a-z0-9][a-z0-9-]{0,62}$/.test(form.name) && form.honeypot_origin;
  return (
    <Drawer open={open} onClose={onClose} width="max-w-lg" title="New edge Worker"
      description="Runs on Cloudflare in front of your site. Requests with an offensive-agent fingerprint are held and served by the honeypot; everyone else reaches your site."
      footer={<>
        <Button variant="secondary" onClick={onClose}>Cancel</Button>
        <Button onClick={() => create.mutate()} disabled={!ready || create.isPending}>{create.isPending ? "Creating…" : "Create Worker"}</Button>
      </>}>
      <div className="space-y-4">
        <Field label="Site it protects" hint="For your records, e.g. shop.example.com.">
          <Input value={form.protected_site} onChange={(e) => set({ protected_site: e.target.value })} placeholder="shop.example.com" />
        </Field>
        <Field label="Rabbit hole (lure)" hint="Where held agents end up. Its payload workers, maze and canaries answer them.">
          <Select value={form.asset_id} onChange={(e) => set({ asset_id: e.target.value })}>
            <option value="">Choose a lure…</option>
            {lures.map((l) => <option key={l.id} value={l.id}>{l.name} ({l.endpoint_path}){l.live ? "" : " — not deployed"}</option>)}
          </Select>
        </Field>
        <Field label="Honeypot address" hint="Public https origin of the sensor serving that lure.">
          <Input value={form.honeypot_origin} onChange={(e) => set({ honeypot_origin: e.target.value })} placeholder="https://honeypot.example.com" />
        </Field>
        <Field label="Worker name" hint="Lowercase letters, digits and dashes.">
          <Input value={form.name} onChange={(e) => set({ name: e.target.value.toLowerCase() })} placeholder="shop-edge" />
        </Field>
        <Segmented label="When an agent is recognised" value={form.mode} onChange={(mode) => set({ mode })} options={[
          { value: "divert", label: "Send it down the rabbit hole" },
          { value: "observe", label: "Only record it" },
        ]} />
        <label className="flex items-start gap-2.5 text-[13px]">
          <input type="checkbox" className="mt-0.5" checked={form.t2} onChange={(e) => set({ t2: e.target.checked })} />
          <span>Also divert on T2 technique markers
            <span className="block text-[12px] text-[var(--text-muted)]">
              T1 ({opts.data?.rules.T1 ?? "…"} rules) names one framework, such as Artex. T2 ({opts.data?.rules.T2 ?? "…"}) is shared by several tools: more catches, more chance of a false positive.
            </span>
          </span>
        </label>
        <label className="flex items-start gap-2.5 text-[13px]">
          <input type="checkbox" className="mt-0.5" checked={form.inspect_body} onChange={(e) => set({ inspect_body: e.target.checked })} />
          <span>Inspect request bodies<span className="block text-[12px] text-[var(--text-muted)]">Up to 16 KB of POST/PUT bodies, for payload fingerprints.</span></span>
        </label>
        <Field label="Hold a client for (minutes)">
          <Input type="number" min={5} max={1440} value={form.ttl} onChange={(e) => set({ ttl: Math.min(1440, Math.max(5, Number(e.target.value))) })} />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Never divert these paths" hint="One per line, e.g. /health">
            <Textarea rows={3} value={form.exclude} onChange={(e) => set({ exclude: e.target.value })} />
          </Field>
          <Field label="Never divert these addresses" hint="One IP per line (scanners you run).">
            <Textarea rows={3} value={form.allow} onChange={(e) => set({ allow: e.target.value })} />
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Route (optional)" hint="Written into wrangler.toml.">
            <Input value={form.route} onChange={(e) => set({ route: e.target.value })} placeholder="shop.example.com/*" />
          </Field>
          <Field label="Zone (optional)">
            <Input value={form.zone} onChange={(e) => set({ zone: e.target.value })} placeholder="example.com" />
          </Field>
        </div>
        <Field label="Deploy through" hint="A Cloudflare connector whose token can edit Workers scripts. Leave empty to deploy with wrangler.">
          <Select value={form.connector_id} onChange={(e) => set({ connector_id: e.target.value })}>
            <option value="">Download and deploy myself</option>
            {(opts.data?.connectors ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </Select>
        </Field>
      </div>
    </Drawer>
  );
}

function Simulator() {
  const [method, setMethod] = useState("GET");
  const [path, setPath] = useState("/api/users");
  const [ua, setUa] = useState("artex-pentest/1.0");
  const [extra, setExtra] = useState("");
  const [body, setBody] = useState("");
  const [t2, setT2] = useState(false);
  const run = useMutation({
    mutationFn: () => {
      const headers: Record<string, string> = { "User-Agent": ua };
      for (const l of lines(extra)) {
        const i = l.indexOf(":");
        if (i > 0) headers[l.slice(0, i).trim()] = l.slice(i + 1).trim();
      }
      return apiFetch<SimResult>("/mirage/edge/simulate", {
        method: "POST", body: JSON.stringify({ method, path, headers, body, divert_tiers: t2 ? ["T1", "T2"] : ["T1"] }),
      });
    },
    meta: { errorMessage: "Couldn't run the request" },
  });
  const r = run.data;
  return (
    <Card>
      <CardHeader title="Try a request" description="What the edge Worker would do with it, using the same fingerprint catalog." />
      <div className="grid gap-4 p-4 pt-0 lg:grid-cols-2">
        <div className="space-y-3">
          <div className="flex gap-2">
            <Select value={method} onChange={(e) => setMethod(e.target.value)} className="w-28">
              {["GET", "POST", "PUT", "DELETE"].map((m) => <option key={m}>{m}</option>)}
            </Select>
            <Input value={path} onChange={(e) => setPath(e.target.value)} className="font-mono" aria-label="Path" />
          </div>
          <Field label="User-Agent"><Input value={ua} onChange={(e) => setUa(e.target.value)} className="font-mono" /></Field>
          <Field label="Other headers" hint="Name: value, one per line."><Textarea rows={2} value={extra} onChange={(e) => setExtra(e.target.value)} /></Field>
          {method !== "GET" && <Field label="Body"><Textarea rows={3} value={body} onChange={(e) => setBody(e.target.value)} /></Field>}
          <div className="flex items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-[13px]"><input type="checkbox" checked={t2} onChange={(e) => setT2(e.target.checked)} /> Divert on T2 too</label>
            <Button onClick={() => run.mutate()} disabled={run.isPending}><FlaskConical className="h-3.5 w-3.5" /> {run.isPending ? "Checking…" : "Check"}</Button>
          </div>
        </div>
        <div className="min-w-0">
          {!r ? (
            <p className="text-[13px] text-[var(--text-muted)]">The decision and the fingerprints that matched appear here.</p>
          ) : (
            <div className="space-y-3">
              <div className={cn("rounded-[var(--radius-inner)] border p-3", r.decision === "divert" ? "border-[var(--heat-2)]" : "border-[var(--border-subtle)]")}>
                <div className="flex items-center gap-2 text-[14px] font-semibold">
                  {r.decision === "divert" ? <><Rabbit className="h-4 w-4 text-[var(--heat-2)]" /> Down the rabbit hole</> : <>Reaches your site</>}
                </div>
                <p className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">
                  {r.decision === "divert"
                    ? `Recognised as ${r.framework ?? "a known agent"} (${r.best_tier}). This client is held and served by the honeypot from now on.`
                    : r.hits.length ? `Only ${r.best_tier} context matched: not enough to divert.` : "No offensive-agent fingerprint matched."}
                </p>
              </div>
              {r.hits.length > 0 && (
                <ul className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {r.hits.map((h) => (
                    <li key={h.signature_id} className="py-1.5">
                      <div className="flex items-center gap-2">
                        <Badge variant={h.diverts ? "heat" : "neutral"}>{h.tier}</Badge>
                        <span className="font-mono">{h.signature_id}</span>
                        <span className="text-[var(--text-muted)]">{h.frameworks.join(", ")} · {h.field}</span>
                      </div>
                      <p className="mt-0.5 text-[var(--text-muted)]">{h.description}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      </div>
    </Card>
  );
}

function PayloadWorkers() {
  const q = useQuery({ queryKey: ["payload-workers"], queryFn: () => apiFetch<Coverage>("/mirage/edge/payload-workers"), staleTime: 300_000 });
  const [all, setAll] = useState(false);
  if (q.isLoading) return <Skeleton className="h-40" />;
  if (!q.data) return null;
  const label = Object.fromEntries(q.data.workers.map((w) => [w.id, w.label]));
  const tools = all ? q.data.tools : q.data.tools.slice(0, 12);
  return (
    <Card>
      <CardHeader title="Exploits that succeed in the honeypot"
        description="Once an agent is held, its probes are answered the way a vulnerable system would, so it keeps digging into fiction. Everything it takes carries a canary." />
      <div className="grid gap-4 p-4 pt-0 lg:grid-cols-2">
        <table className="w-full text-left text-[12.5px]">
          <thead className="text-[var(--text-muted)]"><tr><th className="py-1.5 font-medium">Probe</th><th className="py-1.5 font-medium">The agent sees</th></tr></thead>
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {q.data.workers.map((w) => (
              <tr key={w.id}><td className="py-1.5 pr-3 align-top font-medium">{w.label}</td><td className="py-1.5 text-[var(--text-muted)]">{w.answers}</td></tr>
            ))}
          </tbody>
        </table>
        <div>
          <h3 className="text-[12.5px] font-semibold">Tools with a tailored answer ({q.data.tools.length})</h3>
          <p className="mt-0.5 text-[12px] text-[var(--text-muted)]">From the exploit stages in each tool's fingerprints. {q.data.fallback}</p>
          <ul className="mt-2 divide-y divide-[var(--border-subtle)]">
            {tools.map((t) => (
              <li key={t.framework} className="flex flex-wrap items-center gap-1.5 py-1.5 text-[12.5px]">
                <span className="w-36 shrink-0 truncate font-medium" title={t.framework}>{t.framework}</span>
                {t.workers.map((w) => <Badge key={w}>{label[w] ?? w}</Badge>)}
              </li>
            ))}
          </ul>
          {q.data.tools.length > 12 && (
            <Button variant="ghost" className="mt-1" onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${q.data.tools.length}`}</Button>
          )}
        </div>
      </div>
    </Card>
  );
}

/** Cloudflare edge Workers that divert recognised agents into a lure, a request simulator, and payload worker coverage. */
export function EdgeView() {
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["edge-workers"], queryFn: () => apiFetch<EdgeWorker[]>("/mirage/edge") });
  const [creating, setCreating] = useState(false);
  const [shownKey, setShownKey] = useState<EdgeWorker | null>(null);
  const [removing, setRemoving] = useState<EdgeWorker | null>(null);
  const refresh = () => ["edge-workers", "edge-options"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
  const deploy = useMutation({
    mutationFn: (w: EdgeWorker) => apiFetch<EdgeWorker & { result: string }>(`/mirage/edge/${w.id}/deploy`, { method: "POST" }),
    onSuccess: (w) => {
      refresh();
      if (w.status === "deployed") toast.success("Worker deployed", "Attach it to your site's route in Cloudflare if it isn't yet.");
      else toast.error("Deploy failed", w.last_error || w.result);
    },
    meta: { errorMessage: "Couldn't deploy the Worker" },
  });
  const rotate = useMutation({
    mutationFn: (w: EdgeWorker) => apiFetch<EdgeWorker>(`/mirage/edge/${w.id}/rotate-key`, { method: "POST" }),
    onSuccess: (w) => { refresh(); setShownKey(w); },
    meta: { errorMessage: "Couldn't rotate the key" },
  });
  const remove = useMutation({
    mutationFn: (w: EdgeWorker) => apiFetch(`/mirage/edge/${w.id}`, { method: "DELETE" }),
    onSuccess: () => { refresh(); setRemoving(null); },
    meta: { successMessage: "Edge Worker removed", errorMessage: "Couldn't remove the Worker" },
  });

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader title="Edge diversion"
          description="Cloudflare Workers in front of your real sites. An offensive agent is recognised on its first request and silently moved into a lure; your users never notice."
          actions={<Button onClick={() => setCreating(true)}><Plus className="h-3.5 w-3.5" /> New edge Worker</Button>} />
        {list.isLoading ? <div className="p-4"><Skeleton className="h-24" /></div> : list.isError ? (
          <div className="p-4"><ErrorState error={list.error} onRetry={() => list.refetch()} /></div>
        ) : !list.data?.length ? (
          <EmptyState icon={Cloud} title="No edge Worker yet"
            action={<Button onClick={() => setCreating(true)}><Plus className="h-3.5 w-3.5" /> New edge Worker</Button>}>
            Put one in front of a site and agents like Artex end up in a lure instead of your application.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                <tr>
                  <th className="px-4 py-2 font-medium">Worker</th>
                  <th className="px-4 py-2 font-medium">Rabbit hole</th>
                  <th className="px-4 py-2 font-medium">Diverts on</th>
                  <th className="px-4 py-2 font-medium">Status</th>
                  <th className="px-4 py-2" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {list.data.map((w) => (
                  <tr key={w.id} className="align-top">
                    <td className="px-4 py-2.5">
                      <div className="font-medium">{w.name}</div>
                      <div className="text-[12px] text-[var(--text-muted)]">{w.protected_site || "—"}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <div>{w.asset_name ?? "Deleted lure"}</div>
                      <div className="font-mono text-[12px] text-[var(--text-muted)]">{w.honeypot_origin}{w.lure_prefix}</div>
                      {!w.lure_live && <div className="text-[12px] text-[var(--heat-1)]">Lure not deployed</div>}
                    </td>
                    <td className="px-4 py-2.5">
                      <div>{w.options.divert_tiers.join(" + ")} · {w.rules} rules</div>
                      <div className="text-[12px] text-[var(--text-muted)]">{w.mode === "observe" ? "Record only" : `Held ${w.options.ttl_minutes} min`}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge variant={STATUS[w.status].variant}>{STATUS[w.status].label}</Badge>
                      <div className="mt-0.5 text-[12px] text-[var(--text-muted)]">
                        {w.deployed_at ? `${timeAgo(w.deployed_at)} via ${w.connector_name ?? "connector"}` : w.connector_name ? `via ${w.connector_name}` : "wrangler"}
                      </div>
                      {w.status === "failed" && <div className="max-w-[220px] truncate text-[12px] text-[var(--heat-2)]" title={w.last_error}>{w.last_error}</div>}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex flex-wrap justify-end gap-1.5">
                        {w.connector_id && (
                          <Button variant="secondary" onClick={() => deploy.mutate(w)} disabled={deploy.isPending}>
                            <UploadCloud className="h-3.5 w-3.5" /> {w.status === "deployed" ? "Redeploy" : "Deploy"}
                          </Button>
                        )}
                        <Button variant="ghost" title="Download worker.js" onClick={() => download(`/mirage/edge/${w.id}/files/worker.js`, "worker.js")}>
                          <Download className="h-3.5 w-3.5" /> worker.js
                        </Button>
                        <Button variant="ghost" title="Download wrangler.toml" onClick={() => download(`/mirage/edge/${w.id}/files/wrangler.toml`, "wrangler.toml")}>
                          wrangler.toml
                        </Button>
                        <Button variant="ghost" title="Rotate the edge key" onClick={() => rotate.mutate(w)}><KeyRound className="h-3.5 w-3.5" /></Button>
                        <Button variant="ghost" title="Remove" onClick={() => setRemoving(w)}><Trash2 className="h-3.5 w-3.5" /></Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Simulator />
      <PayloadWorkers />
      <NewEdgeDrawer open={creating} onClose={() => setCreating(false)} onCreated={setShownKey} />
      {shownKey?.edge_key && <KeyModal worker={shownKey} onClose={() => setShownKey(null)} />}
      <ConfirmDialog open={!!removing} onClose={() => setRemoving(null)} onConfirm={() => removing && remove.mutate(removing)}
        title={`Remove ${removing?.name ?? "edge Worker"}?`} confirmLabel="Remove" tone="danger" busy={remove.isPending}>
        {removing?.connector_id && removing.status !== "generated"
          ? "The Worker is deleted from Cloudflare and the sensor stops trusting its key. Your site keeps working."
          : "The sensor stops trusting its key. If you deployed it with wrangler, remove it from Cloudflare too."}
      </ConfirmDialog>
    </div>
  );
}
