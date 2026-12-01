import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Download, KeyRound, Plus } from "lucide-react";
import { apiFetch } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { DeceptionAsset, Honeytoken, HoneytokenKind, HoneytokenStatus, InventoryAsset } from "../types";
import {
  Badge, type BadgeVariant, Button, Card, CardHeader, ConfirmDialog, EmptyState, ErrorState, Field, Input, Modal, Segmented, Select, Skeleton,
} from "../components/ui/primitives";

const KIND: Record<HoneytokenKind, { label: string; hint: string }> = {
  aws_key: { label: "Cloud access key", hint: "AWS-style key pair for config files and CI variables" },
  db_url: { label: "Database URL", hint: "Connection string with a decoy service account" },
  login: { label: "Login", hint: "Username and password for vaults, wikis and runbooks" },
  api_key: { label: "API key", hint: "Service key next to an internal API URL" },
  jwt: { label: "Session token", hint: "Long-lived admin JWT, as left in scripts and logs" },
  canary: { label: "Decoy token", hint: "DECOYNTRA's own dctk_ format" },
};
const STATUS: Record<HoneytokenStatus, { label: string; variant: BadgeVariant }> = {
  active: { label: "Active", variant: "accent" },
  triggered: { label: "Triggered", variant: "critical" },
  expired: { label: "Expired", variant: "neutral" },
  revoked: { label: "Revoked", variant: "planned" },
};
type Filter = "all" | HoneytokenStatus;

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
}

function bundle(tokens: Honeytoken[]) {
  return tokens.map((t) => `# ${t.label} (${KIND[t.kind].label}), plant in: ${t.planted_in}\n${t.fields.snippet ?? ""}`).join("\n\n") + "\n";
}

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast.success("Copied");
  } catch {
    toast.error("Couldn't copy", "Select the text and copy it manually.");
  }
}

export function HoneytokensView() {
  const qc = useQueryClient();
  const [filter, setFilter] = useState<Filter>("all");
  const [creating, setCreating] = useState(false);
  const [viewing, setViewing] = useState<Honeytoken[] | null>(null);
  const [revoking, setRevoking] = useState<Honeytoken | null>(null);
  const q = useQuery({
    queryKey: ["honeytokens"],
    queryFn: () => apiFetch<{ summary: Record<HoneytokenStatus, number>; items: Honeytoken[] }>("/honeytokens"),
  });
  const revoke = useMutation({
    mutationFn: (t: Honeytoken) => apiFetch(`/honeytokens/${t.id}/revoke`, { method: "POST" }),
    meta: { errorMessage: "Couldn't revoke the honeytoken" },
    onSuccess: (_r, t) => {
      toast.success("Honeytoken revoked", t.label);
      setRevoking(null);
      ["honeytokens", "placement"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });

  const s = q.data?.summary;
  const items = (q.data?.items ?? []).filter((t) => filter === "all" || t.status === filter);
  const total = s ? s.active + s.triggered + s.expired + s.revoked : 0;

  return (
    <Card className="p-5">
      <CardHeader
        title="Honeytokens"
        description="Bait credentials you plant in vaults, configs, CI and docs. Each points to a lure; any use of one is an alert."
        actions={
          <Button onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" /> Create honeytokens
          </Button>
        }
      />
      {q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.isLoading ? (
        <Skeleton className="h-40" />
      ) : total === 0 ? (
        <EmptyState icon={KeyRound} title="No honeytokens yet">
          Create a batch, plant each one where an attacker would look, and DECOYNTRA alerts the moment one is used.
        </EmptyState>
      ) : (
        <>
          <Segmented
            label="Filter honeytokens"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "All", count: total },
              { value: "active", label: "Active", count: s?.active },
              { value: "triggered", label: "Triggered", count: s?.triggered },
              { value: "expired", label: "Expired", count: s?.expired },
              { value: "revoked", label: "Revoked", count: s?.revoked },
            ]}
          />
          <div className="mt-3 overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                  <th className="py-2 pr-3 font-medium">Honeytoken</th>
                  <th className="px-3 py-2 font-medium">Planted in</th>
                  <th className="px-3 py-2 font-medium">Points to</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Last used</th>
                  <th className="py-2 pl-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {items.map((t) => (
                  <tr key={t.id}>
                    <td className="py-2.5 pr-3">
                      <div className="font-medium">{t.label}</div>
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        {KIND[t.kind].label}
                        {t.expires_at && `, expires ${formatDateTime(t.expires_at)}`}
                      </div>
                    </td>
                    <td className="max-w-[220px] truncate px-3 py-2.5" title={t.planted_in}>{t.planted_in}</td>
                    <td className="px-3 py-2.5 text-[var(--text-muted)]">{t.lure_name ?? "Any lure"}</td>
                    <td className="px-3 py-2.5"><Badge variant={STATUS[t.status].variant}>{STATUS[t.status].label}</Badge></td>
                    <td className="px-3 py-2.5 text-[12.5px]">
                      {t.last_reuse_at ? (
                        <span title={t.last_reuse_session ?? undefined}>
                          {timeAgo(t.last_reuse_at)} <span className="text-[var(--text-muted)]">from {t.last_reuse_ip ?? "unknown"}</span>
                        </span>
                      ) : (
                        <span className="text-[var(--text-muted)]">Never</span>
                      )}
                    </td>
                    <td className="py-2.5 pl-3 text-right whitespace-nowrap">
                      <Button size="sm" variant="ghost" onClick={() => setViewing([t])}>View</Button>
                      {t.status !== "revoked" && (
                        <Button size="sm" variant="ghost" onClick={() => setRevoking(t)}>Revoke</Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {creating && (
        <CreateModal
          onClose={() => setCreating(false)}
          onCreated={(made) => {
            setCreating(false);
            setViewing(made);
            ["honeytokens", "placement"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
          }}
        />
      )}
      {viewing && <ViewModal tokens={viewing} onClose={() => setViewing(null)} />}
      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(null)}
        onConfirm={() => revoking && revoke.mutate(revoking)}
        title="Revoke this honeytoken?"
        confirmLabel="Revoke"
        tone="danger"
        busy={revoke.isPending}
      >
        Use of {revoking?.label} will no longer raise detections. Revoke it once it has been removed from {revoking?.planted_in}.
      </ConfirmDialog>
    </Card>
  );
}

function CreateModal({ onClose, onCreated }: { onClose: () => void; onCreated: (t: Honeytoken[]) => void }) {
  const lures = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });
  const inv = useQuery({ queryKey: ["inventory"], queryFn: () => apiFetch<{ items: InventoryAsset[] }>("/inventory") });
  const live = (lures.data ?? []).filter((l) => l.lifecycle_status === "deployed");
  const [f, setF] = useState({
    kind: "aws_key" as HoneytokenKind, count: 1, label: "", planted_in: "", lure_asset_id: "", inventory_asset_id: "",
    username: "", prefix: "svc", expires_in_days: "",
  });
  const create = useMutation({
    mutationFn: () =>
      apiFetch<{ items: Honeytoken[] }>("/honeytokens", {
        method: "POST",
        body: JSON.stringify({
          kind: f.kind, count: f.count, label: f.label.trim(), planted_in: f.planted_in.trim(),
          lure_asset_id: f.lure_asset_id || null, inventory_asset_id: f.inventory_asset_id || null,
          username: f.username.trim() || null, prefix: f.prefix, expires_in_days: f.expires_in_days ? Number(f.expires_in_days) : null,
        }),
      }),
    meta: { errorMessage: "Couldn't create the honeytokens" },
    onSuccess: (r) => {
      toast.success(`${r.items.length} honeytoken${r.items.length === 1 ? "" : "s"} created`, "Plant them, then they watch for you.");
      onCreated(r.items);
    },
  });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setF({ ...f, [k]: k === "count" ? Math.max(1, Math.min(50, Number(e.target.value) || 1)) : e.target.value });

  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title="Create honeytokens"
      description="Detected when presented to any DECOYNTRA lure. Point them at a lure so whoever finds one knows where to use it."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>Cancel</Button>
          <Button onClick={() => create.mutate()} disabled={!f.label.trim() || !f.planted_in.trim() || create.isPending}>
            Create {f.count > 1 ? `${f.count} honeytokens` : "honeytoken"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3" role="radiogroup" aria-label="Kind">
          {(Object.keys(KIND) as HoneytokenKind[]).map((k) => (
            <button
              key={k}
              type="button"
              role="radio"
              aria-checked={f.kind === k}
              onClick={() => setF({ ...f, kind: k })}
              className={
                "rounded-[var(--radius-inner)] border p-2.5 text-left transition-colors " +
                (f.kind === k ? "border-[var(--accent-primary)] bg-[var(--accent-primary)]/8" : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]")
              }
            >
              <div className="text-[13px] font-medium">{KIND[k].label}</div>
              <div className="mt-0.5 text-[11.5px] leading-snug text-[var(--text-muted)]">{KIND[k].hint}</div>
            </button>
          ))}
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Label"><Input value={f.label} onChange={set("label")} placeholder="Finance vault bait" /></Field>
          <Field label="How many"><Input type="number" min={1} max={50} value={f.count} onChange={set("count")} /></Field>
          <div className="col-span-2">
            <Field label="Where you will plant it" hint="Shown in the alert, so be specific.">
              <Input value={f.planted_in} onChange={set("planted_in")} placeholder="1Password / Finance / Legacy ERP" />
            </Field>
          </div>
          <Field label="Points to lure">
            <Select value={f.lure_asset_id} onChange={set("lure_asset_id")}>
              <option value="">Runtime base URL</option>
              {live.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
            </Select>
          </Field>
          <Field label="Expires">
            <Select value={f.expires_in_days} onChange={set("expires_in_days")}>
              <option value="">Never</option>
              <option value="30">In 30 days</option>
              <option value="90">In 90 days</option>
              <option value="365">In a year</option>
            </Select>
          </Field>
          {(f.kind === "login" || f.kind === "db_url" || f.kind === "jwt") && (
            <Field label="Username" hint="Leave empty for a plausible service account.">
              <Input value={f.username} onChange={set("username")} placeholder="svc_reporting" />
            </Field>
          )}
          {f.kind === "api_key" && (
            <Field label="Key prefix"><Input value={f.prefix} onChange={set("prefix")} maxLength={10} /></Field>
          )}
          <Field label="Protects asset" hint="Counts as coverage in placement.">
            <Select value={f.inventory_asset_id} onChange={set("inventory_asset_id")}>
              <option value="">None</option>
              {(inv.data?.items ?? []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </Select>
          </Field>
        </div>
      </div>
    </Modal>
  );
}

function ViewModal({ tokens, onClose }: { tokens: Honeytoken[]; onClose: () => void }) {
  const text = bundle(tokens);
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={tokens.length === 1 ? tokens[0].label : `${tokens.length} honeytokens`}
      description="Bait, not secrets: they unlock nothing. Plant each where it says, exactly as shown."
      footer={
        <>
          <Button variant="secondary" onClick={() => download("honeytokens.txt", text)}>
            <Download className="h-3.5 w-3.5" /> Download
          </Button>
          <Button onClick={() => copy(text)}>
            <Copy className="h-3.5 w-3.5" /> Copy all
          </Button>
        </>
      }
    >
      <pre className="max-h-[50vh] overflow-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all">
        {text}
      </pre>
    </Modal>
  );
}
