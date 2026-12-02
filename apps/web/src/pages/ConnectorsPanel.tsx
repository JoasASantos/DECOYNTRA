import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  CheckCircle2,
  Copy,
  GitPullRequest,
  Inbox,
  KeyRound,
  Lock,
  Pause,
  Pencil,
  Play,
  Plug,
  RotateCcw,
  Send,
  ShieldAlert,
  Stethoscope,
  Trash2,
} from "lucide-react";
import { BrandLogo } from "../components/ui/BrandLogo";
import { apiFetch } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { ConnectorActionResult, ConnectorDeliveryItem, ConnectorTypeSpec, LiveConnector } from "../types";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Input,
  Menu,
  Modal,
  Segmented,
  Select,
  Skeleton,
  cn,
  severityVariant,
  type MenuItem,
} from "../components/ui/primitives";

// ------------------------------------------------------------------------------------------------ catalog
type CatalogKind = "connector" | "wazuh";
type Category = "SIEM" | "Notify and ticket" | "Block and enforce" | "Threat intel" | "Plant decoys";
interface CatalogEntry {
  key: string;
  name: string;
  mark: string;
  category: Category;
  blurb: string;
  kind: CatalogKind;
}
const CATEGORIES: Category[] = ["SIEM", "Notify and ticket", "Block and enforce", "Threat intel", "Plant decoys"];
const CATALOG: CatalogEntry[] = [
  { key: "elastic", name: "Elastic Security", mark: "EL", category: "SIEM", blurb: "ECS alerts via _bulk", kind: "connector" },
  { key: "splunk_hec", name: "Splunk", mark: "SP", category: "SIEM", blurb: "HTTP Event Collector", kind: "connector" },
  { key: "microsoft_sentinel", name: "Microsoft Sentinel", mark: "MS", category: "SIEM", blurb: "Logs Ingestion API", kind: "connector" },
  { key: "wazuh", name: "Wazuh", mark: "WZ", category: "SIEM", blurb: "JSON event format", kind: "wazuh" },
  { key: "slack", name: "Slack", mark: "SL", category: "Notify and ticket", blurb: "Channel alerts", kind: "connector" },
  { key: "teams", name: "Microsoft Teams", mark: "MT", category: "Notify and ticket", blurb: "Adaptive Card alerts", kind: "connector" },
  { key: "pagerduty", name: "PagerDuty", mark: "PD", category: "Notify and ticket", blurb: "Page on-call", kind: "connector" },
  { key: "jira", name: "Jira", mark: "JI", category: "Notify and ticket", blurb: "Open an issue per detection", kind: "connector" },
  { key: "webhook", name: "Webhook", mark: "WH", category: "Notify and ticket", blurb: "HMAC-signed JSON", kind: "connector" },
  { key: "cloudflare", name: "Cloudflare", mark: "CF", category: "Block and enforce", blurb: "Block attackers via IP list", kind: "connector" },
  { key: "crowdstrike_falcon", name: "CrowdStrike Falcon", mark: "CS", category: "Block and enforce", blurb: "Custom IOCs", kind: "connector" },
  { key: "misp", name: "MISP", mark: "MI", category: "Threat intel", blurb: "Events and attributes", kind: "connector" },
  { key: "taxii_client", name: "TAXII collection", mark: "TX", category: "Threat intel", blurb: "OpenCTI, Sentinel TI", kind: "connector" },
  { key: "taxii_server", name: "DECOYNTRA TAXII", mark: "DX", category: "Threat intel", blurb: "Your TIP pulls from us", kind: "connector" },
  { key: "github", name: "GitHub", mark: "GH", category: "Plant decoys", blurb: "Plant decoys via pull request", kind: "connector" },
  { key: "aws", name: "AWS", mark: "AW", category: "Plant decoys", blurb: "Honeytoken keys watched by CloudTrail", kind: "connector" },
];
const CATALOG_BY_KEY = Object.fromEntries(CATALOG.map((c) => [c.key, c]));

const FIELD: Record<string, { label: string; placeholder?: string; kind?: "number" | "list"; wide?: boolean }> = {
  base_url: { label: "URL", placeholder: "https://siem.example.com", wide: true },
  index: { label: "Index", placeholder: "logs-decoyntra.alerts-default" },
  sourcetype: { label: "Sourcetype", placeholder: "decoyntra:alert" },
  azure_tenant_id: { label: "Tenant ID", placeholder: "00000000-0000-…" },
  client_id: { label: "Client ID", placeholder: "00000000-0000-…" },
  dce_endpoint: { label: "DCE endpoint", placeholder: "https://<dce>.ingest.monitor.azure.com", wide: true },
  dcr_immutable_id: { label: "DCR immutable ID", placeholder: "dcr-…" },
  stream_name: { label: "Stream", placeholder: "Custom-DecoyntraAlerts_CL" },
  distribution: { label: "Distribution", placeholder: "0", kind: "number" },
  pull_tags: { label: "Pull tags", placeholder: "tlp:amber, ai-agent", kind: "list" },
  pull_last: { label: "Pull window", placeholder: "30d" },
  api_root_url: { label: "API root", placeholder: "https://tip.example.com/taxii2/root/", wide: true },
  collection_id: { label: "Collection", placeholder: "collection id" },
  username: { label: "Username" },
  collections: { label: "Collections", placeholder: "agent-signatures, tenant-indicators", kind: "list", wide: true },
  api_key: { label: "API key" },
  token: { label: "HEC token" },
  client_secret: { label: "Client secret" },
  auth_key: { label: "Auth key" },
  password: { label: "Password" },
  url: { label: "Webhook URL", wide: true },
  signing_secret: { label: "Signing secret" },
  webhook_url: { label: "Webhook URL" },
  routing_key: { label: "Routing key" },
  email: { label: "Account email", placeholder: "soc@company.com" },
  project_key: { label: "Project key", placeholder: "SEC" },
  issue_type: { label: "Issue type", placeholder: "Task" },
  action: { label: "Action", placeholder: "detect" },
  account_id: { label: "Account ID", placeholder: "32-char hex" },
  list_id: { label: "IP list ID", placeholder: "32-char hex" },
  api_token: { label: "API token" },
  owner: { label: "Organisation", placeholder: "acme" },
  access_key_id: { label: "Access key ID", placeholder: "AKIA… (dedicated account)" },
  secret_access_key: { label: "Secret access key" },
  regions: { label: "Regions to watch", placeholder: "us-east-1, eu-west-1" },
  user_path: { label: "IAM path", placeholder: "/decoyntra/" },
};
const SEVERITIES = ["low", "medium", "high", "critical"] as const;


function connectorState(c: LiveConnector): { label: string; tone: "success" | "critical" | "neutral" | "planned" | "warning" } {
  if (!c.enabled) return { label: "Paused", tone: "planned" };
  if (c.connector_type === "taxii_server") return { label: "Serving", tone: "success" };
  if (c.queue?.dead) return { label: "Failed", tone: "critical" };
  if (c.last_status === "error" || c.queue?.pending) return { label: "Degraded", tone: "warning" };
  if (c.last_status === "ok") return { label: "Healthy", tone: "success" };
  return { label: "Idle", tone: "neutral" };
}

function destination(c: LiveConnector) {
  const cfg = c.config as Record<string, string>;
  return cfg.base_url || cfg.dce_endpoint || cfg.api_root_url || (c.connector_type === "taxii_server" ? "/taxii2/" : "—");
}

// ------------------------------------------------------------------------------------------------ configure
function ConfigureModal({
  onClose,
  types,
  typeKey,
  existing,
  onSaved,
}: {
  onClose: () => void;
  types: Record<string, ConnectorTypeSpec>;
  typeKey: string;
  existing?: LiveConnector;
  onSaved: (c: LiveConnector) => void;
}) {
  const qc = useQueryClient();
  const spec = types[typeKey];
  const entry = CATALOG_BY_KEY[typeKey];
  const toText = (v: unknown) => (Array.isArray(v) ? v.join(", ") : v === undefined || v === null ? "" : String(v));
  const [name, setName] = useState(existing?.name ?? "");
  const [config, setConfig] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(existing?.config ?? {}).map(([k, v]) => [k, toText(v)]))
  );
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [minSeverity, setMinSeverity] = useState<string>(existing?.min_severity ?? "high");
  const [forward, setForward] = useState(existing?.forward_alerts ?? true);
  const canForward = spec?.capabilities.includes("alerts");

  const save = useMutation({
    mutationFn: () => {
      const cfg: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(config)) {
        if (!spec?.config.includes(k) || v.trim() === "") continue;
        const kind = FIELD[k]?.kind;
        cfg[k] = kind === "number" ? Number(v) : kind === "list" ? v.split(",").map((x) => x.trim()).filter(Boolean) : v.trim();
      }
      const sec = Object.fromEntries(Object.entries(secrets).filter(([k, v]) => spec?.secrets.includes(k) && v));
      const body = {
        name: name || entry?.name || typeKey,
        config: cfg,
        secrets: sec,
        min_severity: minSeverity,
        forward_alerts: canForward ? forward : false,
      };
      return existing
        ? apiFetch<LiveConnector>(`/connectors/${existing.id}`, { method: "PATCH", body: JSON.stringify(body) })
        : apiFetch<LiveConnector>("/connectors", { method: "POST", body: JSON.stringify({ ...body, connector_type: typeKey }) });
    },
    meta: { silent: true },
    onSuccess: (c) => {
      toast.success(existing ? `Saved ${c.name}` : `Connected ${c.name}`);
      qc.invalidateQueries({ queryKey: ["live-connectors"] });
      onSaved(c);
    },
  });

  if (!spec) return null;
  return (
    <Modal
      open
      onClose={onClose}
      size="md"
      title={
        <span className="flex items-center gap-2.5">
          {entry && <BrandLogo brand={entry.key} fallback={entry.mark} size="sm" />}
          {existing ? `Edit ${existing.name}` : `Connect ${entry?.name ?? spec.name}`}
        </span>
      }
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending}>
            {save.isPending ? "Validating…" : existing ? "Save" : "Connect"}
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-x-3 gap-y-3">
        <label className="col-span-2 space-y-1">
          <span className="text-[12.5px] text-[var(--text-muted)]">Name</span>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder={entry?.name} />
        </label>
        {spec.config.map((k) => (
          <label key={k} className={cn("space-y-1", FIELD[k]?.wide && "col-span-2")}>
            <span className="text-[12.5px] text-[var(--text-muted)]">
              {FIELD[k]?.label ?? k}
              {spec.required.includes(k) && <span className="text-[var(--heat-2)]"> *</span>}
            </span>
            <Input
              value={config[k] ?? ""}
              onChange={(e) => setConfig((c) => ({ ...c, [k]: e.target.value }))}
              placeholder={FIELD[k]?.placeholder}
              className="font-mono text-[12.5px]"
            />
          </label>
        ))}
        {spec.secrets.map((k) => (
          <label key={k} className="space-y-1">
            <span className="flex items-center gap-1 text-[12.5px] text-[var(--text-muted)]">
              <Lock className="h-3 w-3" /> {FIELD[k]?.label ?? k}
              {spec.required_secrets?.includes(k) && !existing && <span className="text-[var(--heat-2)]">*</span>}
            </span>
            <Input
              type="password"
              autoComplete="off"
              value={secrets[k] ?? ""}
              onChange={(e) => setSecrets((s) => ({ ...s, [k]: e.target.value }))}
              placeholder={existing?.secrets_configured.includes(k) ? "•••••• unchanged" : undefined}
            />
          </label>
        ))}
        {canForward && (
          <div className="col-span-2 flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-3 py-2">
            <label className="flex items-center gap-2 text-[13px]">
              <input type="checkbox" checked={forward} onChange={(e) => setForward(e.target.checked)} />
              Forward detections
            </label>
            <label className="flex items-center gap-2 text-[13px] text-[var(--text-muted)]">
              at or above
              <Select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className="h-8 w-28 capitalize" disabled={!forward}>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </Select>
            </label>
          </div>
        )}
      </div>
      {save.error && <ErrorState className="mt-3" error={save.error} />}
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------------ deliveries
function DeliveriesModal({ connector, onClose }: { connector: LiveConnector | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [filter, setFilter] = useState<"all" | "pending" | "dead" | "delivered">("all");
  const list = useQuery({
    queryKey: ["connector-deliveries", connector?.id, filter],
    queryFn: () =>
      apiFetch<{ counts: LiveConnector["queue"]; items: ConnectorDeliveryItem[] }>(
        `/connectors/${connector!.id}/deliveries?limit=100${filter === "all" ? "" : `&status=${filter}`}`
      ),
    enabled: !!connector,
  });
  const retry = useMutation({
    mutationFn: () => apiFetch<{ requeued: number; delivered: number }>(`/connectors/${connector!.id}/deliveries/retry`, { method: "POST" }),
    meta: { errorMessage: "Retry failed" },
    onSuccess: (r) => {
      toast[r.delivered ? "success" : "info"](r.delivered ? `Delivered ${r.delivered}` : `Re-queued ${r.requeued}, still failing`);
      ["live-connectors", "connector-deliveries"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
  });
  if (!connector) return null;
  const c = list.data?.counts ?? connector.queue;
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={`Deliveries: ${connector.name}`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Close
          </Button>
          <Button onClick={() => retry.mutate()} disabled={retry.isPending || !(c.pending || c.dead)}>
            <RotateCcw className="h-3.5 w-3.5" /> {retry.isPending ? "Retrying…" : "Retry undelivered"}
          </Button>
        </>
      }
    >
      <Segmented
        label="Delivery status"
        value={filter}
        onChange={setFilter}
        options={[
          { value: "all", label: "All", count: c.pending + c.dead + c.delivered },
          { value: "pending", label: "Retrying", count: c.pending },
          { value: "dead", label: "Failed", count: c.dead },
          { value: "delivered", label: "Delivered", count: c.delivered },
        ]}
      />
      <div className="mt-3 max-h-[50vh] overflow-y-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
        {list.isLoading ? (
          <Skeleton className="m-3 h-20" />
        ) : (list.data?.items.length ?? 0) === 0 ? (
          <p className="p-6 text-center text-[13px] text-[var(--text-muted)]">Nothing here.</p>
        ) : (
          <table className="w-full text-left text-[12.5px]">
            <thead className="sticky top-0 bg-[var(--bg-surface)]">
              <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Detection</th>
                <th className="px-3 py-2 text-right font-medium">Attempts</th>
                <th className="px-3 py-2 font-medium">When</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {list.data!.items.map((d) => (
                <tr key={d.id} className="align-top">
                  <td className="px-3 py-2">
                    <Badge variant={d.status === "delivered" ? "success" : d.status === "dead" ? "critical" : "warning"}>
                      {d.status === "pending" ? "Retrying" : d.status === "dead" ? "Failed" : "Delivered"}
                    </Badge>
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-1.5">
                      <Badge variant={severityVariant(d.alert.severity)} className="capitalize">
                        {d.alert.severity}
                      </Badge>
                      <span className="truncate">{d.alert.title}</span>
                    </div>
                    {d.last_error && d.status !== "delivered" && (
                      <div className="mt-1 line-clamp-2 font-mono text-[11.5px] text-[var(--text-muted)]" title={d.last_error}>
                        {d.last_error}
                      </div>
                    )}
                  </td>
                  <td className="tabular px-3 py-2 text-right">{d.attempts}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-[var(--text-muted)]" title={formatDateTime(d.delivered_at ?? d.created_at)}>
                    {timeAgo(d.delivered_at ?? d.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------------ small modals
function CredentialsModal({ creds, onClose }: { creds: { username: string; password: string } | null; onClose: () => void }) {
  if (!creds) return null;
  const rows: Array<[string, string]> = [
    ["Discovery URL", `${window.location.origin}/taxii2/`],
    ["Username", creds.username],
    ["Password", creds.password],
  ];
  return (
    <Modal
      open
      onClose={onClose}
      size="md"
      title={
        <span className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-[var(--heat-1)]" /> TAXII credentials
        </span>
      }
      description="Shown once. Store the password now."
      footer={<Button onClick={onClose}>Done</Button>}
    >
      <dl className="space-y-2">
        {rows.map(([k, v]) => (
          <div key={k} className="grid grid-cols-[110px_1fr_auto] items-center gap-2">
            <dt className="text-[12.5px] text-[var(--text-muted)]">{k}</dt>
            <dd className="truncate rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 font-mono text-[12px]">{v}</dd>
            <Button
              size="sm"
              variant="ghost"
              aria-label={`Copy ${k}`}
              onClick={() => {
                navigator.clipboard?.writeText(v);
                toast.success(`${k} copied`);
              }}
            >
              <Copy className="h-3.5 w-3.5" />
            </Button>
          </div>
        ))}
      </dl>
    </Modal>
  );
}

function WazuhModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const q = useQuery({
    queryKey: ["wazuh-preview"],
    queryFn: () => apiFetch<Array<Record<string, unknown>>>("/integrations/wazuh/preview"),
    enabled: open,
  });
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={
        <span className="flex items-center gap-2.5">
          <BrandLogo brand="wazuh" fallback="WZ" size="sm" /> Wazuh event preview
        </span>
      }
      description="Your latest five detections in Wazuh JSON."
      footer={
        <>
          <Button
            variant="secondary"
            onClick={() => {
              navigator.clipboard?.writeText(JSON.stringify(q.data ?? [], null, 2));
              toast.success("Copied");
            }}
          >
            <Copy className="h-3.5 w-3.5" /> Copy
          </Button>
          <Button onClick={onClose}>Close</Button>
        </>
      }
    >
      {q.isLoading ? (
        <Skeleton className="h-48" />
      ) : (
        <pre className="max-h-[50vh] overflow-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-[11.5px] leading-5">
          {JSON.stringify(q.data ?? [], null, 2)}
        </pre>
      )}
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------------ console
export function ConnectorsPanel() {
  const qc = useQueryClient();
  const typesQ = useQuery({
    queryKey: ["connector-types"],
    queryFn: () => apiFetch<Record<string, ConnectorTypeSpec>>("/connectors/types"),
    staleTime: Infinity,
  });
  const listQ = useQuery({ queryKey: ["live-connectors"], queryFn: () => apiFetch<LiveConnector[]>("/connectors"), refetchInterval: 20_000 });
  const types = typesQ.data ?? {};
  const connectors = useMemo(() => [...(listQ.data ?? [])].sort((a, b) => a.name.localeCompare(b.name)), [listQ.data]);

  const [configure, setConfigure] = useState<{ type: string; existing?: LiveConnector } | null>(null);
  const [deliveries, setDeliveries] = useState<LiveConnector | null>(null);
  const [creds, setCreds] = useState<{ username: string; password: string } | null>(null);
  const [confirm, setConfirm] = useState<{ kind: "delete" | "rotate" | "enforce"; c: LiveConnector } | null>(null);
  const [aux, setAux] = useState<"wazuh" | null>(null);

  const refresh = () => qc.invalidateQueries({ queryKey: ["live-connectors"] });
  const action = useMutation({
    mutationFn: ({ c, path, body }: { c: LiveConnector; path: string; label: string; body?: unknown }) =>
      apiFetch<ConnectorActionResult>(`/connectors/${c.id}/${path}`, { method: "POST", body: body ? JSON.stringify(body) : undefined }),
    meta: { silent: true },
    onSuccess: (r, v) => {
      const extra = [r.sent ? `${r.sent} sent` : null, r.imported !== undefined ? `${r.imported} imported` : null].filter(Boolean).join(", ");
      if (r.ok) toast.success(`${v.label}: ${v.c.name}`, extra || r.detail);
      else toast.error(`${v.label} failed: ${v.c.name}`, r.detail);
      refresh();
    },
    onError: (e: Error, v) => toast.error(`${v.label} failed: ${v.c.name}`, e.message),
  });
  const patch = useMutation({
    mutationFn: ({ c, body }: { c: LiveConnector; body: Partial<LiveConnector> }) =>
      apiFetch(`/connectors/${c.id}`, { method: "PATCH", body: JSON.stringify(body) }),
    meta: { errorMessage: "Update failed" },
    onSuccess: refresh,
  });
  const remove = useMutation({
    mutationFn: (c: LiveConnector) => apiFetch(`/connectors/${c.id}`, { method: "DELETE" }),
    meta: { errorMessage: "Delete failed" },
    onSuccess: (_r, c) => {
      toast.success(`Deleted ${c.name}`);
      setConfirm(null);
      refresh();
    },
  });
  const rotate = useMutation({
    mutationFn: (c: LiveConnector) => apiFetch<{ username: string; password: string }>(`/connectors/${c.id}/rotate-token`, { method: "POST" }),
    meta: { errorMessage: "Rotation failed" },
    onSuccess: (r) => {
      setConfirm(null);
      setCreds(r);
    },
  });

  const totals = connectors.reduce(
    (t, c) => {
      const s = connectorState(c).label;
      t.healthy += s === "Healthy" || s === "Serving" ? 1 : 0;
      t.issues += s === "Degraded" || s === "Failed" ? 1 : 0;
      t.delivered += c.queue?.delivered ?? 0;
      t.backlog += (c.queue?.pending ?? 0) + (c.queue?.dead ?? 0);
      return t;
    },
    { healthy: 0, issues: 0, delivered: 0, backlog: 0 }
  );

  const menuFor = (c: LiveConnector): MenuItem[] => {
    const caps = types[c.connector_type]?.capabilities ?? [];
    const items: MenuItem[] = [];
    if (c.connector_type !== "taxii_server")
      items.push({ label: "Test connection", icon: Stethoscope, onSelect: () => action.mutate({ c, path: "test", label: "Test" }) });
    if (caps.includes("alerts")) {
      items.push({ label: "Send recent detections", icon: Send, onSelect: () => action.mutate({ c, path: "send-recent-alerts", label: "Send" }) });
      items.push({ label: "View deliveries", icon: Inbox, onSelect: () => setDeliveries(c) });
    }
    const enforcement = c.connector_type === "cloudflare" || c.connector_type === "crowdstrike_falcon";
    if (caps.includes("push_indicators") && enforcement)
      items.push({
        label: c.connector_type === "cloudflare" ? "Block observed attackers" : "Send observed attackers as IOCs",
        icon: ShieldAlert,
        onSelect: () => setConfirm({ kind: "enforce", c }),
      });
    if (caps.includes("push_indicators") && !enforcement)
      items.push({
        label: "Push agent fingerprints",
        icon: ArrowUpFromLine,
        onSelect: () => action.mutate({ c, path: "push-indicators", label: "Push", body: { scope: "agent_catalog", tiers: ["T1", "T2"] } }),
      });
    if (caps.includes("code_deception"))
      items.push({ label: "Plant a decoy in a repository", icon: GitPullRequest, onSelect: () => (window.location.hash = "/code-deception") });
    if (caps.includes("pull_indicators"))
      items.push({ label: "Pull indicators", icon: ArrowDownToLine, onSelect: () => action.mutate({ c, path: "pull-indicators", label: "Pull" }) });
    if (c.connector_type === "taxii_server") items.push({ label: "Rotate credentials", icon: RotateCcw, onSelect: () => setConfirm({ kind: "rotate", c }) });
    items.push({ label: "Edit", icon: Pencil, onSelect: () => setConfigure({ type: c.connector_type, existing: c }), separatorBefore: true });
    items.push({ label: c.enabled ? "Pause" : "Resume", icon: c.enabled ? Pause : Play, onSelect: () => patch.mutate({ c, body: { enabled: !c.enabled } }) });
    items.push({ label: "Delete", icon: Trash2, tone: "danger", onSelect: () => setConfirm({ kind: "delete", c }), separatorBefore: true });
    return items;
  };

  return (
    <div className="space-y-5">
      {/* KPI strip */}
      <Card className="grid grid-cols-2 divide-[var(--border-subtle)] sm:grid-cols-4 sm:divide-x">
        {[
          { label: "Connected", value: connectors.length },
          { label: "Healthy", value: totals.healthy, color: totals.healthy ? "var(--ok)" : undefined },
          { label: "Need attention", value: totals.issues, color: totals.issues ? "var(--heat-2)" : undefined },
          { label: "Delivered / backlog", value: `${totals.delivered} / ${totals.backlog}`, color: totals.backlog ? "var(--heat-1)" : undefined },
        ].map((k) => (
          <div key={k.label} className="px-4 py-3">
            <div className="text-[12px] text-[var(--text-muted)]">{k.label}</div>
            <div className="tabular mt-0.5 text-[20px] font-semibold" style={{ color: k.color }}>
              {listQ.isLoading ? "—" : k.value}
            </div>
          </div>
        ))}
      </Card>

      {/* Connected */}
      <Card className="overflow-hidden">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-3">
          <h2 className="text-[14px] font-semibold">Connected</h2>
          <span className="text-[12px] text-[var(--text-muted)]">Refreshes every 20 s</span>
        </div>
        {listQ.error ? (
          <ErrorState className="m-4" error={listQ.error} onRetry={() => listQ.refetch()} />
        ) : listQ.isLoading ? (
          <Skeleton className="m-4 h-24" />
        ) : connectors.length === 0 ? (
          <EmptyState icon={Plug} title="No integrations yet" className="m-4 border-0">
            Pick one from the catalog below.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-[13px]">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] text-[12px] whitespace-nowrap text-[var(--text-muted)]">
                  <th className="px-4 py-2 font-medium">Integration</th>
                  <th className="hidden px-3 py-2 font-medium xl:table-cell">Destination</th>
                  <th className="px-3 py-2 font-medium">Forwards</th>
                  <th className="px-3 py-2 font-medium" title="Delivered, retrying, failed">Deliveries</th>
                  <th className="hidden px-3 py-2 font-medium lg:table-cell">Last activity</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="w-10 px-2 py-2">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {connectors.map((c) => {
                  const entry = CATALOG_BY_KEY[c.connector_type];
                  const st = connectorState(c);
                  const hasQueue = types[c.connector_type]?.capabilities.includes("alerts");
                  return (
                    <tr key={c.id} className="hover:bg-[var(--bg-elevated)]/40">
                      <td className="px-4 py-2">
                        <div className="flex items-center gap-2.5">
                          <BrandLogo brand={c.connector_type} fallback={entry?.mark ?? "??"} size="sm" />
                          <div className="min-w-0">
                            <div className="truncate font-medium">{c.name}</div>
                            <div className="text-[11.5px] text-[var(--text-muted)]">{entry?.name ?? c.connector_type}</div>
                          </div>
                        </div>
                      </td>
                      <td className="hidden max-w-[240px] truncate px-3 py-2 font-mono text-[12px] text-[var(--text-muted)] xl:table-cell" title={destination(c)}>
                        {destination(c)}
                      </td>
                      <td className="px-3 py-2">
                        {c.forward_alerts ? (
                          <Badge variant={severityVariant(c.min_severity)} className="capitalize">
                            ≥ {c.min_severity}
                          </Badge>
                        ) : (
                          <span className="text-[var(--text-muted)]">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        {hasQueue ? (
                          <button
                            onClick={() => setDeliveries(c)}
                            className="tabular flex cursor-pointer items-center gap-3 text-[12.5px] hover:underline"
                            title={`${c.queue?.delivered ?? 0} delivered, ${c.queue?.pending ?? 0} retrying, ${c.queue?.dead ?? 0} failed`}
                          >
                            {([
                              ["delivered", "var(--ok)"],
                              ["pending", "var(--heat-1)"],
                              ["dead", "var(--heat-2)"],
                            ] as const).map(([k, color]) => (
                              <span key={k} className={cn("flex items-center gap-1", !c.queue?.[k] && "text-[var(--text-muted)]")}>
                                <span className="h-1.5 w-1.5 rounded-full" style={{ background: c.queue?.[k] ? color : "var(--border-strong)" }} />
                                {c.queue?.[k] ?? 0}
                              </span>
                            ))}
                          </button>
                        ) : (
                          <span className="text-[var(--text-muted)]">—</span>
                        )}
                      </td>
                      <td className="hidden px-3 py-2 whitespace-nowrap text-[var(--text-muted)] lg:table-cell" title={c.last_error || formatDateTime(c.last_dispatch_at)}>
                        {c.last_dispatch_at ? timeAgo(c.last_dispatch_at) : "Never"}
                      </td>
                      <td className="px-3 py-2">
                        <Badge variant={st.tone} title={c.last_error || undefined}>
                          {st.label}
                        </Badge>
                      </td>
                      <td className="px-2 py-2 text-right">
                        <Menu items={menuFor(c)} label={`Actions for ${c.name}`} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Catalog */}
      <section className="space-y-4">
        <div className="flex items-baseline justify-between">
          <h2 className="text-[14px] font-semibold">Add integration</h2>
          <span className="text-[12px] text-[var(--text-muted)]">{CATALOG.length} available</span>
        </div>
        {CATEGORIES.map((cat) => (
          <div key={cat}>
            <div className="mb-2 text-[12.5px] text-[var(--text-muted)]">{cat}</div>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
              {CATALOG.filter((e) => e.category === cat).map((e) => {
                const count = connectors.filter((c) => c.connector_type === e.key).length;
                return (
                  <button
                    key={e.key}
                    onClick={() => (e.kind === "connector" ? setConfigure({ type: e.key }) : setAux(e.kind))}
                    disabled={e.kind === "connector" && !types[e.key]}
                    className="group flex cursor-pointer items-center gap-3 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2.5 text-left transition-colors hover:border-[var(--accent-primary)] disabled:opacity-50"
                  >
                    <BrandLogo brand={e.key} fallback={e.mark} />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-2">
                        <span className="truncate text-[13.5px] font-medium">{e.name}</span>
                        {count > 0 && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ok)]" title={`${count} connected`} />}
                      </span>
                      <span className="block truncate text-[12px] text-[var(--text-muted)]">{e.blurb}</span>
                    </span>
                    <span className="shrink-0 text-[12px] font-medium text-[var(--accent-primary)] opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100">
                      {e.kind === "connector" ? (count ? "Add" : "Connect") : "Open"}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </section>

      {configure && (
        <ConfigureModal
          key={`${configure.type}-${configure.existing?.id ?? "new"}`}
          onClose={() => setConfigure(null)}
          types={types}
          typeKey={configure.type}
          existing={configure.existing}
          onSaved={(c) => {
            setConfigure(null);
            if (c.taxii) setCreds({ username: c.taxii.username, password: c.taxii.password });
          }}
        />
      )}
      <DeliveriesModal connector={deliveries} onClose={() => setDeliveries(null)} />
      <CredentialsModal creds={creds} onClose={() => setCreds(null)} />
      <WazuhModal open={aux === "wazuh"} onClose={() => setAux(null)} />
      <ConfirmDialog
        open={confirm?.kind === "delete"}
        onClose={() => setConfirm(null)}
        onConfirm={() => confirm && remove.mutate(confirm.c)}
        busy={remove.isPending}
        tone="danger"
        title={`Delete ${confirm?.c.name ?? ""}?`}
        confirmLabel="Delete"
      >
        Its stored secrets and delivery history are destroyed. Detections stop flowing to this destination.
      </ConfirmDialog>
      <ConfirmDialog
        open={confirm?.kind === "enforce"}
        onClose={() => setConfirm(null)}
        onConfirm={() => {
          if (confirm) action.mutate({ c: confirm.c, path: "push-indicators", label: "Push", body: { scope: "observed_attackers", min_risk: 75 } });
          setConfirm(null);
        }}
        title={confirm?.c.connector_type === "cloudflare" ? "Block observed attackers at Cloudflare?" : "Send attackers to Falcon?"}
        confirmLabel={confirm?.c.connector_type === "cloudflare" ? "Block" : "Send IOCs"}
        tone="danger"
      >
        Addresses whose sessions reached risk 75 or higher are added
        {confirm?.c.connector_type === "cloudflare" ? " to your Cloudflare IP list." : " to Falcon as custom IOCs (30-day expiry)."} Lure
        traffic only; review shared NAT or proxy addresses first.
      </ConfirmDialog>
      <ConfirmDialog
        open={confirm?.kind === "rotate"}
        onClose={() => setConfirm(null)}
        onConfirm={() => confirm && rotate.mutate(confirm.c)}
        busy={rotate.isPending}
        title="Rotate TAXII credentials?"
        confirmLabel="Rotate"
      >
        The current password stops working immediately. Update every client that pulls from this feed.
      </ConfirmDialog>
    </div>
  );
}
