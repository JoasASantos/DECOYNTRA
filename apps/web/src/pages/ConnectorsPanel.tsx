import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Inbox,
  Copy,
  KeyRound,
  Plug,
  Plus,
  RotateCcw,
  Send,
  Stethoscope,
  Trash2,
  X,
} from "lucide-react";
import { apiFetch } from "../lib/api";
import { toast } from "../lib/toast";
import { formatDateTime, timeAgo } from "../lib/time";
import type { ConnectorActionResult, ConnectorDeliveryItem, ConnectorTypeSpec, LiveConnector } from "../types";
import { Badge, Button, Card, Input, Select, severityVariant } from "../components/ui/primitives";

const FIELD_META: Record<string, { label: string; placeholder?: string; kind?: "number" | "list" }> = {
  base_url: { label: "Base URL", placeholder: "https://siem.example.com" },
  index: { label: "Index / data stream", placeholder: "logs-decoyntra.alerts-default" },
  sourcetype: { label: "Sourcetype", placeholder: "decoyntra:alert" },
  azure_tenant_id: { label: "Entra ID tenant ID", placeholder: "00000000-0000-0000-0000-000000000000" },
  client_id: { label: "App (client) ID", placeholder: "00000000-0000-0000-0000-000000000000" },
  dce_endpoint: { label: "Data Collection Endpoint", placeholder: "https://<dce>.<region>.ingest.monitor.azure.com" },
  dcr_immutable_id: { label: "DCR immutable ID", placeholder: "dcr-0123456789abcdef0123456789abcdef" },
  stream_name: { label: "Stream name", placeholder: "Custom-DecoyntraAlerts_CL" },
  distribution: { label: "Distribution (0–3)", placeholder: "0", kind: "number" },
  pull_tags: { label: "Pull tags (comma-separated)", placeholder: "tlp:amber, ai-agent", kind: "list" },
  pull_last: { label: "Pull window", placeholder: "30d" },
  api_root_url: { label: "TAXII API root", placeholder: "https://opencti.example.com/taxii2/root/" },
  collection_id: { label: "Collection ID", placeholder: "collection id or uuid" },
  username: { label: "Username" },
  collections: { label: "Collections", placeholder: "agent-signatures, tenant-indicators", kind: "list" },
  api_key: { label: "API key" },
  token: { label: "HEC token" },
  client_secret: { label: "Client secret" },
  auth_key: { label: "MISP auth key" },
  password: { label: "Password" },
};

const TYPE_HINTS: Record<string, string> = {
  elastic: "Indexes ECS 8.11 alert documents with _bulk. Use an API key limited to create_doc on the target data stream.",
  splunk_hec: "Sends events to /services/collector/event. Use a dedicated HEC token bound to a deception index.",
  microsoft_sentinel:
    "Logs Ingestion API: an Entra ID app with Monitoring Metrics Publisher on the DCR, a DCE, and a custom table (e.g. DecoyntraAlerts_CL).",
  misp: "Creates one MISP event per alert (ip-src, user-agent, ATT&CK galaxy tags), pushes the agent catalog, and pulls to_ids attributes.",
  taxii_client: "Pushes STIX 2.1 indicators to a remote collection (OpenCTI, MISP-TAXII, Sentinel TI) and pulls indicators back.",
  taxii_server:
    "Exposes /taxii2/ so a SIEM or TIP can pull the agent catalog and this tenant's indicators. Credentials are shown once.",
};

const SEVERITIES = ["low", "medium", "high", "critical"] as const;

function statusVariant(c: LiveConnector): "success" | "critical" | "neutral" | "planned" {
  if (!c.enabled) return "planned";
  if (c.last_status === "ok") return "success";
  if (c.last_status === "error") return "critical";
  return "neutral";
}

function CopyField({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-[11px] text-[var(--text-muted)]">{label}</div>
      <div className="mt-0.5 flex items-center gap-1.5">
        <code className="flex-1 truncate rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-1 text-[11px]">
          {value}
        </code>
        <Button size="sm" variant="ghost" onClick={() => navigator.clipboard?.writeText(value)} title="Copy">
          <Copy className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}

function DeliveryQueue({ connector }: { connector: LiveConnector }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const { pending, delivered, dead } = connector.queue ?? { pending: 0, delivered: 0, dead: 0 };
  const list = useQuery({
    queryKey: ["connector-deliveries", connector.id],
    queryFn: () => apiFetch<{ items: ConnectorDeliveryItem[] }>(`/connectors/${connector.id}/deliveries?limit=20`),
    enabled: open,
  });
  const retry = useMutation({
    mutationFn: () =>
      apiFetch<{ requeued: number; delivered: number }>(`/connectors/${connector.id}/deliveries/retry`, { method: "POST" }),
    meta: { errorMessage: "Couldn't retry deliveries" },
    onSuccess: (r) => {
      toast[r.delivered ? "success" : "info"](
        r.delivered ? `Delivered ${r.delivered} alert${r.delivered === 1 ? "" : "s"}` : `Re-queued ${r.requeued}; still failing`
      );
      qc.invalidateQueries({ queryKey: ["live-connectors"] });
      qc.invalidateQueries({ queryKey: ["connector-deliveries", connector.id] });
    },
  });
  if (!pending && !delivered && !dead) return null;

  return (
    <div className="mt-3 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)]">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2 text-[12.5px]">
        <Inbox className="h-3.5 w-3.5 text-[var(--text-muted)]" />
        <span className="tabular">
          <span className="font-medium">{delivered}</span> <span className="text-[var(--text-muted)]">delivered</span>
        </span>
        {pending > 0 && (
          <span className="tabular" title="Waiting for the next retry">
            <span className="font-medium text-[var(--heat-1)]">{pending}</span> <span className="text-[var(--text-muted)]">retrying</span>
          </span>
        )}
        {dead > 0 && (
          <span className="tabular" title="Gave up after all retries">
            <span className="font-medium text-[var(--heat-2)]">{dead}</span> <span className="text-[var(--text-muted)]">failed</span>
          </span>
        )}
        <span className="ml-auto flex gap-1">
          {(pending > 0 || dead > 0) && (
            <Button size="sm" variant="ghost" disabled={retry.isPending} onClick={() => retry.mutate()}>
              <RotateCcw className="h-3.5 w-3.5" /> {retry.isPending ? "Retrying…" : "Retry now"}
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
            {open ? "Hide" : "Deliveries"}
          </Button>
        </span>
      </div>
      {open && (
        <ul className="max-h-60 divide-y divide-[var(--border-subtle)] overflow-y-auto border-t border-[var(--border-subtle)]">
          {list.isLoading && <li className="px-3 py-3 text-[12.5px] text-[var(--text-muted)]">Loading deliveries…</li>}
          {list.data?.items.map((d) => (
            <li key={d.id} className="flex items-start gap-2.5 px-3 py-2 text-[12.5px]">
              <Badge variant={d.status === "delivered" ? "success" : d.status === "dead" ? "critical" : "warning"}>
                {d.status === "pending" ? "retrying" : d.status === "dead" ? "failed" : "delivered"}
              </Badge>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5">
                  <Badge variant={severityVariant(d.alert.severity)} className="capitalize">
                    {d.alert.severity}
                  </Badge>
                  <span className="truncate">{d.alert.title}</span>
                </div>
                {d.last_error && d.status !== "delivered" && (
                  <div className="mt-0.5 truncate text-[var(--text-muted)]" title={d.last_error}>
                    {d.last_error}
                  </div>
                )}
              </div>
              <span className="shrink-0 text-right text-[var(--text-muted)]">
                {d.status === "pending" && d.next_attempt_at
                  ? `attempt ${d.attempts + 1} soon`
                  : d.status === "dead"
                    ? `${d.attempts} attempts`
                    : timeAgo(d.delivered_at)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function CreateConnectorForm({
  types,
  onCreated,
  onCancel,
}: {
  types: Record<string, ConnectorTypeSpec>;
  onCreated: (c: LiveConnector) => void;
  onCancel: () => void;
}) {
  const [type, setType] = useState("elastic");
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [minSeverity, setMinSeverity] = useState<(typeof SEVERITIES)[number]>("high");
  const [forwardAlerts, setForwardAlerts] = useState(true);
  const spec = types[type];
  const canForward = spec?.capabilities.includes("alerts");

  const create = useMutation({
    mutationFn: () => {
      const cfg: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(config)) {
        if (!spec?.config.includes(k) || v.trim() === "") continue;
        const kind = FIELD_META[k]?.kind;
        cfg[k] = kind === "number" ? Number(v) : kind === "list" ? v.split(",").map((x) => x.trim()).filter(Boolean) : v.trim();
      }
      const sec = Object.fromEntries(Object.entries(secrets).filter(([k, v]) => spec?.secrets.includes(k) && v));
      return apiFetch<LiveConnector>("/connectors", {
        method: "POST",
        body: JSON.stringify({
          connector_type: type,
          name: name || spec?.name || type,
          config: cfg,
          secrets: sec,
          min_severity: minSeverity,
          forward_alerts: canForward ? forwardAlerts : false,
        }),
      });
    },
    onSuccess: onCreated,
  });

  return (
    <Card className="p-5">
      <div className="mb-4 flex items-center justify-between">
        <h3 className="text-sm font-semibold">New connector</h3>
        <Button size="sm" variant="ghost" onClick={onCancel} aria-label="Close">
          <X className="h-4 w-4" />
        </Button>
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <label className="space-y-1 text-xs">
          <span className="text-[var(--text-muted)]">Type</span>
          <Select
            value={type}
            onChange={(e) => {
              setType(e.target.value);
              setConfig({});
              setSecrets({});
            }}
          >
            {Object.entries(types).map(([k, t]) => (
              <option key={k} value={k}>
                {t.name}
              </option>
            ))}
          </Select>
        </label>
        <label className="space-y-1 text-xs">
          <span className="text-[var(--text-muted)]">Name</span>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder={spec?.name} />
        </label>
      </div>
      {TYPE_HINTS[type] && <p className="mt-3 text-[11px] text-[var(--text-muted)]">{TYPE_HINTS[type]}</p>}

      {spec && spec.config.length > 0 && (
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          {spec.config.map((k) => (
            <label key={k} className="space-y-1 text-xs">
              <span className="text-[var(--text-muted)]">
                {FIELD_META[k]?.label ?? k}
                {spec.required.includes(k) && <span className="text-[var(--heat-2)]"> *</span>}
              </span>
              <Input
                value={config[k] ?? ""}
                onChange={(e) => setConfig((c) => ({ ...c, [k]: e.target.value }))}
                placeholder={FIELD_META[k]?.placeholder}
                className="font-mono text-xs"
              />
            </label>
          ))}
        </div>
      )}

      {spec && spec.secrets.length > 0 && (
        <div className="mt-4 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
          <div className="mb-2 flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
            <KeyRound className="h-3.5 w-3.5" /> Secrets are encrypted at rest and never returned by the API.
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {spec.secrets.map((k) => (
              <label key={k} className="space-y-1 text-xs">
                <span className="text-[var(--text-muted)]">
                  {FIELD_META[k]?.label ?? k}
                  {spec.required_secrets?.includes(k) && <span className="text-[var(--heat-2)]"> *</span>}
                </span>
                <Input
                  type="password"
                  autoComplete="off"
                  value={secrets[k] ?? ""}
                  onChange={(e) => setSecrets((s) => ({ ...s, [k]: e.target.value }))}
                />
              </label>
            ))}
          </div>
        </div>
      )}

      {canForward && (
        <div className="mt-4 flex flex-wrap items-center gap-4 text-xs">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={forwardAlerts} onChange={(e) => setForwardAlerts(e.target.checked)} />
            Forward new SENTINEL alerts automatically
          </label>
          <label className="flex items-center gap-2">
            <span className="text-[var(--text-muted)]">at or above</span>
            <Select
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value as (typeof SEVERITIES)[number])}
              className="h-8 w-28"
            >
              {SEVERITIES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </Select>
          </label>
        </div>
      )}

      {create.error && <p className="mt-3 text-xs text-[var(--heat-2)]">{(create.error as Error).message}</p>}
      <div className="mt-4 flex justify-end gap-2">
        <Button variant="secondary" size="sm" onClick={onCancel}>
          Cancel
        </Button>
        <Button size="sm" onClick={() => create.mutate()} disabled={create.isPending}>
          {create.isPending ? "Validating…" : "Create connector"}
        </Button>
      </div>
    </Card>
  );
}

function ConnectorCard({
  connector,
  spec,
  onCredentials,
}: {
  connector: LiveConnector;
  spec?: ConnectorTypeSpec;
  onCredentials: (creds: { username: string; password: string }) => void;
}) {
  const qc = useQueryClient();
  const [result, setResult] = useState<{ action: string; res: ConnectorActionResult | null; error?: string } | null>(null);
  const caps = spec?.capabilities ?? [];
  const refresh = () => qc.invalidateQueries({ queryKey: ["live-connectors"] });

  const action = useMutation({
    mutationFn: ({ path, body }: { label: string; path: string; body?: unknown }) =>
      apiFetch<ConnectorActionResult>(`/connectors/${connector.id}/${path}`, {
        method: "POST",
        body: body ? JSON.stringify(body) : undefined,
      }),
    onSuccess: (res, vars) => {
      setResult({ action: vars.label, res });
      refresh();
    },
    onError: (e: Error, vars) => setResult({ action: vars.label, res: null, error: e.message }),
  });
  const patch = useMutation({
    mutationFn: (body: Partial<LiveConnector>) =>
      apiFetch(`/connectors/${connector.id}`, { method: "PATCH", body: JSON.stringify(body) }),
    onSuccess: refresh,
  });
  const remove = useMutation({
    mutationFn: () => apiFetch(`/connectors/${connector.id}`, { method: "DELETE" }),
    onSuccess: refresh,
  });
  const rotate = useMutation({
    mutationFn: () =>
      apiFetch<{ username: string; password: string }>(`/connectors/${connector.id}/rotate-token`, { method: "POST" }),
    onSuccess: onCredentials,
  });

  const target =
    (connector.config.base_url as string) ||
    (connector.config.dce_endpoint as string) ||
    (connector.config.api_root_url as string) ||
    (connector.connector_type === "taxii_server" ? `${window.location.origin}/taxii2/` : "");

  return (
    <Card className="p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Plug className="h-4 w-4 text-[var(--accent-primary)]" />
            <span className="truncate text-sm font-semibold">{connector.name}</span>
          </div>
          <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">{spec?.name ?? connector.connector_type}</div>
          {target && <div className="mt-1 truncate font-mono text-[11px] text-[var(--text-muted)]">{target}</div>}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant={connector.connector_type === "taxii_server" && connector.enabled ? "success" : statusVariant(connector)}>
            {!connector.enabled ? "disabled" : connector.connector_type === "taxii_server" ? "serving" : connector.last_status}
          </Badge>
          {connector.forward_alerts && <Badge variant="accent">alerts ≥ {connector.min_severity}</Badge>}
        </div>
      </div>

      {connector.last_error && (
        <p className="mt-2 rounded-md border border-[color-mix(in_srgb,var(--heat-2)_30%,transparent)] bg-[var(--heat-soft)] p-2 text-[11px] text-[var(--heat-2)]">
          {connector.last_error}
        </p>
      )}
      <div className="mt-2 text-[11px] text-[var(--text-muted)]">
        {connector.secrets_configured.length > 0 && <>secrets: {connector.secrets_configured.join(", ")} · </>}
        {connector.last_dispatch_at ? `last activity ${formatDateTime(connector.last_dispatch_at)}` : "no activity yet"}
      </div>

      <div className="mt-3 flex flex-wrap gap-1.5">
        {connector.connector_type !== "taxii_server" && (
          <Button size="sm" variant="secondary" disabled={action.isPending} onClick={() => action.mutate({ label: "Test", path: "test" })}>
            <Stethoscope className="h-3.5 w-3.5" /> Test
          </Button>
        )}
        {caps.includes("alerts") && (
          <Button
            size="sm"
            variant="secondary"
            disabled={action.isPending}
            onClick={() => action.mutate({ label: "Send recent alerts", path: "send-recent-alerts" })}
          >
            <Send className="h-3.5 w-3.5" /> Send recent alerts
          </Button>
        )}
        {caps.includes("push_indicators") && (
          <Button
            size="sm"
            variant="secondary"
            disabled={action.isPending}
            onClick={() =>
              action.mutate({
                label: "Push agent catalog",
                path: "push-indicators",
                body: { scope: "agent_catalog", tiers: ["T1", "T2"] },
              })
            }
          >
            <ArrowUpFromLine className="h-3.5 w-3.5" /> Push agent catalog
          </Button>
        )}
        {caps.includes("pull_indicators") && (
          <Button
            size="sm"
            variant="secondary"
            disabled={action.isPending}
            onClick={() => action.mutate({ label: "Pull indicators", path: "pull-indicators" })}
          >
            <ArrowDownToLine className="h-3.5 w-3.5" /> Pull indicators
          </Button>
        )}
        {connector.connector_type === "taxii_server" && (
          <Button size="sm" variant="secondary" disabled={rotate.isPending} onClick={() => rotate.mutate()}>
            <RotateCcw className="h-3.5 w-3.5" /> Rotate credentials
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={() => patch.mutate({ enabled: !connector.enabled })}>
          {connector.enabled ? "Disable" : "Enable"}
        </Button>
        <Button
          size="sm"
          variant="danger"
          className="ml-auto"
          disabled={remove.isPending}
          onClick={() => {
            if (window.confirm(`Delete connector "${connector.name}"? Its stored secrets are destroyed.`)) remove.mutate();
          }}
        >
          <Trash2 className="h-3.5 w-3.5" />
        </Button>
      </div>

      {caps.includes("alerts") && <DeliveryQueue connector={connector} />}
      {action.isPending && <p className="mt-2 text-[11px] text-[var(--text-muted)]">Working…</p>}
      {result && !action.isPending && (
        <p className={`mt-2 text-[11px] ${result.res?.ok ? "text-[var(--ok)]" : "text-[var(--heat-2)]"}`}>
          {result.action}:{" "}
          {result.error ??
            [
              result.res?.detail,
              result.res?.sent ? `${result.res.sent} sent` : null,
              result.res?.imported !== undefined ? `${result.res.imported} imported` : null,
            ]
              .filter(Boolean)
              .join(" · ")}
        </p>
      )}
      {(patch.error || remove.error || rotate.error) && (
        <p className="mt-2 text-[11px] text-[var(--heat-2)]">{((patch.error || remove.error || rotate.error) as Error).message}</p>
      )}
    </Card>
  );
}

export function ConnectorsPanel() {
  const qc = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [credentials, setCredentials] = useState<{ username: string; password: string } | null>(null);

  const { data: types = {} } = useQuery({
    queryKey: ["connector-types"],
    queryFn: () => apiFetch<Record<string, ConnectorTypeSpec>>("/connectors/types"),
    staleTime: Infinity,
  });
  const { data: connectors = [], isLoading } = useQuery({
    queryKey: ["live-connectors"],
    queryFn: () => apiFetch<LiveConnector[]>("/connectors"),
  });
  const ordered = useMemo(() => [...connectors].sort((a, b) => a.name.localeCompare(b.name)), [connectors]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="max-w-3xl">
          <h2 className="text-sm font-semibold">Live SIEM &amp; threat-intel connectors</h2>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            New SENTINEL alerts fan out to every enabled connector at or above its severity threshold — including the
            offensive-agent attribution. Targets are SSRF-checked at save time and again after DNS resolution.
          </p>
        </div>
        {!creating && (
          <Button size="sm" onClick={() => setCreating(true)}>
            <Plus className="h-3.5 w-3.5" /> Add connector
          </Button>
        )}
      </div>

      {credentials && (
        <Card className="border-[color-mix(in_srgb,var(--heat-1)_40%,transparent)] p-4">
          <div className="mb-2 flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <KeyRound className="h-4 w-4 text-[var(--heat-1)]" /> TAXII credentials — shown only once
            </h3>
            <Button size="sm" variant="ghost" onClick={() => setCredentials(null)} aria-label="Dismiss">
              <X className="h-4 w-4" />
            </Button>
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <CopyField label="Discovery URL" value={`${window.location.origin}/taxii2/`} />
            <CopyField label="Username (tenant ID)" value={credentials.username} />
            <CopyField label="Password" value={credentials.password} />
          </div>
          <p className="mt-2 text-[11px] text-[var(--text-muted)]">
            HTTP Basic auth. Collections: <code>agent-signatures</code> and <code>tenant-indicators</code>.
          </p>
        </Card>
      )}

      {creating && (
        <CreateConnectorForm
          types={types}
          onCancel={() => setCreating(false)}
          onCreated={(c) => {
            setCreating(false);
            if (c.taxii) setCredentials({ username: c.taxii.username, password: c.taxii.password });
            qc.invalidateQueries({ queryKey: ["live-connectors"] });
          }}
        />
      )}

      {isLoading ? (
        <p className="text-xs text-[var(--text-muted)]">Loading connectors…</p>
      ) : ordered.length === 0 && !creating ? (
        <Card className="flex flex-col items-center justify-center gap-2 p-8 text-center text-xs text-[var(--text-muted)]">
          <Plug className="h-5 w-5" />
          No live connectors yet.
          <span className="max-w-md text-[11px]">
            Connect Elastic, Splunk, Microsoft Sentinel, MISP or a TAXII collection — or expose DECOYNTRA's own TAXII
            server so your SIEM can pull the offensive-agent catalog.
          </span>
          <Button size="sm" className="mt-2" onClick={() => setCreating(true)}>
            <Plus className="h-3.5 w-3.5" /> Add connector
          </Button>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {ordered.map((c) => (
            <ConnectorCard key={c.id} connector={c} spec={types[c.connector_type]} onCredentials={setCredentials} />
          ))}
        </div>
      )}
    </div>
  );
}
