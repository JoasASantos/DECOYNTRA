import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Plus, ShieldCheck } from "lucide-react";
import { apiFetch } from "../lib/api";
import { formatDateTime } from "../lib/time";
import type { AuthUser, CommandCenterMetrics, DeceptionCampaign } from "../types";
import { Badge, Button, Card, Input } from "../components/ui/primitives";
import { ConnectorsPanel } from "./ConnectorsPanel";

export function CampaignsPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("Q4 Perimeter Credential Trap");
  const [objective, setObjective] = useState("Detect lateral reconnaissance and credential harvesting inside synthetic subnets.");

  const { data: campaigns = [] } = useQuery({
    queryKey: ["mirage-campaigns"],
    queryFn: () => apiFetch<DeceptionCampaign[]>("/mirage/campaigns"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch("/mirage/campaigns", {
        method: "POST",
        body: JSON.stringify({ name, objective }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["mirage-campaigns"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
  });

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <h2 className="mb-3 text-sm font-semibold">Create Deception Campaign</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          className="grid grid-cols-1 gap-3 md:grid-cols-4"
        >
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Campaign name" required />
          <Input
            className="md:col-span-2"
            value={objective}
            onChange={(e) => setObjective(e.target.value)}
            placeholder="Campaign objective"
            required
          />
          <Button type="submit" disabled={createMutation.isPending}>
            <Plus className="h-4 w-4" /> Create Campaign
          </Button>
        </form>
      </Card>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {campaigns.map((c) => (
          <Card key={c.id} className="p-5">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{c.name}</h3>
              <Badge variant="accent">Effectiveness: {c.effectiveness_score}%</Badge>
            </div>
            <p className="mt-2 text-xs text-[var(--text-muted)]">{c.objective}</p>
            <div className="mt-3 flex items-center justify-between text-[11px] text-[var(--text-muted)]">
              <span>Status: {c.status}</span>
              <span className="font-mono">v{c.version}</span>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

export function FrictionPage() {
  const { data: metrics } = useQuery({
    queryKey: ["command-center"],
    queryFn: () => apiFetch<CommandCenterMetrics>("/metrics/command-center"),
  });

  return (
    <div className="space-y-6">
      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">FRICTION — Adversarial Friction Index (AFI)</h2>
            <p className="mt-1 text-xs text-[var(--text-muted)]">{metrics?.afi.disclaimer}</p>
          </div>
          <Badge variant="warning">Experimental · {metrics?.afi.methodology_version}</Badge>
        </div>
        <div className="mt-4 flex items-baseline gap-3">
          <span className="text-4xl font-bold">{metrics?.afi.overall_score ?? "Unknown"}</span>
          <span className="text-xs text-[var(--text-muted)]">
            Measurement confidence: {Math.round((metrics?.afi.measurement_confidence ?? 0) * 100)}% · Unknown weight:{" "}
            {Math.round((metrics?.afi.unknown_weight ?? 1) * 100)}%
          </span>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {metrics?.afi.dimensions.map((d) => (
          <Card key={d.key} className="p-4">
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold">{d.label}</span>
              <Badge variant={d.status === "measured" ? "accent" : "neutral"}>{d.weight_pct}%</Badge>
            </div>
            <div className="mt-2 text-2xl font-bold font-mono">{d.score !== null ? d.score : "unknown"}</div>
            <p className="mt-2 text-xs text-[var(--text-muted)]">{d.evidence}</p>
          </Card>
        ))}
      </div>
    </div>
  );
}

export function IntegrationsPage() {
  const [webhookUrl, setWebhookUrl] = useState("https://hooks.example.com/decoyntra");
  const [validationMsg, setValidationMsg] = useState<string | null>(null);

  const { data: connectors = [] } = useQuery({
    queryKey: ["integrations"],
    queryFn: () => apiFetch<Array<{ id: string; name: string; status: string; protocol: string }>>("/integrations"),
  });

  const { data: wazuhPreview = [] } = useQuery({
    queryKey: ["wazuh-preview"],
    queryFn: () => apiFetch<Array<Record<string, unknown>>>("/integrations/wazuh/preview"),
  });

  const validateMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ valid: boolean; endpoint_url: string }>("/integrations/webhook/validate", {
        method: "POST",
        body: JSON.stringify({ webhook_url: webhookUrl }),
      }),
    onSuccess: (res) => setValidationMsg(`Validated SSRF-safe webhook target: ${res.endpoint_url}`),
    onError: (e: Error) => setValidationMsg(`Rejected by SSRF policy: ${e.message}`),
  });

  return (
    <div className="space-y-6">
      <ConnectorsPanel />

      <Card className="p-5">
        <h2 className="mb-3 text-sm font-semibold">Supported protocols</h2>
        <div className="flex flex-wrap gap-2">
          {connectors.map((c) => (
            <span
              key={c.id}
              className="inline-flex items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2.5 py-1 text-xs"
              title={c.protocol}
            >
              {c.name}
              <Badge variant={c.status === "active" ? "success" : "planned"}>{c.status}</Badge>
            </span>
          ))}
        </div>
      </Card>

      <Card className="p-5 space-y-3">
        <h2 className="text-sm font-semibold">SSRF-Protected Webhook Validator</h2>
        <div className="flex gap-2">
          <Input value={webhookUrl} onChange={(e) => setWebhookUrl(e.target.value)} />
          <Button onClick={() => validateMutation.mutate()}>Validate URL</Button>
        </div>
        {validationMsg && <p className="text-xs text-[var(--text-muted)]">{validationMsg}</p>}
      </Card>

      <Card className="p-5">
        <h2 className="mb-2 text-sm font-semibold">Wazuh SIEM JSON Connector Output Preview</h2>
        <pre className="max-h-60 overflow-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-[11px]">
          {JSON.stringify(wazuhPreview, null, 2)}
        </pre>
      </Card>
    </div>
  );
}

export function AuditLogsPage() {
  const { data: logs = [] } = useQuery({
    queryKey: ["audit-logs"],
    queryFn: () =>
      apiFetch<
        Array<{
          id: string;
          actor_id: string;
          actor_role: string;
          action: string;
          resource_type: string;
          entry_hash: string;
          created_at: string;
        }>
      >("/audit-logs"),
  });

  const { data: verify, refetch } = useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => apiFetch<{ valid: boolean; entries_verified: number; error: string | null }>("/audit-logs/verify"),
  });

  return (
    <div className="space-y-4">
      <Card className="p-4 flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs">
          <ShieldCheck className={`h-4 w-4 ${verify?.valid ? "text-[var(--ok)]" : "text-[var(--heat-2)]"}`} />
          <span>
            Hash Chain Integrity: <strong>{verify?.valid ? "VERIFIED" : "INVALID"}</strong> ({verify?.entries_verified ?? 0} entries checked)
          </span>
        </div>
        <Button size="sm" variant="secondary" onClick={() => refetch()}>
          Re-verify Chain
        </Button>
      </Card>

      <Card className="p-5 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
              <th className="pb-2">Timestamp</th>
              <th className="pb-2">Actor</th>
              <th className="pb-2">Action</th>
              <th className="pb-2">Resource</th>
              <th className="pb-2">Entry Hash (SHA-256)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {logs.map((l) => (
              <tr key={l.id}>
                <td className="py-2 text-[var(--text-muted)]">{formatDateTime(l.created_at)}</td>
                <td className="py-2 font-mono">{l.actor_role}</td>
                <td className="py-2 font-medium">{l.action}</td>
                <td className="py-2">{l.resource_type}</td>
                <td className="py-2 font-mono text-[11px]">{l.entry_hash.slice(0, 18)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

export function ReportsAndSettingsPage({ mode, user }: { mode: "reports" | "settings"; user: AuthUser }) {
  const { data: metrics } = useQuery({
    queryKey: ["command-center"],
    queryFn: () => apiFetch<CommandCenterMetrics>("/metrics/command-center"),
  });

  if (mode === "reports") {
    return (
      <Card className="p-5 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold">Executive Deception &amp; Telemetry Report</h2>
            <p className="text-xs text-[var(--text-muted)]">Generated strictly from persisted tenant telemetry.</p>
          </div>
          <Button
            size="sm"
            onClick={() => {
              const blob = new Blob([JSON.stringify({ tenant: user.tenant_name, generated_at: new Date().toISOString(), metrics }, null, 2)], {
                type: "application/json",
              });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = `decoyntra-report-${user.tenant_slug}.json`;
              a.click();
              URL.revokeObjectURL(url);
            }}
          >
            Download JSON Report
          </Button>
        </div>
        <pre className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4 text-xs overflow-auto">
          {JSON.stringify(metrics, null, 2)}
        </pre>
      </Card>
    );
  }

  return (
    <Card className="p-5 space-y-3 text-xs">
      <h2 className="text-sm font-semibold">Tenant &amp; Security Configuration</h2>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
          <div className="text-[var(--text-muted)]">Tenant Name</div>
          <div className="mt-1 font-semibold">{user.tenant_name}</div>
        </div>
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
          <div className="text-[var(--text-muted)]">Tenant ID (RLS Scope)</div>
          <div className="mt-1 font-mono">{user.tenant_id}</div>
        </div>
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
          <div className="text-[var(--text-muted)]">Authenticated Principal</div>
          <div className="mt-1 font-semibold">{user.full_name} ({user.role})</div>
        </div>
        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3">
          <div className="text-[var(--text-muted)]">Credential Protection</div>
          <div className="mt-1 flex items-center gap-1.5 text-[var(--ok)]">
            <CheckCircle2 className="h-3.5 w-3.5" /> Argon2id + Deception Edge Secret Redaction
          </div>
        </div>
      </div>
    </Card>
  );
}

export function PlannedModulePage({ title, moduleCode, summary }: { title: string; moduleCode: string; summary: string }) {
  return (
    <Card className="p-8 text-center">
      <Badge variant="planned">Module {moduleCode} · Planned (Post-MVP Roadmap)</Badge>
      <h2 className="mt-3 text-lg font-semibold">{title}</h2>
      <p className="mx-auto mt-2 max-w-xl text-xs text-[var(--text-muted)]">{summary}</p>
      <p className="mx-auto mt-4 max-w-lg rounded-lg border border-dashed border-[var(--border-subtle)] p-3 text-[11px] text-[var(--text-muted)]">
        Interface contracts are defined in <code className="font-mono">modules/</code>. Per DECOYNTRA engineering policy, unimplemented modules are explicitly marked as planned rather than simulated with mock metrics.
      </p>
    </Card>
  );
}
