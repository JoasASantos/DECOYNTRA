import { useMemo, useState } from "react";
import { SensorsCard } from "../components/SensorsCard";
import { ChangeRequestsCard } from "../components/ChangeRequests";
import { ReportsCenter } from "../components/ReportsCenter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Copy, Download, FileJson, Hourglass, Plus, Printer, Search, ShieldAlert, ShieldCheck, Target } from "lucide-react";
import { apiFetch } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { AuthUser, CommandCenterMetrics, DeceptionAsset, DeceptionCampaign } from "../types";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Drawer,
  EmptyState,
  ErrorState,
  Field,
  Input,
  Skeleton,
  Stat,
  Textarea,
  cn,
} from "../components/ui/primitives";
import { ConnectorsPanel } from "./ConnectorsPanel";
import type { NavRoute } from "../routes";

function downloadJson(filename: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --------------------------------------------------------------------------------------------- Campaigns
export function CampaignsPage() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [objective, setObjective] = useState("");
  const campaignsQ = useQuery({ queryKey: ["mirage-campaigns"], queryFn: () => apiFetch<DeceptionCampaign[]>("/mirage/campaigns") });
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });

  const create = useMutation({
    mutationFn: () => apiFetch("/mirage/campaigns", { method: "POST", body: JSON.stringify({ name, objective }) }),
    meta: { errorMessage: "Couldn't create the campaign" },
    onSuccess: () => {
      toast.success(`Created ${name}`);
      ["mirage-campaigns", "command-center"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      setOpen(false);
      setName("");
      setObjective("");
    },
  });

  const lures = (id: string) => (assetsQ.data ?? []).filter((a) => a.campaign_id === id);

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <CardHeader
          title="Campaigns"
          description="A campaign groups lures around one detection objective and scores how well they draw adversaries in."
          actions={
            <Button onClick={() => setOpen(true)}>
              <Plus className="h-4 w-4" /> New campaign
            </Button>
          }
          className="mb-0"
        />
      </Card>

      {campaignsQ.error && <ErrorState error={campaignsQ.error} onRetry={() => campaignsQ.refetch()} />}
      {campaignsQ.isLoading ? (
        <div className="grid gap-4 md:grid-cols-2">
          <Skeleton className="h-40" />
          <Skeleton className="h-40" />
        </div>
      ) : (campaignsQ.data?.length ?? 0) === 0 ? (
        <EmptyState
          icon={Target}
          title="No campaigns yet"
          action={
            <Button onClick={() => setOpen(true)}>
              <Plus className="h-4 w-4" /> Create a campaign
            </Button>
          }
        >
          For example: "Catch credential harvesting in the finance subnet", then attach the lures that serve it.
        </EmptyState>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {campaignsQ.data!.map((c) => {
            const attached = lures(c.id);
            const touches = attached.reduce((n, a) => n + a.interaction_count, 0);
            return (
              <Card key={c.id} className="p-5">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="text-[15px] font-semibold">{c.name}</h3>
                    <p className="mt-1 text-[13px] text-[var(--text-muted)]">{c.objective}</p>
                  </div>
                  <Badge variant={c.status === "active" ? "success" : "neutral"} className="capitalize">
                    {c.status}
                  </Badge>
                </div>
                <div className="mt-4">
                  <div className="flex items-baseline justify-between text-[12.5px] text-[var(--text-muted)]">
                    <span>Effectiveness</span>
                    <span className="tabular text-[15px] font-semibold text-[var(--text-primary)]">{c.effectiveness_score}%</span>
                  </div>
                  <div className="mt-1.5 h-1.5 rounded-full bg-[var(--bg-elevated)]">
                    <div className="h-1.5 rounded-full bg-[var(--accent-primary)]" style={{ width: `${Math.min(100, c.effectiveness_score)}%` }} />
                  </div>
                </div>
                <div className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-[12.5px] text-[var(--text-muted)]">
                  <span>
                    <span className="tabular font-medium text-[var(--text-primary)]">{attached.length}</span> lure{attached.length === 1 ? "" : "s"}
                  </span>
                  <span>
                    <span className="tabular font-medium text-[var(--text-primary)]">{touches}</span> touches
                  </span>
                  <span>version {c.version}</span>
                  <span>created {timeAgo(c.created_at)}</span>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Drawer
        open={open}
        onClose={() => setOpen(false)}
        title="New campaign"
        description="Name the objective; attach lures to it from the deception fabric."
        footer={
          <>
            <Button variant="secondary" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => create.mutate()} disabled={create.isPending || name.trim().length < 2 || objective.trim().length < 4}>
              {create.isPending ? "Creating…" : "Create campaign"}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Field label="Name">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Finance subnet credential trap" />
          </Field>
          <Field label="Objective" hint="What adversary behaviour should this campaign detect?">
            <Textarea
              rows={4}
              value={objective}
              onChange={(e) => setObjective(e.target.value)}
              className="font-sans text-[13.5px]"
              placeholder="Detect lateral reconnaissance and credential harvesting inside the synthetic finance subnet."
            />
          </Field>
        </div>
      </Drawer>
    </div>
  );
}

// --------------------------------------------------------------------------------------------- Friction
export function FrictionPage({ onNavigate }: { onNavigate?: (r: NavRoute) => void }) {
  const metricsQ = useQuery({ queryKey: ["command-center"], queryFn: () => apiFetch<CommandCenterMetrics>("/metrics/command-center") });
  const afi = metricsQ.data?.afi;

  return (
    <div className="space-y-5">
      <Card className="p-6">
        <div className="flex flex-wrap items-end justify-between gap-6">
          <div>
            <div className="flex items-center gap-2 text-[13px] text-[var(--text-muted)]">
              Adversarial friction index <Badge variant="warning">beta {afi?.methodology_version}</Badge>
            </div>
            {metricsQ.isLoading ? (
              <Skeleton className="mt-2 h-12 w-32" />
            ) : (
              <div className="mt-1 flex items-baseline gap-2">
                <span className="tabular text-[52px] leading-none font-semibold tracking-tight">{afi?.overall_score ?? "—"}</span>
                <span className="text-[14px] text-[var(--text-muted)]">of 100</span>
              </div>
            )}
          </div>
          <div className="grid grid-cols-3 items-end gap-6 text-[13px]">
            {onNavigate && (
              <Button size="sm" variant="secondary" onClick={() => onNavigate("reports")} className="col-start-3 row-start-2">
                Open report
              </Button>
            )}
            <div>
              <div className="text-[var(--text-muted)]">Measured</div>
              <div className="tabular mt-0.5 text-[20px] font-semibold">{Math.round((afi?.measurement_confidence ?? 0) * 100)}%</div>
            </div>
            <div>
              <div className="text-[var(--text-muted)]">Not yet measurable</div>
              <div className="tabular mt-0.5 text-[20px] font-semibold">{Math.round((afi?.unknown_weight ?? 1) * 100)}%</div>
            </div>
          </div>
        </div>
        {afi?.disclaimer && <p className="mt-4 max-w-[80ch] text-[13px] text-[var(--text-muted)]">{afi.disclaimer}</p>}
      </Card>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {afi?.dimensions.map((d) => (
          <Card key={d.key} className="p-5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[14px] font-medium">{d.label}</span>
              <span className="text-[12.5px] text-[var(--text-muted)]">{d.weight_pct}% weight</span>
            </div>
            <div className={cn("tabular mt-2 text-[28px] font-semibold", d.score === null && "text-[var(--text-muted)]")}>
              {d.score ?? "Not measured"}
            </div>
            <div className="mt-2 h-1.5 rounded-full bg-[var(--bg-elevated)]">
              {d.score !== null && <div className="h-1.5 rounded-full bg-[var(--accent-primary)]" style={{ width: `${d.score}%` }} />}
            </div>
            <p className="mt-3 text-[12.5px] text-[var(--text-muted)]">{d.evidence}</p>
          </Card>
        ))}
      </div>
    </div>
  );
}

// --------------------------------------------------------------------------------------------- Integrations
export function IntegrationsPage() {
  return <ConnectorsPanel />;
}

// --------------------------------------------------------------------------------------------- Audit log
type AuditEntry = { id: string; actor_id: string; actor_role: string; action: string; resource_type: string; entry_hash: string; created_at: string };

export function AuditLogsPage() {
  const [q, setQ] = useState("");
  const logsQ = useQuery({ queryKey: ["audit-logs"], queryFn: () => apiFetch<AuditEntry[]>("/audit-logs") });
  const verifyQ = useQuery({
    queryKey: ["audit-verify"],
    queryFn: () => apiFetch<{ valid: boolean; entries_verified: number; error: string | null }>("/audit-logs/verify"),
  });
  const verify = verifyQ.data;
  const visible = useMemo(() => {
    const t = q.toLowerCase();
    return (logsQ.data ?? []).filter((l) => !t || `${l.action} ${l.actor_role} ${l.resource_type} ${l.actor_id}`.toLowerCase().includes(t));
  }, [logsQ.data, q]);

  return (
    <div className="space-y-5">
      <Card
        className={cn(
          "flex flex-wrap items-center justify-between gap-3 p-5",
          verify && !verify.valid && "border-[color-mix(in_srgb,var(--heat-2)_40%,transparent)] bg-[var(--heat-soft)]"
        )}
      >
        <div className="flex items-start gap-3">
          {verify?.valid === false ? (
            <ShieldAlert className="mt-0.5 h-5 w-5 text-[var(--heat-2)]" />
          ) : (
            <ShieldCheck className="mt-0.5 h-5 w-5 text-[var(--ok)]" />
          )}
          <div>
            <div className="text-[14.5px] font-semibold">
              {verifyQ.isLoading
                ? "Verifying the hash chain…"
                : verify?.valid
                  ? "The audit log is intact"
                  : "The audit log has been altered"}
            </div>
            <div className="mt-0.5 text-[13px] text-[var(--text-muted)]">
              {verify?.valid
                ? `All ${verify.entries_verified} entries chain correctly; any edit or deletion would break the chain.`
                : verify?.error ?? "Each entry's hash includes the previous one, so tampering is detectable."}
            </div>
          </div>
        </div>
        <Button size="sm" variant="secondary" onClick={() => verifyQ.refetch()} disabled={verifyQ.isFetching}>
          {verifyQ.isFetching ? "Verifying…" : "Verify again"}
        </Button>
      </Card>

      <Card className="p-5">
        <CardHeader
          title="Activity"
          description="Every human, sensor and agent action in this tenant."
          actions={
            <div className="relative w-64">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter actions" className="pl-8" aria-label="Filter actions" />
            </div>
          }
        />
        {logsQ.error ? (
          <ErrorState error={logsQ.error} onRetry={() => logsQ.refetch()} />
        ) : logsQ.isLoading ? (
          <Skeleton className="h-48" />
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12.5px] whitespace-nowrap text-[var(--text-muted)]">
                  <th className="px-5 py-2 font-medium">When</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                  <th className="px-3 py-2 font-medium">Actor</th>
                  <th className="px-3 py-2 font-medium">Resource</th>
                  <th className="px-5 py-2 font-medium">Entry hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {visible.map((l) => (
                  <tr key={l.id}>
                    <td className="px-5 py-2.5 whitespace-nowrap text-[var(--text-muted)]" title={formatDateTime(l.created_at)}>
                      {timeAgo(l.created_at)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12.5px]">{l.action}</td>
                    <td className="px-3 py-2.5 capitalize">{l.actor_role}</td>
                    <td className="px-3 py-2.5 text-[var(--text-muted)]">{l.resource_type.replace(/_/g, " ")}</td>
                    <td className="px-5 py-2.5">
                      <button
                        onClick={() => {
                          navigator.clipboard?.writeText(l.entry_hash);
                          toast.success("Hash copied");
                        }}
                        className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[12px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                        title={l.entry_hash}
                      >
                        {l.entry_hash.slice(0, 12)}… <Copy className="h-3 w-3" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {visible.length === 0 && <p className="py-8 text-center text-[13px] text-[var(--text-muted)]">No entries match.</p>}
          </div>
        )}
      </Card>
    </div>
  );
}

// --------------------------------------------------------------------------------------------- Reports & settings
export function ReportsAndSettingsPage({
  mode,
  user,
  onNavigate,
}: {
  mode: "reports" | "settings";
  user: AuthUser;
  onNavigate?: (r: NavRoute) => void;
}) {
  const metricsQ = useQuery({ queryKey: ["command-center"], queryFn: () => apiFetch<CommandCenterMetrics>("/metrics/command-center") });
  const metrics = metricsQ.data;

  if (mode === "reports") {
    const k = metrics?.kpis;
    return (
      <div className="space-y-5">
        <ReportsCenter />
        <Card className="p-5 print:border-0">
          <CardHeader
            title={`Deception summary for ${user.tenant_name}`}
            description={`Generated ${new Date().toLocaleString()} from persisted tenant telemetry only.`}
            actions={
              <div className="flex gap-2 print:hidden">
                <Button size="sm" variant="secondary" onClick={() => window.print()}>
                  <Printer className="h-3.5 w-3.5" /> Print this page
                </Button>
                <Button
                  size="sm"
                  onClick={() =>
                    downloadJson(`decoyntra-report-${user.tenant_slug}.json`, {
                      tenant: user.tenant_name,
                      generated_at: new Date().toISOString(),
                      metrics,
                    })
                  }
                >
                  <Download className="h-3.5 w-3.5" /> Download JSON
                </Button>
              </div>
            }
          />
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Live lures" loading={metricsQ.isLoading} value={k?.active_deception_assets ?? 0} hint={`${k?.total_deception_assets ?? 0} provisioned`} />
            <Stat label="Hostile interactions" loading={metricsQ.isLoading} value={k?.deception_interactions ?? 0} hint={`${k?.suspicious_sessions ?? 0} sessions`} />
            <Stat label="High-confidence detections" tone="heat" loading={metricsQ.isLoading} value={k?.high_confidence_detections ?? 0} />
            <Stat
              label="Decisions waiting"
              icon={Hourglass}
              loading={metricsQ.isLoading}
              value={k?.pending_defensive_approvals ?? 0}
              hint="Defensive actions awaiting approval"
            />
          </div>
          <div className="mt-6 grid gap-6 md:grid-cols-2">
            <section>
              <h3 className="mb-2 text-[13.5px] font-semibold">Adversarial friction</h3>
              <p className="text-[13px] text-[var(--text-muted)]">
                Index {metrics?.afi.overall_score ?? "not available"} of 100, with {Math.round((metrics?.afi.measurement_confidence ?? 0) * 100)}% of
                dimensions measured.
              </p>
              <ul className="mt-2 space-y-1 text-[13px]">
                {metrics?.afi.dimensions.map((d) => (
                  <li key={d.key} className="flex justify-between gap-3">
                    <span className="text-[var(--text-muted)]">{d.label}</span>
                    <span className="tabular">{d.score ?? "not measured"}</span>
                  </li>
                ))}
              </ul>
            </section>
            <section>
              <h3 className="mb-2 text-[13.5px] font-semibold">Sensors</h3>
              <ul className="space-y-1 text-[13px]">
                {metrics?.sensors.map((s) => (
                  <li key={s.sensor_id} className="flex justify-between gap-3">
                    <span className="font-mono text-[12.5px]">{s.sensor_id}</span>
                    <span className="capitalize">{s.status}</span>
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </Card>
        <details className="rounded-[var(--radius-shell)] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-5 print:hidden">
          <summary className="flex cursor-pointer items-center gap-2 text-[13.5px] font-medium">
            <FileJson className="h-4 w-4 text-[var(--text-muted)]" /> Raw metrics
          </summary>
          <pre className="mt-3 max-h-96 overflow-auto text-[11.5px] leading-5">{JSON.stringify(metrics, null, 2)}</pre>
        </details>
      </div>
    );
  }

  const rows: Array<[string, React.ReactNode]> = [
    ["Workspace", user.tenant_name],
    ["Workspace ID", <code key="id" className="text-[12.5px]">{user.tenant_id}</code>],
    ["Signed in as", `${user.full_name} (${user.email})`],
    ["Role", <span key="role" className="capitalize">{user.role}</span>],
    ["Tenant isolation", "Scoped tokens and PostgreSQL row-level security on every tenant table, tested in CI as a role that cannot bypass it"],
    ["Passwords", "Hashed with Argon2id; sessions use rotating refresh tokens"],
    ["Data from lures", "Secrets are redacted at the sensor before telemetry leaves the isolated runtime"],
    ["Connector secrets", "Encrypted at rest and never returned by the API"],
  ];
  return (
    <div className="space-y-5">
    {onNavigate && (
      <div className="grid gap-3 sm:grid-cols-2">
        {([
          ["audit-logs", "Audit log", "Every action, hash-chained and verifiable."],
          ["reports", "Reports", "Executive summary to print or export."],
        ] as const).map(([id, title, text]) => (
          <button
            key={id}
            onClick={() => onNavigate(id)}
            className="cursor-pointer rounded-[var(--radius-shell)] border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-4 text-left hover:border-[var(--accent-primary)]"
          >
            <div className="text-[14px] font-medium">{title}</div>
            <div className="mt-0.5 text-[12.5px] text-[var(--text-muted)]">{text}</div>
          </button>
        ))}
      </div>
    )}
    <Card className="p-5">
      <CardHeader title="Workspace" description="Identity and the security guarantees that apply to this tenant." />
      <dl className="divide-y divide-[var(--border-subtle)]">
        {rows.map(([label, value]) => (
          <div key={label} className="grid gap-1 py-3 text-[13.5px] sm:grid-cols-[220px_1fr]">
            <dt className="text-[var(--text-muted)]">{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </Card>
    <ChangeRequestsCard userId={user.id} />
    <SensorsCard />
    </div>
  );
}

// --------------------------------------------------------------------------------------------- Planned modules
export function PlannedModulePage({ title, moduleCode, summary }: { title: string; moduleCode: string; summary: string }) {
  const [name, rest] = title.split(" — ");
  return (
    <Card className="mx-auto max-w-2xl p-10 text-center">
      <Badge variant="planned">Module {moduleCode}, on the roadmap</Badge>
      <h2 className="mt-4 text-[22px] font-semibold tracking-[-0.015em]">{rest ?? name}</h2>
      {rest && <div className="mt-1 text-[13px] text-[var(--text-muted)]">{name}</div>}
      <p className="mx-auto mt-3 max-w-[60ch] text-[14px] text-[var(--text-muted)]">{summary}</p>
      <p className="mx-auto mt-6 max-w-[56ch] text-[12.5px] text-[var(--text-muted)]">
        Its interface is defined in <code>modules/</code>. Until it ships, this page stays empty on purpose: DECOYNTRA never shows
        simulated metrics for unbuilt modules.
      </p>
    </Card>
  );
}
