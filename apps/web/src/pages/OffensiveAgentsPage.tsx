import { Fragment, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair, DatabaseZap, ExternalLink, FlaskConical, Fingerprint, Radar, ScanSearch } from "lucide-react";
import { AiLuresCard } from "../components/AiLuresCard";
import { apiFetch } from "../lib/api";
import { formatDateTime } from "../lib/time";
import type {
  CounterAgentSummary,
  AgentAttribution,
  AgentSignature,
  AttributionSummary,
  SignatureHit,
  SignatureStats,
  SignatureTier,
} from "../types";
import { Badge, Button, Card, CardHeader, Input, Select, Stat, Textarea } from "../components/ui/primitives";

const PAGE_SIZE = 25;

const TIER_META: Record<SignatureTier, { variant: "critical" | "warning" | "neutral"; label: string; hint: string }> = {
  T1: { variant: "critical", label: "T1 attribution", hint: "Literal only that framework emits — attribution-grade." },
  T2: { variant: "warning", label: "T2 technique", hint: "Marker shared by several agent tools — not exclusive." },
  T3: { variant: "neutral", label: "T3 context", hint: "Generic tooling or reused infrastructure — never escalates alone." },
};

const SAMPLES: Record<string, { label: string; method: string; uri: string; headers: string; body: string }> = {
  artex: {
    label: "ARTEX recon probe",
    method: "GET",
    uri: "/zzz-nonexistent-xyz123",
    headers: "User-Agent: artex-pentest/1.0\nAccept: */*",
    body: "",
  },
  pentestai: {
    label: "pentest-ai canary login",
    method: "POST",
    uri: "/login",
    headers: "User-Agent: python-httpx/0.27\nContent-Type: application/x-www-form-urlencoded",
    body: "email=ptai-canary%40ptai-host-canary.example&password=Ptai-Canary-9%21",
  },
  imds: {
    label: "Agent SSRF to cloud metadata",
    method: "GET",
    uri: "/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    headers: "User-Agent: Mozilla/5.0\nX-aws-ec2-metadata-token-ttl-seconds: 21600",
    body: "",
  },
  browser: {
    label: "Benign browser",
    method: "GET",
    uri: "/products?page=2",
    headers:
      "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36\nAccept-Language: en-US,en;q=0.9",
    body: "",
  },
};

export function TierBadge({ tier }: { tier: SignatureTier | null | undefined }) {
  if (!tier) return <Badge variant="neutral">no tier</Badge>;
  return <Badge variant={TIER_META[tier].variant}>{TIER_META[tier].label}</Badge>;
}

function parseHeaders(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const idx = line.indexOf(":");
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

export function OffensiveAgentsPage() {
  const queryClient = useQueryClient();

  const { data: stats } = useQuery({
    queryKey: ["intel-stats"],
    queryFn: () => apiFetch<SignatureStats>("/intel/agent-signatures/stats"),
    staleTime: 5 * 60_000,
  });
  const { data: counter } = useQuery({
    queryKey: ["counter-agent-summary"],
    queryFn: () => apiFetch<CounterAgentSummary>("/intel/counter-agent/summary"),
    refetchInterval: 30_000,
  });
  const { data: behavior } = useQuery({
    queryKey: ["behavior-summary"],
    queryFn: () => apiFetch<{ sessions: number; by_label: Record<string, number>; reviewed: number; agreement: number | null }>(
      "/sentinel/behavior/summary"
    ),
    refetchInterval: 30_000,
  });
  const { data: summary } = useQuery({
    queryKey: ["intel-attribution-summary"],
    queryFn: () => apiFetch<AttributionSummary>("/intel/agent-attribution/summary"),
  });

  // ------------------------------------------------------------ catalog explorer
  const [q, setQ] = useState("");
  const [tier, setTier] = useState("");
  const [framework, setFramework] = useState("");
  const [field, setField] = useState("");
  const [page, setPage] = useState(0);
  const params = useMemo(() => {
    const p = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE) });
    if (q) p.set("q", q);
    if (tier) p.set("tier", tier);
    if (framework) p.set("framework", framework);
    if (field) p.set("field", field);
    return p.toString();
  }, [q, tier, framework, field, page]);
  const { data: catalog, isFetching } = useQuery({
    queryKey: ["intel-signatures", params],
    queryFn: () => apiFetch<{ total: number; items: AgentSignature[] }>(`/intel/agent-signatures?${params}`),
    placeholderData: (prev) => prev,
  });
  const [openSig, setOpenSig] = useState<string | null>(null);

  // ------------------------------------------------------------ request tester
  const [method, setMethod] = useState(SAMPLES.artex.method);
  const [uri, setUri] = useState(SAMPLES.artex.uri);
  const [headersRaw, setHeadersRaw] = useState(SAMPLES.artex.headers);
  const [body, setBody] = useState(SAMPLES.artex.body);
  const [sourceIp, setSourceIp] = useState("");
  const testMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ hits: SignatureHit[]; attribution: AgentAttribution }>("/intel/agent-signatures/test", {
        method: "POST",
        body: JSON.stringify({ method, uri, headers: parseHeaders(headersRaw), body, source_ip: sourceIp }),
      }),
  });

  const importMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ imported: number }>("/intel/agent-indicators/import", {
        method: "POST",
        body: JSON.stringify({ types: ["ipv4", "ipv6", "domain", "url", "user_agent"], min_confidence: "medium" }),
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["hunt-indicators"] }),
  });

  function loadSample(key: string) {
    const s = SAMPLES[key];
    setMethod(s.method);
    setUri(s.uri);
    setHeadersRaw(s.headers);
    setBody(s.body);
    testMutation.reset();
  }

  const totalPages = catalog ? Math.max(1, Math.ceil(catalog.total / PAGE_SIZE)) : 1;
  const observed = summary?.frameworks ?? [];
  const tierTotal = stats ? Object.values(stats.by_tier).reduce((a, b) => a + b, 0) : 0;
  const verdict = testMutation.data?.attribution;

  return (
    <div className="space-y-6">
      {/* Intro */}
      <div className="flex flex-wrap items-start justify-end gap-3">
        <Button
          size="sm"
          variant="secondary"
          onClick={() => importMutation.mutate()}
          disabled={importMutation.isPending}
          title="Copy medium/high-confidence IPs, domains, URLs and user agents into the HUNT indicator store"
        >
          <DatabaseZap className="h-3.5 w-3.5" />
          {importMutation.isPending ? "Importing…" : "Import indicators to HUNT"}
        </Button>
      </div>
      {importMutation.data && (
        <p className="-mt-3 text-xs text-[var(--ok)]">
          Imported {importMutation.data.imported} new indicator(s) into HUNT (duplicates skipped). They are now served
          by STIX export and the TAXII tenant collection.
        </p>
      )}

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat icon={Fingerprint} label="Fingerprints in catalog" loading={!stats} value={stats?.total ?? 0} hint="Matched on every decoy request" />
        <Stat icon={Crosshair} label="Attribution-grade (T1)" loading={!stats} value={stats?.by_tier.T1 ?? 0} hint="Literals only one framework emits" />
        <Stat icon={ScanSearch} label="Frameworks covered" loading={!stats} value={stats?.frameworks ?? 0} hint="Agentic attack tools and prompt packs" />
        <Stat icon={Radar} tone="heat" label="Seen on your fabric" value={observed.filter((f) => f.framework !== "unattributed-agent-technique").length} hint={`${summary?.total_agent_alerts ?? 0} agent alert(s)`} />
      </div>

      <AiLuresCard />

      <Card className="p-5">
        <CardHeader
          title="Cost imposed on agents"
          description="What tarpits, mazes and canaries took from recognised agents. Configure per lure in the deception fabric."
          className="mb-3"
        />
        <div className="grid grid-cols-2 gap-px overflow-hidden rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--border-subtle)] md:grid-cols-4">
          {[
            { label: "Sessions engaged", value: counter?.engaged_sessions ?? 0 },
            { label: "Agent time burned", value: `${counter?.time_burned_seconds ?? 0} s` },
            { label: "Maze pages served", value: counter?.maze_pages_served ?? 0 },
            {
              label: "Canaries taken / reused",
              value: `${counter?.canaries_issued ?? 0} / ${counter?.canaries_reused ?? 0}`,
              heat: (counter?.canaries_reused ?? 0) > 0,
            },
          ].map((m) => (
            <div key={m.label} className="bg-[var(--bg-surface)] px-4 py-3">
              <div className="text-[12px] text-[var(--text-muted)]">{m.label}</div>
              <div className={`tabular mt-0.5 text-[20px] font-semibold ${m.heat ? "heat-text" : ""}`}>{m.value}</div>
            </div>
          ))}
        </div>
      </Card>

      <Card className="p-5">
        <CardHeader
          title="Behaviour of sessions"
          description="Classified from pacing, structure and adaptation, independently of signatures. Unknown stays unknown."
          className="mb-3"
        />
        <div className="flex h-3 overflow-hidden rounded-full bg-[var(--bg-elevated)]" aria-hidden>
          {(["llm_agent_likely", "automated_scanner", "scripted_automation", "human_likely", "inconclusive"] as const).map((k) => {
            const n = behavior?.by_label[k] ?? 0;
            const color = { llm_agent_likely: "var(--heat-3)", automated_scanner: "var(--heat-1)", scripted_automation: "var(--accent-primary)",
              human_likely: "var(--ok)", inconclusive: "var(--border-strong)" }[k];
            return n ? <div key={k} style={{ width: `${(n / (behavior?.sessions || 1)) * 100}%`, background: color }} /> : null;
          })}
        </div>
        <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-[12.5px]">
          {([
            ["llm_agent_likely", "LLM agent likely", "var(--heat-3)"],
            ["automated_scanner", "Scanner", "var(--heat-1)"],
            ["scripted_automation", "Scripted", "var(--accent-primary)"],
            ["human_likely", "Human likely", "var(--ok)"],
            ["inconclusive", "Inconclusive", "var(--border-strong)"],
          ] as const).map(([k, label, color]) => (
            <span key={k} className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full" style={{ background: color }} />
              {label} <span className="tabular text-[var(--text-muted)]">{behavior?.by_label[k] ?? 0}</span>
            </span>
          ))}
          <span className="ml-auto text-[var(--text-muted)]">
            {behavior?.reviewed
              ? `Analysts reviewed ${behavior.reviewed}, ${Math.round((behavior.agreement ?? 0) * 100)}% agreed with the model`
              : "No analyst reviews yet"}
          </span>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Observed frameworks */}
        <Card className="p-5 lg:col-span-2">
          <CardHeader
            title="Agents detected against your fabric"
            description="Frameworks named by T1 fingerprints in SENTINEL detections. Who operates them is never inferred."
          />
          {observed.length === 0 ? (
            <div className="flex h-40 flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[var(--border-subtle)] text-center text-xs text-[var(--text-muted)]">
              <Crosshair className="h-5 w-5" />
              No offensive agent has touched your decoys yet.
              <span className="text-[11px]">Use the request tester below to see what a detection would look like.</span>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                    <th className="pb-2 pr-3">Framework</th>
                    <th className="pb-2 pr-3">Alerts</th>
                    <th className="pb-2 pr-3">Sessions</th>
                    <th className="pb-2 pr-3">ATT&amp;CK</th>
                    <th className="pb-2 pr-3">First seen</th>
                    <th className="pb-2 pr-3">Last seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {observed.map((f) => (
                    <tr key={f.framework}>
                      <td className="py-2 pr-3">
                        {f.framework === "unattributed-agent-technique" ? (
                          <span className="text-[var(--text-muted)]">Agent technique (unattributed)</span>
                        ) : (
                          <span className="font-semibold">{f.framework}</span>
                        )}
                      </td>
                      <td className="py-2 pr-3 tabular-nums">{f.alerts}</td>
                      <td className="py-2 pr-3 tabular-nums">{f.sessions}</td>
                      <td className="py-2 pr-3 font-mono text-[11px]">{f.mitre.join(", ") || "—"}</td>
                      <td className="py-2 pr-3 text-[var(--text-muted)]">{formatDateTime(f.first_seen)}</td>
                      <td className="py-2 text-[var(--text-muted)]">{formatDateTime(f.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {/* Catalog composition */}
        <Card className="p-5">
          <CardHeader title="Catalog composition" description="How many fingerprints can name a framework versus add context." />
          <div className="space-y-3">
            {(["T1", "T2", "T3"] as SignatureTier[]).map((t) => {
              const n = stats?.by_tier[t] ?? 0;
              const pct = tierTotal ? (n / tierTotal) * 100 : 0;
              return (
                <div key={t} title={TIER_META[t].hint}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <TierBadge tier={t} />
                    <span className="tabular-nums text-[var(--text-muted)]">{n}</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-[var(--bg-elevated)]">
                    <div
                      className={`h-1.5 rounded-full ${t === "T1" ? "bg-[var(--heat-2)]" : t === "T2" ? "bg-[var(--heat-1)]" : "bg-[var(--border-strong)]"}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
          <h3 className="mb-2 mt-5 text-xs font-semibold text-[var(--text-muted)]">Most covered frameworks</h3>
          <div className="flex flex-wrap gap-1.5">
            {stats?.top_frameworks.slice(0, 12).map((f) => (
              <button
                key={f.framework}
                onClick={() => {
                  setFramework(f.framework);
                  setPage(0);
                }}
                className="cursor-pointer rounded-md border border-[var(--border-subtle)] bg-[var(--bg-canvas)] px-2 py-0.5 text-[11px] hover:border-[var(--accent-primary)]/50"
              >
                {f.framework} <span className="text-[var(--text-muted)]">{f.signatures}</span>
              </button>
            ))}
          </div>
          <h3 className="mb-1.5 mt-5 text-xs font-semibold text-[var(--text-muted)]">Sources</h3>
          <ul className="space-y-1 text-[11px]">
            {stats?.sources.map((s) => (
              <li key={s.name} className="flex items-center justify-between gap-2">
                <a href={s.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 hover:text-[var(--accent-primary)]">
                  {s.name} <ExternalLink className="h-3 w-3" />
                </a>
                <span className="font-mono text-[var(--text-muted)]">{s.commit.slice(0, 7)}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      {/* Request tester */}
      <Card className="p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <FlaskConical className="h-4 w-4 text-[var(--accent-primary)]" /> Fingerprint request tester
            </h2>
            <p className="text-[11px] text-[var(--text-muted)]">Dry run: what SENTINEL would conclude if this request hit a decoy.</p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {Object.entries(SAMPLES).map(([k, s]) => (
              <Button key={k} size="sm" variant="ghost" onClick={() => loadSample(k)}>
                {s.label}
              </Button>
            ))}
          </div>
        </div>
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="space-y-2">
            <div className="flex gap-2">
              <Select value={method} onChange={(e) => setMethod(e.target.value)} className="w-28">
                {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                  <option key={m}>{m}</option>
                ))}
              </Select>
              <Input value={uri} onChange={(e) => setUri(e.target.value)} placeholder="/path?query" className="font-mono" />
            </div>
            <label className="block text-[11px] text-[var(--text-muted)]">Headers (one per line, Name: value)</label>
            <Textarea value={headersRaw} onChange={(e) => setHeadersRaw(e.target.value)} rows={4} />
            <label className="block text-[11px] text-[var(--text-muted)]">Body</label>
            <Textarea value={body} onChange={(e) => setBody(e.target.value)} rows={3} />
            <div className="flex gap-2">
              <Input value={sourceIp} onChange={(e) => setSourceIp(e.target.value)} placeholder="Source IP (optional)" className="font-mono" />
              <Button className="shrink-0 whitespace-nowrap" onClick={() => testMutation.mutate()} disabled={testMutation.isPending}>
                {testMutation.isPending ? "Matching…" : "Run match"}
              </Button>
            </div>
            {testMutation.error && <p className="text-xs text-[var(--heat-2)]">{(testMutation.error as Error).message}</p>}
          </div>

          <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-4">
            {!verdict ? (
              <div className="flex h-full min-h-48 items-center justify-center text-xs text-[var(--text-muted)]">
                Pick a sample or edit the request, then run the match.
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  {verdict.attributed_framework ? (
                    <Badge variant="critical">
                      <Crosshair className="h-3 w-3" /> {verdict.attributed_framework}
                    </Badge>
                  ) : verdict.is_known_agent ? (
                    <Badge variant="warning">Agent technique, no framework attribution</Badge>
                  ) : verdict.hit_count ? (
                    <Badge variant="neutral">Context only</Badge>
                  ) : (
                    <Badge variant="success">No agent fingerprint</Badge>
                  )}
                  {verdict.best_tier && <TierBadge tier={verdict.best_tier} />}
                  <span className="text-xs text-[var(--text-muted)]">
                    {verdict.hit_count} hit(s) · {Math.round(verdict.confidence * 100)}% confidence
                  </span>
                </div>
                <p className="text-xs">
                  {verdict.attributed_framework
                    ? `SENTINEL-AGENT-001 (critical): T1 evidence attributes the tooling to ${verdict.attributed_framework}.`
                    : verdict.is_known_agent
                      ? "SENTINEL-AGENT-002 (high): agent-tooling technique markers, shared across frameworks."
                      : verdict.hit_count
                        ? "T3 context only: enriches whichever base rule fires, never escalates on its own."
                        : "Only the baseline deception rules would apply."}
                </p>
                {verdict.candidate_frameworks.length > 0 && (
                  <div className="space-y-1">
                    {verdict.candidate_frameworks.map((c) => (
                      <div key={c.framework} className="flex items-center gap-2 text-[11px]">
                        <span className="w-32 truncate">{c.framework}</span>
                        <div className="h-1.5 flex-1 rounded-full bg-[var(--bg-elevated)]">
                          <div className="h-1.5 rounded-full bg-[var(--accent-primary)]" style={{ width: `${c.score * 100}%` }} />
                        </div>
                        <span className="w-10 text-right tabular-nums text-[var(--text-muted)]">{Math.round(c.score * 100)}%</span>
                      </div>
                    ))}
                  </div>
                )}
                <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                  {testMutation.data?.hits.map((h) => (
                    <div key={h.signature_id} className="rounded-md border border-[var(--border-subtle)] p-2 text-[11px]">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <TierBadge tier={h.tier} />
                        <span className="font-mono">{h.signature_id}</span>
                        <span className="text-[var(--text-muted)]">
                          {h.field} · {h.frameworks.join(", ")}
                        </span>
                      </div>
                      <div className="mt-1 text-[var(--text-muted)]">{h.description}</div>
                      <div className="mt-1 font-mono break-all">evidence: {h.evidence}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </Card>

      {/* Catalog explorer */}
      <Card className="p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">
            Signature catalog <span className="font-normal text-[var(--text-muted)]">({catalog?.total ?? 0} match{isFetching ? " · loading" : ""})</span>
          </h2>
          <div className="flex flex-wrap gap-2">
            <Input
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setPage(0);
              }}
              placeholder="Search value, description or ID"
              className="w-60"
            />
            <Input
              value={framework}
              onChange={(e) => {
                setFramework(e.target.value);
                setPage(0);
              }}
              placeholder="Framework"
              className="w-36"
            />
            <Select
              value={tier}
              onChange={(e) => {
                setTier(e.target.value);
                setPage(0);
              }}
              className="w-32"
            >
              <option value="">All tiers</option>
              <option value="T1">T1</option>
              <option value="T2">T2</option>
              <option value="T3">T3</option>
            </Select>
            <Select
              value={field}
              onChange={(e) => {
                setField(e.target.value);
                setPage(0);
              }}
              className="w-36"
            >
              <option value="">All fields</option>
              {Object.keys(stats?.by_field ?? {}).map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </Select>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full table-fixed text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                <th className="w-32 pb-2">ID</th>
                <th className="w-32 pb-2">Tier</th>
                <th className="w-40 pb-2">Frameworks</th>
                <th className="w-32 pb-2">Match</th>
                <th className="pb-2 pr-3">Value</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {catalog?.items.map((s) => (
                <Fragment key={s.id}>
                  <tr
                    onClick={() => setOpenSig(openSig === s.id ? null : s.id)}
                    className="cursor-pointer hover:bg-[var(--bg-elevated)]"
                  >
                    <td className="truncate py-2 font-mono text-[11px]">{s.id}</td>
                    <td className="py-2 pr-3">
                      <TierBadge tier={s.tier} />
                    </td>
                    <td className="truncate py-2">{s.frameworks.join(", ")}</td>
                    <td className="py-2 font-mono text-[11px] text-[var(--text-muted)]">
                      {s.field} {s.op}
                    </td>
                    <td className="truncate py-2 font-mono text-[11px]" title={s.value}>
                      {s.value}
                    </td>
                  </tr>
                  {openSig === s.id && (
                    <tr className="bg-[var(--bg-canvas)]">
                      <td colSpan={5} className="space-y-1.5 p-3 text-[11px]">
                        <div className="font-mono break-all">{s.value}</div>
                        <div>{s.description || "—"}</div>
                        {s.stage && <div className="text-[var(--text-muted)]">{s.stage}</div>}
                        <div className="flex flex-wrap items-center gap-1.5">
                          {s.mitre.map((m) => (
                            <Badge key={m} variant="accent">
                              {m}
                            </Badge>
                          ))}
                          <span className="text-[var(--text-muted)]">
                            {s.kind} · {Math.round(s.confidence * 100)}% · {s.source}
                          </span>
                          <a
                            href={s.reference}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-[var(--accent-primary)]"
                          >
                            source <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
          {catalog && catalog.items.length === 0 && (
            <p className="py-8 text-center text-xs text-[var(--text-muted)]">No signature matches these filters.</p>
          )}
        </div>
        <div className="mt-3 flex items-center justify-end gap-2 text-xs">
          <span className="text-[var(--text-muted)]">
            Page {page + 1} of {totalPages}
          </span>
          <Button size="sm" variant="secondary" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
            Previous
          </Button>
          <Button size="sm" variant="secondary" disabled={page + 1 >= totalPages} onClick={() => setPage((p) => p + 1)}>
            Next
          </Button>
        </div>
      </Card>
    </div>
  );
}
