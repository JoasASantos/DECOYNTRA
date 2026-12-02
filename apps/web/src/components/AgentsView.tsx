import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Bot, ChevronRight, Eye, FlaskConical, KeyRound, ShieldCheck, Wrench } from "lucide-react";
import { apiFetch } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { NavRoute } from "../routes";
import { SessionTimeline } from "./SessionTimeline";
import { Badge, type BadgeVariant, Button, Card, Drawer, EmptyState, Segmented, Skeleton, cn } from "./ui/primitives";

interface Agent {
  key: string;
  name: string;
  attributed: boolean;
  sessions: number;
  requests: number;
  addresses: string[];
  first_seen: string;
  last_seen: string;
  status: "active" | "quiet" | "contained";
  tried: string[];
  tools_called: string[];
  did: { engaged_sessions: number; time_burned_s: number; maze_pages: number; links_followed: number; canaries_issued: number; canary_reuses: number;
    worker_answers?: number; diverted_requests?: number };
  workers_used?: string[];
  via_edge?: boolean;
  honeytoken_used: boolean;
  advice: string;
  latest_session: string;
}
interface Defense {
  days: number;
  detect: { agents: number; sessions: number; attributed: number };
  deceive: { engaged_sessions: number; time_burned_s: number; fiction_pct: number; worker_answers?: number; diverted_agents?: number };
  poison: { canaries_issued: number; reuses: number; honeytokens_used: number };
  contain: { agents_contained: number; addresses_blocked: number; awaiting: number };
  fix: { exposed_locations: number };
}
const STATUS: Record<Agent["status"], { label: string; variant: BadgeVariant }> = {
  active: { label: "Active", variant: "critical" }, quiet: { label: "Quiet", variant: "neutral" }, contained: { label: "Contained", variant: "success" },
};
const WORKER_LABEL: Record<string, string> = {
  sqli: "SQL injection", nosqli: "NoSQL injection", traversal: "file read", cmdi: "command execution", ssti: "template injection",
  ssrf: "SSRF / metadata", xxe: "XXE", jndi: "Log4Shell", auth_bypass: "auth bypass", reflect: "reflection",
};
const ENFORCE = new Set(["cloudflare", "crowdstrike_falcon"]);

function needsAction(a: Agent) {
  return a.status !== "contained" && (a.did.canary_reuses > 0 || a.honeytoken_used);
}

/** One line in plain words: what happened and what DECOYNTRA did about it. */
function storyLine(a: Agent) {
  const parts = [`${a.sessions} session${a.sessions === 1 ? "" : "s"} from ${a.addresses.length} address${a.addresses.length === 1 ? "" : "es"}`];
  if (a.tried.length) parts.push(`tried ${a.tried.slice(0, 2).join(" and ").toLowerCase()}`);
  if (a.did.diverted_requests) parts.push(`held in the honeypot${a.via_edge ? " from the edge" : ""}`);
  if (a.did.time_burned_s) parts.push(`${a.did.time_burned_s} s wasted in lures`);
  if (a.did.canary_reuses) parts.push("reused stolen bait");
  return parts.join(", ");
}

function Stage({ icon: Icon, title, value, hint, tone }: { icon: typeof Eye; title: string; value: string; hint: string; tone?: "heat" | "ok" }) {
  return (
    <div className="min-w-0 flex-1 px-4 py-3">
      <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-muted)]"><Icon className="h-3.5 w-3.5" />{title}</div>
      <div className={cn("tabular mt-0.5 text-[20px] font-semibold", tone === "heat" && "text-[var(--heat-2)]", tone === "ok" && "text-[var(--ok)]")}>{value}</div>
      <div className="truncate text-[12px] text-[var(--text-muted)]" title={hint}>{hint}</div>
    </div>
  );
}

export function AgentsView({ onNavigate }: { onNavigate?: (r: NavRoute) => void }) {
  const q = useQuery({ queryKey: ["intel-agents"], queryFn: () => apiFetch<{ agents: Agent[]; defense: Defense }>("/intel/agents"), refetchInterval: 30_000 });
  const [open, setOpen] = useState<Agent | null>(null);
  if (q.isLoading || !q.data) return <Skeleton className="h-72" />;
  const { agents, defense: d } = q.data;
  const active = agents.filter((a) => a.status === "active").length;
  const urgent = agents.filter(needsAction);
  const headline = agents.length === 0
    ? "No offensive agent has touched your lures in the last 30 days."
    : `${agents.length} agent${agents.length === 1 ? "" : "s"} in the last ${d.days} days: ${active} active, ${d.contain.agents_contained} contained. `
      + (urgent.length ? `${urgent.length} need${urgent.length === 1 ? "s" : ""} containment.` : "Nothing needs you right now.");

  return (
    <div className="space-y-5">
      <Card className="overflow-hidden">
        <div className="px-5 pt-5">
          <h2 className="text-[15px] font-semibold">How DECOYNTRA is stopping them</h2>
          <p className={cn("mt-0.5 text-[13.5px]", urgent.length ? "text-[var(--heat-2)]" : "text-[var(--text-muted)]")}>{headline}</p>
        </div>
        <div className="mt-3 flex flex-col divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)] md:flex-row md:divide-x md:divide-y-0">
          <Stage icon={Eye} title="1 Detect" value={String(d.detect.agents)} hint={`${d.detect.sessions} sessions, ${d.detect.attributed} named by fingerprint`} />
          <Stage icon={FlaskConical} title="2 Deceive" value={`${d.deceive.time_burned_s} s`} hint={`burned, ${d.deceive.fiction_pct}% of their requests hit fiction${d.deceive.diverted_agents ? `, ${d.deceive.diverted_agents} held in the honeypot` : ""}`} tone="ok" />
          <Stage icon={KeyRound} title="3 Poison" value={String(d.poison.canaries_issued)} hint={`bait taken, ${d.poison.reuses} reuses linked sessions`} />
          <Stage icon={Ban} title="4 Contain" value={String(d.contain.addresses_blocked)} hint={d.contain.awaiting ? `addresses blocked, ${d.contain.awaiting} agent(s) waiting` : "addresses blocked at the edge"}
            tone={d.contain.awaiting ? "heat" : undefined} />
          <Stage icon={ShieldCheck} title="5 Fix exposure" value={String(d.fix.exposed_locations)} hint="places that leaked a honeytoken" tone={d.fix.exposed_locations ? "heat" : undefined} />
        </div>
      </Card>

      <Card className="overflow-hidden">
        {agents.length === 0 ? (
          <div className="p-5">
            <EmptyState icon={Bot} title="Quiet so far">
              Agents show up here the moment they touch a lure. Deploy the LLM API and MCP lures to catch agents looking for AI tools.
            </EmptyState>
          </div>
        ) : (
          <ul className="divide-y divide-[var(--border-subtle)]">
            {agents.map((a) => (
              <li key={a.key}>
                <button type="button" onClick={() => setOpen(a)}
                  className="grid w-full grid-cols-[1fr_auto] items-center gap-4 px-5 py-3.5 text-left hover:bg-[var(--bg-elevated)]/50">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={cn("text-[14px] font-semibold", !a.attributed && "font-medium")}>{a.name}</span>
                      <Badge variant={STATUS[a.status].variant}>{STATUS[a.status].label}</Badge>
                      {needsAction(a) && <Badge variant="heat">Action needed</Badge>}
                      <span className="text-[12px] text-[var(--text-muted)]">last seen {timeAgo(a.last_seen)}</span>
                    </div>
                    <p className="mt-0.5 truncate text-[13px] text-[var(--text-muted)]">{storyLine(a)}</p>
                  </div>
                  <ChevronRight className="h-4 w-4 text-[var(--text-muted)]" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </Card>

      {open && <AgentDrawer agent={open} onClose={() => setOpen(null)} onNavigate={onNavigate} />}
    </div>
  );
}

function AgentDrawer({ agent: a, onClose, onNavigate }: { agent: Agent; onClose: () => void; onNavigate?: (r: NavRoute) => void }) {
  const [tab, setTab] = useState<"summary" | "timeline" | "response">(needsAction(a) ? "response" : "summary");
  return (
    <Drawer open onClose={onClose} title={a.name} description={`${STATUS[a.status].label}, first seen ${formatDateTime(a.first_seen)}`} width="max-w-xl">
      <Segmented label="Agent detail" value={tab} onChange={setTab}
        options={[{ value: "summary", label: "Summary" }, { value: "timeline", label: "Timeline" }, { value: "response", label: "Response" }]} />
      <div className="mt-4">
        {tab === "summary" && <Summary a={a} />}
        {tab === "timeline" && <SessionTimeline sessionId={a.latest_session} />}
        {tab === "response" && <Response a={a} onNavigate={onNavigate} />}
      </div>
    </Drawer>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[150px_1fr] gap-3 py-2 text-[13px]">
      <dt className="text-[var(--text-muted)]">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Summary({ a }: { a: Agent }) {
  return (
    <div className="space-y-4">
      <p className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3 text-[13px]">{a.advice}</p>
      <section>
        <h3 className="text-[12.5px] font-semibold">What it tried</h3>
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {a.tried.length ? a.tried.map((t) => <Badge key={t}>{t}</Badge>) : <span className="text-[13px] text-[var(--text-muted)]">Only touched lures so far</span>}
        </div>
        {a.tools_called.length > 0 && (
          <p className="mt-1.5 flex items-center gap-1.5 text-[12.5px] text-[var(--text-muted)]"><Wrench className="h-3.5 w-3.5" /> MCP tools called: {a.tools_called.join(", ")}</p>
        )}
      </section>
      <section>
        <h3 className="text-[12.5px] font-semibold">What DECOYNTRA did</h3>
        <dl className="mt-1 divide-y divide-[var(--border-subtle)]">
          <Row label="Engaged">{a.did.engaged_sessions} of {a.sessions} sessions</Row>
          <Row label="Time wasted">{a.did.time_burned_s} s in tarpits</Row>
          <Row label="Fiction served">{a.did.maze_pages} maze pages, {a.did.links_followed} lure links followed</Row>
          {(a.did.diverted_requests ?? 0) > 0 && (
            <Row label="Held in the honeypot">{a.did.diverted_requests} requests{a.via_edge ? ", diverted from your site by the edge Worker" : ""}</Row>
          )}
          {(a.did.worker_answers ?? 0) > 0 && (
            <Row label="Exploits that “worked”">{a.did.worker_answers} probes answered ({(a.workers_used ?? []).map((w) => WORKER_LABEL[w] ?? w).join(", ")})</Row>
          )}
          <Row label="Bait">{a.did.canaries_issued} canaries taken, {a.did.canary_reuses} reused{a.honeytoken_used ? ", a planted honeytoken was used" : ""}</Row>
        </dl>
      </section>
      <section>
        <h3 className="text-[12.5px] font-semibold">Where it came from</h3>
        <p className="mt-1 font-mono text-[12.5px]">{a.addresses.join(", ") || "—"}</p>
      </section>
    </div>
  );
}

function Response({ a, onNavigate }: { a: Agent; onNavigate?: (r: NavRoute) => void }) {
  const qc = useQueryClient();
  const conns = useQuery({ queryKey: ["connectors"], queryFn: () => apiFetch<Array<{ id: string; name: string; connector_type: string; enabled: boolean }>>("/connectors") });
  const targets = (conns.data ?? []).filter((c) => ENFORCE.has(c.connector_type) && c.enabled);
  const [picked, setPicked] = useState<string[]>([]);
  const auto = useQuery({ queryKey: ["autopilot"], queryFn: () => apiFetch<{ policy: { mode: string; contain: { enabled: boolean; on_canary_reuse: boolean; on_honeytoken: boolean; after_engaged_minutes: number } } }>("/autopilot") });
  const cp = auto.data?.policy;
  const chosen = picked.length ? picked : targets.map((t) => t.id);
  const contain = useMutation({
    mutationFn: () => apiFetch<{ ok: boolean; results: Array<{ name?: string; ok: boolean; detail: string }> }>(
      `/intel/agents/${encodeURIComponent(a.key)}/contain`, { method: "POST", body: JSON.stringify({ connector_ids: chosen }) }),
    meta: { errorMessage: "Couldn't contain the agent" },
    onSuccess: (r) => {
      if (r.ok) toast.success(`${a.name} contained`, `${a.addresses.length} address${a.addresses.length === 1 ? "" : "es"} blocked`);
      else toast.error("Containment failed", r.results.map((x) => `${x.name ?? "connector"}: ${x.detail}`).join("; "));
      qc.invalidateQueries({ queryKey: ["intel-agents"] });
    },
  });
  return (
    <div className="space-y-4 text-[13px]">
      <p className="text-[var(--text-muted)]">
        Blocking tells the agent it was caught, so DECOYNTRA engages first: every minute it spends in the lures is intel for you and cost for it.
        Contain when you have what you need, or at once if it reused stolen bait.
      </p>
      {cp && (
        <p className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
          {cp.contain.enabled && cp.mode !== "off"
            ? `Automatic containment is ${cp.mode === "auto" ? "on" : "in dry run"}: ${[cp.contain.on_canary_reuse && "on bait reuse", cp.contain.on_honeytoken && "on honeytoken use", cp.contain.after_engaged_minutes > 0 && `after ${cp.contain.after_engaged_minutes} min of engagement`].filter(Boolean).join(", ")}.`
            : "Automatic containment is off. Turn it on in the autopilot policy (Adaptive deception) to contain on proof of theft."}
        </p>
      )}
      {a.status === "contained" ? (
        <p className="rounded-[var(--radius-inner)] border border-[var(--ok)]/40 p-3 text-[var(--ok)]">Contained: its {a.addresses.length} address(es) are on your block list.</p>
      ) : targets.length === 0 ? (
        <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
          No enforcement connector yet. Connect Cloudflare or CrowdStrike Falcon to block agents at the edge.
          {onNavigate && <Button size="sm" variant="secondary" className="mt-2" onClick={() => onNavigate("integrations")}>Open integrations</Button>}
        </div>
      ) : (
        <div className="space-y-2">
          <div className="font-medium">Block {a.addresses.length} address{a.addresses.length === 1 ? "" : "es"} on</div>
          {targets.map((t) => (
            <label key={t.id} className="flex items-center gap-2">
              <input type="checkbox" checked={chosen.includes(t.id)}
                onChange={() => setPicked(chosen.includes(t.id) ? chosen.filter((x) => x !== t.id) : [...chosen, t.id])} />
              {t.name} <span className="text-[var(--text-muted)]">({t.connector_type === "cloudflare" ? "edge block list" : "EDR IOCs"})</span>
            </label>
          ))}
          <Button onClick={() => contain.mutate()} disabled={!chosen.length || !a.addresses.length || contain.isPending}>
            <Ban className="h-4 w-4" /> {contain.isPending ? "Containing…" : "Contain agent"}
          </Button>
        </div>
      )}
      <div className="border-t border-[var(--border-subtle)] pt-3">
        <div className="mb-1 font-medium">Keep deceiving it</div>
        <p className="text-[var(--text-muted)]">Lures stay up after containment, so it is recognised again if it returns from new addresses.</p>
        {onNavigate && <Button size="sm" variant="ghost" className="mt-1 px-0" onClick={() => onNavigate("adaptive-deception")}>Adaptive deception settings</Button>}
      </div>
    </div>
  );
}
