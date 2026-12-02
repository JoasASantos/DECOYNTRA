import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Bot, Crosshair, Globe, Layers, Maximize2, Minus, Plus, Radar, Target, Waypoints } from "lucide-react";
import { apiFetch } from "../lib/api";
import { apiTime, formatDateTime, timeAgo } from "../lib/time";
import type { DeceptionAsset, SentinelAlert, SignatureHit, TelemetryEvent } from "../types";
import { Badge, Button, Card, EmptyState, ErrorState, Modal, Segmented, Skeleton, cn, severityVariant } from "../components/ui/primitives";

// ------------------------------------------------------------------------------------------------ model
type Lane = "origin" | "tooling" | "session" | "technique" | "lure";
const LANES: Array<{ id: Lane; title: string; icon: typeof Globe }> = [
  { id: "origin", title: "Origin", icon: Globe },
  { id: "tooling", title: "Tooling", icon: Bot },
  { id: "session", title: "Session", icon: Radar },
  { id: "technique", title: "Technique", icon: Crosshair },
  { id: "lure", title: "Lure hit", icon: Layers },
];

const KILL_CHAIN = ["recon", "discovery", "initial-access", "credential-access", "lateral", "c2", "impact"] as const;
type Stage = (typeof KILL_CHAIN)[number] | "other";
const TECHNIQUES: Record<string, { name: string; stage: Stage }> = {
  T1595: { name: "Active scanning", stage: "recon" },
  "T1595.002": { name: "Vulnerability scanning", stage: "recon" },
  "T1595.003": { name: "Wordlist scanning", stage: "discovery" },
  T1592: { name: "Gather host information", stage: "recon" },
  T1594: { name: "Search victim websites", stage: "recon" },
  T1046: { name: "Network service discovery", stage: "discovery" },
  T1083: { name: "File and directory discovery", stage: "discovery" },
  T1190: { name: "Exploit public-facing app", stage: "initial-access" },
  T1078: { name: "Valid accounts", stage: "initial-access" },
  T1110: { name: "Brute force", stage: "credential-access" },
  T1552: { name: "Unsecured credentials", stage: "credential-access" },
  "T1552.005": { name: "Cloud metadata API", stage: "credential-access" },
  "T1550.001": { name: "Application access token", stage: "lateral" },
  "T1071.001": { name: "Web protocols", stage: "c2" },
};
const techInfo = (t: string) => TECHNIQUES[t] ?? { name: t, stage: "other" as Stage };

interface GNode {
  id: string;
  lane: Lane;
  title: string;
  sub: string;
  risk?: number;
  heat: boolean; // adversary-side emphasis
  sessions: Set<string>;
  meta: Record<string, unknown>;
}
interface GEdge {
  from: string;
  to: string;
  sessions: Set<string>;
}

type Session = { session_id: string; event_count: number; alert_count: number; max_risk_score: number; source_ips: string[]; last_seen: string };

function hitsOf(ev: TelemetryEvent): SignatureHit[] {
  return (ev.agent_signature_hits ?? []).filter((h): h is SignatureHit => typeof h === "object");
}

function buildGraph(events: TelemetryEvent[], alerts: SentinelAlert[], sessions: Session[], assets: DeceptionAsset[]) {
  const nodes = new Map<string, GNode>();
  const edges = new Map<string, GEdge>();
  const risk = new Map(sessions.map((s) => [s.session_id, s.max_risk_score]));
  const assetName = new Map(assets.map((a) => [a.id, a.name]));
  const frameworkBySession = new Map<string, string>();
  for (const a of alerts) if (a.agent_framework) frameworkBySession.set(a.session_id, a.agent_framework);
  const agentTechBySession = new Map<string, boolean>();
  for (const a of alerts) if (a.rule_id.startsWith("SENTINEL-AGENT")) agentTechBySession.set(a.session_id, true);

  const node = (id: string, init: () => Omit<GNode, "sessions">, sid: string) => {
    let n = nodes.get(id);
    if (!n) nodes.set(id, (n = { ...init(), sessions: new Set() }));
    n.sessions.add(sid);
    return n;
  };
  const edge = (from: string, to: string, sid: string) => {
    const k = `${from}>${to}`;
    let e = edges.get(k);
    if (!e) edges.set(k, (e = { from, to, sessions: new Set() }));
    e.sessions.add(sid);
  };

  for (const ev of events) {
    const sid = ev.session_id;
    const r = risk.get(sid) ?? 0;
    const fw = frameworkBySession.get(sid) ?? hitsOf(ev).find((h) => h.tier === "T1" && h.frameworks.length === 1)?.frameworks[0];
    const origin = node(`ip:${ev.source_ip}`, () => ({ id: `ip:${ev.source_ip}`, lane: "origin", title: ev.source_ip, sub: "source address", heat: false, meta: {} }), sid);
    origin.risk = Math.max(origin.risk ?? 0, r);
    const toolId = fw ? `fw:${fw}` : agentTechBySession.get(sid) ? "fw:?agent" : "fw:?none";
    node(
      toolId,
      () => ({
        id: toolId,
        lane: "tooling",
        title: fw ?? (toolId === "fw:?agent" ? "Unattributed AI agent" : "No agent fingerprint"),
        sub: fw ? "offensive AI agent (T1)" : toolId === "fw:?agent" ? "agent technique markers" : "human or generic tooling",
        heat: toolId !== "fw:?none",
        meta: { framework: fw },
      }),
      sid
    );
    const sess = node(`s:${sid}`, () => ({ id: `s:${sid}`, lane: "session", title: sid, sub: "", heat: true, meta: {} }), sid);
    sess.risk = r;
    const lure = node(
      `a:${ev.asset_id}`,
      () => ({ id: `a:${ev.asset_id}`, lane: "lure", title: assetName.get(ev.asset_id) ?? ev.asset_name ?? "Lure", sub: "", heat: false, meta: { paths: new Set<string>() } }),
      sid
    );
    (lure.meta.paths as Set<string>).add(String(ev.redacted_payload?.path ?? ""));

    edge(origin.id, toolId, sid);
    edge(toolId, sess.id, sid);
    const techs = ev.mitre_techniques.length ? ev.mitre_techniques : ["T1595"];
    for (const t of techs) {
      const info = techInfo(t);
      node(`t:${t}`, () => ({ id: `t:${t}`, lane: "technique", title: info.name, sub: `${t}, ${info.stage.replace("-", " ")}`, heat: false, meta: { technique: t, stage: info.stage } }), sid);
      edge(sess.id, `t:${t}`, sid);
      edge(`t:${t}`, lure.id, sid);
    }
  }
  for (const n of nodes.values()) {
    if (n.lane === "session") n.sub = `risk ${n.risk ?? 0}`;
    if (n.lane === "origin") n.sub = `${n.sessions.size} session${n.sessions.size === 1 ? "" : "s"}`;
    if (n.lane === "lure") n.sub = `${n.sessions.size} session${n.sessions.size === 1 ? "" : "s"}, ${(n.meta.paths as Set<string>).size} paths`;
    if (n.lane === "tooling" && n.sessions.size > 1) n.sub += `, ${n.sessions.size} sessions`;
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

// ------------------------------------------------------------------------------------------------ layout
const NW = 196, NH = 50, GX = 88, GY = 12, TOP = 46, PAD = 28;

function layout(nodes: GNode[], edges: GEdge[]) {
  const laneIdx = new Map(LANES.map((l, i) => [l.id, i]));
  const cols: GNode[][] = LANES.map(() => []);
  nodes.forEach((n) => cols[laneIdx.get(n.lane)!].push(n));
  cols.forEach((c) => c.sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0) || a.title.localeCompare(b.title)));
  // Barycenter sweeps keep connected nodes level so chains read left to right with few crossings.
  const adj = new Map<string, string[]>();
  for (const e of edges) {
    (adj.get(e.from) ?? adj.set(e.from, []).get(e.from)!).push(e.to);
    (adj.get(e.to) ?? adj.set(e.to, []).get(e.to)!).push(e.from);
  }
  const row = new Map<string, number>();
  const reindex = () => cols.forEach((c) => c.forEach((n, i) => row.set(n.id, i)));
  reindex();
  for (let sweep = 0; sweep < 8; sweep++) {
    const order = sweep % 2 ? [...cols.keys()].reverse() : [...cols.keys()];
    for (const ci of order) {
      const bary = (n: GNode) => {
        const nb = (adj.get(n.id) ?? []).map((m) => row.get(m)!).filter((v) => v !== undefined);
        return nb.length ? nb.reduce((s, v) => s + v, 0) / nb.length : row.get(n.id)!;
      };
      cols[ci].sort((a, b) => bary(a) - bary(b) || row.get(a.id)! - row.get(b.id)!);
    }
    reindex();
  }
  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const pos = new Map<string, { x: number; y: number }>();
  cols.forEach((c, ci) => {
    const offset = (maxRows - c.length) / 2; // centre short lanes
    c.forEach((n, i) => pos.set(n.id, { x: PAD + ci * (NW + GX), y: TOP + (offset + i) * (NH + GY) }));
  });
  return { pos, width: PAD * 2 + LANES.length * (NW + GX) - GX, height: TOP + maxRows * (NH + GY) + PAD, counts: cols.map((c) => c.length) };
}

function edgePath(a: { x: number; y: number }, b: { x: number; y: number }) {
  const x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x - 4, y2 = b.y + NH / 2, mx = (x1 + x2) / 2;
  return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
}

function riskColor(r?: number) {
  if (r === undefined) return "var(--border-strong)";
  return r >= 90 ? "var(--heat-3)" : r >= 75 ? "var(--heat-2)" : r >= 50 ? "var(--heat-1)" : "var(--border-strong)";
}

// ------------------------------------------------------------------------------------------------ inspector
function NodeInspector({
  node,
  onClose,
  events,
  alerts,
  onFocusSession,
}: {
  node: GNode | null;
  onClose: () => void;
  events: TelemetryEvent[];
  alerts: SentinelAlert[];
  onFocusSession: (sid: string) => void;
}) {
  if (!node) return null;
  const sids = [...node.sessions];
  const related = events.filter((e) => node.sessions.has(e.session_id)).sort((a, b) => apiTime(b.occurred_at) - apiTime(a.occurred_at));
  const relAlerts = alerts.filter((a) => node.sessions.has(a.session_id));
  const lane = LANES.find((l) => l.id === node.lane)!;
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={
        <span className="flex items-center gap-2">
          <lane.icon className={cn("h-4 w-4", node.heat ? "text-[var(--heat-2)]" : "text-[var(--accent-primary)]")} />
          <span className={cn(node.lane !== "lure" && node.lane !== "technique" && "font-mono text-[15px]")}>{node.title}</span>
        </span>
      }
      description={`${lane.title}: ${node.sub}`}
    >
      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
          <div className="text-[12px] text-[var(--text-muted)]">Sessions</div>
          <div className="tabular mt-1 text-[20px] font-semibold">{sids.length}</div>
        </div>
        <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
          <div className="text-[12px] text-[var(--text-muted)]">Requests</div>
          <div className="tabular mt-1 text-[20px] font-semibold">{related.length}</div>
        </div>
        <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] p-3">
          <div className="text-[12px] text-[var(--text-muted)]">Detections</div>
          <div className="tabular mt-1 text-[20px] font-semibold">{relAlerts.length}</div>
        </div>
      </div>
      {typeof node.meta.technique === "string" && (
        <a
          className="mt-3 inline-block text-[13px] text-[var(--accent-primary)] hover:underline"
          href={`https://attack.mitre.org/techniques/${(node.meta.technique as string).replace(".", "/")}/`}
          target="_blank"
          rel="noreferrer"
        >
          Open {node.meta.technique as string} in MITRE ATT&amp;CK
        </a>
      )}
      <div className="mt-4">
        <div className="mb-2 text-[13px] font-semibold">Sessions</div>
        <div className="flex flex-wrap gap-1.5">
          {sids.map((s) => (
            <button
              key={s}
              onClick={() => {
                onFocusSession(s);
                onClose();
              }}
              className="cursor-pointer rounded-[var(--radius-chip)] border border-[var(--border-subtle)] px-2 py-0.5 font-mono text-[12px] hover:border-[var(--accent-primary)]"
              title="Trace this session in the graph"
            >
              {s}
            </button>
          ))}
        </div>
      </div>
      <div className="mt-4 mb-2 text-[13px] font-semibold">Recent requests</div>
      <div className="max-h-64 overflow-y-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
        <table className="w-full text-left text-[12.5px]">
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {related.slice(0, 30).map((ev) => (
              <tr key={ev.event_id}>
                <td className="px-3 py-1.5">
                  <Badge variant={severityVariant(ev.severity)} className="capitalize">
                    {ev.severity}
                  </Badge>
                </td>
                <td className="px-2 py-1.5 font-mono">
                  {String(ev.redacted_payload?.method ?? "")} {String(ev.redacted_payload?.path ?? "")}
                </td>
                <td className="px-2 py-1.5 font-mono text-[var(--text-muted)]">{ev.source_ip}</td>
                <td className="px-3 py-1.5 text-right whitespace-nowrap text-[var(--text-muted)]" title={formatDateTime(ev.occurred_at)}>
                  {timeAgo(ev.occurred_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Modal>
  );
}

// ------------------------------------------------------------------------------------------------ page
type Scope = "all" | "agents" | "high";

export function AttackGraphPage() {
  const eventsQ = useQuery({ queryKey: ["telemetry-events", "graph"], queryFn: () => apiFetch<TelemetryEvent[]>("/telemetry/events?limit=500") });
  const alertsQ = useQuery({ queryKey: ["sentinel-alerts"], queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts") });
  const sessionsQ = useQuery({ queryKey: ["sentinel-sessions"], queryFn: () => apiFetch<Session[]>("/sentinel/sessions") });
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });

  const [scope, setScope] = useState<Scope>("all");
  const [focus, setFocus] = useState<string | null>(null); // session id
  const [hover, setHover] = useState<string | null>(null);
  const [inspect, setInspect] = useState<GNode | null>(null);

  const events = eventsQ.data ?? [];
  const alerts = alertsQ.data ?? [];
  const sessions = sessionsQ.data ?? [];

  const full = useMemo(() => buildGraph(events, alerts, sessions, assetsQ.data ?? []), [events, alerts, sessions, assetsQ.data]);

  // Scope filter works on sessions so whole paths stay intact.
  const allowed = useMemo(() => {
    const agentSessions = new Set(alerts.filter((a) => a.rule_id.startsWith("SENTINEL-AGENT")).map((a) => a.session_id));
    return new Set(
      sessions
        .filter((s) => scope === "all" || (scope === "agents" ? agentSessions.has(s.session_id) : s.max_risk_score >= 75))
        .map((s) => s.session_id)
    );
  }, [scope, sessions, alerts]);

  const graph = useMemo(() => {
    const nodes = full.nodes.filter((n) => [...n.sessions].some((s) => allowed.has(s)));
    const ids = new Set(nodes.map((n) => n.id));
    const edges = full.edges.filter((e) => ids.has(e.from) && ids.has(e.to) && [...e.sessions].some((s) => allowed.has(s)));
    return { nodes, edges };
  }, [full, allowed]);
  const lay = useMemo(() => layout(graph.nodes, graph.edges), [graph]);

  // Kill chain coverage across the visible graph.
  const stages = useMemo(() => {
    const reached = new Map<string, number>();
    for (const n of graph.nodes) if (n.lane === "technique") reached.set(n.meta.stage as string, (reached.get(n.meta.stage as string) ?? 0) + 1);
    return reached;
  }, [graph]);

  // Highlight: a focused session lights its whole path; hover lights direct neighbours.
  const lit = useMemo(() => {
    if (focus) {
      const nodes = new Set(graph.nodes.filter((n) => n.sessions.has(focus)).map((n) => n.id));
      const edges = new Set(graph.edges.filter((e) => e.sessions.has(focus)).map((e) => `${e.from}>${e.to}`));
      return { nodes, edges };
    }
    if (hover) {
      const nodes = new Set([hover]);
      const edges = new Set<string>();
      for (const e of graph.edges)
        if (e.from === hover || e.to === hover) {
          nodes.add(e.from);
          nodes.add(e.to);
          edges.add(`${e.from}>${e.to}`);
        }
      return { nodes, edges };
    }
    return null;
  }, [focus, hover, graph]);

  // Pan & zoom
  const wrapRef = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const fit = useCallback(() => {
    const el = wrapRef.current;
    if (!el) return;
    // Fit the width but never shrink below a readable scale; tall graphs pan vertically.
    const k = Math.min(1.1, Math.max(0.62, Math.min(el.clientWidth / lay.width, el.clientHeight / lay.height)));
    setView({ k, x: Math.max(8, (el.clientWidth - lay.width * k) / 2), y: 8 });
  }, [lay.width, lay.height]);
  useLayoutEffect(fit, [fit]);
  useEffect(() => {
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, [fit]);
  const zoom = (f: number) =>
    setView((v) => {
      const el = wrapRef.current!;
      const k = Math.min(2.5, Math.max(0.25, v.k * f));
      const cx = el.clientWidth / 2, cy = el.clientHeight / 2;
      return { k, x: cx - ((cx - v.x) * k) / v.k, y: cy - ((cy - v.y) * k) / v.k };
    });
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);

  const ranked = [...sessions].filter((s) => allowed.has(s.session_id)).sort((a, b) => b.max_risk_score - a.max_risk_score);
  const frameworkOf = (sid: string) => alerts.find((a) => a.session_id === sid && a.agent_framework)?.agent_framework;
  const loading = eventsQ.isLoading || sessionsQ.isLoading;

  return (
    <div className="space-y-4">
      {(eventsQ.error || sessionsQ.error) && <ErrorState error={eventsQ.error ?? sessionsQ.error} onRetry={() => eventsQ.refetch()} />}

      {/* Kill chain strip */}
      <Card className="flex flex-wrap items-center gap-x-5 gap-y-3 px-4 py-3">
        <div className="text-[13px]">
          <span className="text-[var(--text-muted)]">Kill chain reached </span>
          <span className="tabular font-semibold">
            {KILL_CHAIN.filter((s) => stages.has(s)).length}/{KILL_CHAIN.length}
          </span>
        </div>
        <ol className="flex flex-1 items-center gap-1" aria-label="Kill chain stages">
          {KILL_CHAIN.map((s) => {
            const n = stages.get(s) ?? 0;
            return (
              <li key={s} className="flex min-w-0 flex-1 flex-col gap-1" title={`${s.replace("-", " ")}: ${n} technique${n === 1 ? "" : "s"}`}>
                <span className={cn("h-1.5 rounded-full", n ? "heat-gradient" : "bg-[var(--bg-elevated)]")} />
                <span className={cn("truncate text-[11.5px] capitalize", n ? "text-[var(--text-primary)]" : "text-[var(--text-muted)]")}>
                  {s.replace("-", " ")}
                </span>
              </li>
            );
          })}
        </ol>
        <Segmented
          label="Graph scope"
          value={scope}
          onChange={(v) => {
            setScope(v);
            setFocus(null);
          }}
          options={[
            { value: "all", label: "All" },
            { value: "agents", label: "AI agents" },
            { value: "high", label: "Risk ≥ 75" },
          ]}
        />
      </Card>

      <div className="grid gap-4 lg:grid-cols-[230px_1fr]">
        {/* Attack paths list */}
        <Card className="flex max-h-[260px] flex-col overflow-hidden lg:max-h-[620px]">
          <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-2.5">
            <span className="text-[13px] font-semibold">Attack paths</span>
            <span className="tabular text-[12px] text-[var(--text-muted)]">{ranked.length}</span>
          </div>
          <ul className="flex-1 overflow-y-auto py-1" role="listbox" aria-label="Attack paths">
            <li>
              <button
                role="option"
                aria-selected={!focus}
                onClick={() => setFocus(null)}
                className={cn(
                  "flex w-full cursor-pointer items-center gap-2 px-4 py-2 text-left text-[13px]",
                  !focus ? "bg-[var(--accent-soft)] font-medium" : "hover:bg-[var(--bg-elevated)]"
                )}
              >
                <Waypoints className="h-3.5 w-3.5 text-[var(--accent-primary)]" /> Overview
              </button>
            </li>
            {ranked.map((s) => {
              const fw = frameworkOf(s.session_id);
              return (
                <li key={s.session_id}>
                  <button
                    role="option"
                    aria-selected={focus === s.session_id}
                    onClick={() => setFocus(focus === s.session_id ? null : s.session_id)}
                    className={cn(
                      "flex w-full cursor-pointer items-center gap-2.5 px-4 py-2 text-left",
                      focus === s.session_id ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-elevated)]"
                    )}
                  >
                    <span className="tabular w-7 text-right text-[13px] font-semibold" style={{ color: riskColor(s.max_risk_score) }}>
                      {s.max_risk_score}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-mono text-[12px]">{s.source_ips[0] ?? s.session_id}</span>
                      <span className="block truncate text-[11.5px] text-[var(--text-muted)]">
                        {fw ?? "no attribution"}, {s.event_count} req
                      </span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </Card>

        {/* Canvas */}
        <Card className="relative h-[620px] overflow-hidden">
          {loading ? (
            <Skeleton className="h-full rounded-none" />
          ) : graph.nodes.length === 0 ? (
            <EmptyState icon={Target} title="No attack paths in this scope" className="m-6 h-[calc(100%-3rem)]">
              Paths appear as soon as adversaries touch a deployed lure.
            </EmptyState>
          ) : (
            <div
              ref={wrapRef}
              className="h-full w-full cursor-grab touch-none select-none active:cursor-grabbing"
              style={{ backgroundImage: "radial-gradient(var(--border-subtle) 1px, transparent 1px)", backgroundSize: "20px 20px" }}
              onPointerDown={(e) => {
                if ((e.target as HTMLElement).closest("[data-node]")) return;
                drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
                (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
              }}
              onPointerMove={(e) => {
                const d = drag.current;
                if (d) setView((v) => ({ ...v, x: d.vx + e.clientX - d.x, y: d.vy + e.clientY - d.y }));
              }}
              onPointerUp={() => (drag.current = null)}
              onWheel={(e) => {
                if (!e.ctrlKey && !e.metaKey) return;
                e.preventDefault();
                zoom(e.deltaY < 0 ? 1.1 : 0.9);
              }}
            >
              <div
                className="absolute top-0 left-0 origin-top-left"
                style={{ width: lay.width, height: lay.height, transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})` }}
              >
                {/* Lane headers and bands */}
                {LANES.map((l, i) => (
                  <div
                    key={l.id}
                    className="absolute rounded-[12px] border border-dashed border-[var(--border-subtle)]"
                    style={{ left: PAD + i * (NW + GX) - 10, top: 8, width: NW + 20, height: lay.height - 16 }}
                  >
                    <div className="flex items-center gap-1.5 px-3 pt-2 text-[12px] text-[var(--text-muted)]">
                      <l.icon className="h-3.5 w-3.5" /> {l.title}
                      <span className="tabular ml-auto">{lay.counts[i]}</span>
                    </div>
                  </div>
                ))}

                <svg className="absolute top-0 left-0 overflow-visible" width={lay.width} height={lay.height} aria-hidden>
                  <defs>
                    {(["base", "heat", "dim"] as const).map((k) => (
                      <marker key={k} id={`ag-arrow-${k}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto">
                        <path
                          d="M0,0 L8,4 L0,8 z"
                          fill={k === "heat" ? "var(--heat-2)" : k === "dim" ? "var(--border-subtle)" : "var(--border-strong)"}
                        />
                      </marker>
                    ))}
                  </defs>
                  {graph.edges.map((e) => {
                    const a = lay.pos.get(e.from), b = lay.pos.get(e.to);
                    if (!a || !b) return null;
                    const key = `${e.from}>${e.to}`;
                    const on = lit ? lit.edges.has(key) : false;
                    const dim = lit && !on;
                    return (
                      <path
                        key={key}
                        d={edgePath(a, b)}
                        fill="none"
                        stroke={on ? "var(--heat-2)" : dim ? "var(--border-subtle)" : "var(--border-strong)"}
                        strokeWidth={on ? 2 : 1 + Math.min(2, e.sessions.size * 0.35)}
                        strokeOpacity={dim ? 0.5 : 1}
                        markerEnd={`url(#ag-arrow-${on ? "heat" : dim ? "dim" : "base"})`}
                      />
                    );
                  })}
                </svg>

                {graph.nodes.map((n) => {
                  const p = lay.pos.get(n.id)!;
                  const dim = lit && !lit.nodes.has(n.id);
                  const lane = LANES.find((l) => l.id === n.lane)!;
                  return (
                    <button
                      key={n.id}
                      data-node
                      onMouseEnter={() => setHover(n.id)}
                      onMouseLeave={() => setHover(null)}
                      onFocus={() => setHover(n.id)}
                      onBlur={() => setHover(null)}
                      onClick={() => setInspect(n)}
                      className={cn(
                        "absolute flex cursor-pointer items-center gap-2 rounded-[10px] border px-2.5 text-left transition-opacity",
                        n.heat ? "bg-[var(--heat-soft)]" : "bg-[var(--bg-surface)]",
                        dim && "opacity-30"
                      )}
                      style={{
                        left: p.x,
                        top: p.y,
                        width: NW,
                        height: NH,
                        borderColor: n.lane === "session" ? riskColor(n.risk) : n.heat ? "color-mix(in srgb, var(--heat-2) 45%, transparent)" : "var(--border-strong)",
                        boxShadow: n.lane === "session" ? `inset 3px 0 0 ${riskColor(n.risk)}` : undefined,
                      }}
                      title={`${n.title} (${n.sub})`}
                    >
                      <lane.icon className={cn("h-3.5 w-3.5 shrink-0", n.heat ? "text-[var(--heat-2)]" : "text-[var(--accent-primary)]")} />
                      <span className="min-w-0 flex-1">
                        <span className={cn("block truncate text-[12.5px] font-medium", (n.lane === "origin" || n.lane === "session") && "font-mono text-[12px]")}>
                          {n.title}
                        </span>
                        <span className="block truncate text-[11px] text-[var(--text-muted)]">{n.sub}</span>
                      </span>
                      {n.lane === "session" && (
                        <span className="tabular text-[12px] font-semibold" style={{ color: riskColor(n.risk) }}>
                          {n.risk}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Controls */}
          <div className="absolute right-3 bottom-3 flex flex-col overflow-hidden rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
            <Button size="sm" variant="ghost" className="rounded-none" aria-label="Zoom in" onClick={() => zoom(1.2)}>
              <Plus className="h-3.5 w-3.5" />
            </Button>
            <Button size="sm" variant="ghost" className="rounded-none" aria-label="Zoom out" onClick={() => zoom(1 / 1.2)}>
              <Minus className="h-3.5 w-3.5" />
            </Button>
            <Button size="sm" variant="ghost" className="rounded-none" aria-label="Fit to screen" onClick={fit}>
              <Maximize2 className="h-3.5 w-3.5" />
            </Button>
          </div>
          <div className="pointer-events-none absolute bottom-3 left-3 rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-surface)]/90 px-2.5 py-1.5 text-[11.5px] text-[var(--text-muted)]">
            {graph.nodes.length} nodes, {graph.edges.length} links. Click a node for details, drag to pan, Ctrl+scroll to zoom.
          </div>
        </Card>
      </div>

      <NodeInspector node={inspect} onClose={() => setInspect(null)} events={events} alerts={alerts} onFocusSession={setFocus} />
    </div>
  );
}
