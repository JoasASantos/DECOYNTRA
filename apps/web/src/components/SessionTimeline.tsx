import { useQuery } from "@tanstack/react-query";
import { Bot, Globe, Wrench } from "lucide-react";
import { apiFetch } from "../lib/api";
import { formatDateTime } from "../lib/time";
import type { SessionTimelineData, TimelineStep } from "../types";
import { Skeleton, cn } from "./ui/primitives";

const KIND_ICON = { http: Globe, llm: Bot, mcp: Wrench } as const;
const DOT: Record<string, string> = { critical: "var(--heat-3)", high: "var(--heat-2)", medium: "var(--heat-1)" };

function Chip({ children, tone }: { children: React.ReactNode; tone?: "heat" | "ok" }) {
  return (
    <span className={cn("rounded-full border px-1.5 py-px text-[11px]",
      tone === "heat" ? "border-[var(--heat-2)]/40 text-[var(--heat-2)]" : tone === "ok" ? "border-[var(--ok)]/40 text-[var(--ok)]" : "border-[var(--border-subtle)] text-[var(--text-muted)]")}>
      {children}
    </span>
  );
}

function Step({ s }: { s: TimelineStep }) {
  const Icon = KIND_ICON[s.kind];
  return (
    <li className="relative text-[13px]">
      <span className="absolute top-1.5 -left-[21px] h-2 w-2 rounded-full ring-4 ring-[var(--bg-surface)]" style={{ background: DOT[s.severity] ?? "var(--border-strong)" }} />
      <div className="flex flex-wrap items-center gap-1.5">
        <Icon className="h-3.5 w-3.5 text-[var(--text-muted)]" aria-label={s.kind} />
        <span className={cn(s.kind === "http" && "font-mono text-[12.5px]")}>{s.action}</span>
        {s.followed_link && <Chip tone="heat">followed lure link</Chip>}
        {s.canary_reused && <Chip tone="heat">reused canary</Chip>}
        {s.tactics.includes("steer") && <Chip tone="ok">steered</Chip>}
        {s.tactics.includes("maze") && <Chip tone="ok">maze</Chip>}
        {s.canaries_issued > 0 && <Chip tone="ok">canary ×{s.canaries_issued}</Chip>}
        {s.delay_ms > 0 && <Chip tone="ok">tarpit {(s.delay_ms / 1000).toFixed(1)} s</Chip>}
      </div>
      {s.detail && <div className="mt-0.5 line-clamp-2 text-[12.5px] text-[var(--text-muted)]">{s.kind === "llm" ? `“${s.detail}”` : s.detail}</div>}
      {s.tools_declared.length > 0 && <div className="text-[12px] text-[var(--text-muted)]">Declared tools: {s.tools_declared.join(", ")}</div>}
      <div className="text-[11.5px] text-[var(--text-muted)]">{formatDateTime(s.at)}</div>
    </li>
  );
}

/** What one adversary session did, step by step, and how the fabric answered. */
export function SessionTimeline({ sessionId }: { sessionId: string }) {
  const q = useQuery({
    queryKey: ["session-timeline", sessionId],
    queryFn: () => apiFetch<SessionTimelineData>(`/sentinel/sessions/${encodeURIComponent(sessionId)}/timeline`),
  });
  if (q.isLoading) return <Skeleton className="h-24" />;
  if (!q.data) return <p className="text-[13px] text-[var(--text-muted)]">No events recorded for this session.</p>;
  const m = q.data.summary;
  const stats: Array<[string, string | number]> = [
    ["steps", m.steps], ["prompts", m.prompts], ["MCP calls", m.mcp_calls], ["links followed", m.followed_links],
    ["burned", `${m.time_burned_s} s`], ["canaries", m.canaries_issued],
  ];
  return (
    <div>
      <div className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-[12.5px]">
        {stats.map(([k, v]) => (
          <span key={k}><b className="tabular">{v}</b> <span className="text-[var(--text-muted)]">{k}</span></span>
        ))}
        {m.tools_called.length > 0 && <span className="text-[var(--heat-2)]">tools called: {m.tools_called.join(", ")}</span>}
      </div>
      <ol className="relative ml-1.5 max-h-[420px] space-y-3 overflow-y-auto border-l border-[var(--border-subtle)] pl-4">
        {q.data.steps.map((s, i) => <Step key={i} s={s} />)}
      </ol>
    </div>
  );
}
