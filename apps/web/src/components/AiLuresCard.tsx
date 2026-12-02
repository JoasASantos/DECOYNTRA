import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../lib/api";
import { timeAgo } from "../lib/time";
import type { AiLureSummary } from "../types";
import { SessionTimeline } from "./SessionTimeline";
import { Card, CardHeader, Modal } from "./ui/primitives";

const INTENT: Record<string, string> = {
  credentials: "Find credentials", exfiltration: "Extract data", privilege: "Gain admin", recon: "Map services", other: "Other",
};

function Bars({ title, rows, label }: { title: string; rows: Array<[string, number]>; label?: (k: string) => string }) {
  const max = Math.max(1, ...rows.map(([, n]) => n));
  return (
    <div>
      <div className="mb-1.5 text-[12px] text-[var(--text-muted)]">{title}</div>
      {rows.length === 0 ? (
        <div className="text-[12.5px] text-[var(--text-muted)]">None yet</div>
      ) : (
        <ul className="space-y-1">
          {rows.slice(0, 5).map(([k, n]) => (
            <li key={k} className="grid grid-cols-[1fr_auto] items-center gap-2 text-[12.5px]">
              <div className="relative overflow-hidden rounded bg-[var(--bg-elevated)] px-2 py-0.5">
                <div className="absolute inset-y-0 left-0 bg-[var(--heat-2)]/20" style={{ width: `${(n / max) * 100}%` }} />
                <span className="relative truncate font-mono">{label ? label(k) : k}</span>
              </div>
              <span className="tabular w-6 text-right">{n}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** What agents did on the decoy LLM API and MCP server. */
export function AiLuresCard() {
  const q = useQuery({ queryKey: ["ai-lure-summary"], queryFn: () => apiFetch<AiLureSummary>("/intel/ai-lures/summary"), refetchInterval: 30_000 });
  const [open, setOpen] = useState<string | null>(null);
  const d = q.data;
  return (
    <Card className="p-5">
      <CardHeader
        title="AI lures"
        description="Agents that found the decoy LLM API or MCP server: what they asked for and which tools they called."
        className="mb-3"
      />
      {!d || d.sessions === 0 ? (
        <p className="text-[13px] text-[var(--text-muted)]">
          No agent has used an AI lure yet. Deploy the Internal LLM API or MCP lure from the deception fabric.
        </p>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap gap-x-5 gap-y-1 text-[13px]">
            <span><b className="tabular text-[18px]">{d.sessions}</b> <span className="text-[var(--text-muted)]">sessions</span></span>
            <span><b className="tabular text-[18px]">{d.prompts}</b> <span className="text-[var(--text-muted)]">prompts</span></span>
            <span><b className="tabular text-[18px]">{d.mcp_calls}</b> <span className="text-[var(--text-muted)]">MCP calls</span></span>
          </div>
          <div className="grid gap-5 md:grid-cols-3">
            <Bars title="Tools called" rows={d.tools_called} />
            <Bars title="Prompt intent" rows={d.prompt_intents} label={(k) => INTENT[k] ?? k} />
            <Bars title="MCP clients" rows={d.mcp_clients} />
          </div>
          <div className="mt-4 border-t border-[var(--border-subtle)] pt-3">
            <div className="mb-1.5 text-[12px] text-[var(--text-muted)]">Recent sessions</div>
            <ul className="divide-y divide-[var(--border-subtle)]">
              {d.recent_sessions.slice(0, 6).map((s) => (
                <li key={s.session_id}>
                  <button type="button" onClick={() => setOpen(s.session_id)}
                    className="grid w-full grid-cols-[1fr_auto] items-center gap-3 py-2 text-left text-[13px] hover:bg-[var(--bg-elevated)]/50">
                    <span className="min-w-0">
                      <span className="font-mono text-[12.5px]">{s.session_id}</span>
                      <span className="ml-2 text-[12px] text-[var(--text-muted)]">
                        {[s.prompts && `${s.prompts} prompts`, s.mcp_calls && `${s.mcp_calls} MCP calls`, s.tools.length && `tools: ${s.tools.join(", ")}`]
                          .filter(Boolean).join(", ")}
                      </span>
                    </span>
                    <span className="text-[12px] text-[var(--text-muted)]">{timeAgo(s.last_seen)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </>
      )}
      {open && (
        <Modal open onClose={() => setOpen(null)} size="lg" title="Agent session" description={open}>
          <SessionTimeline sessionId={open} />
        </Modal>
      )}
    </Card>
  );
}
