import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../../lib/api";
import { apiTime } from "../../lib/time";
import type { TelemetryEvent } from "../../types";

const MINUTES = 60;
const SEVERITY_WEIGHT: Record<string, number> = { low: 1, medium: 2, high: 4, critical: 7 };

/**
 * Adversary heat ribbon: one cell per minute for the last hour, filled from the warm ramp by how much hostile
 * activity hit the deception fabric in that minute. Cool chrome everywhere else, so heat only ever means "them".
 */
export function HeatRibbon({ liveEvents, onOpen }: { liveEvents: TelemetryEvent[]; onOpen: () => void }) {
  const { data: events = [] } = useQuery({
    queryKey: ["telemetry-events", "ribbon"],
    queryFn: () => apiFetch<TelemetryEvent[]>("/telemetry/events?limit=500"),
    refetchInterval: 60_000,
  });
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);

  const { cells, total, peak, fingerprinted } = useMemo(() => {
    const seen = new Set<string>();
    const buckets = Array.from({ length: MINUTES }, () => ({ score: 0, count: 0, agent: false }));
    let fp = 0;
    for (const ev of [...liveEvents, ...events]) {
      if (seen.has(ev.event_id)) continue;
      seen.add(ev.event_id);
      const ageMin = Math.floor((now - apiTime(ev.occurred_at)) / 60_000);
      if (ageMin < 0 || ageMin >= MINUTES) continue;
      const b = buckets[MINUTES - 1 - ageMin];
      b.score += SEVERITY_WEIGHT[ev.severity] ?? 1;
      b.count += 1;
      if ((ev.agent_signature_hits?.length ?? 0) > 0) {
        b.agent = true;
        fp += 1;
      }
    }
    const max = Math.max(1, ...buckets.map((b) => b.score));
    return {
      cells: buckets.map((b) => ({ ...b, level: b.score / max })),
      total: buckets.reduce((a, b) => a + b.count, 0),
      peak: max,
      fingerprinted: fp,
    };
  }, [events, liveEvents, now]);

  const summary =
    total === 0
      ? "No hostile activity in the last hour"
      : `${total} hit${total === 1 ? "" : "s"} in the last hour${fingerprinted ? `, ${fingerprinted} by AI agents` : ""}`;

  return (
    <button
      onClick={onOpen}
      className="group flex w-full cursor-pointer items-center gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-6 py-2 text-left"
      title="Adversary activity per minute, last 60 minutes. Open detections."
      aria-label={`Adversary activity: ${summary}. Open detections.`}
    >
      <span className="hidden w-60 shrink-0 truncate text-[12.5px] text-[var(--text-muted)] group-hover:text-[var(--text-primary)] md:block">
        {summary}
      </span>
      <div className="flex h-3.5 flex-1 items-stretch gap-[2px]" aria-hidden>
        {cells.map((c, i) => (
          <span
            key={i}
            className="flex-1 rounded-[2px]"
            style={
              c.count === 0
                ? { background: "var(--bg-elevated)" }
                : {
                    background: `color-mix(in srgb, ${
                      c.level > 0.66 ? "var(--heat-3)" : c.level > 0.33 ? "var(--heat-2)" : "var(--heat-1)"
                    } ${Math.round(35 + c.level * 65)}%, transparent)`,
                    boxShadow: c.agent ? "inset 0 -2px 0 var(--heat-3)" : undefined,
                  }
            }
            title={c.count ? `${MINUTES - 1 - i} min ago: ${c.count} interaction(s)${c.agent ? ", AI agent fingerprint" : ""}` : undefined}
          />
        ))}
      </div>
      <span className="tabular hidden w-14 shrink-0 text-right text-[12px] text-[var(--text-muted)] sm:block">
        {total ? `peak ${peak}` : "60 min"}
      </span>
    </button>
  );
}
