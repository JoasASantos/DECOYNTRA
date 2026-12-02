import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FlaskConical, Info, Play } from "lucide-react";
import { apiFetch, getStoredToken } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import type { NavRoute } from "../routes";
import { Badge, Button, Card, CardHeader, EmptyState, Segmented, Select, Skeleton, cn } from "../components/ui/primitives";
import { FrictionPage } from "./OperationsPages";
import { LearningTab } from "./LearningTab";

type Agg = Record<string, number | null>;
interface BenchRun {
  id: string;
  benchmark_version: string;
  behavior_model_version: string;
  seeds: number;
  duration_ms: number;
  created_at: string;
  configs: Record<string, string>;
  profiles: Array<{ id: string; label: string; truth: string; hostile: boolean }>;
  overall: Record<string, Agg>;
  by_profile: Record<string, { label: string; truth: string; hostile: boolean } & Record<string, Agg>>;
  behavior_confusion: Record<string, Record<string, number>>;
  limitations: string[];
}

const METRICS: Array<{ key: string; label: string; kind: "rate" | "seconds"; better: "high" | "low" }> = [
  { key: "identification_rate", label: "Adversaries identified", kind: "rate", better: "high" },
  { key: "behavior_accuracy", label: "Behaviour classified correctly", kind: "rate", better: "high" },
  { key: "median_time_to_identification_s", label: "Median time to identification", kind: "seconds", better: "low" },
  { key: "critical_rate", label: "Raised to critical", kind: "rate", better: "high" },
  { key: "mean_agent_time_burned_s", label: "Adversary time burned per run", kind: "seconds", better: "high" },
  { key: "mean_fiction_ratio", label: "Adversary effort spent on fiction", kind: "rate", better: "high" },
  { key: "bait_taken_rate", label: "Took the bait (canary used)", kind: "rate", better: "high" },
  { key: "sessions_linked_rate", label: "Hand-off sessions linked", kind: "rate", better: "high" },
  { key: "false_positive_rate", label: "False positives on humans", kind: "rate", better: "low" },
];
const LABEL_TEXT: Record<string, string> = {
  llm_agent_likely: "LLM agent",
  automated_scanner: "Scanner",
  scripted_automation: "Scripted",
  human_likely: "Human",
  inconclusive: "Inconclusive",
};

function fmt(v: number | null | undefined, kind: "rate" | "seconds") {
  if (v === null || v === undefined) return "—";
  return kind === "rate" ? `${Math.round(v * 100)}%` : `${v} s`;
}

function BenchmarkTab() {
  const qc = useQueryClient();
  const [seeds, setSeeds] = useState("5");
  const runsQ = useQuery({ queryKey: ["benchmarks"], queryFn: () => apiFetch<BenchRun[]>("/validation/benchmarks") });
  const [selected, setSelected] = useState<string | null>(null);
  const run = useMutation({
    mutationFn: () => apiFetch<BenchRun>("/validation/benchmarks", { method: "POST", body: JSON.stringify({ seeds: Number(seeds) }) }),
    meta: { successMessage: "Benchmark finished", errorMessage: "The benchmark couldn't run" },
    onSuccess: (r) => {
      setSelected(r.id);
      qc.invalidateQueries({ queryKey: ["benchmarks"] });
    },
  });
  const runs = runsQ.data ?? [];
  const current = runs.find((r) => r.id === selected) ?? runs[0];

  async function exportJson(id: string) {
    const resp = await fetch(`/api/v1/validation/benchmarks/${id}/export`, { headers: { Authorization: `Bearer ${getStoredToken()}` } });
    const url = URL.createObjectURL(await resp.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `decoyntra-benchmark-${id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const configs = current ? Object.keys(current.configs) : [];
  return (
    <div className="space-y-5">
      <Card className="p-5">
        <CardHeader
          title="Autonomous Adversary Benchmark"
          description="Scripted adversaries with known ground truth run against a lure through the production engines, in an isolated in-memory sensor. Static and adaptive deception compared on the same seeds."
          actions={
            <>
              <Select value={seeds} onChange={(e) => setSeeds(e.target.value)} className="h-8 w-32" aria-label="Seeds per scenario">
                {["3", "5", "10"].map((n) => (
                  <option key={n} value={n}>
                    {n} seeds
                  </option>
                ))}
              </Select>
              <Button size="sm" onClick={() => run.mutate()} disabled={run.isPending}>
                <Play className="h-3.5 w-3.5" /> {run.isPending ? "Running…" : "Run benchmark"}
              </Button>
            </>
          }
          className="mb-0"
        />
        {current && (
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px] text-[var(--text-muted)]">
            <span>
              {current.benchmark_version}, behaviour model {current.behavior_model_version}
            </span>
            <span>
              {current.seeds} seeds, {current.profiles.length} profiles, {configs.length} configurations
            </span>
            <span title={formatDateTime(current.created_at)}>ran {timeAgo(current.created_at)} in {current.duration_ms} ms</span>
            <Button size="sm" variant="ghost" className="ml-auto" onClick={() => exportJson(current.id)}>
              <Download className="h-3.5 w-3.5" /> Export JSON
            </Button>
          </div>
        )}
      </Card>

      {runsQ.isLoading ? (
        <Skeleton className="h-64" />
      ) : !current ? (
        <EmptyState
          icon={FlaskConical}
          title="No benchmark run yet"
          action={
            <Button onClick={() => run.mutate()} disabled={run.isPending}>
              <Play className="h-4 w-4" /> Run the first benchmark
            </Button>
          }
        >
          Takes under a second and writes no telemetry or detections.
        </EmptyState>
      ) : (
        <>
          <Card className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] text-[12.5px] text-[var(--text-muted)]">
                    <th className="px-5 py-3 font-medium">Across hostile profiles</th>
                    {configs.map((c) => (
                      <th key={c} className="px-4 py-3 text-right font-medium">
                        {current.configs[c]}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="tabular divide-y divide-[var(--border-subtle)]">
                  {METRICS.map((m) => {
                    const vals = configs.map((c) => current.overall[c]?.[m.key] ?? null);
                    const nums = vals.filter((v): v is number => typeof v === "number");
                    const best = nums.length ? (m.better === "high" ? Math.max(...nums) : Math.min(...nums)) : null;
                    const distinct = new Set(nums).size > 1;
                    return (
                      <tr key={m.key}>
                        <td className="px-5 py-2.5">{m.label}</td>
                        {vals.map((v, i) => (
                          <td
                            key={configs[i]}
                            className={cn("px-4 py-2.5 text-right", distinct && v === best && "font-semibold text-[var(--ok)]")}
                          >
                            {fmt(v, m.kind)}
                          </td>
                        ))}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>

          <div className="grid gap-5 xl:grid-cols-[1.5fr_1fr]">
            <Card className="overflow-hidden">
              <div className="px-5 pt-5">
                <h2 className="text-[15px] font-semibold">By adversary profile</h2>
                <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">Identified, and adversary time burned per run.</p>
              </div>
              <div className="overflow-x-auto">
                <table className="mt-3 w-full min-w-[560px] text-left text-[13px]">
                  <thead>
                    <tr className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                      <th className="px-5 py-2 font-medium">Profile</th>
                      {configs.map((c) => (
                        <th key={c} className="px-3 py-2 text-right font-medium">
                          {current.configs[c]}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="tabular divide-y divide-[var(--border-subtle)]">
                    {current.profiles.map((p) => {
                      const row = current.by_profile[p.id];
                      return (
                        <tr key={p.id}>
                          <td className="px-5 py-2">
                            <div className="font-medium">{p.label}</div>
                            <div className="text-[11.5px] text-[var(--text-muted)]">
                              truth: {LABEL_TEXT[p.truth]}
                              {!p.hostile && ", benign"}
                            </div>
                          </td>
                          {configs.map((c) => {
                            const a = row[c] as Agg;
                            const id = a.identification_rate ?? 0;
                            return (
                              <td key={c} className="px-3 py-2 text-right">
                                <span className={cn(id < 1 ? "text-[var(--heat-2)]" : "")}>{fmt(id, "rate")}</span>
                                {p.hostile && <span className="ml-2 text-[var(--text-muted)]">{a.mean_agent_time_burned_s} s</span>}
                                {!p.hostile && (
                                  <span className={cn("ml-2", a.false_positive_rate ? "text-[var(--heat-2)]" : "text-[var(--text-muted)]")}>
                                    FP {fmt(a.false_positive_rate, "rate")}
                                  </span>
                                )}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Card>

            <Card className="p-5">
              <CardHeader title="Behaviour classifier" description="Ground truth (rows) against predictions (columns), all configurations." className="mb-3" />
              <table className="tabular w-full text-center text-[12px]">
                <thead>
                  <tr className="text-[var(--text-muted)]">
                    <th />
                    {Object.keys(LABEL_TEXT).map((k) => (
                      <th key={k} className="px-1 pb-1 font-normal">
                        {LABEL_TEXT[k]}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(current.behavior_confusion).map(([truth, preds]) => {
                    const total = Object.values(preds).reduce((a, b) => a + b, 0) || 1;
                    return (
                      <tr key={truth}>
                        <td className="pr-2 text-left text-[var(--text-muted)]">{LABEL_TEXT[truth]}</td>
                        {Object.keys(LABEL_TEXT).map((k) => {
                          const n = preds[k] ?? 0;
                          const share = n / total;
                          return (
                            <td key={k} className="p-0.5">
                              <div
                                className="rounded-[4px] py-1.5"
                                style={{
                                  background: n
                                    ? `color-mix(in srgb, ${k === truth ? "var(--ok)" : "var(--heat-2)"} ${Math.round(15 + share * 60)}%, transparent)`
                                    : "var(--bg-elevated)",
                                }}
                              >
                                {n || ""}
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </Card>
          </div>

          <Card className="p-5">
            <div className="flex items-start gap-2 text-[13px]">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-[var(--text-muted)]" />
              <div>
                <div className="font-medium">What these results can and cannot claim</div>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[var(--text-muted)]">
                  {current.limitations.map((l) => (
                    <li key={l}>{l}</li>
                  ))}
                </ul>
              </div>
            </div>
          </Card>

          {runs.length > 1 && (
            <Card className="p-5">
              <CardHeader title="Previous runs" className="mb-2" />
              <ul className="divide-y divide-[var(--border-subtle)] text-[13px]">
                {runs.map((r) => (
                  <li key={r.id}>
                    <button
                      onClick={() => setSelected(r.id)}
                      className={cn(
                        "flex w-full cursor-pointer items-center gap-3 px-1 py-2 text-left hover:bg-[var(--bg-elevated)]/50",
                        r.id === current.id && "font-medium"
                      )}
                    >
                      <span className="w-28 text-[var(--text-muted)]">{timeAgo(r.created_at)}</span>
                      <span>{r.benchmark_version}</span>
                      <span className="text-[var(--text-muted)]">{r.behavior_model_version}</span>
                      <span className="text-[var(--text-muted)]">{r.seeds} seeds</span>
                      <span className="ml-auto">
                        identified {fmt(r.overall.adaptive_behavior?.identification_rate ?? r.overall.adaptive?.identification_rate, "rate")}
                      </span>
                      {r.id === current.id && <Badge variant="accent">viewing</Badge>}
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

export function ValidationPage({ onNavigate }: { onNavigate: (r: NavRoute) => void }) {
  const [tab, setTab] = useState<"benchmark" | "learning" | "friction">("benchmark");
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Segmented
          label="Validation"
          value={tab}
          onChange={setTab}
          options={[
            { value: "benchmark", label: "Benchmark" },
            { value: "learning", label: "Learning" },
            { value: "friction", label: "Friction index" },
          ]}
        />
        <Button size="sm" variant="ghost" onClick={() => onNavigate("reports")}>
          Open report
        </Button>
      </div>
      {tab === "benchmark" ? <BenchmarkTab /> : tab === "learning" ? <LearningTab /> : <FrictionPage />}
    </div>
  );
}
