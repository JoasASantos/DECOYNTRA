import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Brain, Download } from "lucide-react";
import { apiFetch, getStoredToken } from "../lib/api";
import { timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import { PendingChangeNote, announceIfRequested } from "../components/ChangeRequests";
import { Badge, type BadgeVariant, Button, Card, CardHeader, ConfirmDialog, Modal, Skeleton, cn } from "../components/ui/primitives";

const CLASS_TEXT: Record<string, string> = {
  llm_agent_likely: "AI agent", automated_scanner: "Scanner", scripted_automation: "Script", human_likely: "Human", inconclusive: "Unsure",
};
type Score = { n: number; accuracy: number | null; macro_f1: number | null; abstained: number };
type EvalPair = { model: Score; heuristic: Score };
interface ModelRow {
  id: string;
  version: string;
  status: "candidate" | "active" | "retired";
  recommend: boolean;
  reason: string;
  created_at: string;
  training: { train_counts: Record<string, number>; train_sources: { real: number; synthetic: number } };
  evaluation: { real: EvalPair; synthetic: EvalPair; basis: "real" | "synthetic" };
}
interface Overview {
  availability: { profiled_sessions: number; analyst_labelled: Record<string, number> };
  datasets: Array<{ id: string; version: string; rows: number; sha256: string; created_at: string; label_counts: Record<string, number> }>;
  models: ModelRow[];
  active_model: string | null;
}
type Confusion = Record<string, Record<string, number>>;
const STATUS: Record<ModelRow["status"], BadgeVariant> = { active: "success", candidate: "accent", retired: "neutral" };
const pct = (v: number | null | undefined) => (v == null ? "—" : `${Math.round(v * 100)}%`);

async function download(url: string, name: string) {
  const resp = await fetch(url, { headers: { Authorization: `Bearer ${getStoredToken()}` } });
  if (!resp.ok) return toast.error("Couldn't download", `HTTP ${resp.status}`);
  const href = URL.createObjectURL(await resp.blob());
  Object.assign(document.createElement("a"), { href, download: name }).click();
  URL.revokeObjectURL(href);
}

export function LearningTab() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["learning"], queryFn: () => apiFetch<Overview>("/learning") });
  const [synthetic, setSynthetic] = useState(true);
  const [confirm, setConfirm] = useState<{ m: ModelRow; action: "activate" | "retire" } | null>(null);
  const [inspect, setInspect] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["learning"] });

  const train = useMutation({
    mutationFn: () => apiFetch<ModelRow>("/learning/models", { method: "POST", body: JSON.stringify({ include_synthetic: synthetic }) }),
    meta: { errorMessage: "Couldn't train a model" },
    onSuccess: (m) => {
      toast.success(`${m.version} trained`, m.recommend ? "Beats the heuristic: review and activate." : "Not better than the heuristic yet.");
      refresh();
    },
  });
  const snapshot = useMutation({
    mutationFn: () => apiFetch<{ version: string; rows: number }>("/learning/datasets", { method: "POST" }),
    meta: { errorMessage: "Couldn't create the dataset" },
    onSuccess: (s) => {
      toast.success(`Dataset ${s.version}`, `${s.rows} anonymised sessions`);
      refresh();
    },
  });
  const setStatus = useMutation({
    mutationFn: ({ m, action }: { m: ModelRow; action: "activate" | "retire" }) => apiFetch(`/learning/models/${m.id}/${action}`, { method: "POST" }),
    meta: { errorMessage: "Couldn't change the model (administrators only)" },
    onSuccess: (r, v) => {
      qc.invalidateQueries({ queryKey: ["change-requests"] });
      if (announceIfRequested(r)) { setConfirm(null); return; }
      toast.success(v.action === "activate" ? `${v.m.version} is live` : `${v.m.version} retired`,
        v.action === "activate" ? "New sessions are classified by the learned model." : "Live classification uses the heuristic again.");
      setConfirm(null);
      refresh();
    },
  });

  if (q.isLoading || !q.data) return <Skeleton className="h-64" />;
  const d = q.data;
  const labelled = Object.values(d.availability.analyst_labelled).reduce((a, b) => a + b, 0);

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <Brain className="mt-0.5 h-5 w-5 text-[var(--accent-primary)]" />
            <div>
              <h2 className="text-[15px] font-semibold">Adversarial learning</h2>
              <p className="mt-0.5 max-w-[70ch] text-[13px] text-[var(--text-muted)]">
                Learn the behaviour classifier from sessions analysts labelled and from benchmark ground truth. A model goes live only when an
                administrator activates it; the heuristic stays as its explanation.
              </p>
            </div>
          </div>
          <div className="text-right">
            <div className="text-[12px] text-[var(--text-muted)]">Live classification</div>
            <div className="text-[15px] font-semibold">{d.active_model ?? "Heuristic"}</div>
          </div>
        </div>
        <div className="mt-4 grid gap-3 sm:grid-cols-5">
          <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-3 py-2">
            <div className="text-[12px] text-[var(--text-muted)]">Profiled sessions</div>
            <div className="tabular text-[18px] font-semibold">{d.availability.profiled_sessions}</div>
          </div>
          {Object.entries(d.availability.analyst_labelled).map(([c, n]) => (
            <div key={c} className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)] px-3 py-2">
              <div className="text-[12px] text-[var(--text-muted)]">Labelled: {CLASS_TEXT[c]}</div>
              <div className={cn("tabular text-[18px] font-semibold", n < 5 && "text-[var(--text-muted)]")}>{n}</div>
            </div>
          ))}
        </div>
        <PendingChangeNote kind="model_activate" />
        {labelled < 20 && (
          <p className="mt-3 text-[12.5px] text-[var(--text-muted)]">
            Few analyst labels yet: models are evaluated on benchmark sessions. Confirm or correct behaviour on detections to build a real holdout.
          </p>
        )}
      </Card>

      <Card className="p-5">
        <CardHeader
          title="Models"
          description="Each candidate is compared with the heuristic on sessions it never saw. Abstaining counts as a miss."
          actions={
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-2 text-[13px]">
                <input type="checkbox" checked={synthetic} onChange={(e) => setSynthetic(e.target.checked)} />
                Include benchmark sessions
              </label>
              <Button onClick={() => train.mutate()} disabled={train.isPending}>{train.isPending ? "Training…" : "Train model"}</Button>
            </div>
          }
        />
        {d.models.length === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">No models yet. Train one to compare it with the heuristic.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead>
                <tr className="border-y border-[var(--border-subtle)] text-[12px] text-[var(--text-muted)]">
                  <th className="py-2 pr-3 font-medium">Model</th>
                  <th className="px-3 py-2 font-medium">Trained on</th>
                  <th className="px-3 py-2 text-right font-medium">Macro-F1</th>
                  <th className="px-3 py-2 text-right font-medium">Heuristic</th>
                  <th className="px-3 py-2 font-medium">Holdout</th>
                  <th className="sticky right-0 bg-[var(--bg-surface)] py-2 pl-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {d.models.map((m) => {
                  const ev = m.evaluation[m.evaluation.basis];
                  const better = (ev.model.macro_f1 ?? 0) > (ev.heuristic.macro_f1 ?? 0);
                  return (
                    <tr key={m.id}>
                      <td className="py-2.5 pr-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono">{m.version}</span>
                          <Badge variant={STATUS[m.status]} className="capitalize">{m.status}</Badge>
                          {m.recommend && m.status === "candidate" && <Badge variant="success">Recommended</Badge>}
                        </div>
                        <div className="mt-0.5 max-w-[46ch] text-[12px] text-[var(--text-muted)]">{m.reason}</div>
                      </td>
                      <td className="px-3 py-2.5 text-[12.5px]">
                        {m.training.train_sources.real} labelled, {m.training.train_sources.synthetic} benchmark
                        <div className="text-[12px] text-[var(--text-muted)]">{timeAgo(m.created_at)}</div>
                      </td>
                      <td className={cn("tabular px-3 py-2.5 text-right font-semibold", better && "text-[var(--ok)]")}>{pct(ev.model.macro_f1)}</td>
                      <td className="tabular px-3 py-2.5 text-right text-[var(--text-muted)]">{pct(ev.heuristic.macro_f1)}</td>
                      <td className="px-3 py-2.5 text-[12.5px]">
                        {ev.model.n} {m.evaluation.basis === "real" ? "labelled" : "benchmark"} sessions
                      </td>
                      <td className="sticky right-0 bg-[var(--bg-surface)] py-2.5 pl-3 text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" onClick={() => setInspect(m.id)}>Evaluation</Button>
                        {m.status !== "active" ? (
                          <Button size="sm" variant="ghost" onClick={() => setConfirm({ m, action: "activate" })}>Activate</Button>
                        ) : (
                          <Button size="sm" variant="ghost" onClick={() => setConfirm({ m, action: "retire" })}>Retire</Button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card className="p-5">
        <CardHeader
          title="Datasets"
          description="Versioned, anonymised snapshots for research: hashed session keys, behaviour features, labels and what the deception did. No addresses, user agents, paths or prompts."
          actions={<Button variant="secondary" onClick={() => snapshot.mutate()} disabled={snapshot.isPending}>Create snapshot</Button>}
        />
        {d.datasets.length === 0 ? (
          <p className="text-[13px] text-[var(--text-muted)]">No snapshots yet.</p>
        ) : (
          <ul className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
            {d.datasets.map((s) => (
              <li key={s.id} className="grid grid-cols-[1fr_auto] items-center gap-3 py-2.5 text-[13px]">
                <div>
                  <span className="font-mono">{s.version}</span>
                  <span className="ml-2 text-[var(--text-muted)]">{s.rows} sessions, {timeAgo(s.created_at)}</span>
                  <div className="font-mono text-[11.5px] text-[var(--text-muted)]" title={s.sha256}>sha256 {s.sha256.slice(0, 16)}…</div>
                </div>
                <Button size="sm" variant="ghost" onClick={() => download(`/api/v1/learning/datasets/${s.id}/export`, `decoyntra-${s.version}.jsonl`)}>
                  <Download className="h-3.5 w-3.5" /> JSONL
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Card>

      <ConfirmDialog
        open={!!confirm}
        onClose={() => setConfirm(null)}
        onConfirm={() => confirm && setStatus.mutate(confirm)}
        title={confirm?.action === "activate" ? `Make ${confirm?.m.version} live?` : `Retire ${confirm?.m.version}?`}
        confirmLabel={confirm?.action === "activate" ? "Activate" : "Retire"}
        busy={setStatus.isPending}
      >
        {confirm?.action === "activate"
          ? `New and updated sessions will be classified by this model; detections, the autopilot and placement use its labels. ${confirm.m.reason}`
          : "Live classification goes back to the heuristic. The model stays in the registry."}
      </ConfirmDialog>
      {inspect && <EvaluationModal id={inspect} onClose={() => setInspect(null)} />}
    </div>
  );
}

function EvaluationModal({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({
    queryKey: ["learning-model", id],
    queryFn: () => apiFetch<{ version: string; evaluation: Record<string, { model: { confusion: Confusion; n: number }; heuristic: { confusion: Confusion } } | string> }>(`/learning/models/${id}`),
  });
  const ev = q.data?.evaluation;
  const basis = (ev?.basis as string) ?? "synthetic";
  const pair = ev?.[basis] as { model: { confusion: Confusion; n: number }; heuristic: { confusion: Confusion } } | undefined;
  const cols = ["llm_agent_likely", "automated_scanner", "scripted_automation", "human_likely", "inconclusive"];
  const Matrix = ({ title, c }: { title: string; c: Confusion }) => (
    <div>
      <div className="mb-1.5 text-[12.5px] font-medium">{title}</div>
      <table className="w-full text-[12px]">
        <thead>
          <tr className="text-[var(--text-muted)]">
            <th className="py-1 text-left font-normal">Truth ↓ / predicted →</th>
            {cols.map((k) => <th key={k} className="py-1 text-right font-normal">{CLASS_TEXT[k]}</th>)}
          </tr>
        </thead>
        <tbody className="tabular">
          {Object.entries(c).map(([t, row]) => (
            <tr key={t}>
              <td className="py-0.5">{CLASS_TEXT[t]}</td>
              {cols.map((k) => (
                <td key={k} className={cn("py-0.5 text-right", row[k] && (k === t ? "font-semibold text-[var(--ok)]" : "text-[var(--heat-2)]"))}>{row[k] || "·"}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
  return (
    <Modal open onClose={onClose} size="lg" title={q.data ? `${q.data.version} evaluation` : "Evaluation"}
      description={pair ? `${pair.model.n} ${basis === "real" ? "analyst-labelled" : "benchmark"} sessions held out from training.` : undefined}>
      {!pair ? <Skeleton className="h-40" /> : (
        <div className="space-y-5">
          <Matrix title="Learned model" c={pair.model.confusion} />
          <Matrix title="Heuristic (same sessions)" c={pair.heuristic.confusion} />
        </div>
      )}
    </Modal>
  );
}
