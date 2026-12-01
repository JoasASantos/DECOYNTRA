import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, FileCode2, GitPullRequest, RefreshCw, Search } from "lucide-react";
import { BrandLogo } from "../components/ui/BrandLogo";
import { apiFetch } from "../lib/api";
import { formatDateTime, timeAgo } from "../lib/time";
import { toast } from "../lib/toast";
import type { CodePlacement, DeceptionAsset, LiveConnector } from "../types";
import { Badge, Button, Card, EmptyState, ErrorState, Input, Modal, Select, Skeleton, cn } from "../components/ui/primitives";

type Kind = { kind: string; label: string; default_path: string; description: string };
type Repo = { full_name: string; default_branch: string; private: boolean; pushed_at: string | null; can_push: boolean };

const STATUS: Record<CodePlacement["status"], { label: string; tone: "success" | "warning" | "neutral" | "critical" | "planned" }> = {
  pending: { label: "Pending", tone: "neutral" },
  pr_open: { label: "PR open", tone: "warning" },
  merged: { label: "Live in repo", tone: "success" },
  closed: { label: "PR closed", tone: "planned" },
  failed: { label: "Failed", tone: "critical" },
};

function PlantModal({ onClose, githubs, lures }: { onClose: () => void; githubs: LiveConnector[]; lures: DeceptionAsset[] }) {
  const qc = useQueryClient();
  const [connectorId, setConnectorId] = useState(githubs[0]?.id ?? "");
  const [repo, setRepo] = useState("");
  const [filter, setFilter] = useState("");
  const [kind, setKind] = useState("env_file");
  const [path, setPath] = useState("");
  const [lureId, setLureId] = useState(lures[0]?.id ?? "");

  const kinds = useQuery({ queryKey: ["code-deception-kinds"], queryFn: () => apiFetch<Kind[]>("/code-deception/kinds"), staleTime: Infinity });
  const repos = useQuery({
    queryKey: ["github-repos", connectorId],
    queryFn: () => apiFetch<Repo[]>(`/code-deception/connectors/${connectorId}/repositories`),
    enabled: !!connectorId,
    retry: false,
  });
  const body = { connector_id: connectorId, repository: repo, kind, path: path || null, lure_asset_id: lureId };
  const preview = useQuery({
    queryKey: ["code-deception-preview", kind, path, lureId],
    queryFn: () =>
      apiFetch<{ path: string; content: string; lure_url: string }>("/code-deception/preview", { method: "POST", body: JSON.stringify(body) }),
    enabled: !!connectorId && !!lureId,
  });
  const plant = useMutation({
    mutationFn: () => apiFetch<CodePlacement>("/code-deception/placements", { method: "POST", body: JSON.stringify(body) }),
    meta: { errorMessage: "Couldn't open the pull request" },
    onSuccess: (p) => {
      toast.success("Pull request opened", `${p.repository} #${p.pr_number}`);
      qc.invalidateQueries({ queryKey: ["code-placements"] });
      onClose();
    },
  });
  const visibleRepos = (repos.data ?? []).filter((r) => !filter || r.full_name.toLowerCase().includes(filter.toLowerCase()));
  const defaultPath = kinds.data?.find((k) => k.kind === kind)?.default_path;

  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={
        <span className="flex items-center gap-2.5">
          <BrandLogo brand="github" fallback="GH" size="sm" /> Plant a decoy
        </span>
      }
      description="Opens a pull request with a decoy file. Nothing is pushed to the default branch."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => plant.mutate()} disabled={!repo || !lureId || plant.isPending}>
            <GitPullRequest className="h-3.5 w-3.5" /> {plant.isPending ? "Opening…" : "Open pull request"}
          </Button>
        </>
      }
    >
      <div className="grid gap-5 lg:grid-cols-[1fr_1.1fr]">
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <label className="space-y-1">
              <span className="text-[12.5px] text-[var(--text-muted)]">GitHub connection</span>
              <Select value={connectorId} onChange={(e) => { setConnectorId(e.target.value); setRepo(""); }}>
                {githubs.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </Select>
            </label>
            <label className="space-y-1">
              <span className="text-[12.5px] text-[var(--text-muted)]">Points at lure</span>
              <Select value={lureId} onChange={(e) => setLureId(e.target.value)}>
                {lures.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.name}
                  </option>
                ))}
              </Select>
            </label>
          </div>

          <div className="space-y-1">
            <span className="text-[12.5px] text-[var(--text-muted)]">Repository</span>
            {repos.error ? (
              <Input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="owner/name" className="font-mono text-[12.5px]" />
            ) : (
              <div className="rounded-[var(--radius-inner)] border border-[var(--border-subtle)]">
                <div className="relative border-b border-[var(--border-subtle)]">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
                  <input
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    placeholder="Filter repositories"
                    className="h-8 w-full bg-transparent pr-2 pl-8 text-[13px] outline-none"
                    aria-label="Filter repositories"
                  />
                </div>
                <ul className="max-h-40 overflow-y-auto py-1" role="listbox" aria-label="Repositories">
                  {repos.isLoading && <li className="px-3 py-2 text-[12.5px] text-[var(--text-muted)]">Loading repositories…</li>}
                  {visibleRepos.map((r) => (
                    <li key={r.full_name}>
                      <button
                        role="option"
                        aria-selected={repo === r.full_name}
                        disabled={!r.can_push}
                        onClick={() => setRepo(r.full_name)}
                        title={r.can_push ? undefined : "The token can't push to this repository"}
                        className={cn(
                          "flex w-full cursor-pointer items-center gap-2 px-3 py-1.5 text-left text-[13px] disabled:cursor-not-allowed disabled:opacity-40",
                          repo === r.full_name ? "bg-[var(--accent-soft)]" : "hover:bg-[var(--bg-elevated)]"
                        )}
                      >
                        <span className="flex-1 truncate font-mono text-[12.5px]">{r.full_name}</span>
                        {r.private && <Badge>private</Badge>}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="space-y-1">
            <span className="text-[12.5px] text-[var(--text-muted)]">Decoy</span>
            <div className="grid gap-1.5" role="radiogroup" aria-label="Decoy type">
              {kinds.data?.map((k) => (
                <button
                  key={k.kind}
                  role="radio"
                  aria-checked={kind === k.kind}
                  onClick={() => setKind(k.kind)}
                  className={cn(
                    "cursor-pointer rounded-[var(--radius-inner)] border px-3 py-2 text-left",
                    kind === k.kind ? "border-[var(--accent-primary)] bg-[var(--accent-soft)]" : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                  )}
                >
                  <div className="text-[13px] font-medium">{k.label}</div>
                  <div className="text-[12px] text-[var(--text-muted)]">{k.description}</div>
                </button>
              ))}
            </div>
          </div>
          <label className="block space-y-1">
            <span className="text-[12.5px] text-[var(--text-muted)]">File path</span>
            <Input value={path} onChange={(e) => setPath(e.target.value)} placeholder={defaultPath} className="font-mono text-[12.5px]" />
          </label>
        </div>

        <div className="min-w-0">
          <div className="mb-1 flex items-center justify-between text-[12.5px] text-[var(--text-muted)]">
            <span className="flex items-center gap-1.5">
              <FileCode2 className="h-3.5 w-3.5" /> {preview.data?.path ?? defaultPath}
            </span>
            <span>Canaries are minted on open</span>
          </div>
          {preview.isLoading ? (
            <Skeleton className="h-72" />
          ) : preview.error ? (
            <ErrorState error={preview.error} />
          ) : (
            <pre className="h-80 overflow-auto rounded-[var(--radius-inner)] border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-[11.5px] leading-5">
              {preview.data?.content}
            </pre>
          )}
        </div>
      </div>
    </Modal>
  );
}

export function CodeDeceptionPage() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const placementsQ = useQuery({ queryKey: ["code-placements"], queryFn: () => apiFetch<CodePlacement[]>("/code-deception/placements") });
  const connectorsQ = useQuery({ queryKey: ["live-connectors"], queryFn: () => apiFetch<LiveConnector[]>("/connectors") });
  const assetsQ = useQuery({ queryKey: ["mirage-assets"], queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets") });
  const githubs = (connectorsQ.data ?? []).filter((c) => c.connector_type === "github" && c.enabled);
  const lures = (assetsQ.data ?? []).filter((a) => a.lifecycle_status === "deployed");
  const placements = placementsQ.data ?? [];
  const sync = useMutation({
    mutationFn: (id: string) => apiFetch<CodePlacement>(`/code-deception/placements/${id}/sync`, { method: "POST" }),
    meta: { errorMessage: "Couldn't refresh the pull request" },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["code-placements"] }),
  });

  const stats = useMemo(
    () => ({
      repos: new Set(placements.map((p) => p.repository)).size,
      live: placements.filter((p) => p.status === "merged").length,
      open: placements.filter((p) => p.status === "pr_open").length,
      uses: placements.reduce((n, p) => n + p.canary_uses, 0),
    }),
    [placements]
  );

  const blocked = githubs.length === 0 ? "connect" : lures.length === 0 ? "lure" : null;

  return (
    <div className="space-y-5">
      <Card className="grid grid-cols-2 divide-[var(--border-subtle)] sm:grid-cols-4 sm:divide-x">
        {[
          { label: "Repositories", value: stats.repos },
          { label: "Decoys live", value: stats.live, color: stats.live ? "var(--ok)" : undefined },
          { label: "Pull requests open", value: stats.open, color: stats.open ? "var(--heat-1)" : undefined },
          { label: "Times used", value: stats.uses, color: stats.uses ? "var(--heat-2)" : undefined },
        ].map((k) => (
          <div key={k.label} className="px-4 py-3">
            <div className="text-[12px] text-[var(--text-muted)]">{k.label}</div>
            <div className="tabular mt-0.5 text-[20px] font-semibold" style={{ color: k.color }}>
              {placementsQ.isLoading ? "—" : k.value}
            </div>
          </div>
        ))}
      </Card>

      <Card className="overflow-hidden">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-3">
          <h2 className="text-[14px] font-semibold">Decoys in code</h2>
          <Button size="sm" onClick={() => setOpen(true)} disabled={!!blocked}>
            <GitPullRequest className="h-3.5 w-3.5" /> Plant a decoy
          </Button>
        </div>
        {placementsQ.error ? (
          <ErrorState className="m-4" error={placementsQ.error} onRetry={() => placementsQ.refetch()} />
        ) : placementsQ.isLoading ? (
          <Skeleton className="m-4 h-24" />
        ) : blocked && placements.length === 0 ? (
          <EmptyState
            icon={GitPullRequest}
            className="m-4 border-0"
            title={blocked === "connect" ? "Connect GitHub first" : "Deploy a lure first"}
            action={
              <Button size="sm" variant="secondary" onClick={() => (window.location.hash = blocked === "connect" ? "/integrations" : "/deception-fabric")}>
                {blocked === "connect" ? "Open integrations" : "Open deception fabric"}
              </Button>
            }
          >
            {blocked === "connect"
              ? "Decoys are proposed as pull requests through a GitHub connection."
              : "Decoy credentials point at a live lure, so any use is caught."}
          </EmptyState>
        ) : placements.length === 0 ? (
          <EmptyState icon={GitPullRequest} className="m-4 border-0" title="No decoys planted yet" action={<Button size="sm" onClick={() => setOpen(true)}>Plant a decoy</Button>}>
            A fake .env or runbook in a repository catches anyone who clones it and tries the keys.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-[13px]">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] text-[12px] whitespace-nowrap text-[var(--text-muted)]">
                  <th className="px-4 py-2 font-medium">Repository</th>
                  <th className="px-3 py-2 font-medium">Decoy</th>
                  <th className="px-3 py-2 font-medium">Pull request</th>
                  <th className="px-3 py-2 text-right font-medium">Times used</th>
                  <th className="px-3 py-2 font-medium">Created</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="w-10 px-2 py-2">
                    <span className="sr-only">Refresh</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {placements.map((p) => (
                  <tr key={p.id} className={cn(p.canary_uses > 0 && "bg-[var(--heat-soft)]")}>
                    <td className="px-4 py-2 font-mono text-[12.5px]">{p.repository}</td>
                    <td className="px-3 py-2">
                      <div>{p.kind_label}</div>
                      <div className="font-mono text-[11.5px] text-[var(--text-muted)]">{p.path}</div>
                    </td>
                    <td className="px-3 py-2">
                      {p.pr_url ? (
                        <a href={p.pr_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[var(--accent-primary)] hover:underline">
                          #{p.pr_number} <ExternalLink className="h-3 w-3" />
                        </a>
                      ) : (
                        <span className="text-[var(--text-muted)]" title={p.last_error}>
                          —
                        </span>
                      )}
                    </td>
                    <td className={cn("tabular px-3 py-2 text-right", p.canary_uses ? "font-semibold text-[var(--heat-2)]" : "text-[var(--text-muted)]")}>
                      {p.canary_uses}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap text-[var(--text-muted)]" title={formatDateTime(p.created_at)}>
                      {timeAgo(p.created_at)}
                    </td>
                    <td className="px-3 py-2">
                      <Badge variant={STATUS[p.status].tone} title={p.last_error || undefined}>
                        {STATUS[p.status].label}
                      </Badge>
                    </td>
                    <td className="px-2 py-2">
                      {p.pr_number && (
                        <Button size="sm" variant="ghost" aria-label={`Refresh ${p.repository}`} onClick={() => sync.mutate(p.id)}>
                          <RefreshCw className={cn("h-3.5 w-3.5", sync.isPending && sync.variables === p.id && "animate-spin")} />
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {open && <PlantModal onClose={() => setOpen(false)} githubs={githubs} lures={lures} />}
    </div>
  );
}
