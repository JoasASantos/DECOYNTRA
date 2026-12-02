import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { apiFetch } from "../lib/api";
import { Badge, type BadgeVariant, Card, CardHeader, Input, Segmented, Skeleton } from "./ui/primitives";

interface Harness {
  name: string;
  repo: string | null;
  index_url: string | null;
  evidence: "confirmed" | "observed" | "no attack on record" | string;
  description: string | null;
  uses: string[];
  actors: string[];
  key_figure: string | null;
  stars: number | null;
  signatures: number;
}
interface HarnessIndex {
  source: string;
  index_reviewed: string | null;
  total: number;
  covered: number;
  seen_in_attacks: number;
  harnesses: Harness[];
}

const EVIDENCE: Record<string, { label: string; variant: BadgeVariant }> = {
  confirmed: { label: "Used in attacks", variant: "critical" },
  observed: { label: "Seen in the wild", variant: "warning" },
};

/** Coverage of the Offsec Harness Index: which offensive harnesses the catalog can fingerprint. */
export function HarnessCoverage() {
  const q = useQuery({ queryKey: ["harness-index"], queryFn: () => apiFetch<HarnessIndex>("/intel/harnesses"), staleTime: 300_000 });
  const [view, setView] = useState<"attacks" | "missing" | "all">("attacks");
  const [search, setSearch] = useState("");
  const rows = useMemo(() => {
    const s = search.trim().toLowerCase();
    return (q.data?.harnesses ?? [])
      .filter((h) => view === "all" || (view === "missing" ? !h.signatures : h.evidence === "confirmed" || h.evidence === "observed"))
      .filter((h) => !s || h.name.toLowerCase().includes(s) || (h.description ?? "").toLowerCase().includes(s))
      .sort((a, b) => (b.evidence === "confirmed" ? 2 : b.evidence === "observed" ? 1 : 0) - (a.evidence === "confirmed" ? 2 : a.evidence === "observed" ? 1 : 0)
        || (b.stars ?? 0) - (a.stars ?? 0));
  }, [q.data, view, search]);
  if (q.isLoading) return <Skeleton className="h-48" />;
  if (!q.data?.total) return null;
  const d = q.data;
  return (
    <Card className="p-5">
      <CardHeader
        title="Offensive harness coverage"
        description={`${d.covered} of ${d.total} harnesses in the Offsec Harness Index can be fingerprinted (${d.seen_in_attacks} are known from real attacks). Index reviewed ${d.index_reviewed ?? "—"}.`}
        actions={<a href={d.source} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[12.5px] text-[var(--accent)]">offsecharnesses.ai <ExternalLink className="h-3 w-3" /></a>}
      />
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Segmented label="Show" value={view} onChange={setView} options={[
          { value: "attacks", label: "Used in attacks" },
          { value: "missing", label: `No fingerprint (${d.total - d.covered})` },
          { value: "all", label: `All ${d.total}` },
        ]} />
        <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search harnesses" className="h-8 w-56" />
      </div>
      <div className="mt-3 max-h-[420px] overflow-auto">
        <table className="w-full min-w-[680px] text-left text-[13px]">
          <thead className="sticky top-0 bg-[var(--bg-surface)] text-[12px] text-[var(--text-muted)]">
            <tr><th className="py-2 pr-3 font-medium">Harness</th><th className="py-2 pr-3 font-medium">Evidence</th><th className="py-2 pr-3 font-medium">Used for</th><th className="py-2 text-right font-medium">Fingerprints</th></tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {rows.map((h) => (
              <tr key={h.name} className="align-top">
                <td className="py-2 pr-3">
                  <div className="flex items-center gap-1.5 font-medium">
                    {h.name}
                    {h.repo && <a href={h.repo} target="_blank" rel="noreferrer" aria-label={`${h.name} repository`} className="text-[var(--text-muted)]"><ExternalLink className="h-3 w-3" /></a>}
                  </div>
                  <div className="max-w-[420px] text-[12px] text-[var(--text-muted)]">
                    {h.key_figure ? `${h.key_figure}. ` : ""}{h.description}
                    {h.actors.length > 0 && <> Actors: {h.actors.slice(0, 3).join(", ")}{h.actors.length > 3 ? "…" : ""}</>}
                  </div>
                </td>
                <td className="py-2 pr-3">{EVIDENCE[h.evidence] ? <Badge variant={EVIDENCE[h.evidence].variant}>{EVIDENCE[h.evidence].label}</Badge> : <span className="text-[12px] text-[var(--text-muted)]">None on record</span>}</td>
                <td className="py-2 pr-3 text-[12px] text-[var(--text-muted)]">{h.uses.join(", ") || "—"}</td>
                <td className="py-2 text-right tabular">{h.signatures ? <span className="font-semibold">{h.signatures}</span> : <span className="text-[var(--heat-1)]">none yet</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length === 0 && <p className="py-6 text-center text-[12.5px] text-[var(--text-muted)]">No harness matches.</p>}
      </div>
    </Card>
  );
}
