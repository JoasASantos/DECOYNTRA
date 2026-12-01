import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Layers, Play, Plus, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { apiFetch } from "../lib/api";
import type { DeceptionAsset, DeceptionCampaign, DeceptionTemplate } from "../types";
import { Badge, Button, Card, Input, Select } from "../components/ui/primitives";

export function DeceptionFabricPage() {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [name, setName] = useState("Aethelgard Finance Portal Lure");
  const [templateId, setTemplateId] = useState("tpl-http-corp-portal");
  const [campaignId, setCampaignId] = useState("");
  const [riskContext, setRiskContext] = useState("Detects unauthorized lateral recon against internal SSO");
  const [feedback, setFeedback] = useState<string | null>(null);

  const { data: templates = [] } = useQuery({
    queryKey: ["mirage-templates"],
    queryFn: () => apiFetch<DeceptionTemplate[]>("/mirage/templates"),
  });

  const { data: campaigns = [] } = useQuery({
    queryKey: ["mirage-campaigns"],
    queryFn: () => apiFetch<DeceptionCampaign[]>("/mirage/campaigns"),
  });

  const { data: assets = [] } = useQuery({
    queryKey: ["mirage-assets"],
    queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets"),
  });

  const { data: recommendations = [] } = useQuery({
    queryKey: ["mirage-recommendations"],
    queryFn: () =>
      apiFetch<Array<{ action_type: string; title: string; rationale: string; target_template_id: string; confidence: number }>>(
        "/mirage/recommendations"
      ),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiFetch<DeceptionAsset>("/mirage/assets", {
        method: "POST",
        body: JSON.stringify({
          name,
          template_id: templateId,
          campaign_id: campaignId || null,
          risk_context: riskContext,
        }),
      }),
    onSuccess: (created) => {
      setFeedback(`Provisioned synthetic asset '${created.name}' at ${created.endpoint_path}`);
      queryClient.invalidateQueries({ queryKey: ["mirage-assets"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
    onError: (e: Error) => setFeedback(e.message),
  });

  const deployMutation = useMutation({
    mutationFn: (assetId: string) => apiFetch<DeceptionAsset>(`/mirage/assets/${assetId}/deploy`, { method: "POST" }),
    onSuccess: (updated) => {
      setFeedback(`Deployed '${updated.name}' (v${updated.config_version}) to isolated deception runtime.`);
      queryClient.invalidateQueries({ queryKey: ["mirage-assets"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
  });

  const retireMutation = useMutation({
    mutationFn: (assetId: string) => apiFetch<DeceptionAsset>(`/mirage/assets/${assetId}/retire`, { method: "POST" }),
    onSuccess: (updated) => {
      setFeedback(`Retired '${updated.name}'.`);
      queryClient.invalidateQueries({ queryKey: ["mirage-assets"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
  });

  const rollbackMutation = useMutation({
    mutationFn: (assetId: string) => apiFetch<DeceptionAsset>(`/mirage/assets/${assetId}/rollback`, { method: "POST" }),
    onSuccess: (updated) => {
      setFeedback(`Rolled back '${updated.name}' to configuration v${updated.config_version}.`);
      queryClient.invalidateQueries({ queryKey: ["mirage-assets"] });
    },
    onError: (e: Error) => setFeedback(e.message),
  });

  const probeMutation = useMutation({
    mutationFn: (assetId: string) =>
      apiFetch<{ event_id: string; alert_id: string | null }>(`/mirage/assets/${assetId}/benign-probe`, {
        method: "POST",
      }),
    onSuccess: (res) => {
      setFeedback(`Benign synthetic probe captured (Event ${res.event_id}). Check Command Center & Adversary Intelligence.`);
      queryClient.invalidateQueries({ queryKey: ["mirage-assets"] });
      queryClient.invalidateQueries({ queryKey: ["telemetry-events"] });
      queryClient.invalidateQueries({ queryKey: ["sentinel-alerts"] });
      queryClient.invalidateQueries({ queryKey: ["command-center"] });
    },
    onError: (e: Error) => setFeedback(e.message),
  });

  const filteredAssets = assets.filter((a) => {
    const matchesSearch =
      a.name.toLowerCase().includes(search.toLowerCase()) ||
      a.endpoint_path.toLowerCase().includes(search.toLowerCase());
    const matchesStatus = statusFilter === "all" || a.lifecycle_status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  return (
    <div className="space-y-6">
      {feedback && (
        <div className="flex items-center justify-between rounded-lg border border-[var(--accent-primary)]/30 bg-[var(--accent-soft)] px-4 py-2.5 text-xs">
          <span>{feedback}</span>
          <button onClick={() => setFeedback(null)} className="font-semibold cursor-pointer">
            Dismiss
          </button>
        </div>
      )}

      {/* Deployment Wizard */}
      <Card className="p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold">MIRAGE Deployment Wizard</h2>
            <p className="text-xs text-[var(--text-muted)]">
              Provision isolated synthetic services using bounded, credential-free templates.
            </p>
          </div>
          <Badge variant="accent">Isolated Runtime · Deny-All Egress</Badge>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          className="grid grid-cols-1 gap-3 md:grid-cols-5"
        >
          <div className="md:col-span-1">
            <label className="mb-1 block text-[11px] text-[var(--text-muted)]">Asset Name</label>
            <Input value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div className="md:col-span-1">
            <label className="mb-1 block text-[11px] text-[var(--text-muted)]">Template</label>
            <Select value={templateId} onChange={(e) => setTemplateId(e.target.value)}>
              {templates.map((t) => (
                <option key={t.template_id} value={t.template_id}>
                  {t.name}
                </option>
              ))}
            </Select>
          </div>
          <div className="md:col-span-1">
            <label className="mb-1 block text-[11px] text-[var(--text-muted)]">Campaign (Optional)</label>
            <Select value={campaignId} onChange={(e) => setCampaignId(e.target.value)}>
              <option value="">Unassigned</option>
              {campaigns.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
          </div>
          <div className="md:col-span-1">
            <label className="mb-1 block text-[11px] text-[var(--text-muted)]">Risk Context</label>
            <Input value={riskContext} onChange={(e) => setRiskContext(e.target.value)} />
          </div>
          <div className="flex items-end">
            <Button type="submit" disabled={createMutation.isPending} className="w-full">
              <Plus className="h-4 w-4" /> Provision Asset
            </Button>
          </div>
        </form>
      </Card>

      {/* Asset Inventory */}
      <Card className="p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-[var(--accent-primary)]" />
            <h2 className="text-sm font-semibold">Deception Asset Inventory ({filteredAssets.length})</h2>
          </div>
          <div className="flex items-center gap-2">
            <Input
              placeholder="Filter assets or paths..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-52"
            />
            <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="w-36">
              <option value="all">All states</option>
              <option value="draft">Draft</option>
              <option value="deployed">Deployed</option>
              <option value="retired">Retired</option>
            </Select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border-subtle)] text-[var(--text-muted)]">
                <th className="pb-2.5 font-medium">Asset</th>
                <th className="pb-2.5 font-medium">Category</th>
                <th className="pb-2.5 font-medium">Endpoint</th>
                <th className="pb-2.5 font-medium">Status</th>
                <th className="pb-2.5 font-medium">Isolation</th>
                <th className="pb-2.5 font-medium">Hits</th>
                <th className="pb-2.5 font-medium text-right">Lifecycle Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {filteredAssets.map((a) => (
                <tr key={a.id} className="hover:bg-[var(--bg-elevated)]/40">
                  <td className="py-3 pr-3">
                    <div className="font-medium">{a.name}</div>
                    <div className="font-mono text-[11px] text-[var(--text-muted)]">v{a.config_version} · {a.template_id}</div>
                  </td>
                  <td className="py-3 pr-3">
                    <Badge variant="neutral">{a.asset_type}</Badge>
                  </td>
                  <td className="py-3 pr-3 font-mono text-[11px]">{a.endpoint_path}</td>
                  <td className="py-3 pr-3">
                    <Badge
                      variant={
                        a.lifecycle_status === "deployed"
                          ? "success"
                          : a.lifecycle_status === "retired"
                            ? "neutral"
                            : "warning"
                      }
                    >
                      {a.lifecycle_status}
                    </Badge>
                  </td>
                  <td className="py-3 pr-3">
                    <span className="inline-flex items-center gap-1 text-emerald-500">
                      <ShieldCheck className="h-3.5 w-3.5" /> {a.isolation_status}
                    </span>
                  </td>
                  <td className="py-3 pr-3 font-mono font-semibold">{a.interaction_count}</td>
                  <td className="py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      {a.lifecycle_status !== "deployed" && (
                        <Button size="sm" onClick={() => deployMutation.mutate(a.id)}>
                          <Play className="h-3 w-3" /> Deploy
                        </Button>
                      )}
                      {a.lifecycle_status === "deployed" && (
                        <>
                          <Button size="sm" variant="secondary" onClick={() => probeMutation.mutate(a.id)}>
                            <RefreshCw className="h-3 w-3" /> Benign Test Probe
                          </Button>
                          {a.config_version > 1 && (
                            <Button size="sm" variant="secondary" onClick={() => rollbackMutation.mutate(a.id)}>
                              Rollback v{a.config_version - 1}
                            </Button>
                          )}
                          <Button size="sm" variant="danger" onClick={() => retireMutation.mutate(a.id)}>
                            <Trash2 className="h-3 w-3" /> Retire
                          </Button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {filteredAssets.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-[var(--text-muted)]">
                    No deception assets match your filter. Provision one above to start the vertical slice.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Adaptive Recommendations */}
      {recommendations.length > 0 && (
        <Card className="p-5">
          <h2 className="mb-3 text-sm font-semibold">MIRAGE Adaptive Deception Recommendations</h2>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {recommendations.map((rec, i) => (
              <div key={i} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{rec.title}</span>
                  <Badge variant="accent">{Math.round(rec.confidence * 100)}% conf</Badge>
                </div>
                <p className="mt-1 text-[var(--text-muted)]">{rec.rationale}</p>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
