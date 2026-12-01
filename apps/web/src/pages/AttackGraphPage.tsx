import { useQuery } from "@tanstack/react-query";
import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { apiFetch } from "../lib/api";
import type { DeceptionAsset, SentinelAlert } from "../types";
import { Badge, Card } from "../components/ui/primitives";

export function AttackGraphPage() {
  const { data: assets = [] } = useQuery({
    queryKey: ["mirage-assets"],
    queryFn: () => apiFetch<DeceptionAsset[]>("/mirage/assets"),
  });

  const { data: alerts = [] } = useQuery({
    queryKey: ["sentinel-alerts"],
    queryFn: () => apiFetch<SentinelAlert[]>("/sentinel/alerts"),
  });

  const nodes: Node[] = [
    {
      id: "control-plane",
      position: { x: 40, y: 120 },
      data: { label: "Control Plane (PostgreSQL RLS + SENTINEL)" },
      style: {
        background: "var(--bg-surface)",
        color: "var(--text-primary)",
        border: "1px solid var(--accent-primary)",
        borderRadius: "10px",
        fontSize: "12px",
        padding: "8px 12px",
      },
    },
    ...assets.slice(0, 5).map((a, idx) => ({
      id: `asset-${a.id}`,
      position: { x: 340, y: 40 + idx * 95 },
      data: { label: `Decoy: ${a.name} (${a.lifecycle_status})` },
      style: {
        background: "var(--bg-surface)",
        color: "var(--text-primary)",
        border: "1px solid var(--border-subtle)",
        borderRadius: "10px",
        fontSize: "12px",
        padding: "8px 12px",
      },
    })),
    ...alerts.slice(0, 4).map((al, idx) => ({
      id: `session-${al.id}`,
      position: { x: 680, y: 40 + idx * 95 },
      data: { label: `Observed Session: ${al.session_id} (Risk ${al.risk_score})` },
      style: {
        background: "rgba(244, 63, 94, 0.12)",
        color: "var(--text-primary)",
        border: "1px solid rgba(244, 63, 94, 0.5)",
        borderRadius: "10px",
        fontSize: "12px",
        padding: "8px 12px",
      },
    })),
  ];

  const edges: Edge[] = [
    ...assets.slice(0, 5).map((a) => ({
      id: `e-cp-${a.id}`,
      source: "control-plane",
      target: `asset-${a.id}`,
      label: "Isolated Policy",
      style: { stroke: "#4ce8ca" },
    })),
    ...alerts.slice(0, 4).map((al) => ({
      id: `e-al-${al.id}`,
      source: `session-${al.id}`,
      target: `asset-${al.asset_id}`,
      label: "Observed Telemetry",
      animated: true,
      style: { stroke: "#f43f5e" },
    })),
  ];

  return (
    <div className="space-y-4">
      <Card className="p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">ATLAS — Attack Path &amp; Isolation Graph (Observed Telemetry Preview)</h2>
          <p className="text-xs text-[var(--text-muted)]">
            Solid teal edges represent verified isolation boundaries; animated red edges represent observed decoy interactions. Full hypothetical choke-point solver is planned for Phase 2.
          </p>
        </div>
        <Badge variant="planned">Full Choke-Point Solver: Planned</Badge>
      </Card>

      <Card className="h-[520px] overflow-hidden">
        <ReactFlow nodes={nodes} edges={edges} fitView>
          <Background />
          <Controls />
        </ReactFlow>
      </Card>
    </div>
  );
}
