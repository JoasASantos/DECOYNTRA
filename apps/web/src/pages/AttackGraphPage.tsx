import { useQuery } from "@tanstack/react-query";
import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useState } from "react";
import { apiFetch } from "../lib/api";
import { Badge, Button, Card } from "../components/ui/primitives";

interface AtlasGraphResponse {
  nodes: Array<{
    id: string;
    label: string;
    kind: string;
    zone: string;
    criticality: string;
    observed: boolean;
    x: number;
    y: number;
  }>;
  edges: Array<{
    id: string;
    source: string;
    target: string;
    label: string;
    observed: boolean;
    hypothetical: boolean;
  }>;
  choke_points: Array<{ node_id: string; reason: string; risk_reduction_pct: number }>;
  simulation_active: boolean;
}

export function AttackGraphPage() {
  const [simulateControls, setSimulateControls] = useState(false);

  const { data: graph } = useQuery({
    queryKey: ["atlas-graph", simulateControls],
    queryFn: () => apiFetch<AtlasGraphResponse>(`/atlas/graph?simulate_controls=${simulateControls}`),
  });

  const nodes: Node[] = (graph?.nodes ?? []).map((n) => ({
    id: n.id,
    position: { x: n.x, y: n.y },
    data: { label: `${n.label} [${n.zone}]` },
    style: {
      background: n.observed ? "var(--bg-surface)" : "rgba(245, 158, 11, 0.12)",
      color: "var(--text-primary)",
      border: n.kind === "deception_asset"
        ? "1px solid var(--accent-primary)"
        : n.observed
          ? "1px solid var(--border-subtle)"
          : "1px dashed #f59e0b",
      borderRadius: "10px",
      fontSize: "12px",
      padding: "8px 12px",
      width: 220,
    },
  }));

  const edges: Edge[] = (graph?.edges ?? []).map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.label,
    animated: e.observed && e.source.startsWith("session-"),
    style: {
      stroke: e.hypothetical ? "#f59e0b" : e.source.startsWith("session-") ? "#f43f5e" : "#4ce8ca",
      strokeDasharray: e.hypothetical ? "5 5" : undefined,
    },
  }));

  return (
    <div className="space-y-4">
      <Card className="p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">ATLAS — Attack Path &amp; Risk Graph Intelligence</h2>
          <p className="text-xs text-[var(--text-muted)]">
            Solid edges show verified telemetry &amp; twin dependencies; dashed amber edges show hypothetical exposure paths.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={simulateControls ? "success" : "neutral"}>
            {simulateControls ? "After-Control Simulation Active" : "Baseline Posture"}
          </Badge>
          <Button size="sm" variant={simulateControls ? "secondary" : "primary"} onClick={() => setSimulateControls((v) => !v)}>
            {simulateControls ? "Reset to Baseline" : "Simulate Controls (Before/After)"}
          </Button>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <Card className="h-[520px] overflow-hidden lg:col-span-3">
          <ReactFlow nodes={nodes} edges={edges} fitView>
            <Background />
            <Controls />
          </ReactFlow>
        </Card>

        <Card className="p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Defensive Choke Points
          </h3>
          {(graph?.choke_points ?? []).map((cp) => (
            <div key={cp.node_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold">{cp.node_id}</span>
                {cp.risk_reduction_pct > 0 && <Badge variant="success">-{cp.risk_reduction_pct}% risk</Badge>}
              </div>
              <p className="mt-1 text-[11px] text-[var(--text-muted)]">{cp.reason}</p>
            </div>
          ))}
        </Card>
      </div>
    </div>
  );
}
