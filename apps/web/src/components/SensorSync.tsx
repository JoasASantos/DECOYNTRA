import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { apiFetch } from "../lib/api";
import { toast } from "../lib/toast";
import { Button, StatusDot } from "./ui/primitives";

interface SyncState {
  reachable: boolean;
  deployed: number;
  in_sync: number;
  missing: number;
  drifted: number;
  retired: number;
  pushed: number;
}

/** Whether the sensors serve every live lure with its current settings, with a one-click resync. */
export function SensorSync() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["runtime-status"], queryFn: () => apiFetch<SyncState>("/mirage/runtime/status"), refetchInterval: 30_000 });
  const sync = useMutation({
    mutationFn: () => apiFetch<SyncState>("/mirage/runtime/sync", { method: "POST" }),
    meta: { errorMessage: "Couldn't resync the sensors" },
    onSuccess: (r) => {
      if (!r.reachable) toast.error("Sensors unreachable", "The deployment controller or runtime is not responding.");
      else toast.success("Sensors in sync", r.pushed || r.retired ? `${r.pushed} lures re-pushed, ${r.retired} retired` : "Nothing to change");
      qc.invalidateQueries({ queryKey: ["runtime-status"] });
    },
  });
  const s = q.data;
  if (!s) return null;
  const off = s.deployed - s.in_sync;
  const tone = !s.reachable ? "warn" : off ? "warn" : "ok";
  const label = !s.reachable ? "Sensors unreachable" : off ? `${off} of ${s.deployed} lures out of sync` : `Sensors in sync (${s.in_sync}/${s.deployed})`;
  return (
    <div className="flex items-center gap-2">
      <StatusDot tone={tone} label={label} />
      {(off > 0 || !s.reachable) && (
        <Button size="sm" variant="ghost" onClick={() => sync.mutate()} disabled={sync.isPending}>
          <RefreshCw className="h-3.5 w-3.5" /> Resync
        </Button>
      )}
    </div>
  );
}
