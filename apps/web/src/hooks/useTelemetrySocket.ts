import { useEffect, useState } from "react";
import { getStoredToken } from "../lib/api";
import type { TelemetryEvent } from "../types";

export function useTelemetrySocket(enabled: boolean, onEvent?: () => void) {
  const [connected, setConnected] = useState(false);
  const [liveEvents, setLiveEvents] = useState<TelemetryEvent[]>([]);

  useEffect(() => {
    if (!enabled) return;
    const token = getStoredToken();
    if (!token) return;

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws/telemetry?token=${encodeURIComponent(token)}`;
    const ws = new WebSocket(wsUrl);

    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onerror = () => setConnected(false);
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.type === "telemetry_event" && parsed.event) {
          setLiveEvents((prev) => [parsed.event as TelemetryEvent, ...prev].slice(0, 40));
          onEvent?.();
        }
      } catch {
        // Ignore malformed socket frames
      }
    };

    return () => {
      ws.close();
    };
  }, [enabled, onEvent]);

  return { connected, liveEvents };
}
