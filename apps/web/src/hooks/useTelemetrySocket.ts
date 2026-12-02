import { useEffect, useRef, useState } from "react";
import { getStoredToken } from "../lib/api";
import type { TelemetryEvent } from "../types";

const MAX_BACKOFF_MS = 30_000;

/**
 * Live telemetry over WebSocket with automatic reconnect (exponential backoff + jitter). Reconnects pick up a
 * refreshed access token, pause while the tab is hidden, and resume immediately when it becomes visible again.
 */
export function useTelemetrySocket(enabled: boolean, onEvent?: () => void) {
  const [connected, setConnected] = useState(false);
  const [liveEvents, setLiveEvents] = useState<TelemetryEvent[]>([]);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled) return;
    let ws: WebSocket | null = null;
    let attempt = 0;
    let timer: number | undefined;
    let disposed = false;

    const connect = () => {
      if (disposed || document.visibilityState === "hidden") return;
      const token = getStoredToken();
      if (!token) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      // Token travels in the subprotocol header, never in the URL (URLs end up in proxy and access logs).
      ws = new WebSocket(`${protocol}//${window.location.host}/ws/telemetry`, ["decoyntra.v1", `bearer.${token}`]);
      ws.onopen = () => {
        attempt = 0;
        setConnected(true);
      };
      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data);
          if (parsed.type === "telemetry_event" && parsed.event) {
            setLiveEvents((prev) => [parsed.event as TelemetryEvent, ...prev].slice(0, 100));
            onEventRef.current?.();
          } else if (parsed.type === "autopilot") {
            onEventRef.current?.(); // the autopilot changed a lure or settled a measurement
          }
        } catch {
          // Ignore malformed frames; the socket stays up.
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (disposed) return;
        const delay = Math.min(MAX_BACKOFF_MS, 1000 * 2 ** attempt) * (0.75 + Math.random() * 0.5);
        attempt += 1;
        timer = window.setTimeout(connect, delay);
      };
    };

    const onVisibility = () => {
      if (document.visibilityState === "visible" && (!ws || ws.readyState === WebSocket.CLOSED)) {
        window.clearTimeout(timer);
        attempt = 0;
        connect();
      }
    };

    connect();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      disposed = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
      ws?.close();
    };
  }, [enabled]);

  return { connected, liveEvents };
}
