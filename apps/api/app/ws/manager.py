"""WebSocket telemetry connection manager with strict tenant isolation."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import Any

from fastapi import WebSocket

from app.core.observability import ACTIVE_WS_CONNECTIONS


class TelemetryWebSocketManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(self, tenant_id: str, websocket: WebSocket, subprotocol: str | None = None) -> None:
        await websocket.accept(subprotocol=subprotocol)
        async with self._lock:
            self._connections[tenant_id].add(websocket)
            ACTIVE_WS_CONNECTIONS.set(sum(len(s) for s in self._connections.values()))

    async def disconnect(self, tenant_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections[tenant_id].discard(websocket)
            ACTIVE_WS_CONNECTIONS.set(sum(len(s) for s in self._connections.values()))

    async def broadcast_to_tenant(self, tenant_id: str, message: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._connections.get(tenant_id, ()))
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections[tenant_id].discard(ws)
                ACTIVE_WS_CONNECTIONS.set(sum(len(s) for s in self._connections.values()))


ws_manager = TelemetryWebSocketManager()
