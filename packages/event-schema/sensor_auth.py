"""Request signing between a sensor and the control plane (shared by both sides).

signature = HMAC-SHA256(secret, f"{timestamp}.{sha256_hex(body)}"), sent with X-Sensor-Id, X-Sensor-Timestamp and
X-Sensor-Signature. The timestamp bounds replay to a short window; event idempotency keys reject exact repeats.
"""

from __future__ import annotations

import hashlib
import hmac
import time

MAX_SKEW_S = 300


def sign(secret: str, body: bytes, timestamp: int | None = None) -> dict[str, str]:
    ts = str(int(timestamp if timestamp is not None else time.time()))
    mac = hmac.new(secret.encode(), f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
    return {"X-Sensor-Timestamp": ts, "X-Sensor-Signature": mac}


def verify(secret: str, body: bytes, timestamp: str, signature: str, now: float | None = None) -> bool:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs((now if now is not None else time.time()) - ts) > MAX_SKEW_S:
        return False
    return hmac.compare_digest(sign(secret, body, ts)["X-Sensor-Signature"], signature or "")
