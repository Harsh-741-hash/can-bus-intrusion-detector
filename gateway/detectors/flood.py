"""D3: Sliding-window flood detector."""

from __future__ import annotations

from collections import deque
from typing import Any

from gateway.detectors.models import make_alert

DEFAULT_WINDOW_NS = 100_000_000  # 100 ms
DEFAULT_THRESHOLD = 40           # > 40 frames per 100 ms (> 400 fps vs 210 fps nominal)


class FloodDetector:
    """Detect frame-rate floods across all CAN IDs with 100 ms alert rate-limiting."""

    def __init__(
        self,
        window_ns: int = DEFAULT_WINDOW_NS,
        threshold: int = DEFAULT_THRESHOLD,
    ) -> None:
        self.window_ns = int(window_ns)
        self.threshold = int(threshold)
        self._timestamps: deque[int] = deque()
        self._last_alert_ns: int | None = None

    def on_frame(self, now_ns: int, can_id: int, data: bytes) -> dict[str, Any] | None:
        self._timestamps.append(now_ns)
        cutoff = now_ns - self.window_ns
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()

        count = len(self._timestamps)
        if count <= self.threshold:
            return None

        if self._last_alert_ns is not None and (now_ns - self._last_alert_ns) < self.window_ns:
            return None

        self._last_alert_ns = now_ns
        return make_alert(
            ts_mono_ns=now_ns,
            detector="flood",
            severity="CRITICAL",
            can_id_dec=can_id,
            reason="window_rate_exceeded",
            frame_data=data,
            details={
                "window_count": count,
                "threshold": self.threshold,
            },
        )
