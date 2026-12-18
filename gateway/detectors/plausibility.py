"""D4: Signal physical range and quantization-aware MaxRatePerSec plausibility detector."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from gateway.detectors.models import make_alert

RATE_WINDOW_NS = 1_000_000_000  # 1.0 s sliding window
MIN_DT_S = 0.001                # 1 ms floor against burst division-by-zero


@dataclass(frozen=True)
class _MonitoredSignal:
    name: str
    minimum: float | None
    maximum: float | None
    scale: float
    max_rate_per_sec: float


class PlausibilityDetector:
    """Check DBC [min, max] bounds and MaxRatePerSec using crc_ok & in-range gating."""

    def __init__(self, dbc_by_id: dict[int, Any]) -> None:
        self._dbc_by_id = dbc_by_id
        self._signals: dict[int, list[_MonitoredSignal]] = {}
        self._windows: dict[tuple[int, str], deque[tuple[int, float]]] = {}

        for can_id, msg in dbc_by_id.items():
            monitored: list[_MonitoredSignal] = []
            for sig in msg.signals:
                if sig.name.endswith("_Alive") or sig.name.endswith("_CRC"):
                    continue
                max_rate = 0.0
                if sig.dbc and "MaxRatePerSec" in sig.dbc.attributes:
                    max_rate = float(sig.dbc.attributes["MaxRatePerSec"].value)
                monitored.append(
                    _MonitoredSignal(
                        name=sig.name,
                        minimum=float(sig.minimum) if sig.minimum is not None else None,
                        maximum=float(sig.maximum) if sig.maximum is not None else None,
                        scale=abs(float(sig.scale)) if sig.scale else 1.0,
                        max_rate_per_sec=max_rate,
                    )
                )
                if max_rate > 0.0:
                    self._windows[(can_id, sig.name)] = deque()
            self._signals[can_id] = monitored

    def on_frame(
        self,
        now_ns: int,
        can_id: int,
        data: bytes,
        crc_ok: bool,
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        dbc_msg = self._dbc_by_id[can_id]
        decoded = dbc_msg.decode(data, decode_choices=False)

        for sig in self._signals.get(can_id, []):
            val = float(decoded[sig.name])
            in_range = True

            if (sig.minimum is not None and val < sig.minimum - 1e-9) or (
                sig.maximum is not None and val > sig.maximum + 1e-9
            ):
                in_range = False
                alerts.append(
                    make_alert(
                        ts_mono_ns=now_ns,
                        detector="plausibility",
                        severity="CRITICAL",
                        can_id_dec=can_id,
                        reason="signal_out_of_range",
                        frame_data=data,
                        details={
                            "signal_name": sig.name,
                            "value": round(val, 4),
                            "allowed_min": sig.minimum,
                            "allowed_max": sig.maximum,
                        },
                    )
                )

            if sig.max_rate_per_sec > 0.0:
                dq = self._windows[(can_id, sig.name)]
                cutoff = now_ns - RATE_WINDOW_NS
                while len(dq) > 1 and dq[0][0] < cutoff:
                    dq.popleft()

                if dq:
                    refs = (dq[-1],) if len(dq) == 1 else (dq[-1], dq[0])
                    for ref_ts, ref_val in refs:
                        dt_s = max((now_ns - ref_ts) / 1e9, MIN_DT_S)
                        allowed_delta = max(sig.scale, sig.max_rate_per_sec * dt_s)
                        delta = abs(val - ref_val)
                        if delta > allowed_delta + 1e-9:
                            alerts.append(
                                make_alert(
                                    ts_mono_ns=now_ns,
                                    detector="plausibility",
                                    severity="HIGH",
                                    can_id_dec=can_id,
                                    reason="max_rate_exceeded",
                                    frame_data=data,
                                    details={
                                        "signal_name": sig.name,
                                        "value": round(val, 4),
                                        "ref_value": round(ref_val, 4),
                                        "dt_s": round(dt_s, 6),
                                        "rate_per_sec": round(delta / dt_s, 3),
                                        "max_rate_per_sec": sig.max_rate_per_sec,
                                    },
                                )
                            )
                            break

                if crc_ok and in_range:
                    dq.append((now_ns, val))

        return alerts
