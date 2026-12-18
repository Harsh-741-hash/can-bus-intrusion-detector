"""D2: Inter-arrival timing and missing-frame watchdog detector."""

from __future__ import annotations

from typing import Any

from gateway.detectors.models import make_alert


class TimingDetector:
    """Monitor per-ID inter-arrival gaps against GenMsgCycleTime * (1 +/- tol)."""

    def __init__(self, dbc_by_id: dict[int, Any], tolerance: float = 0.5) -> None:
        self.tolerance = float(tolerance)
        self._period_ns: dict[int, int] = {}
        for can_id, msg in dbc_by_id.items():
            if msg.cycle_time and msg.cycle_time > 0:
                self._period_ns[can_id] = int(round(float(msg.cycle_time) * 1_000_000))

        self._last_seen_ns: dict[int, int] = {}
        self._timeout_alerted: dict[int, bool] = {}
        self._last_timeout_alert_ns: dict[int, int] = {}

    def on_frame(self, now_ns: int, can_id: int, data: bytes) -> dict[str, Any] | None:
        period_ns = self._period_ns.get(can_id)
        if period_ns is None:
            return None

        prev_ns = self._last_seen_ns.get(can_id)
        self._last_seen_ns[can_id] = now_ns
        self._timeout_alerted[can_id] = False

        if prev_ns is None:
            return None

        dt_ns = now_ns - prev_ns
        min_ns = period_ns * (1.0 - self.tolerance)
        max_ns = period_ns * (1.0 + self.tolerance)

        if dt_ns < min_ns:
            return make_alert(
                ts_mono_ns=now_ns,
                detector="timing",
                severity="HIGH",
                can_id_dec=can_id,
                reason="inter_arrival_too_short",
                frame_data=data,
                details={
                    "expected_period_ms": round(period_ns / 1e6, 3),
                    "observed_dt_ms": round(dt_ns / 1e6, 3),
                    "tolerance": self.tolerance,
                },
            )

        if dt_ns > max_ns:
            return make_alert(
                ts_mono_ns=now_ns,
                detector="timing",
                severity="WARN",
                can_id_dec=can_id,
                reason="inter_arrival_too_long",
                frame_data=data,
                details={
                    "expected_period_ms": round(period_ns / 1e6, 3),
                    "observed_dt_ms": round(dt_ns / 1e6, 3),
                    "tolerance": self.tolerance,
                },
            )

        return None

    def check_timeouts(self, now_ns: int) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for can_id, last_ns in self._last_seen_ns.items():
            period_ns = self._period_ns.get(can_id)
            if period_ns is None:
                continue

            dt_ns = now_ns - last_ns
            if dt_ns <= period_ns * (1.0 + self.tolerance):
                continue

            already_alerted = self._timeout_alerted.get(can_id, False)
            last_alert_ns = self._last_timeout_alert_ns.get(can_id, 0)
            if not already_alerted or (now_ns - last_alert_ns) >= period_ns:
                self._timeout_alerted[can_id] = True
                self._last_timeout_alert_ns[can_id] = now_ns
                alerts.append(
                    make_alert(
                        ts_mono_ns=now_ns,
                        detector="timing",
                        severity="HIGH",
                        can_id_dec=can_id,
                        reason="missing_frame_timeout",
                        frame_data=None,
                        details={
                            "expected_period_ms": round(period_ns / 1e6, 3),
                            "observed_dt_ms": round(dt_ns / 1e6, 3),
                            "tolerance": self.tolerance,
                        },
                    )
                )
        return alerts
