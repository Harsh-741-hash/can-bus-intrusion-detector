"""D5: Alive counter (+1 mod 16) and CRC-8 SAE J1850 sequence detector."""

from __future__ import annotations

from typing import Any

from gateway.detectors.crc8 import crc8_j1850
from gateway.detectors.models import make_alert


class SequenceDetector:
    """Verify CRC-8 SAE J1850 and 4-bit alive counter sequence (gated by crc_ok)."""

    def __init__(self, dbc_by_id: dict[int, Any]) -> None:
        self._dbc_by_id = dbc_by_id
        self._alive_signal_name: dict[int, str] = {}
        for can_id, msg in dbc_by_id.items():
            for sig in msg.signals:
                if sig.name.endswith("_Alive"):
                    self._alive_signal_name[can_id] = sig.name
                    break
        self._prev_alive: dict[int, int] = {}

    def on_frame(self, now_ns: int, can_id: int, data: bytes) -> tuple[list[dict[str, Any]], bool]:
        alerts: list[dict[str, Any]] = []
        dbc_msg = self._dbc_by_id[can_id]

        expected_crc = crc8_j1850(data[:-1])
        actual_crc = data[-1]
        crc_ok = actual_crc == expected_crc
        if not crc_ok:
            alerts.append(
                make_alert(
                    ts_mono_ns=now_ns,
                    detector="sequence",
                    severity="HIGH",
                    can_id_dec=can_id,
                    reason="crc_mismatch",
                    frame_data=data,
                    details={
                        "expected_crc": expected_crc,
                        "actual_crc": actual_crc,
                    },
                )
            )

        alive_name = self._alive_signal_name.get(can_id)
        if alive_name is not None:
            decoded = dbc_msg.decode(data, decode_choices=False)
            actual_alive = int(decoded[alive_name])
            prev = self._prev_alive.get(can_id)

            if prev is not None:
                expected_alive = (prev + 1) % 16
                if actual_alive == prev:
                    alerts.append(
                        make_alert(
                            ts_mono_ns=now_ns,
                            detector="sequence",
                            severity="HIGH",
                            can_id_dec=can_id,
                            reason="alive_repeat",
                            frame_data=data,
                            details={
                                "expected_alive": expected_alive,
                                "actual_alive": actual_alive,
                            },
                        )
                    )
                elif actual_alive != expected_alive:
                    alerts.append(
                        make_alert(
                            ts_mono_ns=now_ns,
                            detector="sequence",
                            severity="HIGH",
                            can_id_dec=can_id,
                            reason="alive_skip",
                            frame_data=data,
                            details={
                                "expected_alive": expected_alive,
                                "actual_alive": actual_alive,
                            },
                        )
                    )

            if crc_ok:
                self._prev_alive[can_id] = actual_alive

        return alerts, crc_ok
