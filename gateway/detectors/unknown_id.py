"""D1: Unknown CAN ID, extended ID, and DLC mismatch detector."""

from __future__ import annotations

from typing import Any

from gateway.detectors.models import make_alert


class UnknownIdDetector:
    """Validate frame ID presence in DBC, standard 11-bit format, and exact DLC."""

    def __init__(self, dbc_by_id: dict[int, Any]) -> None:
        self._dbc_by_id = dbc_by_id

    def on_frame(
        self,
        now_ns: int,
        can_id: int,
        dlc: int,
        is_extended: bool,
        data: bytes,
    ) -> dict[str, Any] | None:
        if is_extended:
            return make_alert(
                ts_mono_ns=now_ns,
                detector="unknown_id",
                severity="HIGH",
                can_id_dec=can_id,
                reason="extended_id_not_allowed",
                frame_data=data,
                details={"is_extended": True},
            )

        dbc_msg = self._dbc_by_id.get(can_id)
        if dbc_msg is None:
            return make_alert(
                ts_mono_ns=now_ns,
                detector="unknown_id",
                severity="HIGH",
                can_id_dec=can_id,
                reason="id_not_in_dbc",
                frame_data=data,
                details={},
            )

        if dlc != dbc_msg.length:
            return make_alert(
                ts_mono_ns=now_ns,
                detector="unknown_id",
                severity="HIGH",
                can_id_dec=can_id,
                reason="dlc_mismatch",
                frame_data=data,
                details={"expected_dlc": int(dbc_msg.length), "actual_dlc": int(dlc)},
            )

        return None
