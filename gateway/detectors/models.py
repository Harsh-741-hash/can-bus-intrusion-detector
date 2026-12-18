"""Shared alert helpers for CAN bus IDS detectors."""

from __future__ import annotations

from typing import Any


def format_can_id(can_id_dec: int) -> str:
    """Format CAN ID as uppercase zero-padded hex (minimum 3 hex digits)."""
    return f"0x{can_id_dec:03X}"


def make_alert(
    ts_mono_ns: int,
    detector: str,
    severity: str,
    can_id_dec: int,
    reason: str,
    frame_data: bytes | None,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Build a canonical alert dictionary matching logs/alerts.jsonl schema."""
    return {
        "ts_mono_ns": int(ts_mono_ns),
        "detector": detector,
        "severity": severity,
        "can_id": format_can_id(can_id_dec),
        "can_id_dec": int(can_id_dec),
        "reason": reason,
        "frame_hex": frame_data.hex() if frame_data is not None else None,
        "details": details,
    }
