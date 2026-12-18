#!/usr/bin/env python3
"""Python IDS Gateway: runs D3 -> D1 -> D2 -> D5 -> D4 in live or offline mode."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path
from typing import Any, TextIO

import can
import cantools

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway.detectors import (
    FloodDetector,
    PlausibilityDetector,
    SequenceDetector,
    TimingDetector,
    UnknownIdDetector,
)

WATCHDOG_STEP_NS = 5_000_000  # 5 ms loop poll / watchdog tick


class DetectorPipeline:
    """Ordered 5-stage IDS pipeline: D3 -> D1 -> D2 -> D5 -> D4."""

    def __init__(self, dbc_path: str | Path = ROOT / "dbc" / "vehicle.dbc", tolerance: float = 0.5) -> None:
        self.db = cantools.database.load_file(str(dbc_path))
        self.dbc_by_id = {int(msg.frame_id): msg for msg in self.db.messages}

        self.flood = FloodDetector()
        self.unknown_id = UnknownIdDetector(self.dbc_by_id)
        self.timing = TimingDetector(self.dbc_by_id, tolerance=tolerance)
        self.sequence = SequenceDetector(self.dbc_by_id)
        self.plausibility = PlausibilityDetector(self.dbc_by_id)

    def _stamp_alerts(self, items: list[dict[str, Any]], now_ns: int, stamp_live: bool) -> list[dict[str, Any]]:
        if items:
            ts_alert = time.monotonic_ns() if stamp_live else now_ns
            for alert in items:
                alert["ts_alert_ns"] = ts_alert
        return items

    def process_frame(
        self,
        now_ns: int,
        can_id: int,
        dlc: int,
        is_extended: bool,
        data: bytes,
        stamp_live: bool = False,
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []

        flood_alert = self.flood.on_frame(now_ns, can_id, data)
        if flood_alert is not None:
            alerts.extend(self._stamp_alerts([flood_alert], now_ns, stamp_live))

        unknown_alert = self.unknown_id.on_frame(now_ns, can_id, dlc, is_extended, data)
        if unknown_alert is not None:
            alerts.extend(self._stamp_alerts([unknown_alert], now_ns, stamp_live))
            return alerts  # D1 short-circuits D2, D5, D4

        timing_alert = self.timing.on_frame(now_ns, can_id, data)
        if timing_alert is not None:
            alerts.extend(self._stamp_alerts([timing_alert], now_ns, stamp_live))

        seq_alerts, crc_ok = self.sequence.on_frame(now_ns, can_id, data)
        alerts.extend(self._stamp_alerts(seq_alerts, now_ns, stamp_live))

        plaus_alerts = self.plausibility.on_frame(now_ns, can_id, data, crc_ok=crc_ok)
        alerts.extend(self._stamp_alerts(plaus_alerts, now_ns, stamp_live))

        return alerts

    def check_timeouts(self, now_ns: int, stamp_live: bool = False) -> list[dict[str, Any]]:
        return self._stamp_alerts(self.timing.check_timeouts(now_ns), now_ns, stamp_live)


def _emit_alerts(
    alerts: list[dict[str, Any]],
    log_fp: TextIO,
    quiet: bool,
) -> int:
    for alert in alerts:
        line = json.dumps(alert, separators=(",", ":"))
        log_fp.write(line + "\n")
        if not quiet:
            print(line, flush=True)
    if alerts:
        log_fp.flush()
    return len(alerts)


def run_live(
    pipeline: DetectorPipeline,
    channel: str,
    log_path: Path,
    record_path: Path | None,
    duration: float | None,
    quiet: bool,
) -> int:
    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    log_path.parent.mkdir(parents=True, exist_ok=True)
    rec_fp: TextIO | None = None
    if record_path is not None:
        record_path.parent.mkdir(parents=True, exist_ok=True)
        rec_fp = record_path.open("w", encoding="utf-8")

    bus = can.interface.Bus(channel=channel, interface="socketcan")
    deadline_ns = (
        time.monotonic_ns() + int(duration * 1_000_000_000)
        if duration is not None and duration > 0
        else None
    )

    try:
        with log_path.open("w", encoding="utf-8") as log_fp:
            while running:
                if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                    break

                frame = bus.recv(timeout=0.005)
                now_ns = time.monotonic_ns()

                if frame is not None:
                    data = bytes(frame.data[: frame.dlc])
                    if rec_fp is not None:
                        rec_line = json.dumps(
                            {
                                "ts_mono_ns": now_ns,
                                "can_id_dec": int(frame.arbitration_id),
                                "dlc": int(frame.dlc),
                                "is_extended": bool(frame.is_extended_id),
                                "data_hex": data.hex(),
                            },
                            separators=(",", ":"),
                        )
                        rec_fp.write(rec_line + "\n")

                    alerts = pipeline.process_frame(
                        now_ns=now_ns,
                        can_id=int(frame.arbitration_id),
                        dlc=int(frame.dlc),
                        is_extended=bool(frame.is_extended_id),
                        data=data,
                        stamp_live=True,
                    )
                    _emit_alerts(alerts, log_fp, quiet)

                timeout_alerts = pipeline.check_timeouts(now_ns, stamp_live=True)
                _emit_alerts(timeout_alerts, log_fp, quiet)
    finally:
        bus.shutdown()
        if rec_fp is not None:
            rec_fp.flush()
            rec_fp.close()

    return 0


def run_offline(
    pipeline: DetectorPipeline,
    recording_path: Path,
    log_path: Path,
    quiet: bool,
) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    last_tick_ns: int | None = None

    with recording_path.open("r", encoding="utf-8") as rec_fp, log_path.open("w", encoding="utf-8") as log_fp:
        for raw_line in rec_fp:
            stripped = raw_line.strip()
            if not stripped:
                continue
            entry = json.loads(stripped)
            frame_ts_ns = int(entry["ts_mono_ns"])
            can_id = int(entry["can_id_dec"])
            dlc = int(entry["dlc"])
            is_extended = bool(entry.get("is_extended", False))
            data = bytes.fromhex(entry["data_hex"])

            if last_tick_ns is not None:
                tick_ns = last_tick_ns + WATCHDOG_STEP_NS
                while tick_ns < frame_ts_ns:
                    _emit_alerts(pipeline.check_timeouts(tick_ns, stamp_live=False), log_fp, quiet)
                    tick_ns += WATCHDOG_STEP_NS

            alerts = pipeline.process_frame(
                now_ns=frame_ts_ns,
                can_id=can_id,
                dlc=dlc,
                is_extended=is_extended,
                data=data,
                stamp_live=False,
            )
            _emit_alerts(alerts, log_fp, quiet)
            _emit_alerts(pipeline.check_timeouts(frame_ts_ns, stamp_live=False), log_fp, quiet)
            last_tick_ns = frame_ts_ns

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CAN Bus IDS Gateway")
    parser.add_argument("--dbc", default=str(ROOT / "dbc" / "vehicle.dbc"), help="Path to DBC file")
    parser.add_argument("--channel", default="vcan0", help="SocketCAN channel (live mode)")
    parser.add_argument("--tolerance", type=float, default=0.5, help="Timing detector tolerance")
    parser.add_argument("--log", default=str(ROOT / "logs" / "alerts.jsonl"), help="Output alerts JSONL path")
    parser.add_argument("--record", default=None, help="Optional JSONL path to record received frames")
    parser.add_argument("--offline", default=None, help="Replay recorded JSONL frames without opening vcan0")
    parser.add_argument("--duration", type=float, default=None, help="Optional live capture duration in seconds")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout alert printing")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    pipeline = DetectorPipeline(dbc_path=args.dbc, tolerance=args.tolerance)
    log_path = Path(args.log)

    if args.offline is not None:
        return run_offline(pipeline, Path(args.offline), log_path, quiet=args.quiet)

    record_path = Path(args.record) if args.record is not None else None
    return run_live(
        pipeline=pipeline,
        channel=args.channel,
        log_path=log_path,
        record_path=record_path,
        duration=args.duration,
        quiet=args.quiet,
    )


if __name__ == "__main__":
    raise SystemExit(main())
