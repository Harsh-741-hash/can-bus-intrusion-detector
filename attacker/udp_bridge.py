#!/usr/bin/env python3
"""Pi-side UDP-to-vcan0 bridge and sole CLOCK_MONOTONIC ground-truth authority for E4."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import json
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import can

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attacker.scenarios import signal_ecu
from gateway.detectors.models import format_can_id


class VcanSniffCache:
    """Thread-safe cache of recent vcan0 frames for CAPTURE_REQ replay requests."""

    def __init__(self, channel: str, maxlen: int = 64) -> None:
        self._bus = can.interface.Bus(channel=channel, interface="socketcan")
        self._lock = threading.Lock()
        self._buffers: dict[int, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=maxlen))
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while self._running:
            frame = self._bus.recv(timeout=0.05)
            if frame is None or frame.is_extended_id:
                continue
            entry = {
                "dlc": int(frame.dlc),
                "data_hex": bytes(frame.data[: frame.dlc]).hex(),
            }
            with self._lock:
                self._buffers[int(frame.arbitration_id)].append(entry)

    def get_recent(self, can_id: int, count: int) -> list[dict[str, Any]]:
        with self._lock:
            buf = list(self._buffers.get(can_id, ()))
        return buf[-count:] if count > 0 else buf

    def close(self) -> None:
        self._running = False
        self._thread.join(timeout=1.0)
        self._bus.shutdown()


def _parse_listen(listen: str) -> tuple[str, int]:
    host, port_s = listen.rsplit(":", 1)
    return host, int(port_s)


def _ensure_run_state(
    runs: dict[str, dict[str, Any]],
    run_id: str,
    msg: dict[str, Any],
    now_ns: int,
) -> dict[str, Any]:
    state = runs.get(run_id)
    if state is None:
        scenario = str(msg.get("scenario", "unknown"))
        target_can_id = msg.get("target_can_id")
        if target_can_id is None and "can_id" in msg:
            target_can_id = format_can_id(int(msg["can_id"]))
        state = {
            "run_id": run_id,
            "experiment": str(msg.get("experiment", "E4")),
            "scenario": scenario,
            "source_mode": "laptop_udp",
            "target_can_id": target_can_id,
            "run_start_mono_ns": now_ns,
            "attack_start_mono_ns": None,
            "attack_end_mono_ns": None,
            "run_end_mono_ns": None,
            "frames_injected": 0,
            "params": msg.get("params", {"timing_tolerance": 0.5}),
            "target_ecu": str(msg.get("target_ecu", "engine_ecu")),
            "suspended": False,
        }
        runs[run_id] = state
    return state


def run_bridge(
    listen: str,
    channel: str,
    truth_log: Path,
    bridge_log: Path,
    pid_file: Path,
) -> int:
    host, port = _parse_listen(listen)
    truth_log.parent.mkdir(parents=True, exist_ok=True)
    bridge_log.parent.mkdir(parents=True, exist_ok=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(0.2)

    tx_bus = can.interface.Bus(channel=channel, interface="socketcan")
    sniff_cache = VcanSniffCache(channel=channel)

    runs: dict[str, dict[str, Any]] = {}
    completed_acks: dict[str, dict[str, Any]] = {}
    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    try:
        with truth_log.open("a", encoding="utf-8") as truth_fp, bridge_log.open("a", encoding="utf-8") as rx_fp:
            while running:
                try:
                    raw, peer = sock.recvfrom(2048)
                except socket.timeout:
                    continue

                if len(raw) > 1024:
                    continue

                try:
                    msg = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

                pkt_type = msg.get("type")
                run_id = str(msg.get("run_id", ""))
                if not pkt_type or not run_id:
                    continue

                if pkt_type == "CAPTURE_REQ":
                    req_id = int(msg.get("can_id", 0x0C0))
                    count = int(msg.get("count", 20))
                    resp = {
                        "type": "CAPTURE_RESP",
                        "run_id": run_id,
                        "can_id": req_id,
                        "frames": sniff_cache.get_recent(req_id, count),
                    }
                    sock.sendto(json.dumps(resp, separators=(",", ":")).encode("utf-8"), peer)
                    continue

                if pkt_type == "RUN_START":
                    now_ns = time.monotonic_ns()
                    completed_acks.pop(run_id, None)
                    state = _ensure_run_state(runs, run_id, msg, now_ns)
                    state["run_start_mono_ns"] = now_ns
                    continue

                if pkt_type == "ATTACK_START":
                    state = _ensure_run_state(runs, run_id, msg, time.monotonic_ns())
                    state["scenario"] = str(msg.get("scenario", state["scenario"]))
                    state["target_ecu"] = str(msg.get("target_ecu", state["target_ecu"]))
                    if "target_can_id" in msg:
                        state["target_can_id"] = msg["target_can_id"]
                    if "params" in msg:
                        state["params"] = msg["params"]
                    if state["scenario"] == "suspension" and not state["suspended"]:
                        state["attack_start_mono_ns"] = time.monotonic_ns()
                        signal_ecu(pid_file, state["target_ecu"], signal.SIGSTOP)
                        state["suspended"] = True
                    continue

                if pkt_type == "FRAME":
                    state = _ensure_run_state(runs, run_id, msg, time.monotonic_ns())
                    can_id = int(msg["can_id"])
                    dlc = int(msg["dlc"])
                    is_ext = bool(msg.get("is_extended", False))
                    data = bytes.fromhex(str(msg["data_hex"]))[:dlc]
                    frame = can.Message(
                        arbitration_id=can_id,
                        dlc=dlc,
                        data=data,
                        is_extended_id=is_ext,
                    )
                    pre_send_ns = time.monotonic_ns()
                    tx_bus.send(frame)
                    pi_rx_ns = time.monotonic_ns()

                    if state["attack_start_mono_ns"] is None:
                        state["attack_start_mono_ns"] = pre_send_ns
                    state["attack_end_mono_ns"] = pi_rx_ns
                    state["frames_injected"] += 1

                    rx_entry = {
                        "run_id": run_id,
                        "pi_rx_mono_ns": pi_rx_ns,
                        "can_id": format_can_id(can_id),
                        "can_id_dec": can_id,
                        "dlc": dlc,
                        "data_hex": data.hex(),
                    }
                    rx_fp.write(json.dumps(rx_entry, separators=(",", ":")) + "\n")
                    continue

                if pkt_type == "ATTACK_END":
                    state = runs.get(run_id)
                    if state is not None and state["scenario"] == "suspension" and state["suspended"]:
                        signal_ecu(pid_file, state["target_ecu"], signal.SIGCONT)
                        state["attack_end_mono_ns"] = time.monotonic_ns()
                        state["suspended"] = False
                    continue

                if pkt_type == "RUN_END":
                    if run_id in completed_acks:
                        sock.sendto(json.dumps(completed_acks[run_id], separators=(",", ":")).encode("utf-8"), peer)
                        continue

                    state = runs.pop(run_id, None)
                    if state is None:
                        continue
                    if state["suspended"]:
                        signal_ecu(pid_file, state["target_ecu"], signal.SIGCONT)
                        state["attack_end_mono_ns"] = time.monotonic_ns()
                        state["suspended"] = False

                    run_end_ns = time.monotonic_ns()
                    record = {
                        "run_id": state["run_id"],
                        "experiment": state["experiment"],
                        "scenario": state["scenario"],
                        "source_mode": "laptop_udp",
                        "target_can_id": state["target_can_id"],
                        "run_start_mono_ns": state["run_start_mono_ns"],
                        "attack_start_mono_ns": state["attack_start_mono_ns"],
                        "attack_end_mono_ns": state["attack_end_mono_ns"],
                        "run_end_mono_ns": run_end_ns,
                        "frames_injected": state["frames_injected"],
                        "params": state["params"],
                    }
                    truth_fp.write(json.dumps(record, separators=(",", ":")) + "\n")
                    truth_fp.flush()
                    rx_fp.flush()

                    ack = {"type": "RUN_ACK", "run_id": run_id, "frames_injected": state["frames_injected"]}
                    completed_acks[run_id] = ack
                    sock.sendto(json.dumps(ack, separators=(",", ":")).encode("utf-8"), peer)
    finally:
        sniff_cache.close()
        tx_bus.shutdown()
        sock.close()

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Pi-side UDP-to-vcan0 attacker bridge")
    parser.add_argument("--listen", default="0.0.0.0:5555", help="UDP listen host:port")
    parser.add_argument("--channel", default="vcan0", help="SocketCAN channel")
    parser.add_argument("--truth-log", default=str(ROOT / "logs" / "ground_truth.jsonl"))
    parser.add_argument("--bridge-log", default=str(ROOT / "logs" / "bridge_rx.jsonl"))
    parser.add_argument("--pid-file", default=str(ROOT / "logs" / "ecus.pids"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run_bridge(
        listen=args.listen,
        channel=args.channel,
        truth_log=Path(args.truth_log),
        bridge_log=Path(args.bridge_log),
        pid_file=Path(args.pid_file),
    )


if __name__ == "__main__":
    raise SystemExit(main())
