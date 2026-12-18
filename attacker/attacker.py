#!/usr/bin/env python3
"""CAN bus attacker CLI supporting --mode pi (SocketCAN) and --mode udp (laptop)."""

from __future__ import annotations

import argparse
import json
import signal
import socket
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attacker.scenarios import SCENARIO_CHOICES, run_scenario, signal_ecu


class PiLocalTransport:
    """Inject frames directly on vcan0 and write Pi CLOCK_MONOTONIC ground truth."""

    def __init__(self, channel: str, pid_file: Path) -> None:
        import can  # Lazy import so Windows UDP mode needs zero SocketCAN packages

        self._can = can
        self._bus = can.interface.Bus(channel=channel, interface="socketcan")
        self._pid_file = pid_file
        self.frames_injected = 0
        self.attack_start_mono_ns: int | None = None
        self.attack_end_mono_ns: int | None = None

    def send_frame(self, can_id: int, dlc: int, is_extended: bool, data: bytes) -> None:
        msg = self._can.Message(
            arbitration_id=can_id,
            dlc=dlc,
            data=data[:dlc],
            is_extended_id=is_extended,
        )
        pre_ns = time.monotonic_ns()
        self._bus.send(msg)
        post_ns = time.monotonic_ns()
        if self.attack_start_mono_ns is None:
            self.attack_start_mono_ns = pre_ns
        self.attack_end_mono_ns = post_ns
        self.frames_injected += 1

    def capture_frames(self, can_id: int, count: int, timeout_s: float = 3.0) -> list[tuple[int, bytes]]:
        # Drain stale frames before capturing fresh valid frames
        while self._bus.recv(timeout=0.0) is not None:
            pass
        captured: list[tuple[int, bytes]] = []
        deadline = time.monotonic() + timeout_s
        while len(captured) < count and time.monotonic() < deadline:
            frame = self._bus.recv(timeout=0.05)
            if frame is not None and int(frame.arbitration_id) == can_id and not frame.is_extended_id:
                captured.append((int(frame.dlc), bytes(frame.data[: frame.dlc])))
        return captured

    def start_attack(self, scenario: str, target_ecu: str, target_can_id: str) -> None:
        del target_can_id
        if scenario == "suspension":
            self.attack_start_mono_ns = time.monotonic_ns()
            signal_ecu(self._pid_file, target_ecu, signal.SIGSTOP)

    def end_attack(self, scenario: str, target_ecu: str, target_can_id: str) -> None:
        del target_can_id
        if scenario == "suspension":
            signal_ecu(self._pid_file, target_ecu, signal.SIGCONT)
            self.attack_end_mono_ns = time.monotonic_ns()

    def close(self) -> None:
        self._bus.shutdown()


class UdpLaptopTransport:
    """Send attack frames and control markers to Pi-side udp_bridge.py (Pi holds clock)."""

    def __init__(
        self,
        target: str,
        run_id: str,
        experiment: str,
        scenario: str,
        target_ecu: str,
        target_can_id: str,
        params: dict[str, Any],
    ) -> None:
        host, port_s = target.rsplit(":", 1)
        self._addr = (host, int(port_s))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.settimeout(2.0)
        self._run_id = run_id
        self._experiment = experiment
        self._scenario = scenario
        self._target_ecu = target_ecu
        self._target_can_id = target_can_id
        self._params = params

    def _send_packet(self, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if len(raw) > 1024:
            raise ValueError(f"UDP datagram exceeded 1024 bytes: {len(raw)}")
        self._sock.sendto(raw, self._addr)

    def send_run_start(self) -> None:
        self._send_packet(
            {
                "type": "RUN_START",
                "run_id": self._run_id,
                "experiment": self._experiment,
                "scenario": self._scenario,
                "target_ecu": self._target_ecu,
                "target_can_id": self._target_can_id,
                "params": self._params,
            }
        )

    def send_frame(self, can_id: int, dlc: int, is_extended: bool, data: bytes) -> None:
        self._send_packet(
            {
                "type": "FRAME",
                "run_id": self._run_id,
                "can_id": int(can_id),
                "dlc": int(dlc),
                "is_extended": bool(is_extended),
                "data_hex": data[:dlc].hex(),
            }
        )

    def capture_frames(self, can_id: int, count: int, timeout_s: float = 3.0) -> list[tuple[int, bytes]]:
        self._sock.settimeout(timeout_s)
        self._send_packet(
            {
                "type": "CAPTURE_REQ",
                "run_id": self._run_id,
                "can_id": int(can_id),
                "count": int(count),
            }
        )
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                pkt, _ = self._sock.recvfrom(4096)
            except socket.timeout:
                break
            msg = json.loads(pkt.decode("utf-8"))
            if msg.get("type") == "CAPTURE_RESP" and msg.get("run_id") == self._run_id:
                return [(int(f["dlc"]), bytes.fromhex(f["data_hex"])) for f in msg.get("frames", [])]
        return []

    def start_attack(self, scenario: str, target_ecu: str, target_can_id: str) -> None:
        self._send_packet(
            {
                "type": "ATTACK_START",
                "run_id": self._run_id,
                "experiment": self._experiment,
                "scenario": scenario,
                "target_ecu": target_ecu,
                "target_can_id": target_can_id,
                "params": self._params,
            }
        )

    def end_attack(self, scenario: str, target_ecu: str, target_can_id: str) -> None:
        self._send_packet(
            {
                "type": "ATTACK_END",
                "run_id": self._run_id,
                "experiment": self._experiment,
                "scenario": scenario,
                "target_ecu": target_ecu,
                "target_can_id": target_can_id,
            }
        )

    def send_run_end_and_wait_ack(self, timeout_s: float = 3.0) -> dict[str, Any] | None:
        self._sock.settimeout(1.0)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self._send_packet({"type": "RUN_END", "run_id": self._run_id})
            try:
                pkt, _ = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            msg = json.loads(pkt.decode("utf-8"))
            if msg.get("type") == "RUN_ACK" and msg.get("run_id") == self._run_id:
                return msg
        return None

    def close(self) -> None:
        self._sock.close()


def _parse_can_id(value: str) -> int:
    return int(value, 0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CAN Bus IDS Attacker")
    parser.add_argument("--mode", choices=("pi", "udp"), required=True, help="Execution mode")
    parser.add_argument("--channel", default="vcan0", help="SocketCAN channel (--mode pi)")
    parser.add_argument("--target", default="canpi:5555", help="Pi udp_bridge host:port (--mode udp)")
    parser.add_argument("--scenario", choices=SCENARIO_CHOICES, required=True)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--attack-start", type=float, default=10.0)
    parser.add_argument("--attack-end", type=float, default=30.0)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--experiment", default="E1")
    parser.add_argument("--tolerance", type=float, default=0.5)
    parser.add_argument("--target-ecu", default="engine_ecu")
    parser.add_argument("--target-can-id", default="0x0C0")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--truth-log", default=str(ROOT / "logs" / "ground_truth.jsonl"))
    parser.add_argument("--pid-file", default=str(ROOT / "logs" / "ecus.pids"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target_id = _parse_can_id(args.target_can_id)
    target_hex = "0x000" if args.scenario == "flood" else (None if args.scenario == "fuzz" else f"0x{target_id:03X}")
    run_id = args.run_id or f"{args.experiment}_{args.scenario}_{int(time.time())}"
    params = {"timing_tolerance": args.tolerance}

    if args.mode == "pi":
        truth_path = Path(args.truth_log)
        truth_path.parent.mkdir(parents=True, exist_ok=True)
        run_start_ns = time.monotonic_ns()
        transport = PiLocalTransport(channel=args.channel, pid_file=Path(args.pid_file))
        try:
            run_scenario(
                scenario=args.scenario,
                transport=transport,
                duration_s=args.duration,
                attack_start_s=args.attack_start,
                attack_end_s=args.attack_end,
                target_ecu=args.target_ecu,
                target_can_id=target_id,
                seed=args.seed,
            )
            run_end_ns = time.monotonic_ns()
        finally:
            transport.close()

        record = {
            "run_id": run_id,
            "experiment": args.experiment,
            "scenario": args.scenario,
            "source_mode": "pi_local",
            "target_can_id": target_hex,
            "run_start_mono_ns": run_start_ns,
            "attack_start_mono_ns": transport.attack_start_mono_ns,
            "attack_end_mono_ns": transport.attack_end_mono_ns,
            "run_end_mono_ns": run_end_ns,
            "frames_injected": transport.frames_injected,
            "params": params,
        }
        with truth_path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(record, separators=(",", ":")) + "\n")
            fp.flush()
        print(json.dumps(record, separators=(",", ":")), flush=True)
        return 0

    # --mode udp (laptop over LAN; Pi-side udp_bridge.py owns all CLOCK_MONOTONIC timestamps)
    udp_transport = UdpLaptopTransport(
        target=args.target,
        run_id=run_id,
        experiment=args.experiment,
        scenario=args.scenario,
        target_ecu=args.target_ecu,
        target_can_id=target_hex or f"0x{target_id:03X}",
        params=params,
    )
    try:
        udp_transport.send_run_start()
        sent = run_scenario(
            scenario=args.scenario,
            transport=udp_transport,
            duration_s=args.duration,
            attack_start_s=args.attack_start,
            attack_end_s=args.attack_end,
            target_ecu=args.target_ecu,
            target_can_id=target_id,
            seed=args.seed,
        )
        ack = udp_transport.send_run_end_and_wait_ack()
        print(json.dumps({"run_id": run_id, "udp_frames_sent": sent, "bridge_ack": ack}), flush=True)
    finally:
        udp_transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
