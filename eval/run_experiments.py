#!/usr/bin/env python3
"""Automated experiment runner for E1 (live+record), E2 (offline replay), and E3 (stress-ng)."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCENARIOS = ("spoof", "fuzz", "flood", "replay", "suspension")


def read_soc_temp_c() -> float | None:
    """Read Raspberry Pi SoC temperature in Celsius via vcgencmd or sysfs."""
    try:
        out = subprocess.check_output(["vcgencmd", "measure_temp"], text=True, timeout=2.0)
        m = re.search(r"temp=([0-9.]+)'C", out)
        if m:
            return float(m.group(1))
    except (OSError, subprocess.SubprocessError):
        pass

    thermal = Path("/sys/class/thermal/thermal_zone0/temp")
    if thermal.exists():
        try:
            return round(int(thermal.read_text(encoding="utf-8").strip()) / 1000.0, 1)
        except (OSError, ValueError):
            pass
    return None


def _start_ecus(channel: str, pid_file: Path, log_dir: Path) -> subprocess.Popen[bytes]:
    if pid_file.exists():
        pid_file.unlink()
    ecu_log = (log_dir / "ecu_runner.log").open("wb")
    proc = subprocess.Popen(
        [str(ROOT / "scripts" / "run_ecus.sh"), channel],
        cwd=str(ROOT),
        stdout=ecu_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if pid_file.exists():
            break
        time.sleep(0.1)
    time.sleep(0.3)
    return proc


def _stop_process_group(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait(timeout=2.0)


def _start_gateway(
    py_bin: str,
    channel: str,
    tolerance: float,
    alert_log: Path,
    record_path: Path | None,
) -> subprocess.Popen[Any]:
    cmd = [
        py_bin,
        str(ROOT / "gateway" / "ids_gateway.py"),
        "--channel",
        channel,
        "--tolerance",
        str(tolerance),
        "--log",
        str(alert_log),
        "--quiet",
    ]
    if record_path is not None:
        cmd.extend(["--record", str(record_path)])
    proc = subprocess.Popen(cmd, cwd=str(ROOT), start_new_session=True)
    time.sleep(0.25)
    return proc


def _append_jsonl(dst: Path, src: Path) -> None:
    if not src.exists():
        return
    content = src.read_text(encoding="utf-8")
    if content:
        with dst.open("a", encoding="utf-8") as fp:
            fp.write(content)


def _run_clean_window(
    py_bin: str,
    channel: str,
    experiment: str,
    run_id: str,
    duration_s: float,
    tolerance: float,
    alerts_out: Path,
    truth_out: Path,
    record_path: Path | None,
    pid_file: Path,
    log_dir: Path,
    stress_cores: int = 0,
) -> None:
    ecu_proc = _start_ecus(channel, pid_file, log_dir)
    run_alerts = log_dir / f".tmp_{run_id}_alerts.jsonl"
    gw_proc = _start_gateway(py_bin, channel, tolerance, run_alerts, record_path)
    stress_proc: subprocess.Popen[Any] | None = None

    temp_start = read_soc_temp_c()
    temp_peak = temp_start

    try:
        if stress_cores > 0:
            stress_proc = subprocess.Popen(
                ["stress-ng", "--cpu", str(stress_cores), "--timeout", f"{int(duration_s)}s"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            time.sleep(0.2)

        run_start_ns = time.monotonic_ns()
        deadline = time.monotonic() + duration_s
        while time.monotonic() < deadline:
            if stress_cores > 0:
                cur_t = read_soc_temp_c()
                if cur_t is not None and (temp_peak is None or cur_t > temp_peak):
                    temp_peak = cur_t
            time.sleep(min(2.0, max(0.05, deadline - time.monotonic())))
        run_end_ns = time.monotonic_ns()
        temp_end = read_soc_temp_c()
    finally:
        _stop_process_group(stress_proc)
        _stop_process_group(gw_proc)
        _stop_process_group(ecu_proc)

    _append_jsonl(alerts_out, run_alerts)
    run_alerts.unlink(missing_ok=True)

    params: dict[str, Any] = {"timing_tolerance": tolerance}
    if stress_cores > 0:
        params.update(
            {
                "stress_cores": stress_cores,
                "temp_start_c": temp_start,
                "temp_peak_c": temp_peak,
                "temp_end_c": temp_end,
            }
        )

    truth_rec = {
        "run_id": run_id,
        "experiment": experiment,
        "scenario": "clean",
        "source_mode": "pi_local",
        "target_can_id": None,
        "run_start_mono_ns": run_start_ns,
        "attack_start_mono_ns": None,
        "attack_end_mono_ns": None,
        "run_end_mono_ns": run_end_ns,
        "frames_injected": 0,
        "params": params,
    }
    with truth_out.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(truth_rec, separators=(",", ":")) + "\n")


def run_e1(
    py_bin: str,
    channel: str,
    attack_runs: int,
    clean_runs: int,
    attack_duration_s: float,
    attack_start_s: float,
    attack_end_s: float,
    clean_duration_s: float,
    alerts_out: Path,
    truth_out: Path,
    rec_dir: Path,
    pid_file: Path,
    log_dir: Path,
) -> None:
    rec_dir.mkdir(parents=True, exist_ok=True)
    for sc in SCENARIOS:
        for idx in range(1, attack_runs + 1):
            run_id = f"E1_{sc}_{idx:02d}"
            rec_path = rec_dir / f"{run_id}.jsonl"
            run_alerts = log_dir / f".tmp_{run_id}_alerts.jsonl"
            ecu_proc = _start_ecus(channel, pid_file, log_dir)
            gw_proc = _start_gateway(py_bin, channel, 0.5, run_alerts, rec_path)
            try:
                subprocess.run(
                    [
                        py_bin,
                        str(ROOT / "attacker" / "attacker.py"),
                        "--mode",
                        "pi",
                        "--channel",
                        channel,
                        "--experiment",
                        "E1",
                        "--scenario",
                        sc,
                        "--run-id",
                        run_id,
                        "--duration",
                        str(attack_duration_s),
                        "--attack-start",
                        str(attack_start_s),
                        "--attack-end",
                        str(attack_end_s),
                        "--seed",
                        str(100 + idx),
                        "--truth-log",
                        str(truth_out),
                        "--pid-file",
                        str(pid_file),
                    ],
                    cwd=str(ROOT),
                    check=True,
                )
            finally:
                _stop_process_group(gw_proc)
                _stop_process_group(ecu_proc)
            _append_jsonl(alerts_out, run_alerts)
            run_alerts.unlink(missing_ok=True)
            print(f"[E1] completed {run_id}", flush=True)

    for idx in range(1, clean_runs + 1):
        run_id = f"E1_clean_{idx:02d}"
        _run_clean_window(
            py_bin=py_bin,
            channel=channel,
            experiment="E1",
            run_id=run_id,
            duration_s=clean_duration_s,
            tolerance=0.5,
            alerts_out=alerts_out,
            truth_out=truth_out,
            record_path=rec_dir / f"{run_id}.jsonl",
            pid_file=pid_file,
            log_dir=log_dir,
        )
        print(f"[E1] completed {run_id}", flush=True)


def run_e2_offline(py_bin: str, rec_dir: Path, e2_dir: Path) -> None:
    recordings = sorted(rec_dir.glob("E1_*.jsonl"))
    if not recordings:
        raise FileNotFoundError(f"No E1 recordings found in {rec_dir}; run E1 first.")

    for tol in (0.2, 1.0):
        tol_dir = e2_dir / f"tol_{tol}"
        tol_dir.mkdir(parents=True, exist_ok=True)
        agg_alerts = tol_dir / "alerts.jsonl"
        agg_alerts.write_text("", encoding="utf-8")

        for rec in recordings:
            tmp_out = tol_dir / f".tmp_{rec.stem}.jsonl"
            subprocess.run(
                [
                    py_bin,
                    str(ROOT / "gateway" / "ids_gateway.py"),
                    "--offline",
                    str(rec),
                    "--tolerance",
                    str(tol),
                    "--log",
                    str(tmp_out),
                    "--quiet",
                ],
                cwd=str(ROOT),
                check=True,
            )
            _append_jsonl(agg_alerts, tmp_out)
            tmp_out.unlink(missing_ok=True)
        print(f"[E2] replayed {len(recordings)} E1 recordings at tol={tol}", flush=True)


def run_e3_stress(
    py_bin: str,
    channel: str,
    clean_runs: int,
    clean_duration_s: float,
    alerts_out: Path,
    truth_out: Path,
    pid_file: Path,
    log_dir: Path,
) -> None:
    for idx in range(1, clean_runs + 1):
        run_id = f"E3_clean_{idx:02d}"
        _run_clean_window(
            py_bin=py_bin,
            channel=channel,
            experiment="E3",
            run_id=run_id,
            duration_s=clean_duration_s,
            tolerance=0.5,
            alerts_out=alerts_out,
            truth_out=truth_out,
            record_path=None,
            pid_file=pid_file,
            log_dir=log_dir,
            stress_cores=4,
        )
        print(f"[E3] completed {run_id}", flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run E1, E2 (offline E1 replay), and E3 on canpi.")
    parser.add_argument("--experiments", nargs="+", choices=("E1", "E2", "E3"), default=["E1", "E2", "E3"])
    parser.add_argument("--channel", default="vcan0")
    parser.add_argument("--log-dir", default=str(ROOT / "logs"))
    parser.add_argument("--smoke", action="store_true", help="Fast smoke sweep (2x15s attacks, 1x20s clean)")
    parser.add_argument("--reset-logs", action="store_true", help="Clear existing alerts/truth before running")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    py_bin = sys.executable
    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    alerts_out = log_dir / "alerts.jsonl"
    truth_out = log_dir / "ground_truth.jsonl"
    rec_dir = log_dir / "recordings"
    e2_dir = log_dir / "e2"
    pid_file = log_dir / "ecus.pids"

    if args.reset_logs:
        alerts_out.write_text("", encoding="utf-8")
        truth_out.write_text("", encoding="utf-8")

    if args.smoke:
        attack_runs, clean_runs = 2, 1
        attack_dur, attack_start, attack_end = 15.0, 4.0, 10.0
        clean_dur = 20.0
    else:
        attack_runs, clean_runs = 20, 10
        attack_dur, attack_start, attack_end = 60.0, 10.0, 30.0
        clean_dur = 300.0

    if "E1" in args.experiments:
        run_e1(
            py_bin=py_bin,
            channel=args.channel,
            attack_runs=attack_runs,
            clean_runs=clean_runs,
            attack_duration_s=attack_dur,
            attack_start_s=attack_start,
            attack_end_s=attack_end,
            clean_duration_s=clean_dur,
            alerts_out=alerts_out,
            truth_out=truth_out,
            rec_dir=rec_dir,
            pid_file=pid_file,
            log_dir=log_dir,
        )

    if "E2" in args.experiments:
        run_e2_offline(py_bin=py_bin, rec_dir=rec_dir, e2_dir=e2_dir)

    if "E3" in args.experiments:
        run_e3_stress(
            py_bin=py_bin,
            channel=args.channel,
            clean_runs=clean_runs,
            clean_duration_s=clean_dur,
            alerts_out=alerts_out,
            truth_out=truth_out,
            pid_file=pid_file,
            log_dir=log_dir,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
