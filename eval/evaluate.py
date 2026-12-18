#!/usr/bin/env python3
"""Join alerts.jsonl and ground_truth.jsonl on Pi CLOCK_MONOTONIC to compute E1-E4 metrics."""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

TAIL_WINDOW_NS = 1_000_000_000  # 1 s tail for final timeout/window expiry


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s:
            rows.append(json.loads(s))
    return rows


def _alert_ts_ns(alert: dict[str, Any]) -> int:
    return int(alert.get("ts_alert_ns", alert["ts_mono_ns"]))


def _summarize_group(
    experiment: str,
    label: str,
    runs: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    notes: str = "",
) -> dict[str, Any]:
    if not runs:
        return {}

    is_clean = all(r["scenario"] == "clean" for r in runs)
    if is_clean:
        clean_alerts = 0
        total_ns = 0
        dets: set[str] = set()
        for r in runs:
            r_start = int(r["run_start_mono_ns"])
            r_end = int(r["run_end_mono_ns"])
            total_ns += max(r_end - r_start, 0)
            for a in alerts:
                ts = _alert_ts_ns(a)
                if r_start <= ts <= r_end:
                    clean_alerts += 1
                    dets.add(str(a["detector"]))
        total_min = max(total_ns / 60_000_000_000, 1e-9)
        fa_min = clean_alerts / total_min
        return {
            "experiment": experiment,
            "scenario": label,
            "runs": len(runs),
            "detection_rate_pct": "N/A",
            "clean_fa_per_min": f"{fa_min:.3f}",
            "outside_window_fa_per_min": "N/A",
            "median_delay_ms": "N/A",
            "worst_delay_ms": "N/A",
            "detectors_fired": ",".join(sorted(dets)) if dets else "none",
            "notes": notes,
        }

    detected = 0
    delays_ms: list[float] = []
    dets_fired: set[str] = set()
    outside_alerts = 0
    outside_ns = 0

    for r in runs:
        r_start = int(r["run_start_mono_ns"])
        r_end = int(r["run_end_mono_ns"])
        a_start = int(r["attack_start_mono_ns"])
        a_end = int(r["attack_end_mono_ns"])
        win_end = a_end + TAIL_WINDOW_NS

        outside_ns += max((a_start - r_start) + max(r_end - win_end, 0), 0)
        in_win: list[dict[str, Any]] = []
        for a in alerts:
            ts = _alert_ts_ns(a)
            if r_start <= ts <= r_end:
                if a_start <= ts <= win_end:
                    in_win.append(a)
                    dets_fired.add(str(a["detector"]))
                else:
                    outside_alerts += 1

        if in_win:
            detected += 1
            first_ts = min(_alert_ts_ns(a) for a in in_win)
            delays_ms.append((first_ts - a_start) / 1e6)

    det_rate = 100.0 * detected / len(runs)
    outside_fa = (outside_alerts / (outside_ns / 60_000_000_000)) if outside_ns > 0 else 0.0
    med_ms = f"{statistics.median(delays_ms):.3f}" if delays_ms else "N/A"
    worst_ms = f"{max(delays_ms):.3f}" if delays_ms else "N/A"

    return {
        "experiment": experiment,
        "scenario": label,
        "runs": len(runs),
        "detection_rate_pct": f"{det_rate:.1f}",
        "clean_fa_per_min": "N/A",
        "outside_window_fa_per_min": f"{outside_fa:.3f}",
        "median_delay_ms": med_ms,
        "worst_delay_ms": worst_ms,
        "detectors_fired": ",".join(sorted(dets_fired)) if dets_fired else "none",
        "notes": notes,
    }


def compute_summary(
    alerts_path: Path,
    truth_path: Path,
    e2_dir: Path | None = None,
) -> list[dict[str, Any]]:
    alerts = _load_jsonl(alerts_path)
    truths = _load_jsonl(truth_path)

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for t in truths:
        grouped[(str(t["experiment"]), str(t["scenario"]))].append(t)

    rows: list[dict[str, Any]] = []
    scenario_order = ("spoof", "fuzz", "flood", "replay", "suspension", "clean")

    # E1, E3, E4 from live logs
    for exp in ("E1", "E3", "E4"):
        for sc in scenario_order:
            runs = grouped.get((exp, sc), [])
            if not runs:
                continue
            notes = ""
            if exp == "E3" and sc == "clean":
                starts = [r["params"].get("temp_start_c") for r in runs if r.get("params", {}).get("temp_start_c") is not None]
                peaks = [r["params"].get("temp_peak_c") for r in runs if r.get("params", {}).get("temp_peak_c") is not None]
                ends = [r["params"].get("temp_end_c") for r in runs if r.get("params", {}).get("temp_end_c") is not None]
                if starts and peaks and ends:
                    notes = f"temp_c start={min(starts):.1f} peak={max(peaks):.1f} end={ends[-1]:.1f}"
            rows.append(_summarize_group(exp, sc, runs, alerts, notes=notes))

    # E2: tol=0.2 and tol=1.0 from offline replay of E1, plus tol=0.5 from E1 itself
    e1_attack_runs = [t for t in truths if t["experiment"] == "E1" and t["scenario"] != "clean"]
    e1_clean_runs = [t for t in truths if t["experiment"] == "E1" and t["scenario"] == "clean"]
    if e1_attack_runs or e1_clean_runs:
        if e2_dir is not None and (e2_dir / "tol_0.2" / "alerts.jsonl").exists():
            a02 = _load_jsonl(e2_dir / "tol_0.2" / "alerts.jsonl")
            if e1_attack_runs:
                rows.append(_summarize_group("E2", "tol=0.2 (attacks, replay)", e1_attack_runs, a02))
            if e1_clean_runs:
                rows.append(_summarize_group("E2", "tol=0.2 (clean, replay)", e1_clean_runs, a02))

        if e1_attack_runs:
            rows.append(_summarize_group("E2", "tol=0.5 (attacks, E1)", e1_attack_runs, alerts))
        if e1_clean_runs:
            rows.append(_summarize_group("E2", "tol=0.5 (clean, E1)", e1_clean_runs, alerts))

        if e2_dir is not None and (e2_dir / "tol_1.0" / "alerts.jsonl").exists():
            a10 = _load_jsonl(e2_dir / "tol_1.0" / "alerts.jsonl")
            if e1_attack_runs:
                rows.append(_summarize_group("E2", "tol=1.0 (attacks, replay)", e1_attack_runs, a10))
            if e1_clean_runs:
                rows.append(_summarize_group("E2", "tol=1.0 (clean, replay)", e1_clean_runs, a10))

    return rows


def write_csv(rows: list[dict[str, Any]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "experiment",
        "scenario",
        "runs",
        "detection_rate_pct",
        "clean_fa_per_min",
        "outside_window_fa_per_min",
        "median_delay_ms",
        "worst_delay_ms",
        "detectors_fired",
        "notes",
    ]
    with out_path.open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def format_markdown_table(rows: list[dict[str, Any]]) -> str:
    headers = [
        "Exp",
        "Scenario",
        "Runs",
        "Det (%)",
        "Clean FA/min",
        "Out-Win FA/min",
        "Median (ms)",
        "Worst (ms)",
        "Detectors",
        "Notes",
    ]
    lines = [
        "| " + " | ".join(headers) + " |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for r in rows:
        vals = [
            str(r["experiment"]),
            str(r["scenario"]),
            str(r["runs"]),
            str(r["detection_rate_pct"]),
            str(r["clean_fa_per_min"]),
            str(r["outside_window_fa_per_min"]),
            str(r["median_delay_ms"]),
            str(r["worst_delay_ms"]),
            str(r["detectors_fired"]),
            str(r["notes"]),
        ]
        lines.append("| " + " | ".join(vals) + " |")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate CAN IDS alerts against Pi CLOCK_MONOTONIC ground truth.")
    parser.add_argument("--alerts", default="logs/alerts.jsonl")
    parser.add_argument("--truth", default="logs/ground_truth.jsonl")
    parser.add_argument("--e2-dir", default="logs/e2")
    parser.add_argument("--out", default="logs/eval_summary.csv")
    parser.add_argument("--format", choices=("csv", "table"), default="table")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rows = compute_summary(
        alerts_path=Path(args.alerts),
        truth_path=Path(args.truth),
        e2_dir=Path(args.e2_dir) if args.e2_dir else None,
    )
    write_csv(rows, Path(args.out))
    if args.format == "table":
        print(format_markdown_table(rows))
    else:
        print(Path(args.out).read_text(encoding="utf-8"), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
