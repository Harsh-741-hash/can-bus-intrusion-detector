"""Unit tests for eval/evaluate.py metric computation and E2 replay aggregation."""

from __future__ import annotations

import json
from pathlib import Path

from eval.evaluate import compute_summary, write_csv


def test_compute_summary_uses_ts_alert_ns_and_e2_dirs(tmp_path: Path) -> None:
    alerts_path = tmp_path / "alerts.jsonl"
    truth_path = tmp_path / "ground_truth.jsonl"
    e2_dir = tmp_path / "e2"
    (e2_dir / "tol_0.2").mkdir(parents=True)
    (e2_dir / "tol_1.0").mkdir(parents=True)

    truth_rows = [
        {
            "run_id": "E1_spoof_01",
            "experiment": "E1",
            "scenario": "spoof",
            "source_mode": "pi_local",
            "target_can_id": "0x0C0",
            "run_start_mono_ns": 1_000_000_000,
            "attack_start_mono_ns": 2_000_000_000,
            "attack_end_mono_ns": 3_000_000_000,
            "run_end_mono_ns": 4_000_000_000,
            "frames_injected": 10,
            "params": {"timing_tolerance": 0.5},
        },
        {
            "run_id": "E1_clean_01",
            "experiment": "E1",
            "scenario": "clean",
            "source_mode": "pi_local",
            "target_can_id": None,
            "run_start_mono_ns": 10_000_000_000,
            "attack_start_mono_ns": None,
            "attack_end_mono_ns": None,
            "run_end_mono_ns": 70_000_000_000,
            "frames_injected": 0,
            "params": {"timing_tolerance": 0.5},
        },
        {
            "run_id": "E3_clean_01",
            "experiment": "E3",
            "scenario": "clean",
            "source_mode": "pi_local",
            "target_can_id": None,
            "run_start_mono_ns": 100_000_000_000,
            "attack_start_mono_ns": None,
            "attack_end_mono_ns": None,
            "run_end_mono_ns": 160_000_000_000,
            "frames_injected": 0,
            "params": {"timing_tolerance": 0.5, "temp_start_c": 45.0, "temp_peak_c": 62.5, "temp_end_c": 61.0},
        },
    ]
    truth_path.write_text("\n".join(json.dumps(r) for r in truth_rows) + "\n", encoding="utf-8")

    # Alert received at +1.0 ms, raised at +1.5 ms -> delay must be 1.500 ms
    live_alerts = [
        {
            "ts_mono_ns": 2_001_000_000,
            "ts_alert_ns": 2_001_500_000,
            "detector": "plausibility",
            "severity": "HIGH",
            "can_id": "0x0C0",
            "can_id_dec": 192,
            "reason": "max_rate_exceeded",
            "frame_hex": "00",
            "details": {},
        }
    ]
    alerts_path.write_text("\n".join(json.dumps(a) for a in live_alerts) + "\n", encoding="utf-8")
    (e2_dir / "tol_0.2" / "alerts.jsonl").write_text(
        json.dumps(live_alerts[0]) + "\n", encoding="utf-8"
    )
    (e2_dir / "tol_1.0" / "alerts.jsonl").write_text("", encoding="utf-8")

    rows = compute_summary(alerts_path, truth_path, e2_dir=e2_dir)
    out_csv = tmp_path / "summary.csv"
    write_csv(rows, out_csv)
    assert out_csv.exists()

    by_key = {(r["experiment"], r["scenario"]): r for r in rows}
    assert by_key[("E1", "spoof")]["detection_rate_pct"] == "100.0"
    assert by_key[("E1", "spoof")]["median_delay_ms"] == "1.500"
    assert by_key[("E1", "clean")]["clean_fa_per_min"] == "0.000"
    assert "peak=62.5" in by_key[("E3", "clean")]["notes"]
    assert by_key[("E2", "tol=0.2 (attacks, replay)")]["detection_rate_pct"] == "100.0"
    assert by_key[("E2", "tol=1.0 (attacks, replay)")]["detection_rate_pct"] == "0.0"
