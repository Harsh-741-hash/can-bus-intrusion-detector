"""Unit tests for all 5 CAN IDS detectors, pipeline ordering, anti-poisoning, and offline replay."""

from __future__ import annotations

import json
from pathlib import Path
import struct

import cantools

from gateway.detectors.crc8 import crc8_j1850
from gateway.ids_gateway import DetectorPipeline, run_offline

ROOT = Path(__file__).resolve().parent.parent
DBC_PATH = ROOT / "dbc" / "vehicle.dbc"
DB = cantools.database.load_file(str(DBC_PATH))


def encode_engine(rpm: int, coolant_c: int, alive: int, corrupt_crc: bool = False) -> bytes:
    raw = bytearray(struct.pack("<HB3xBB", rpm & 0xFFFF, (coolant_c + 40) & 0xFF, alive & 0x0F, 0))
    crc = crc8_j1850(bytes(raw[:-1]))
    raw[-1] = (crc ^ 0xFF) if corrupt_crc else crc
    return bytes(raw)


def encode_speed(speed_kmh: float, alive: int) -> bytes:
    msg = DB.get_message_by_name("VehicleSpeed")
    raw = bytearray(
        msg.encode(
            {
                "Speed": speed_kmh,
                "Speed_Alive": alive & 0x0F,
                "Speed_CRC": 0,
            }
        )
    )
    raw[-1] = crc8_j1850(bytes(raw[:-1]))
    return bytes(raw)


def test_clean_sequence_and_quantized_coolant_step_no_false_alarms() -> None:
    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    t0 = 1_000_000_000

    # 120 clean 10 ms frames; CoolantTemp steps 1 LSB (80 -> 81 degC) at frame 50 (0.5 s gap or 10 ms)
    for i in range(120):
        temp = 80 if i < 50 else 81
        frame = encode_engine(rpm=2000 + i * 5, coolant_c=temp, alive=i % 16)
        alerts = pipe.process_frame(t0 + i * 10_000_000, 0x0C0, 8, False, frame)
        assert alerts == []


def test_d1_unknown_id_reasons_and_short_circuit() -> None:
    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    t0 = 1_000_000_000

    a_ext = pipe.process_frame(t0, 0x0C0, 8, True, bytes(8))
    assert [a["reason"] for a in a_ext] == ["extended_id_not_allowed"]

    a_unk = pipe.process_frame(t0 + 10_000_000, 0x7FF, 3, False, b"\x11\x22\x33")
    assert [a["reason"] for a in a_unk] == ["id_not_in_dbc"]
    assert a_unk[0]["can_id"] == "0x7FF"

    a_dlc = pipe.process_frame(t0 + 20_000_000, 0x0C0, 4, False, bytes(4))
    assert [a["reason"] for a in a_dlc] == ["dlc_mismatch"]

    # Confirm D1 short-circuited D2/D5/D4 (only 1 alert from D1)
    assert len(a_dlc) == 1


def test_d3_flood_before_d1_and_rate_limiting() -> None:
    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    t0 = 1_000_000_000
    flood_alerts = []

    # 60 unknown-ID 0x000 frames in 12 ms (1 every 200 us)
    for i in range(60):
        alerts = pipe.process_frame(t0 + i * 200_000, 0x000, 8, False, bytes(8))
        for a in alerts:
            if a["detector"] == "flood":
                flood_alerts.append(a)

    # > 40 frames in 100 ms triggers flood, rate-limited to 1 alert in this 100 ms window
    assert len(flood_alerts) == 1
    assert flood_alerts[0]["reason"] == "window_rate_exceeded"
    assert flood_alerts[0]["details"]["window_count"] == 41

    # After 100 ms, another burst emits a second flood alert
    later = t0 + 110_000_000
    second_burst = []
    for i in range(45):
        alerts = pipe.process_frame(later + i * 200_000, 0x000, 8, False, bytes(8))
        second_burst.extend(a for a in alerts if a["detector"] == "flood")
    assert len(second_burst) == 1


def test_d2_timing_bounds_watchdog_and_tol_one_edge_case() -> None:
    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    t0 = 2_000_000_000

    assert pipe.process_frame(t0, 0x0C0, 8, False, encode_engine(2000, 80, 0)) == []

    # 2 ms gap (< 10 * 0.5 = 5 ms) -> inter_arrival_too_short
    short_alerts = pipe.process_frame(t0 + 2_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 1))
    assert any(a["reason"] == "inter_arrival_too_short" for a in short_alerts)

    # Watchdog at +20 ms from last seen (20 ms > 15 ms) -> missing_frame_timeout
    wd_alerts = pipe.check_timeouts(t0 + 22_000_000)
    assert len(wd_alerts) == 1
    assert wd_alerts[0]["reason"] == "missing_frame_timeout"
    assert wd_alerts[0]["frame_hex"] is None

    # Next frame at +30 ms -> inter_arrival_too_long
    long_alerts = pipe.process_frame(t0 + 32_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 2))
    assert any(a["reason"] == "inter_arrival_too_long" for a in long_alerts)

    # tol = 1.0 blinds lower-bound inter_arrival_too_short (T * (1 - 1.0) = 0)
    pipe_tol1 = DetectorPipeline(DBC_PATH, tolerance=1.0)
    assert pipe_tol1.process_frame(t0, 0x0C0, 8, False, encode_engine(2000, 80, 0)) == []
    tol1_alerts = pipe_tol1.process_frame(t0 + 1_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 1))
    assert all(a["reason"] != "inter_arrival_too_short" for a in tol1_alerts)


def test_d5_sequence_and_anti_poisoning() -> None:
    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    t0 = 3_000_000_000

    assert pipe.process_frame(t0, 0x0C0, 8, False, encode_engine(2000, 80, 0)) == []

    # Repeat alive=0 with valid CRC -> alive_repeat
    rep = pipe.process_frame(t0 + 10_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 0))
    assert [a["reason"] for a in rep] == ["alive_repeat"]

    # Skip alive=5 -> alive_skip (prev_alive updates to 5 because crc_ok=True)
    skip = pipe.process_frame(t0 + 20_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 5))
    assert [a["reason"] for a in skip] == ["alive_skip"]

    # Corrupt CRC with bogus alive=12 -> crc_mismatch + alive_skip, must NOT poison prev_alive=5
    bad_crc = pipe.process_frame(
        t0 + 30_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 12, corrupt_crc=True)
    )
    reasons = {a["reason"] for a in bad_crc}
    assert "crc_mismatch" in reasons
    assert "alive_skip" in reasons

    # Next legitimate frame has alive=6 -> clean (no alive_skip!)
    clean_next = pipe.process_frame(t0 + 40_000_000, 0x0C0, 8, False, encode_engine(2000, 80, 6))
    assert clean_next == []


def test_d4_plausibility_range_rate_gradual_and_anti_poisoning() -> None:
    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    t0 = 4_000_000_000

    assert pipe.process_frame(t0, 0x0C0, 8, False, encode_engine(2000, 80, 0)) == []

    # Out of range RPM=8500 (max 8000) -> signal_out_of_range + max_rate_exceeded, must NOT poison baseline
    oor = pipe.process_frame(t0 + 10_000_000, 0x0C0, 8, False, encode_engine(8500, 80, 1))
    oor_reasons = {a["reason"] for a in oor}
    assert "signal_out_of_range" in oor_reasons
    assert "max_rate_exceeded" in oor_reasons

    # Next legitimate RPM=2010 -> clean (not compared against poisoned 8500!)
    assert pipe.process_frame(t0 + 20_000_000, 0x0C0, 8, False, encode_engine(2010, 80, 2)) == []

    # Bad CRC with huge jump RPM=7000 -> D5 catches crc_mismatch, D4 catches max_rate_exceeded, must NOT poison baseline
    bad_jump = pipe.process_frame(
        t0 + 30_000_000, 0x0C0, 8, False, encode_engine(7000, 80, 3, corrupt_crc=True)
    )
    assert any(a["reason"] == "max_rate_exceeded" for a in bad_jump)

    # Next valid frame RPM=2020 -> clean
    assert pipe.process_frame(t0 + 40_000_000, 0x0C0, 8, False, encode_engine(2020, 80, 3)) == []

    # Gradual CoolantTemp spoof (+1 degC every 100 ms over 1.0 s -> +10 degC/s > 2 degC/s)
    gradual_alerts = []
    for k in range(1, 12):
        ts = t0 + 40_000_000 + k * 100_000_000
        # Keep timing clean at 10 ms or just look at plausibility alerts
        frame = encode_engine(2020, 80 + k, (3 + k) % 16)
        alerts = pipe.process_frame(ts, 0x0C0, 8, False, frame)
        gradual_alerts.extend(a for a in alerts if a["reason"] == "max_rate_exceeded")
    assert len(gradual_alerts) >= 1


def test_offline_replay_watchdog_and_schema(tmp_path: Path) -> None:
    rec_path = tmp_path / "rec.jsonl"
    out_path = tmp_path / "alerts.jsonl"

    t0 = 5_000_000_000
    rows = [
        {"ts_mono_ns": t0, "can_id_dec": 0x0C0, "dlc": 8, "is_extended": False, "data_hex": encode_engine(2000, 80, 0).hex()},
        {"ts_mono_ns": t0 + 10_000_000, "can_id_dec": 0x0C0, "dlc": 8, "is_extended": False, "data_hex": encode_engine(2010, 80, 1).hex()},
        # Unknown ID 0x7FF at +15 ms
        {"ts_mono_ns": t0 + 15_000_000, "can_id_dec": 0x7FF, "dlc": 3, "is_extended": False, "data_hex": "112233"},
        # 50 ms silence gap -> synthetic 5 ms watchdog ticks must emit missing_frame_timeout before +65 ms frame
        {"ts_mono_ns": t0 + 65_000_000, "can_id_dec": 0x0C0, "dlc": 8, "is_extended": False, "data_hex": encode_engine(2020, 80, 2).hex()},
    ]
    rec_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    pipe = DetectorPipeline(DBC_PATH, tolerance=0.5)
    assert run_offline(pipe, rec_path, out_path, quiet=True) == 0

    alerts = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    reasons = [a["reason"] for a in alerts]
    assert "id_not_in_dbc" in reasons
    assert "missing_frame_timeout" in reasons
    assert "inter_arrival_too_long" in reasons
    assert all(a["ts_alert_ns"] == a["ts_mono_ns"] for a in alerts)

    live_alerts = pipe.process_frame(t0 + 70_000_000, 0x7FF, 3, False, b"\x11\x22\x33", stamp_live=True)
    assert len(live_alerts) == 1
    assert live_alerts[0]["ts_alert_ns"] > 0
