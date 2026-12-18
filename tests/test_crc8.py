"""Unit tests for CRC-8 SAE J1850 in Python and C parity."""

from __future__ import annotations

import ctypes
from pathlib import Path
import shutil
import subprocess

import cantools
import pytest

from gateway.detectors.crc8 import crc8_j1850

ROOT = Path(__file__).resolve().parent.parent
DBC_PATH = ROOT / "dbc" / "vehicle.dbc"
CRC_C_PATH = ROOT / "ecus" / "crc8_j1850.c"
CRC_H_DIR = ROOT / "ecus"


@pytest.fixture(scope="module")
def c_crc8_fn(tmp_path_factory: pytest.TempPathFactory):
    gcc = shutil.which("gcc")
    if gcc is None:
        pytest.skip("gcc not available on this host")

    out_so = tmp_path_factory.mktemp("crc8") / "libcrc8.so"
    subprocess.run(
        [
            gcc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-shared",
            "-fPIC",
            f"-I{CRC_H_DIR}",
            str(CRC_C_PATH),
            "-o",
            str(out_so),
        ],
        check=True,
    )
    lib = ctypes.CDLL(str(out_so))
    fn = lib.crc8_j1850
    fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
    fn.restype = ctypes.c_uint8
    return fn


def call_c_crc8(c_fn, payload: bytes) -> int:
    buf = (ctypes.c_uint8 * len(payload))(*payload)
    return int(c_fn(buf, len(payload)))


def test_canonical_vectors() -> None:
    assert crc8_j1850(b"123456789") == 0x4B
    assert crc8_j1850(bytes(7)) == 0x0A
    assert crc8_j1850(b"") == 0x00


def test_c_vs_python_canonical_parity(c_crc8_fn) -> None:
    for sample in (b"123456789", bytes(7), b"\x00", b"\xff\x00\x55\xaa\x12\x34\x56"):
        assert call_c_crc8(c_crc8_fn, sample) == crc8_j1850(sample)


def test_dbc_sample_payload_parity(c_crc8_fn) -> None:
    db = cantools.database.load_file(str(DBC_PATH))
    samples = [
        (
            "EngineData",
            {"EngineRPM": 2400, "CoolantTemp": 85, "Engine_Alive": 5, "Engine_CRC": 0},
        ),
        (
            "VehicleSpeed",
            {"Speed": 72.5, "Speed_Alive": 9, "Speed_CRC": 0},
        ),
        (
            "BrakeStatus",
            {"BrakePressure": 45.2, "PedalPressed": 1, "Brake_Alive": 15, "Brake_CRC": 0},
        ),
        (
            "ClusterStatus",
            {
                "CheckEngineLamp": 0,
                "ABSWarningLamp": 1,
                "BrakeWarningLamp": 0,
                "CoolantWarningLamp": 0,
                "Cluster_Alive": 3,
                "Cluster_CRC": 0,
            },
        ),
    ]

    for msg_name, signals in samples:
        msg = db.get_message_by_name(msg_name)
        raw = bytearray(msg.encode(signals))
        prefix = bytes(raw[:-1])
        py_crc = crc8_j1850(prefix)
        c_crc = call_c_crc8(c_crc8_fn, prefix)
        assert py_crc == c_crc
        raw[-1] = py_crc
        decoded = msg.decode(bytes(raw), decode_choices=False)
        crc_sig = [s.name for s in msg.signals if s.name.endswith("_CRC")][0]
        assert decoded[crc_sig] == py_crc
