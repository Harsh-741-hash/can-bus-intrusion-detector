"""CRC-8 SAE J1850 helper matching ecus/crc8_j1850.c."""

from __future__ import annotations

from typing import Union

BytesLike = Union[bytes, bytearray, memoryview]

CRC8_J1850_POLY = 0x1D
CRC8_J1850_INIT = 0xFF
CRC8_J1850_XOR_OUT = 0xFF


def crc8_j1850(data: BytesLike) -> int:
    """Compute CRC-8 SAE J1850 (poly 0x1D, init 0xFF, xor-out 0xFF) over bytes."""
    crc = CRC8_J1850_INIT
    for byte in memoryview(data):
        crc ^= byte
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ CRC8_J1850_POLY) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc ^ CRC8_J1850_XOR_OUT
