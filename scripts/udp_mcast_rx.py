#!/usr/bin/env python3
"""Small UDP multicast receiver decoding 16-byte can_transport wire frames."""

from __future__ import annotations

import argparse
from collections import Counter
import socket
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway.detectors.crc8 import crc8_j1850

WIRE_STRUCT = struct.Struct("!IBBH8s")


def parse_endpoint(endpoint: str) -> tuple[str, int]:
    host, port_s = endpoint.rsplit(":", 1)
    return host, int(port_s)


def main() -> int:
    parser = argparse.ArgumentParser(description="Decode 16-byte can_transport UDP multicast frames.")
    parser.add_argument("--endpoint", default="239.255.0.1:5000", help="Multicast ip:port")
    parser.add_argument("--duration", type=float, default=10.0, help="Measurement window in seconds")
    parser.add_argument("--sample-lines", type=int, default=8, help="Number of decoded frames to print")
    args = parser.parse_args()

    group_ip, port = parse_endpoint(args.endpoint)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind(("", port))

    mreq = struct.pack("4s4s", socket.inet_aton(group_ip), socket.inet_aton("0.0.0.0"))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    sock.settimeout(0.2)

    counts: Counter[int] = Counter()
    crc_errors = 0
    printed = 0
    start = time.monotonic()
    deadline = start + args.duration

    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            try:
                pkt, _ = sock.recvfrom(64)
            except socket.timeout:
                continue

            if len(pkt) != WIRE_STRUCT.size:
                continue
            can_id, dlc, flags, _reserved, raw_data = WIRE_STRUCT.unpack(pkt)
            if dlc > 8:
                continue

            payload = raw_data[:dlc]
            if dlc >= 2 and crc8_j1850(payload[:-1]) != payload[-1]:
                crc_errors += 1

            counts[can_id] += 1
            if printed < args.sample_lines:
                print(
                    f"RX mcast 0x{can_id:03X} [{dlc}] flags=0x{flags:02X} data={payload.hex(' ').upper()}"
                )
                printed += 1
    finally:
        sock.close()

    elapsed = max(time.monotonic() - start, 1e-6)
    total = sum(counts.values())
    fps = total / elapsed
    breakdown = ", ".join(f"0x{cid:03X}:{cnt}" for cid, cnt in sorted(counts.items()))
    print(f"Elapsed={elapsed:.3f}s Total={total} Rate={fps:.2f} fps CRC_errors={crc_errors} ({breakdown})")
    return 0 if crc_errors == 0 and total > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
