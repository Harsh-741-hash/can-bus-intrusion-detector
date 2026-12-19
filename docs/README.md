# Documentation Index — CAN Bus Intrusion Detection System (IDS)

> This directory holds the system architecture, phase-by-phase build plan, and README template alongside the CAN database ([`../dbc/vehicle.dbc`](../dbc/vehicle.dbc)). Phases 1–5 and the E1–E3 benchmarks are complete on `canpi` (see root [`../README.md`](../README.md) and `../logs/eval_summary.csv`); E4 and Phase 7 follow [`project-plan.md`](./project-plan.md).

---

## 1. Document Map

| Document | Purpose & Contents |
|---|---|
| [`architecture.md`](./architecture.md) | System architecture: component responsibilities (`can_transport`, 3 C ECUs, `vcan0`, Python IDS gateway, 5 detectors, Python attacker, `udp_bridge.py`, evaluation harness), Pi-local and Windows-laptop-over-Ethernet data paths, `CLOCK_MONOTONIC` timing rules, JSON Lines schemas, E1–E4 experiments, Pi 5 CPU/RAM/disk budgets, and IDS limitations vs. AUTOSAR SecOC. |
| [`project-plan.md`](./project-plan.md) | 7-phase build and verification plan with prerequisites, study topics, concrete tasks, and pass/fail checks—from Phase 1 (Pi 5 setup, `vcan0`, `python-can`, `cantools`, `vehicle.dbc` verification) through Phase 7 (review, detector rebuild from memory, 12 interview questions, and final `README.md` updates). |
| [`readme-outline.md`](./readme-outline.md) | Planned repository layout and root `README.md` template, including quickstart commands, E1–E4 results table schema, and AUTOSAR SecOC notes. |
| [`../dbc/vehicle.dbc`](../dbc/vehicle.dbc) | Canonical CAN database defining nodes (`Engine`, `ABS`, `Cluster`, `Gateway`), messages (`0x0C0`/`192`, `0x1A0`/`416`, `0x1B0`/`432`, `0x3E0`/`992`), little-endian signal scaling/bounds, `GenMsgCycleTime`, `MaxRatePerSec`, `VAL_`, 4-bit alive counters (`0..15`), and CRC-8 SAE J1850 (`poly 0x1D`, `init 0xFF`, `xor-out 0xFF`). |

---

## 2. Target System Snapshot

- **Hardware & OS**:
  - **Raspberry Pi 5** (hostname `canpi`, 8 GB RAM, 128 GB microSD, Raspberry Pi OS Lite 64-bit) running Linux virtual CAN `vcan0` (no physical CAN hardware required).
  - **Windows Laptop** on the same Ethernet LAN acting as a remote compromised node (`--mode udp --target canpi:5555`).
- **Normal Bus Load (`dbc/vehicle.dbc`)**: `210` frames/s (`EngineData` `0x0C0` @ `10 ms` = `100` fps, `VehicleSpeed` `0x1A0` @ `20 ms` = `50` fps, `BrakeStatus` `0x1B0` @ `20 ms` = `50` fps, `ClusterStatus` `0x3E0` @ `100 ms` = `10` fps).
- **Five Detectors (in pipeline order)**: `flood` (`> 40` frames / `100 ms`) → `unknown_id` → `timing` (plus `5 ms` missing-frame watchdog) → `sequence` (CRC-8 SAE J1850 + `+1 mod 16` alive counter) → `plausibility` (DBC `[min, max]` + `MaxRatePerSec`).
- **Evaluation Suite (`E1–E4`)**: `20 × 60 s` runs per attack (`spoof`, `fuzz`, `flood`, `replay`, `suspension`) + `10 × 5-min` clean baselines across local Pi (`E1`, recorded with `--record`), offline timing tolerance replay (`E2`: replays E1 recordings via `--offline` at `0.2` and `1.0`; `0.5` is E1 itself), `stress-ng` CPU load + SoC thermal logging (`E3`), and laptop-over-Ethernet loop vs. local comparison (`E4`) using Pi `CLOCK_MONOTONIC` exclusively.
- **Security Boundary**: Explicitly documents why silencing the legitimate ECU and spoofing valid timing, `+1 mod 16` alive counters, unkeyed CRC-8 SAE J1850, and plausible signal values defeats all five detectors—and what **AUTOSAR SecOC** (AES-128-CMAC, Freshness Value, key management, and 8-byte CAN vs. CAN-FD trade-offs) adds.
