# CAN Bus Intrusion Detection System (IDS) on Raspberry Pi 5

A simulated in-vehicle CAN bus and 5-stage intrusion detection system running on a **Raspberry Pi 5 (`aarch64`, Raspberry Pi OS Lite 64-bit, `canpi`)** over Linux virtual CAN (`vcan0`), paired with a **Windows laptop** acting as a remote compromised node over UDP—with zero physical CAN hardware required.

> **Current Project Status:** Architecture, CAN database (`dbc/vehicle.dbc`), and the 7-phase build plan are complete. **Phase 1** (`canpi` OS toolchain, `vcan0`, `.venv`, `vehicle.dbc` verification) and **Phase 2** (`can_transport` C library with SocketCAN + UDP multicast backends, C/Python CRC-8 SAE J1850, and unit tests) are implemented and verified on `canpi`. Phases 3–7 are tracked in [docs/project-plan.md](docs/project-plan.md).

## Architecture

- **Virtual Bus (`vcan0`)**: Linux `vcan0` on `canpi` connects all local C ECUs and the Python IDS gateway inside kernel space. Because `vcan` is host-local, remote laptop attacks travel over UDP to `attacker/udp_bridge.py` on `canpi`, which injects frames onto `vcan0` and stamps Pi-side `CLOCK_MONOTONIC` ground-truth times.
- **`can_transport` (C)**: Unified C API (`can_open`, `can_send`, `can_recv`, `can_close`) dispatching between Linux SocketCAN (`vcan0`) and a portable 16-byte big-endian UDP multicast backend (`239.255.0.1:5000`).
- **Three C ECUs (`210` frames/s nominal)**: Scheduled with `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` and missed-deadline resync (preventing catch-up bursts after `SIGSTOP`/`SIGCONT`):
  - `engine_ecu`: `0x0C0` (`EngineData`, 8 B) every `10 ms` (`100` fps)
  - `abs_ecu`: `0x1A0` (`VehicleSpeed`, 4 B) and `0x1B0` (`BrakeStatus`, 4 B) every `20 ms` (`50 + 50 = 100` fps)
  - `cluster_ecu`: reads `0x0C0`/`0x1A0`/`0x1B0` for a live 10 Hz console readout and sends `0x3E0` (`ClusterStatus`, 3 B) every `100 ms` (`10` fps)
- **Python IDS Gateway (`python-can`, `cantools`)**: Reads every frame on `vcan0` (or replays `--record` JSON Lines logs in `--offline` mode) and runs five detectors in fixed order:
  1. **Flood (`D3`)**: `> 40` frames in a `100 ms` sliding window (vs. `21` nominal), rate-limited to 1 alert / `100 ms`
  2. **Unknown ID (`D1`)**: extended IDs, IDs outside `dbc/vehicle.dbc`, or DLC mismatches (short-circuits `D2`/`D5`/`D4`)
  3. **Timing (`D2`)**: inter-arrival gap outside `GenMsgCycleTime * (1 ± tol)`, plus a `5 ms` watchdog for silent-ECU suspension
  4. **Sequence (`D5`)**: CRC-8 SAE J1850 (`poly 0x1D`, `init 0xFF`, `xor-out 0xFF`) and 4-bit `+1 mod 16` alive counter (gates baseline updates)
  5. **Plausibility (`D4`)**: DBC `[min, max]` bounds and quantization-aware `MaxRatePerSec` over a `1.0 s` sliding window

## CAN Database (`dbc/vehicle.dbc`)

| CAN ID | Message | Sender | Period | Signals | `MaxRatePerSec` |
|---|---|---|---:|---|---|
| `0x0C0` | `EngineData` | `Engine` | `10 ms` | `EngineRPM`, `CoolantTemp`, `Engine_Alive`, `Engine_CRC` | `4000` rpm/s, `2` degC/s |
| `0x1A0` | `VehicleSpeed` | `ABS` | `20 ms` | `Speed`, `Speed_Alive`, `Speed_CRC` | `40` km/h/s |
| `0x1B0` | `BrakeStatus` | `ABS` | `20 ms` | `BrakePressure`, `PedalPressed`, `Brake_Alive`, `Brake_CRC` | `500` bar/s |
| `0x3E0` | `ClusterStatus` | `Cluster` | `100 ms` | 4 warning lamps, `Cluster_Alive`, `Cluster_CRC` | — |

## Evaluation Plan (`E1`–`E4`)

Five scripted attacks (`spoof`, `fuzz`, `flood`, `replay`, `suspension`; `20 × 60 s` each) plus `10 × 5-min` clean baselines, scored exclusively on the Pi's `CLOCK_MONOTONIC`:

- **E1 (Pi Baseline, `tol = 0.5`)**: Local attacks + clean runs on `canpi`, recorded per run with `--record`.
- **E2 (Timing Tolerance Sweep)**: Offline replay of E1 recordings via `--offline` at `tol = 0.2` and `1.0` (`tol = 0.5` is E1 itself).
- **E3 (CPU & Thermal Load)**: Clean baseline under `stress-ng --cpu 4 --timeout 300s` with SoC temperature logged.
- **E4 (Remote Laptop Over LAN)**: Windows laptop loop calling `attacker.py --mode udp --target canpi:5555` through `udp_bridge.py`, compared against E1.

## Measured Results

All metrics below will be populated directly from `logs/eval_summary.csv` after Phase 6 runs on `canpi`:

| Experiment | Scenario / Condition | Detection Rate (%) | Clean FA / min | Median Delay (ms) | Worst Delay (ms) | Detectors Fired |
|---|---|---:|---:|---:|---:|---|
| **E1** | `spoof`, `fuzz`, `flood`, `replay`, `suspension` (`tol = 0.5`) | `<measured in the evaluation phase>` | N/A | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E1** | `clean` baseline (`tol = 0.5`, 10 × 5 min) | N/A | `<measured in the evaluation phase>` | N/A | N/A | `<measured in the evaluation phase>` |
| **E2** | `tol = 0.2` / `0.5` / `1.0` (offline E1 replay) | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E3** | `clean` under `stress-ng --cpu 4` | N/A | `<measured in the evaluation phase>` | N/A | N/A | `<measured in the evaluation phase>` |
| **E4** | Laptop UDP attacks vs. E1 (`tol = 0.5`) | `<measured in the evaluation phase>` | N/A | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |

## Known Limitations & Path to AUTOSAR SecOC

Because CAN has no built-in sender authentication and CRC-8 SAE J1850 is unkeyed and public in `dbc/vehicle.dbc`, an attacker who silences a legitimate ECU and transmits forged frames with matching `GenMsgCycleTime` periods, valid `+1 mod 16` alive counters, valid CRC-8 bytes, and plausible signal slopes bypasses all five detectors. Closing that gap in production vehicles requires **AUTOSAR SecOC**—adding a keyed symmetric MAC (such as truncated AES-128-CMAC), a monotonic Freshness Value, and HSM/SHE key management (with classic 8-byte CAN truncation trade-offs vs. 64-byte CAN-FD).

## Documentation

- [docs/README.md](docs/README.md) — Documentation index
- [docs/architecture.md](docs/architecture.md) — System architecture, `can_transport` & detector specs, JSONL schemas, Pi 5 resource budgets, and SecOC analysis
- [docs/project-plan.md](docs/project-plan.md) — 7-phase build, test, and evaluation plan (Phase 1 verified)
- [docs/readme-outline.md](docs/readme-outline.md) — Full planned repository tree and evaluation results template
- [dbc/vehicle.dbc](dbc/vehicle.dbc) — Canonical CAN database

## License

MIT License — see [LICENSE](LICENSE).
