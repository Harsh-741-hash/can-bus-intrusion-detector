# CAN Bus Intrusion Detection System (IDS) on Raspberry Pi 5

A simulated in-vehicle CAN bus and 5-stage intrusion detection system running on a **Raspberry Pi 5 (`aarch64`, Raspberry Pi OS Lite 64-bit, `canpi`)** over Linux virtual CAN (`vcan0`), paired with a **Windows laptop** acting as a remote compromised node over UDP—with zero physical CAN hardware required.

> **Current Status:** Phases 1–5 and the **E1–E3** benchmarks (including offline E2 replay and `stress-ng` E3 runs) are complete on `canpi` (evaluated at commit `1f6915b`). **E4** (laptop-over-LAN UDP attacks via `scripts/run_laptop_e4.ps1`) and final Phase 7 write-up remain.

## Architecture

- **Virtual Bus (`vcan0`)**: Linux `vcan0` on `canpi` connects the three C ECUs and the Python IDS gateway inside kernel space. Because `vcan` is local to one Linux host, remote laptop attacks travel over UDP to `attacker/udp_bridge.py` on `canpi`, which injects frames onto `vcan0` and records Pi-side `CLOCK_MONOTONIC` timestamps.
- **`can_transport` (C)**: Unified C API (`can_open`, `can_send`, `can_recv`, `can_close`) dispatching at runtime between Linux SocketCAN (`vcan0`) and a portable 16-byte big-endian UDP multicast backend (`239.255.0.1:5000`).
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

## Measured Results (`canpi`, `CLOCK_MONOTONIC`)

Full raw summary: [logs/eval_summary.csv](logs/eval_summary.csv).  
**Detection delay** is measured on the Pi's `CLOCK_MONOTONIC` from immediately before the attack frame is sent (or `SIGSTOP` is issued) until the raising detector finishes (`ts_alert_ns - attack_start_mono_ns`).

| Exp | Scenario / Condition | Runs | Det (%) | Clean FA/min | Out-Win FA/min | Median (ms) | Worst (ms) | Detectors Fired | Notes |
|---|---|---:|---:|---:|---:|---:|---:|---|---|
| **E1** | `spoof` (`tol=0.5`) | 20 | 100.0 | N/A | 0.000 | 0.154 | 0.189 | `plausibility,sequence,timing` | |
| **E1** | `fuzz` (`tol=0.5`) | 20 | 100.0 | N/A | 0.844 | 0.143 | 0.184 | `plausibility,sequence,timing,unknown_id` | See analysis below |
| **E1** | `flood` (`tol=0.5`) | 20 | 100.0 | N/A | 0.000 | 0.147 | 0.201 | `flood,unknown_id` | |
| **E1** | `replay` (`tol=0.5`) | 20 | 100.0 | N/A | 0.000 | 0.154 | 0.201 | `plausibility,sequence,timing` | |
| **E1** | `suspension` (`tol=0.5`) | 20 | 100.0 | N/A | 0.000 | 14.243 | 15.123 | `timing` | |
| **E1** | `clean` (`tol=0.5`, 50 min) | 10 | N/A | 0.000 | N/A | N/A | N/A | `none` | |
| **E2** | `tol=0.2` (attacks, replay) | 100 | 100.0 | N/A | 0.276 | 0.117 | 14.987 | `flood,plausibility,sequence,timing,unknown_id` | Offline replay of E1 |
| **E2** | `tol=0.2` (clean, replay) | 10 | N/A | 0.000 | N/A | N/A | N/A | `none` | Offline replay of E1 |
| **E2** | `tol=0.5` (attacks, E1) | 100 | 100.0 | N/A | 0.169 | 0.151 | 15.123 | `flood,plausibility,sequence,timing,unknown_id` | E1 baseline |
| **E2** | `tol=0.5` (clean, E1) | 10 | N/A | 0.000 | N/A | N/A | N/A | `none` | E1 baseline |
| **E2** | `tol=1.0` (attacks, replay) | 100 | 100.0 | N/A | 0.092 | 0.117 | 19.987 | `flood,plausibility,sequence,timing,unknown_id` | Offline replay of E1 |
| **E2** | `tol=1.0` (clean, replay) | 10 | N/A | 0.000 | N/A | N/A | N/A | `none` | Offline replay of E1 |
| **E3** | `clean` under `stress-ng --cpu 4` | 10 | N/A | **1.800** | N/A | N/A | N/A | `timing` | Default priority (`50.1 → 60.6 → 55.6 °C`) |
| **E4** | Laptop UDP attacks vs. E1 (`tol=0.5`) | — | pending | N/A | pending | pending | pending | pending | Run via `scripts/run_laptop_e4.ps1` |

### Analysis Notes from the Real Logs

- **E1 `fuzz` outside-window alerts (`0.844` FA/min):**
  - **Post-attack (`0–100 ms` after `attack_end`):** `25` alerts (`19` `unknown_id`, `2` `max_rate_exceeded`, `1` `signal_out_of_range`, `1` `alive_repeat`, `1` `crc_mismatch`, `1` `inter_arrival_too_short`) — in-flight fuzz frames finishing right after `attack_end`. Zero alerts occurred in `100 ms–1 s` or `> 1 s` after `attack_end`.
  - **Pre-attack (`E1_fuzz_02` only):** `11` alerts occurred `4.235 s` after `run_start` (`5.84 s` before `attack_start`) during a single `~34–53 ms` gateway stall and catch-up (`0x0C0`/`0x1A0`/`0x1B0` `timing` alerts plus one `Speed` `max_rate_exceeded` from the compressed `6.235 ms` `dt_s`). Those 11 alerts account for the entire `0.844` out-of-window FA/min.
- **E3 CPU stress (`1.800` FA/min headline at default priority vs. `chrt -f 50` check):**
  - Under default scheduling priority (`10 × 5 min = 50 min` with `stress-ng --cpu 4`), all `90` alerts were `timing` alerts on `0x0C0` (`10 ms` period, `[5.0, 15.0] ms` bounds): `42` `inter_arrival_too_long` (min `15.00`, median `16.24`, max `17.38 ms`), `38` `inter_arrival_too_short` (min `2.62`, median `3.75`, max `4.78 ms`), and `10` `missing_frame_timeout` (min `15.42`, median `15.44`, max `15.47 ms`). The late+early medians sum to `19.99 ms ≈ 2 × 10 ms`, showing the C ECU stayed on schedule while the Python gateway was briefly preempted.
  - One follow-up 5-minute E3 run with the gateway scheduled at `sudo chrt -f 50` produced **`0` alerts (`0.000` FA/min)** at the same peak SoC temperature (`start 48.5 °C`, `peak 60.6 °C`, `end 54.5 °C`), confirming CPU scheduling preemption rather than thermal throttling.
- **Disk usage on `canpi`:** Code, tests, DBC, and docs take `< 1 MB`. Runtime `logs/` totals `709M` (`logs/e2`: `316M`, `logs/recordings`: `235M`, `logs/alerts.jsonl`: `159M`, dominated by `E1_flood` `unknown_id` alerts and the 110 recorded E1 runs). `logs/*` is gitignored with only `logs/eval_summary.csv` tracked.

## Known Limitations & Path to AUTOSAR SecOC

Because CAN has no built-in sender authentication and CRC-8 SAE J1850 is unkeyed and public in `dbc/vehicle.dbc`, an attacker who silences a legitimate ECU and transmits forged frames with matching `GenMsgCycleTime` periods, valid `+1 mod 16` alive counters, valid CRC-8 bytes, and plausible signal slopes bypasses all five detectors. Closing that gap in production vehicles requires **AUTOSAR SecOC**—adding a keyed symmetric MAC (such as truncated AES-128-CMAC), a monotonic Freshness Value, and HSM/SHE key management (with classic 8-byte CAN truncation trade-offs vs. 64-byte CAN-FD).

## Documentation

- [docs/README.md](docs/README.md) — Documentation index
- [docs/architecture.md](docs/architecture.md) — System architecture, `can_transport` & detector specs, JSONL schemas, Pi 5 resource budgets, and SecOC analysis
- [docs/project-plan.md](docs/project-plan.md) — 7-phase build, test, and evaluation plan
- [docs/readme-outline.md](docs/readme-outline.md) — Planned repository tree and results template
- [dbc/vehicle.dbc](dbc/vehicle.dbc) — Canonical CAN database

## License

MIT License — see [LICENSE](LICENSE).
