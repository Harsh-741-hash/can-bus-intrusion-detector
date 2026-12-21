# CAN Bus Intrusion Detection System (IDS) on Raspberry Pi 5

[![CI](https://github.com/Harsh-741-hash/can-bus-intrusion-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/Harsh-741-hash/can-bus-intrusion-detector/actions/workflows/ci.yml)

A simulated 3-ECU automotive CAN bus and 5-detector intrusion detection system running on a Raspberry Pi 5 over Linux `vcan0`, paired with a remote Windows laptop attacker sending frames over UDP with no physical CAN hardware required. Across E1 (20 runs per attack, 50 min clean traffic), it detected 100% of all 5 attack types with 0 false alarms/min on clean traffic and median detection delays of ~0.15 ms for frame-based attacks and ~14 ms for ECU suspension. Under 4-core CPU stress: 1.8 false alarms/min at default priority, 0 in one run with `SCHED_FIFO` (`chrt -f 50`).

![CAN Bus IDS live terminal demo](docs/demo.gif)

### Full 67 s demo video

https://github.com/user-attachments/assets/189c731a-0b21-4721-818e-4f43deef1d88

> Status: E1–E4 complete (detector code at `1f6915b`).

## Quickstart

Verified on Raspberry Pi 5 (`aarch64`, Raspberry Pi OS Lite 64-bit, `canpi`). On hosts without `vcan0`, the C build, `./tests/test_crc8`, and `pytest -q` run standalone.

```bash
git clone https://github.com/Harsh-741-hash/can-bus-intrusion-detector.git
cd can-bus-intrusion-detector

# 1. Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Build C libraries, ECUs, and tests (or simply run: make && make test)
make -C transport && make -C ecus && make -C tests

# 3. Unit tests (no vcan0 required)
./tests/test_crc8
pytest -q

# 4. Bring up vcan0 and run SocketCAN transport test (skips cleanly if vcan0 is absent)
sudo ./scripts/setup_vcan0.sh
./tests/test_transport vcan0

# 5. Run the 3 ECUs, IDS gateway, and one local attack (separate terminals)
./scripts/run_ecus.sh vcan0
python gateway/ids_gateway.py --channel vcan0 --tolerance 0.5 --log logs/alerts.jsonl
python attacker/attacker.py --mode pi --channel vcan0 --scenario spoof --duration 20 --attack-start 5 --attack-end 15
```

## Architecture

- **Virtual Bus (`vcan0`)**: Linux `vcan0` on `canpi` connects the three C ECUs and the Python IDS gateway inside kernel space. Because `vcan` is local to one Linux host, remote laptop attacks travel over UDP to `attacker/udp_bridge.py` on `canpi`, which injects frames onto `vcan0` and records Pi-side `CLOCK_MONOTONIC` timestamps.
- **`can_transport` (C)**: Unified C API (`can_open`, `can_send`, `can_recv`, `can_close`) dispatching at runtime between Linux SocketCAN (`vcan0`) and a portable 16-byte big-endian UDP multicast backend (`239.255.0.1:5000`).
- **Three C ECUs (210 frames/s nominal)**: Scheduled with `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` and missed-deadline resync (preventing catch-up bursts after `SIGSTOP`/`SIGCONT`):
  - `engine_ecu`: `0x0C0` (`EngineData`, 8 B) every 10 ms (100 fps)
  - `abs_ecu`: `0x1A0` (`VehicleSpeed`, 4 B) and `0x1B0` (`BrakeStatus`, 4 B) every 20 ms (50 + 50 = 100 fps)
  - `cluster_ecu`: reads `0x0C0`/`0x1A0`/`0x1B0` for a live 10 Hz console readout and sends `0x3E0` (`ClusterStatus`, 3 B) every 100 ms (10 fps)
- **Python IDS Gateway (`python-can`, `cantools`)**: Reads every frame on `vcan0` (or replays `--record` JSON Lines logs in `--offline` mode) and runs five detectors in fixed order:
  1. **Flood (`D3`)**: > 40 frames in a 100 ms bus-wide sliding window across all CAN IDs (vs. 21 nominal), rate-limited to 1 alert / 100 ms — so during a flood, whichever frame lands on the next alert tick (including normal `0x0C0`/`0x1A0`/`0x1B0` frames) is reported with `window_rate_exceeded`
  2. **Unknown ID (`D1`)**: extended IDs, IDs outside `dbc/vehicle.dbc`, or DLC mismatches (short-circuits `D2`/`D5`/`D4`)
  3. **Timing (`D2`)**: inter-arrival gap outside `GenMsgCycleTime * (1 ± tol)`, plus a 5 ms watchdog for silent-ECU suspension
  4. **Sequence (`D5`)**: CRC-8 SAE J1850 (poly `0x1D`, init `0xFF`, xor-out `0xFF`) and 4-bit +1 mod 16 alive counter (gates baseline updates)
  5. **Plausibility (`D4`)**: DBC `[min, max]` bounds and quantization-aware `MaxRatePerSec` over a 1.0 s sliding window

## Repository layout

```text
can-bus-intrusion-detector/
├── transport/   # C SocketCAN + UDP multicast backend (can_open/send/recv/close)
├── ecus/        # 3 C ECUs (engine, abs, cluster) + CRC-8 SAE J1850
├── gateway/     # Python IDS gateway (--record / --offline) + 5 detectors
├── attacker/    # 5 attack scenarios + Pi-side UDP-to-vcan0 bridge
├── eval/        # Experiment runner (E1-E3) and evaluator (eval_summary.csv)
├── tests/       # C transport/CRC tests + pytest suites for detectors/evaluator
├── dbc/         # Canonical CAN database (vehicle.dbc)
├── scripts/     # vcan0 setup, ECU launcher, E4 laptop loop, demo.sh
├── logs/        # Runtime logs gitignored; eval_summary.csv tracked
└── docs/        # Architecture, docs index, demo.cast, demo.gif
```

## CAN Database (`dbc/vehicle.dbc`)

| CAN ID | Message | Sender | Period | Signals | `MaxRatePerSec` |
|---|---|---|---:|---|---|
| `0x0C0` | `EngineData` | `Engine` | 10 ms | `EngineRPM`, `CoolantTemp`, `Engine_Alive`, `Engine_CRC` | 4000 rpm/s, 2 degC/s |
| `0x1A0` | `VehicleSpeed` | `ABS` | 20 ms | `Speed`, `Speed_Alive`, `Speed_CRC` | 40 km/h/s |
| `0x1B0` | `BrakeStatus` | `ABS` | 20 ms | `BrakePressure`, `PedalPressed`, `Brake_Alive`, `Brake_CRC` | 500 bar/s |
| `0x3E0` | `ClusterStatus` | `Cluster` | 100 ms | 4 warning lamps, `Cluster_Alive`, `Cluster_CRC` | — |

## Measured Results (`canpi`, `CLOCK_MONOTONIC`)

Full raw summary: [logs/eval_summary.csv](logs/eval_summary.csv).  
Detection delay is measured on the Pi's `CLOCK_MONOTONIC` from immediately before the attack frame is sent (or `SIGSTOP` is issued) until the raising detector finishes (`ts_alert_ns - attack_start_mono_ns`).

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
| **E3** | `clean` under `stress-ng --cpu 4` | 10 | N/A | **1.800** | N/A | N/A | N/A | `timing` | Default priority (50.1 → 60.6 → 55.6 °C) |
| **E4** | `spoof` (laptop UDP, `tol=0.5`) | 15 | 100.0 | N/A | 0.000 | 0.103 | 0.144 | `plausibility,sequence,timing` | 15/20 fully labeled |
| **E4** | `fuzz` (laptop UDP, `tol=0.5`) | 14 | 100.0 | N/A | 0.000 | 0.094 | 0.167 | `plausibility,sequence,timing,unknown_id` | 14/20 fully labeled |
| **E4** | `flood` (laptop UDP, `tol=0.5`) | 19 | 100.0 | N/A | 0.000 | 0.086 | 0.139 | `flood,unknown_id` | 19/20 fully labeled |
| **E4** | `replay` (laptop UDP, `tol=0.5`) | 14 | 100.0 | N/A | 0.000 | 0.101 | 0.153 | `plausibility,sequence,timing` | 14/20 fully labeled |
| **E4** | `suspension` (laptop UDP, `tol=0.5`) | 14 | 100.0 | N/A | 0.000 | 8.734 | 18.443 | `timing` | 14/20 fully labeled |

### E4: Remote Laptop Attacks over Wi-Fi (UDP)

E4 ran 5 × 20 = 100 attacks from the Windows laptop over a phone Wi-Fi hotspot (`scripts/run_laptop_e4.ps1` -> `attacker/udp_bridge.py` on `canpi:5555`). E4 logs were saved separately (`alerts_e4.jsonl`, `ground_truth_e4.jsonl`, `bridge_rx_e4.jsonl`) so the E1–E3 dataset stayed untouched.

- **Detection:** **100.0%** across all **76/100 fully labeled runs** (and 12/12 on the runs whose missing `RUN_START` packet left them tagged `scenario: "unknown"`), with 0 negative delays, 0 pre-attack alerts, and 0 post-flood `timing` alerts (only the final `0x000` `unknown_id` frame and 100 ms sliding-window `flood` tail fired within 0–83 ms after `attack_end`).
- **Why E4 delays are slightly lower than E1:** All timing uses the Pi's `CLOCK_MONOTONIC` inside `udp_bridge.py` right before `tx_bus.send()` onto `vcan0`—never the laptop clock or Wi-Fi RTT. For `suspension`, `SIGSTOP` caught the 10 ms ECU cycle at different phases (8.734 ms median, 18.443 ms worst within the 15 ms timeout + 5 ms watchdog poll tick).
- **Measured Wi-Fi UDP frame loss (acknowledged runs):**
  - `spoof` (17 acked): 185 / 6,667 frames lost (**2.77%**, worst run `E4_spoof_05`: 277/393, 29.52%)
  - `fuzz` (18 acked): 276 / 10,559 frames lost (**2.61%**, worst run `E4_fuzz_01`: 526/585, 10.09%)
  - `flood` (19 acked): 5,206 / 542,639 frames lost (**0.96%**, worst run `E4_flood_01`: 28,041/28,570, 1.85%)
  - `replay` (18 acked): 125 / 7,012 frames lost (**1.78%**, worst run `E4_replay_19`: 315/393, 19.85%)
  - `suspension`: 0 data frames sent (control messages only)
- **Why 24/100 runs are unlabeled:** `udp_bridge.py` uses single unacknowledged UDP datagrams for control markers (`RUN_START`, `ATTACK_START`, `ATTACK_END`, `RUN_END`):
  - **12 runs** (4 `spoof`, 4 `fuzz`, 4 `replay`) dropped `RUN_START`/`ATTACK_START`, so the bridge initialized state on the first arriving `FRAME` as `scenario: "unknown"` (missing the 10 s pre-attack baseline). `eval/evaluate.py` excludes `unknown` rows from per-scenario aggregates.
  - **6 frame-based runs** (`E4_spoof_14`, `E4_fuzz_08`, `E4_fuzz_14`, `E4_flood_20`, `E4_replay_06`, `E4_replay_20`) injected frames onto `vcan0` (logged in `bridge_rx_e4.jsonl`) but dropped `RUN_END` (or `RUN_ACK`), leaving no row in `ground_truth_e4.jsonl`.
  - **6 suspension runs** (`E4_suspension_01`–`E4_suspension_06`) send zero CAN frames, so dropping `ATTACK_START` left no bridge state when `RUN_END` arrived. (On `E4_suspension_07`, `ATTACK_END` dropped so `engine_ecu` remained paused for 51.87 s until `RUN_END` safely sent `SIGCONT`.)
- **Post-attack `spoof`/`replay` alerts:** Alerts between 100 ms and 1.0 s after `attack_end` were strictly `plausibility` `max_rate_exceeded` alerts against the last spoofed frame still inside `D4`'s 1.0 s lookback window (none past 1.000 s).

### Analysis Notes from the Real Logs

- **E1 `fuzz` outside-window alerts (0.844 FA/min):**
  - **Post-attack (0–100 ms after `attack_end`):** 25 alerts (19 `unknown_id`, 2 `max_rate_exceeded`, 1 `signal_out_of_range`, 1 `alive_repeat`, 1 `crc_mismatch`, 1 `inter_arrival_too_short`) — in-flight fuzz frames finishing right after `attack_end`. Zero alerts occurred in 100 ms–1 s or > 1 s after `attack_end`.
  - **Pre-attack (`E1_fuzz_02` only):** 11 alerts occurred 4.235 s after `run_start` (5.84 s before `attack_start`) during a single ~34–53 ms gateway stall and catch-up (`0x0C0`/`0x1A0`/`0x1B0` `timing` alerts plus one `Speed` `max_rate_exceeded` from the compressed 6.235 ms `dt_s`). Those 11 alerts account for the entire 0.844 out-of-window FA/min.
- **E3 CPU stress (1.800 FA/min headline at default priority vs. `chrt -f 50` check):**
  - Under default scheduling priority (10 × 5 min = 50 min with `stress-ng --cpu 4`), all 90 alerts were `timing` alerts on `0x0C0` (10 ms period, [5.0, 15.0] ms bounds): 42 `inter_arrival_too_long` (min 15.00, median 16.24, max 17.38 ms), 38 `inter_arrival_too_short` (min 2.62, median 3.75, max 4.78 ms), and 10 `missing_frame_timeout` (min 15.42, median 15.44, max 15.47 ms). The late+early medians sum to 19.99 ms ≈ 2 × 10 ms, showing the C ECU stayed on schedule while the Python gateway was briefly preempted.
  - One follow-up 5-minute E3 run (1 run, not a full 10-run sweep) with the gateway scheduled at `sudo chrt -f 50` produced **0 alerts (0.000 FA/min)** at the same peak SoC temperature (start 48.5 °C, peak 60.6 °C, end 54.5 °C), confirming CPU scheduling preemption rather than thermal throttling.
- **Pi 5 resource usage (steady state):** `engine_ecu` 0.0% CPU / 1,408 KB RSS, `abs_ecu` 0.0% / 1,488 KB, `cluster_ecu` 0.0% / 1,536 KB, and `ids_gateway.py` 3.6% of 1 core / 33,376 KB (~37 MB total RSS out of 8 GB).
- **Disk usage on `canpi`:** Code, tests, DBC, and docs take < 1 MB. Runtime `logs/` totals 939 MB (`logs/e2`: 316 MB, `logs/recordings`: 235 MB, `logs/alerts.jsonl`: 159 MB, `logs/alerts_e4.jsonl`: 154 MB, `logs/bridge_rx_e4.jsonl`: 72 MB, `logs/e4_ecu.log`: 5.3 MB). `logs/*` is gitignored with only `logs/eval_summary.csv` tracked.

## Known Limitations, Future Work & Path to AUTOSAR SecOC

- **Reliable control channel (future work):** In E4, sending `RUN_START`, `ATTACK_START`, `ATTACK_END`, and `RUN_END` as single unacknowledged UDP datagrams over Wi-Fi caused 24/100 runs to lose labels or ground-truth rows (and left `E4_suspension_07` paused until `RUN_END`). The control channel should use **ACK + retry or TCP** while keeping injected CAN frames on UDP (or optional reliable framing).
- **IDS blind spot & AUTOSAR SecOC:** Because CAN has no built-in sender authentication and CRC-8 SAE J1850 is unkeyed and public in `dbc/vehicle.dbc`, an attacker who silences a legitimate ECU and transmits forged frames with matching `GenMsgCycleTime` periods, valid +1 mod 16 alive counters, valid CRC-8 bytes, and plausible signal slopes bypasses all five detectors. Closing that gap in production vehicles requires **AUTOSAR SecOC**—adding a keyed symmetric MAC (such as truncated AES-128-CMAC), a monotonic Freshness Value, and HSM/SHE key management (with classic 8-byte CAN truncation trade-offs vs. 64-byte CAN-FD).

## Documentation

- [docs/README.md](docs/README.md) — Documentation index
- [docs/architecture.md](docs/architecture.md) — System architecture, `can_transport` & detector specs, JSONL schemas, Pi 5 resource budgets, and SecOC analysis
- [docs/design-decisions.md](docs/design-decisions.md) — Key design decisions and trade-offs
- [dbc/vehicle.dbc](dbc/vehicle.dbc) — Canonical CAN database

## License

MIT License — see [LICENSE](LICENSE).

See also: [qnx-telemetry-pipeline](https://github.com/Harsh-741-hash/qnx-telemetry-pipeline) — 100 Hz telemetry pipeline on QNX OS 8.0 and Raspberry Pi 5 (`MsgSend` IPC, jitter & priority inheritance benchmarks). [blackbox-flight-recorder](https://github.com/Harsh-741-hash/blackbox-flight-recorder) — Crash-safe telemetry recorder on Raspberry Pi 5.
