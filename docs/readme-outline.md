# Repository Layout & `README.md` Blueprint (`docs/readme-outline.md`)

> This document defines the planned repository layout (Part 1) and the template for the root `README.md` (Part 2). Placeholder metrics are marked `<measured in the evaluation phase>` and will be populated directly from real Phase 6 runs on `canpi`.

---

## Part 1: Canonical Repository Layout

The repository separates the C transport layer, C ECUs, Python IDS gateway, Python attacker/UDP bridge, evaluation harness, and documentation into dedicated directories:

```text
can_bus_intrusion_detector/
├── README.md                       # Project README (populated from Part 2 of this outline)
├── requirements.txt                # Python dependencies: python-can, cantools, pytest
├── dbc/
│   └── vehicle.dbc                 # Canonical DBC source of truth (IDs, signals, cycles, rates, CRC/alive)
├── docs/
│   ├── README.md                   # Documentation navigation index
│   ├── architecture.md             # System architecture, schemas, detectors, Pi 5 budgets, SecOC
│   ├── project-plan.md             # Phase-by-phase build, verification, and interview prep plan
│   └── readme-outline.md           # This file: canonical repo layout & README.md blueprint
├── transport/
│   ├── Makefile                    # Builds libcan_transport.a / object files cleanly with gcc
│   ├── include/
│   │   └── can_transport.h         # Unified C API: can_open, can_send, can_recv, can_close
│   └── src/
│       ├── can_transport.c         # Runtime backend dispatcher (SocketCAN vs UDP multicast)
│       ├── can_transport_socketcan.c # Linux SocketCAN (PF_CAN / SOCK_RAW / CAN_RAW) backend
│       └── can_transport_udp.c     # Portable UDP multicast backend (fixed NBO wire frame)
├── ecus/
│   ├── Makefile                    # Builds engine_ecu, abs_ecu, cluster_ecu linked with can_transport
│   ├── crc8_j1850.h                # CRC-8 SAE J1850 (poly 0x1D, init 0xFF, xor-out 0xFF) C header
│   ├── crc8_j1850.c                # CRC-8 SAE J1850 C implementation
│   ├── engine_ecu.c                # Simulated Engine ECU: TX 0x0C0 (EngineData) every 10 ms
│   ├── abs_ecu.c                   # Simulated ABS ECU: TX 0x1A0 & 0x1B0 every 20 ms
│   └── cluster_ecu.c               # Cluster ECU: RX 0x0C0/0x1A0/0x1B0, 10 Hz terminal display, TX 0x3E0/100 ms
├── gateway/
│   ├── ids_gateway.py              # Main Python IDS loop (--record, --offline, python-can + cantools + 5 ms watchdog)
│   └── detectors/
│       ├── __init__.py             # Detector package exports and shared types
│       ├── crc8.py                 # CRC-8 SAE J1850 Python helper (parity with crc8_j1850.c)
│       ├── unknown_id.py           # D1: Unknown ID, extended ID, or DLC mismatch check
│       ├── timing.py               # D2: Inter-arrival period ± tolerance + missing-frame watchdog
│       ├── flood.py                # D3: 100 ms sliding-window rate check (> 40 frames / 100 ms)
│       ├── plausibility.py         # D4: DBC [min, max] bounds + MaxRatePerSec rate-of-change check
│       └── sequence.py           # D5: 4-bit alive counter (+1 mod 16) + CRC-8 verification
├── attacker/
│   ├── attacker.py                 # CLI orchestrator for 5 scenarios + Pi-local ground truth logging
│   ├── scenarios.py                # spoof, fuzz, flood, replay, and suspension implementations
│   └── udp_bridge.py               # Pi-side UDP->vcan0 bridge with Pi CLOCK_MONOTONIC timestamping
├── eval/
│   ├── run_experiments.py          # Automates E1–E4 (20×60 s per attack + 10×5-min clean runs)
│   └── evaluate.py                 # Joins alerts.jsonl + ground_truth.jsonl to compute E1–E4 metrics
├── scripts/
│   ├── setup_vcan0.sh              # Loads vcan kernel module and brings up vcan0
│   ├── run_ecus.sh                 # Launches Engine, ABS, and Cluster ECUs against vcan0 or 239.255.0.1:5000
│   ├── udp_mcast_rx.py             # Small receiver decoding 16-byte UDP multicast wire frames (or C logger)
│   └── run_laptop_e4.ps1           # Simple PowerShell/Python loop running 5 attacks x 20 runs on laptop
├── tests/
│   ├── test_crc8.py                # Verifies CRC-8 vectors ("123456789" -> 0x4B, 7 zeros -> 0x0A)
│   ├── test_detectors.py           # Unit tests for D1–D5 ordering, edge cases, and baseline gating
│   └── test_transport.c            # Unit/integration tests for can_transport (SocketCAN & UDP backends)
└── logs/                           # Gitignored runtime outputs
    ├── alerts.jsonl                # JSON Lines alert stream emitted by gateway/ids_gateway.py
    ├── ground_truth.jsonl          # JSON Lines attack window metadata (Pi CLOCK_MONOTONIC)
    ├── bridge_rx.jsonl             # JSON Lines UDP bridge receive/injection log (E4)
    ├── recordings/                 # Per-run JSONL frame recordings (--record) for E2 --offline replay
    └── eval_summary.csv            # Aggregated evaluation metrics exported by eval/evaluate.py
```

### Role Annotations by Directory

| Path | Role & Responsibility |
|---|---|
| `dbc/vehicle.dbc` | Single source of truth for CAN IDs, DLCs, signal layouts, scaling/offsets, physical `[min\|max]` bounds, `GenMsgCycleTime`, `MaxRatePerSec`, `VAL_` tables, and CRC/alive rules. |
| `docs/` | Architecture specification, phase-by-phase build & interview plan, `README.md` blueprint (this file), and documentation index. |
| `transport/` | Unified C CAN transport abstraction (`can_open`, `can_send`, `can_recv`, `can_close`) dispatching at runtime between SocketCAN (`vcan0`) and UDP multicast (`ip:port`). |
| `ecus/` | Three deterministic C ECU processes (`CLOCK_MONOTONIC` + `TIMER_ABSTIME` with missed-deadline reset) generating realistic 210 fps baseline vehicle traffic. |
| `gateway/` | Python IDS gateway subscribing to `vcan0`, running the 5 detectors in deterministic order (`D3 -> D1 -> D2 -> D5 -> D4`) plus a 5 ms missing-frame watchdog, and logging JSON Lines alerts. |
| `attacker/` | Five scripted CAN attacks (`spoof`, `fuzz`, `flood`, `replay`, `suspension`) supporting local Pi execution (`--mode pi`) and remote Windows laptop injection over Ethernet (`--mode udp` via `udp_bridge.py`). |
| `eval/` | Reproducible experiment runner (`E1`–`E4`) and offline metric analyzer producing detection rate, clean false alarms/min, median/worst delay, and fired detectors. |
| `scripts/` | Operational shell helpers to bring up `vcan0` and manage the 3 ECU daemons cleanly between experiment runs. |
| `tests/` | Automated unit verification for CRC-8 parity, detector logic/pipeline gating, and `can_transport` C backends. |
| `logs/` | Gitignored JSON Lines and CSV runtime artifacts generated during experiments and demos. |

---

## Part 2: Complete `README.md` Outline (Blueprint)

Use the following structure when updating the root `README.md` as each implementation phase finishes. Markers like `<measured in the evaluation phase>` indicate fields populated from real run outputs.

---

### Section 1: Title & Executive Summary

- **Title**: `# CAN Bus Intrusion Detection System (IDS) on Raspberry Pi 5`
- **Subtitle / One-Liner**: Real-time automotive CAN bus simulation and 5-stage Intrusion Detection System running C ECUs and a Python IDS gateway over Linux `vcan0`, benchmarked against local and Ethernet-bridged Windows laptop attacks—with zero CAN hardware required.
- **Key Highlights (3–4 bullet summary)**:
  - **C Systems & Automotive Networking**: Implemented 3 periodic C ECUs (`Engine` 10 ms, `ABS` 20 ms, `Cluster` 100 ms) using `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` over a unified `can_transport` C API supporting both SocketCAN (`vcan0`) and UDP multicast backends.
  - **DBC-Driven Detection Engine**: Built a Python IDS (`python-can`, `cantools`) enforcing 5 complementary detectors (`D3` Flood, `D1` Unknown ID/DLC, `D2` Timing + 5 ms watchdog, `D5` Alive Counter + CRC-8 SAE J1850, `D4` Physical Bounds + `MaxRatePerSec`) at 210 fps nominal bus load.
  - **Rigorous Quantitative Evaluation (E1–E4)**: Automated 20 × 60 s runs per attack + 10 × 5-min clean runs across local Pi attacks (`E1`), timing tolerance sweeps (`E2`), `stress-ng` 4-core CPU/thermal load (`E3`), and remote Windows-laptop-over-Ethernet attacks (`E4`), using Pi `CLOCK_MONOTONIC` as the sole clock authority.
  - **Security Engineering Rigor**: Quantified false-alarm vs. detection-delay trade-offs and explicitly documented the unauthenticated-CAN bypass class (silenced ECU + valid timing/counter/CRC/plausible signals) alongside the architectural migration path to **AUTOSAR SecOC**.
- **Hardware & OS Baseline**:
  - **Target Node (`canpi`)**: Raspberry Pi 5 (8 GB RAM, 128 GB microSD, Raspberry Pi OS Lite 64-bit, hostname `canpi`).
  - **Remote Attacker Node**: Windows laptop on the same Ethernet/LAN.
  - **Documentation Links**: `[docs/architecture.md](docs/architecture.md)`, `[docs/project-plan.md](docs/project-plan.md)`.

---

### Section 2: System Architecture & Data Paths

- **Design Constraint**: Linux virtual CAN (`vcan0`) is local to a single Linux kernel and cannot cross a physical network natively. Therefore, normal ECU traffic and local attacks stay inside `canpi` via SocketCAN, while remote laptop attacks cross Ethernet via a dedicated UDP-to-`vcan0` bridge (`attacker/udp_bridge.py`).
- **Include Architecture Diagram (ASCII or SVG)** showing both data paths:
  - **Path A — Normal & Pi-Local Measurement Path (`E1`, `E2`, `E3`)**:
    `C ECUs (engine_ecu, abs_ecu, cluster_ecu via can_transport/SocketCAN) -> vcan0 -> IDS Gateway (gateway/ids_gateway.py) -> logs/alerts.jsonl -> eval/evaluate.py`
    *(Local attacker `attacker/attacker.py --mode pi` injects onto `vcan0` or sends `SIGSTOP`/`SIGCONT` for `suspension` and writes `logs/ground_truth.jsonl`.)*
  - **Path B — Remote Laptop-Over-Ethernet Demo & Measurement Path (`E4`)**:
    `Windows Laptop (attacker/attacker.py --mode udp --target canpi:5555) --[UDP/Ethernet]--> UDP Bridge on canpi (attacker/udp_bridge.py) -> vcan0 -> IDS Gateway -> logs/alerts.jsonl -> eval/evaluate.py`
- **Clock Authority Rule (`CLOCK_MONOTONIC`)**:
  - Explain clearly that **all** detection delays and ground-truth windows across `E1`–`E4` use the Pi's `CLOCK_MONOTONIC` (`time.monotonic_ns()` / `clock_gettime(CLOCK_MONOTONIC)`), **never** `CLOCK_REALTIME`/NTP and **never** the Windows laptop's clock.
  - In `E4`, `udp_bridge.py` timestamps `attack_start_mono_ns` and `attack_end_mono_ns` on `canpi` at the exact instant injected frames enter `vcan0` (or at the Pi-side `SIGSTOP`/`SIGCONT` calls for `suspension`), ensuring zero cross-host clock skew.
- **Architectural Distinction (`can_transport` vs. `udp_bridge.py`)**:
  - `transport/src/can_transport_udp.c` provides a portable UDP multicast backend (`239.255.0.1:5000`) for running the C ECUs without SocketCAN.
  - `attacker/udp_bridge.py` is a unicast UDP-to-`vcan0` injector on `canpi:5555` built specifically for remote laptop attacks against the Pi's `vcan0` IDS.

---

### Section 3: DBC Contract (`dbc/vehicle.dbc`)

- **Overview**: `dbc/vehicle.dbc` is the single source of truth shared by the C ECUs (`ecus/`), Python IDS (`gateway/`), and evaluation/test tooling.
- **Bus Nodes (`BU_`)**: `Engine`, `ABS`, `Cluster`, `Gateway`.
- **Encoding**: Standard 11-bit CAN IDs, little-endian unsigned (`@1+`) signals.
- **Message & Signal Summary Table**:

| CAN ID (Hex / Dec) | Message Name | DLC | Sender (`BU_`) | Cycle (`GenMsgCycleTime`) | Nominal Rate | Signals (`StartBit\|Len@1+ (Scale,Offset) [Min\|Max] "Unit"`) | `MaxRatePerSec` |
|---|---|---:|---|---:|---:|---|---|
| `0x0C0` / `192` | `EngineData` | 8 | `Engine` | `10` ms | 100 fps | `EngineRPM`: `0\|16@1+ (1,0) [0\|8000] "rpm"`<br>`CoolantTemp`: `16\|8@1+ (1,-40) [-40\|150] "degC"`<br>*(bytes 3..5 zero-padded)*<br>`Engine_Alive`: `48\|4@1+ (1,0) [0\|15] ""`<br>`Engine_CRC`: `56\|8@1+ (1,0) [0\|255] ""` | `EngineRPM`: `4000` rpm/s<br>`CoolantTemp`: `2` degC/s |
| `0x1A0` / `416` | `VehicleSpeed` | 4 | `ABS` | `20` ms | 50 fps | `Speed`: `0\|16@1+ (0.01,0) [0\|300] "km/h"`<br>`Speed_Alive`: `16\|4@1+ (1,0) [0\|15] ""`<br>*(bits 20..23 zero-padded)*<br>`Speed_CRC`: `24\|8@1+ (1,0) [0\|255] ""` | `Speed`: `40` km/h/s |
| `0x1B0` / `432` | `BrakeStatus` | 4 | `ABS` | `20` ms | 50 fps | `BrakePressure`: `0\|12@1+ (0.1,0) [0\|250] "bar"`<br>`PedalPressed`: `12\|1@1+ (1,0) [0\|1] ""` (`0="Released"`, `1="Pressed"`)<br>*(bits 13..15, 20..23 zero-padded)*<br>`Brake_Alive`: `16\|4@1+ (1,0) [0\|15] ""`<br>`Brake_CRC`: `24\|8@1+ (1,0) [0\|255] ""` | `BrakePressure`: `500` bar/s |
| `0x3E0` / `992` | `ClusterStatus` | 3 | `Cluster` | `100` ms | 10 fps | `CheckEngineLamp`: `0\|1@1+ (1,0) [0\|1] ""`<br>`ABSWarningLamp`: `1\|1@1+ (1,0) [0\|1] ""`<br>`BrakeWarningLamp`: `2\|1@1+ (1,0) [0\|1] ""`<br>`CoolantWarningLamp`: `3\|1@1+ (1,0) [0\|1] ""`<br>*(bits 4..7, 12..15 zero-padded)*<br>`Cluster_Alive`: `8\|4@1+ (1,0) [0\|15] ""`<br>`Cluster_CRC`: `16\|8@1+ (1,0) [0\|255] ""` | *(none)* |

- **Normal Bus Load**: `100 + 50 + 50 + 10 = 210` frames/s (`21` frames per `100 ms` sliding window on average).
- **Integrity Fields**:
  - **4-bit Alive Counter**: Increments `+1` per transmitted frame per CAN ID, wrapping `15 -> 0`.
  - **CRC-8 SAE J1850**: Polynomial `0x1D`, initial value `0xFF`, non-reflected input/output, final XOR `0xFF`, computed over bytes `0 .. (DLC - 2)` and stored in byte `DLC - 1`. Canonical verification vectors: `crc8_j1850(b"123456789") == 0x4B` and `crc8_j1850(bytes(7)) == 0x0A`.

---

### Section 4: Quickstart & Reproducibility

Provide copy-pasteable commands (matching the exact scripts and paths in Part 1) organized into 5 clear steps:

1. **Pi Prerequisites & Python Environment (`canpi`)**:
   - System packages: `sudo apt update && sudo apt install -y gcc make python3-venv python3-pip can-utils stress-ng`
   - Python venv: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt` (`python-can`, `cantools`, `pytest`)
2. **Bring Up Virtual CAN (`vcan0`)**:
   - `./scripts/setup_vcan0.sh` (loads `vcan` module, creates `vcan0`, brings link up; verify with `ip -details link show vcan0`)
3. **Build & Launch C Transport + Simulated ECUs**:
   - Build `can_transport` and ECUs: `make -C transport && make -C ecus`
   - Launch ECUs on SocketCAN: `./scripts/run_ecus.sh vcan0` (starts `engine_ecu`, `abs_ecu`, `cluster_ecu`; verify `210 ± 1` fps traffic with `candump vcan0`)
   - Launch ECUs on UDP multicast: `./scripts/run_ecus.sh 239.255.0.1:5000` (verify `210 ± 1` fps on `239.255.0.1:5000` with the 16-byte wire-frame receiver/logger)
4. **Start the IDS Gateway & Run Unit Tests**:
   - Unit checks: `pytest tests/` and `make -C transport test` (or running compiled `tests/test_transport`)
   - Start IDS (live): `python3 gateway/ids_gateway.py --channel vcan0 --tolerance 0.5 --log logs/alerts.jsonl [--record logs/recordings/<run_id>.jsonl]`
   - Replay IDS (offline for E2): `python3 gateway/ids_gateway.py --offline logs/recordings/<run_id>.jsonl --tolerance 0.2 --log logs/alerts_replay.jsonl`
5. **Run Attacks (Local Pi vs. Remote Windows Laptop) & Full Evaluation**:
   - **Local Pi (`E1` quick check, 20 s total with attack active `t ∈ [5 s, 15 s]`; full benchmark uses `--duration 60 --attack-start 10 --attack-end 30`)**:
     - `python3 attacker/attacker.py --mode pi --channel vcan0 --scenario spoof --duration 20 --attack-start 5 --attack-end 15`
   - **Laptop over Ethernet (`E4` quick check)**:
     - On `canpi`: `python3 attacker/udp_bridge.py --listen 0.0.0.0:5555 --channel vcan0`
     - On Windows laptop: `python attacker\attacker.py --mode udp --target canpi:5555 --scenario spoof --duration 20 --attack-start 5 --attack-end 15`
   - **Full Benchmark Suite (`E1`–`E4`)**:
     - Local Pi suite (`E1` recorded live, `E2` offline replay at `tol = 0.2, 1.0`, `E3` under `stress-ng`): `python3 eval/run_experiments.py --experiments E1 E2 E3`
     - Remote Laptop suite (`E4`): run ECUs + `ids_gateway.py` + `udp_bridge.py` on `canpi`, and execute the Windows laptop loop script (`5 attacks × 20 runs` calling `attacker.py --mode udp --target canpi:5555`)
     - Compute metrics & table: `python3 eval/evaluate.py --alerts logs/alerts.jsonl --truth logs/ground_truth.jsonl --out logs/eval_summary.csv [--format table]`

---

### Section 5: Detection Pipeline & Alert Schema

- **Deterministic Execution Order (Per Frame at `now_ns = time.monotonic_ns()`)**:
  **`D3 (flood)` -> `D1 (unknown_id)` -> `D2 (timing)` -> `D5 (sequence)` -> `D4 (plausibility)`**
- **Stage Rules & Interactions**:
  1. **`D3` (`flood.py`)**: Runs first on **every** frame (including unknown IDs) using a `collections.deque` over a 100 ms sliding window (`100_000_000 ns`). Fires if `len(deque) > 40` (`> 400` fps vs. `210` fps baseline) and rate-limits duplicate log emissions to 1 alert per 100 ms window to protect microSD I/O.
  2. **`D1` (`unknown_id.py`)**: Fires if `is_extended_id`, `arbitration_id` not in `{0x0C0, 0x1A0, 0x1B0, 0x3E0}`, or `dlc != dbc_msg.length`. **Short-circuits** `D2`, `D5`, and `D4` when triggered so non-DBC frames do not cause cascading false alerts.
  3. **`D2` (`timing.py`)**: Checks inter-arrival `dt_ns` against `T_ns * (1 ± tol)` (`T_ns = GenMsgCycleTime * 1e6`; default `tol = 0.5`). Includes a **5 ms watchdog** (`bus.recv(timeout=0.005)`) that triggers `missing_frame_timeout` once `(now_ns - last_seen_ns[can_id]) > T_ns * (1 + tol)`, guaranteeing suspension detection in `<= (1 + tol) * T + 5 ms` without waiting for ECU recovery.
  4. **`D5` (`sequence.py`)**: Runs **before** `D4`. Verifies CRC-8 SAE J1850 (`crc_ok`) and checks `*_Alive` (`+1 mod 16`, catching repeats and skips). Only updates `prev_alive` when `crc_ok` is `True`.
  5. **`D4` (`plausibility.py`)**: Decodes physical signals via `cantools` and checks DBC `[minimum, maximum]` bounds plus quantization-aware `MaxRatePerSec` over a **1.0 s sliding window** (`collections.deque` of valid `(ts_ns, val)` samples, checking both the most recent and oldest sample in the window with `abs(val - ref_val) > max(signal.scale, MaxRatePerSec * dt_s)` and a 1 ms `dt_s` floor so 1-LSB quantization steps such as `CoolantTemp` do not false-trigger). **Baseline Gating Rule**: Only appends `(now_ns, val)` to the 1.0 s window deque when **`crc_ok == True` AND the signal is within `[min, max]`**, preventing fuzzed frames from poisoning rate-of-change baselines.
- **JSON Lines Alert Log (`logs/alerts.jsonl`)**:
  - Document the canonical schema (`ts_mono_ns`, `detector`, `severity`, `can_id`, `can_id_dec`, `reason`, `frame_hex`, `details`) and include one representative example alert (e.g., `sequence` / `alive_repeat` on `0x0C0`).
  - Document `logs/ground_truth.jsonl` (`run_id`, `experiment`, `scenario`, `source_mode`, `target_can_id`, `run_start_mono_ns`, `attack_start_mono_ns`, `attack_end_mono_ns`, `run_end_mono_ns`, `frames_injected`, `params`).

---

### Section 6: Evaluation Methodology & Results Table

#### 6.1 Methodology

- **Run Counts**: Each attack experiment executes **20 × 60 s runs per attack** (attack active during a bounded window inside the 60 s run, e.g., `t ∈ [10 s, 30 s]`) plus **10 × 5-minute (300 s) clean runs** (`50 min` clean baseline traffic).
- **Five Attack Scenarios**:
  1. `spoof`: Forged `0x0C0` (`EngineRPM = 7500`) or `0x1A0` (`Speed = 240 km/h`) interleaved with the live ECU.
  2. `fuzz`: Random unknown CAN IDs and/or random 8-byte payloads on valid IDs at ~30 fps.
  3. `flood`: High-rate burst (`>= 1,000` fps / `>= 100` frames per 100 ms) on `0x000` or `0x0C0`.
  4. `replay`: Legitimate frames captured from `vcan0` (valid payload + valid CRC-8) re-injected after a 2–5 s delay.
  5. `suspension`: Real ECU paused via `SIGSTOP` for 10–20 s and resumed via `SIGCONT` (zero frames injected; `TIMER_ABSTIME` missed-deadline reset prevents post-resume burst).
- **Experiments (`E1`–`E4`)**:
  - **E1**: All 5 attacks + clean baseline executed locally on `canpi` (`tol = 0.5`), with `--record` saving per-run frames and Pi `CLOCK_MONOTONIC` timestamps.
  - **E2**: Timing tolerance sweep (`tol = 0.2` and `1.0` replayed offline via `--offline` from the recorded E1 runs; `tol = 0.5` is E1 itself).
  - **E3**: Clean traffic (10 × 5-min runs) under 4-core CPU stress (`stress-ng --cpu 4 --timeout 300s`) with SoC temperature recorded (start / peak / end via `vcgencmd measure_temp`).
  - **E4**: All 5 attacks (`5 × 20` runs) launched from the Windows laptop via a simple PowerShell or Python loop calling `attacker.py --mode udp --target canpi:5555` while `canpi` runs the ECUs, gateway, and `udp_bridge.py` (Pi `CLOCK_MONOTONIC` ground truth), compared side-by-side against **E1**.
- **Metric Definitions**:
  - **Detection Rate (%)**: Percentage of the 20 runs with `>= 1` alert inside `[attack_start_mono_ns, attack_end_mono_ns + 1_000_000_000]`.
  - **Clean False Alarms / min**: `clean_alerts / total_clean_minutes` across the 10 × 5-min clean runs.
  - **Median / Worst Delay (ms)**: Median and maximum of `(first_alert_ts_alert_ns - attack_start_mono_ns) / 1e6` over detected runs (delay = attack frame sent -> alert raised on the Pi).
  - **Detectors Fired**: Unique `detector` names triggered during the attack window.

#### 6.2 Structured Results Table (Template — Populate in Phase 6 Evaluation)

> **Measurement Note**: All measurement cells below use `<measured in the evaluation phase>` placeholders until Phase 6 runs complete. Populate every row directly from real runs in `logs/eval_summary.csv` generated by `eval/evaluate.py`, and include a one-line explanation for any attack below 100% detection or any false alarm (identifying which detector missed or triggered it and why).

| Experiment | Scenario / Condition | Runs | Detection Rate (%) | Clean False Alarms / min | Median Delay (ms) | Worst Delay (ms) | Detectors Fired | Notes / Temp (E3) |
|---|---|---:|---:|---:|---:|---:|---|---|
| **E1** | `spoof` (Pi local, `tol=0.5`, `--record`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E1** | `fuzz` (Pi local, `tol=0.5`, `--record`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E1** | `flood` (Pi local, `tol=0.5`, `--record`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E1** | `replay` (Pi local, `tol=0.5`, `--record`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E1** | `suspension` (Pi local, `tol=0.5`, `--record`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` |
| **E1** | `clean` baseline (`tol=0.5`, `--record`) | 10 × 5 min | N/A *(clean run)* | `<measured in the evaluation phase>` | N/A | N/A | `<measured in the evaluation phase>` | 50 min total clean traffic at 210 fps |
| **E2** | `tol = 0.2` (replayed offline from E1 recordings) | 5×20×60 s + 10×5 min (replay) | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Tighter timing bound; watch clean FA/min vs. delay |
| **E2** | `tol = 0.5` (E1 itself) | 5×20×60 s + 10×5 min (E1) | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Default operating point (E1 baseline) |
| **E2** | `tol = 1.0` (replayed offline from E1 recordings) | 5×20×60 s + 10×5 min (replay) | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Lower bound `T*(1-1.0)=0` blinds fast-arrival `timing` check |
| **E3** | `clean` under `stress-ng` (4 cores, `tol=0.5`) | 10 × 5 min | N/A *(clean run)* | `<measured in the evaluation phase>` | N/A | N/A | `<measured in the evaluation phase>` | SoC Temp (start / peak / end): `<measured in the evaluation phase>` |
| **E4** | `spoof` (Laptop UDP loop -> `canpi`, `tol=0.5`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Delta vs. E1 (`E4 - E1` median/worst ms): `<measured in the evaluation phase>` |
| **E4** | `fuzz` (Laptop UDP loop -> `canpi`, `tol=0.5`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Delta vs. E1 (`E4 - E1` median/worst ms): `<measured in the evaluation phase>` |
| **E4** | `flood` (Laptop UDP loop -> `canpi`, `tol=0.5`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Delta vs. E1 (`E4 - E1` median/worst ms): `<measured in the evaluation phase>` |
| **E4** | `replay` (Laptop UDP loop -> `canpi`, `tol=0.5`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Delta vs. E1 (`E4 - E1` median/worst ms): `<measured in the evaluation phase>` |
| **E4** | `suspension` (Laptop UDP loop marker -> `canpi`, `tol=0.5`) | 20 × 60 s | `<measured in the evaluation phase>` | N/A *(attack run)* | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | Delta vs. E1 (`E4 - E1` median/worst ms): `<measured in the evaluation phase>` |
| **E4** | **E4 vs. E1 Summary Delta** | 100 runs vs. 100 runs | `<measured in the evaluation phase>` | N/A | `<measured in the evaluation phase>` | `<measured in the evaluation phase>` | All 5 attacks compared | Quantifies Ethernet/UDP bridge overhead under Pi `CLOCK_MONOTONIC` |

---

### Section 7: Raspberry Pi 5 Resource Footprint

Summarize design budgets alongside a slot for measured Phase 6 observations (`top`/`pidstat`, `/proc/<pid>/status`, `du -sh`):

| Resource | Component | Target Budget | Measured (`canpi`) |
|---|---|---|---|
| **CPU** | 3 C ECUs combined (210 fps) | `< 2%` of 1 core (`< 0.5%` total 4-core) | `<measured in the evaluation phase>` |
| **CPU** | Python IDS Gateway (`ids_gateway.py`) | `< 8%` of 1 core normal; `< 25%` of 1 core @ 5,000 fps flood | `<measured in the evaluation phase>` |
| **CPU** | UDP Bridge (`udp_bridge.py`) | `< 1%` of 1 core normal; `< 10%` of 1 core during flood | `<measured in the evaluation phase>` |
| **CPU** | Total steady-state project stack | `< 3%` of 4-core Pi 5 capacity (`> 95%` headroom) | `<measured in the evaluation phase>` |
| **RAM** | 3 C ECUs combined | `< 15 MB` RSS (`< 5 MB` each) | `<measured in the evaluation phase>` |
| **RAM** | Python IDS Gateway | `~40–65 MB` RSS (bounded `deque` + 4-ID state) | `<measured in the evaluation phase>` |
| **RAM** | UDP Bridge + Eval Harness | `~50–80 MB` RSS | `<measured in the evaluation phase>` |
| **RAM** | Total project stack RSS | `< 180 MB` of `8,192 MB` (`< 2.5%` of Pi 5 RAM) | `<measured in the evaluation phase>` |
| **Disk** | OS + toolchain (`gcc`, `python3`, `can-utils`, `stress-ng`) | `~4–6 GB` of 128 GB microSD | `<measured in the evaluation phase>` |
| **Disk** | Repo source + compiled binaries | `< 50 MB` | `<measured in the evaluation phase>` |
| **Disk** | Full E1–E4 logs + E1 recordings (`alerts.jsonl`, `ground_truth.jsonl`, `bridge_rx.jsonl`, `recordings/`, `eval_summary.csv`) | `< 350 MB` (`< 0.3%` of 128 GB; ~300 B/alert, flood rate-limited 1/100 ms, ~180 MB recordings) | `<measured in the evaluation phase>` |

---

### Section 8: Known Limitations & Path to AUTOSAR SecOC

Document the exact threat-model boundary clearly:

1. **What This IDS Cannot Detect**:
   - If an attacker **silences the legitimate ECU** (e.g., CAN bus-off attack on physical CAN, process termination, or node replacement) and takes over transmission of that ID with:
     - **Valid timing** matching `GenMsgCycleTime` (`10 ms` / `20 ms` / `100 ms`),
     - **Valid sequential 4-bit alive counter** (`+1 mod 16`),
     - **Valid CRC-8 SAE J1850** (trivial to compute because polynomial `0x1D`, initial value `0xFF`, and XOR-out `0xFF` are unkeyed and public in `dbc/vehicle.dbc`), and
     - **Physically plausible signal values** within `[min, max]` and `MaxRatePerSec`,
   - then **all 5 detectors (`D1`–`D5`) remain completely silent**, because every structural, temporal, and semantic invariant holds.
2. **What AUTOSAR SecOC (Secure Onboard Communication) Adds**:
   - **Symmetric Message Authentication Code (MAC)**: Typically **AES-128-CMAC** computed using a **shared secret key** provisioned only to the authorized transmitting ECU and verifying receiver/gateway. Without the secret key, an attacker who silences the real ECU cannot forge a valid MAC even with full knowledge of `dbc/vehicle.dbc`.
   - **Freshness Value (FV)**: A monotonic freshness counter (e.g., synchronized trip + reset counter) included in the MAC computation input to defeat replay attacks even across 4-bit alive counter wraparounds (`0..15`).
   - **Key Management**: Secure key storage (HSM / SHE), provisioning, and rotation across vehicle lifecycle states.
   - **Classic 8-Byte CAN Payload Trade-Offs**:
     - Classic CAN caps payloads at **8 bytes**. In `dbc/vehicle.dbc`, `EngineData` (`0x0C0`) is already 8 bytes (leaving 24 unused bits in bytes 3–5 plus 4 unused bits in byte 6), while `VehicleSpeed` (`0x1A0`) and `BrakeStatus` (`0x1B0`) are 4 bytes (and could expand to 8 bytes).
     - Fitting SecOC into 8-byte classic CAN requires **truncated MACs** (commonly 24–32 bits) and **truncated Freshness Values** (4–8 bits), trading cryptographic margin against signal space—or migrating to **CAN-FD** (up to 64-byte payloads) to carry full-strength MAC + Freshness Value alongside full signal bandwidth.
