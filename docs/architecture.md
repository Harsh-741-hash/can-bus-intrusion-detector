# CAN Bus Intrusion Detection System (IDS) — System Architecture

> **Scope**: System architecture for the Raspberry Pi 5 + Windows laptop CAN bus intrusion detection system.  
> **Single Source of Truth**: All CAN IDs, DLCs, signal bit layouts, scaling, bounds, cycle times, rate limits, value tables, and CRC parameters are governed by [`dbc/vehicle.dbc`](../dbc/vehicle.dbc).

---

## 1. System Overview & Environment

### 1.1 Hardware & OS Baseline

| Role | Host | Hardware / OS | Network & Bus Access |
|---|---|---|---|
| **Vehicle Bus & IDS Host** | `canpi` | Raspberry Pi 5 (BCM2712 4× Cortex-A76 @ 2.4 GHz, 8 GB RAM, 128 GB microSD), Raspberry Pi OS Lite 64-bit | Local Linux kernel `vcan0` virtual CAN interface; Wi-Fi (UDP) LAN (`canpi`) |
| **Remote Attacker Workstation** | Windows Laptop | Windows 10/11 with Python 3 (`attacker/attacker.py --mode udp`) | Same Wi-Fi (UDP) LAN as `canpi`; **no CAN hardware** and **no native `vcan`** |

### 1.2 Why `vcan0` Is Host-Local and How Remote Attacks Work

Linux virtual CAN (`vcan`) is a kernel-internal loopback network driver (`PF_CAN` / `SOCK_RAW`). Frames written to `vcan0` are cloned inside the Linux kernel on `canpi` to every local socket bound to `vcan0`, and **never leave the host network stack**. Windows does not implement Linux SocketCAN/`vcan`, and there is no physical CAN transceiver or USB-CAN adapter on the LAN.

To demonstrate and measure a remote compromised node launching attacks over Wi-Fi (UDP) without physical CAN hardware:
- **Pi-Local Baseline (E1, E2, E3)**: `attacker/attacker.py --mode pi` runs directly on `canpi` and writes frames onto `vcan0` (or signals local ECU PIDs via `SIGSTOP`/`SIGCONT` for `suspension`).
- **Remote Laptop-Over-Wi-Fi (UDP) Demo & Benchmark (E4)**: `attacker/attacker.py --mode udp --target canpi:5555` sends attack frame packets and run-control markers over unicast Wi-Fi (UDP) to `attacker/udp_bridge.py` on `canpi`. The bridge injects each frame onto `vcan0`, translates `suspension` control markers into Pi-local `SIGSTOP`/`SIGCONT` signals, and timestamps all ground-truth events using the Pi's `CLOCK_MONOTONIC`.

---

## 2. DBC Source-of-Truth Contract (`dbc/vehicle.dbc`)

### 2.1 Bus Nodes (`BU_`) and Encoding Rules

- **Nodes (`BU_`)**: `Engine`, `ABS`, `Cluster`, `Gateway`
  - `Gateway`: IDS gateway listening to every frame on `vcan0` and executing all five detectors.
- **Frame & Signal Format**: Standard 11-bit CAN IDs; all signals are **little-endian unsigned (`@1+`)**.
- **Unused Bits**: All unmapped bits (including gaps between signals and the upper nibbles of alive-counter bytes) are **zero-padded (`0`)** by transmitters and are included in the CRC-8 calculation.

### 2.2 Message, Signal, and Byte/Bit Map

| CAN ID (Hex / Dec) | Message Name | DLC | Sender (`BU_`) | `GenMsgCycleTime` | Nominal Rate | Signals (`StartBit\|Len@1+ (Scale,Offset) [Min\|Max] "Unit" Receivers`) | `MaxRatePerSec` |
|---|---|---:|---|---:|---:|---|---|
| `0x0C0` / `192` | `EngineData` | 8 | `Engine` | `10` ms | 100 fps | `EngineRPM`: `0\|16@1+ (1,0) [0\|8000] "rpm" Gateway,Cluster`<br>`CoolantTemp`: `16\|8@1+ (1,-40) [-40\|150] "degC" Gateway,Cluster`<br>`Engine_Alive`: `48\|4@1+ (1,0) [0\|15] "" Gateway`<br>`Engine_CRC`: `56\|8@1+ (1,0) [0\|255] "" Gateway` | `EngineRPM`: `4000` rpm/s<br>`CoolantTemp`: `2` degC/s |
| `0x1A0` / `416` | `VehicleSpeed` | 4 | `ABS` | `20` ms | 50 fps | `Speed`: `0\|16@1+ (0.01,0) [0\|300] "km/h" Gateway,Cluster`<br>`Speed_Alive`: `16\|4@1+ (1,0) [0\|15] "" Gateway`<br>`Speed_CRC`: `24\|8@1+ (1,0) [0\|255] "" Gateway` | `Speed`: `40` km/h/s |
| `0x1B0` / `432` | `BrakeStatus` | 4 | `ABS` | `20` ms | 50 fps | `BrakePressure`: `0\|12@1+ (0.1,0) [0\|250] "bar" Gateway,Cluster`<br>`PedalPressed`: `12\|1@1+ (1,0) [0\|1] "" Gateway,Cluster`<br>`Brake_Alive`: `16\|4@1+ (1,0) [0\|15] "" Gateway`<br>`Brake_CRC`: `24\|8@1+ (1,0) [0\|255] "" Gateway` | `BrakePressure`: `500` bar/s |
| `0x3E0` / `992` | `ClusterStatus` | 3 | `Cluster` | `100` ms | 10 fps | `CheckEngineLamp`: `0\|1@1+ (1,0) [0\|1] "" Gateway`<br>`ABSWarningLamp`: `1\|1@1+ (1,0) [0\|1] "" Gateway`<br>`BrakeWarningLamp`: `2\|1@1+ (1,0) [0\|1] "" Gateway`<br>`CoolantWarningLamp`: `3\|1@1+ (1,0) [0\|1] "" Gateway`<br>`Cluster_Alive`: `8\|4@1+ (1,0) [0\|15] "" Gateway`<br>`Cluster_CRC`: `16\|8@1+ (1,0) [0\|255] "" Gateway` | *(none)* |

#### Exact Byte-by-Byte Layout & Unused Bits

1. **`EngineData` (`0x0C0` / `192`, DLC = 8)**:
   - `Byte 0..1` (bits `0..15`): `EngineRPM` (`0..8000` rpm, raw `0..8000`)
   - `Byte 2` (bits `16..23`): `CoolantTemp` (`-40..150` degC, raw = `temp_degC + 40`)
   - `Byte 3..5` (bits `24..47`): **Unused (24 bits, zero-padded `0x000000`; covered by CRC-8)**
   - `Byte 6` low nibble (bits `48..51`): `Engine_Alive` (`0..15`)
   - `Byte 6` high nibble (bits `52..55`): **Unused upper nibble (4 bits, zero-padded `0x0`; covered by CRC-8)**
   - `Byte 7` (bits `56..63`): `Engine_CRC` (CRC-8 over `Byte 0..6`)

2. **`VehicleSpeed` (`0x1A0` / `416`, DLC = 4)**:
   - `Byte 0..1` (bits `0..15`): `Speed` (`0..300` km/h, scale `0.01`, raw `0..30000`)
   - `Byte 2` low nibble (bits `16..19`): `Speed_Alive` (`0..15`)
   - `Byte 2` high nibble (bits `20..23`): **Unused upper nibble (4 bits, zero-padded `0x0`; covered by CRC-8)**
   - `Byte 3` (bits `24..31`): `Speed_CRC` (CRC-8 over `Byte 0..2`)

3. **`BrakeStatus` (`0x1B0` / `432`, DLC = 4)**:
   - `Byte 0` + `Byte 1` bits `0..3` (bits `0..11`): `BrakePressure` (`0..250` bar, scale `0.1`, raw `0..2500`)
   - `Byte 1` bit `4` (bit `12`): `PedalPressed` (`0` = `"Released"`, `1` = `"Pressed"`)
   - `Byte 1` bits `5..7` (bits `13..15`): **Unused (3 bits, zero-padded `0`; covered by CRC-8)**
   - `Byte 2` low nibble (bits `16..19`): `Brake_Alive` (`0..15`)
   - `Byte 2` high nibble (bits `20..23`): **Unused upper nibble (4 bits, zero-padded `0x0`; covered by CRC-8)**
   - `Byte 3` (bits `24..31`): `Brake_CRC` (CRC-8 over `Byte 0..2`)

4. **`ClusterStatus` (`0x3E0` / `992`, DLC = 3)**:
   - `Byte 0` bits `0..3`: `CheckEngineLamp` (bit `0`), `ABSWarningLamp` (bit `1`), `BrakeWarningLamp` (bit `2`), `CoolantWarningLamp` (bit `3`)
   - `Byte 0` bits `4..7`: **Unused (4 bits, zero-padded `0x0`; covered by CRC-8)**
   - `Byte 1` low nibble (bits `8..11`): `Cluster_Alive` (`0..15`)
   - `Byte 1` high nibble (bits `12..15`): **Unused upper nibble (4 bits, zero-padded `0x0`; covered by CRC-8)**
   - `Byte 2` (bits `16..23`): `Cluster_CRC` (CRC-8 over `Byte 0..1`)

#### Value Table (`VAL_`) & Custom Attributes (`BA_DEF_`)

- `VAL_ 432 PedalPressed`: `0 "Released"`, `1 "Pressed"`
- `BA_DEF_ BO_ "GenMsgCycleTime" INT 0 65535` (default `0`; ms period per message)
- `BA_DEF_ SG_ "MaxRatePerSec" FLOAT 0 100000` (default `0`; max allowed physical delta per second)

### 2.3 Normal Bus Load Derivation (210 frames/s)

Summing nominal frequencies (`1000 ms / GenMsgCycleTime`) across all four DBC messages:

$$\text{Normal Bus Load} = \frac{1000}{10} + \frac{1000}{20} + \frac{1000}{20} + \frac{1000}{100} = 100 + 50 + 50 + 10 = \mathbf{210\text{ frames/s}}$$

Within any `100 ms` sliding window, the expected nominal frame count is `210 × 0.1 s = 21` frames.

### 2.4 Alive Counter & CRC-8 SAE J1850 Specification

- **Alive Counter Rule**: Each `*_Alive` signal is a 4-bit unsigned integer (`0..15`). For every transmitted frame of a given CAN ID, the sender increments its independent counter by `+1 mod 16` (`0 -> 1 -> ... -> 15 -> 0`).
- **CRC-8 SAE J1850 Parameters**:
  - **Polynomial**: `0x1D` ($x^8 + x^4 + x^3 + x^2 + 1$)
  - **Initial value**: `0xFF`
  - **Reflect input / output**: `false` / `false`
  - **Final XOR (`xor_out`)**: `0xFF`
  - **Coverage**: Computed over payload bytes `data[0 .. dlc - 2]` (all bytes before the last byte, including zero-padded unused bits and the alive counter byte) and written to `data[dlc - 1]`.

```python
def crc8_j1850(data: bytes) -> int:
    crc = 0xFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1D) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc ^ 0xFF
```

- **Canonical Parity Test Vectors** (must match in both `ecus/crc8_j1850.c` and `gateway/detectors/crc8.py`):
  - `crc8_j1850(b"123456789") == 0x4B`
  - `crc8_j1850(bytes(7)) == 0x0A` (seven `0x00` bytes)

---

## 3. Component Responsibilities

Planned directory structure follows the project layout:
- `transport/` (`can_transport` C library)
- `ecus/` (`crc8_j1850.{h,c}`, `engine_ecu.c`, `abs_ecu.c`, `cluster_ecu.c`)
- `gateway/` (`ids_gateway.py`, `detectors/{crc8,unknown_id,timing,flood,plausibility,sequence}.py`)
- `attacker/` (`attacker.py`, `scenarios.py`, `udp_bridge.py`)
- `eval/` (`run_experiments.py`, `evaluate.py`)
- `scripts/` (`setup_vcan0.sh`, `run_ecus.sh`, optional multicast 16-byte wire-frame receiver & laptop E4 loop helper)

### 3.1 `can_transport` C Library (`transport/`)

A unified C abstraction (`transport/include/can_transport.h`) allowing the C ECUs to run over either Linux SocketCAN (`vcan0`) or UDP multicast without changing ECU logic:

```c
typedef struct {
    uint32_t can_id;    /* Standard 11-bit ID (or extended flags in upper bits) */
    uint8_t  dlc;       /* 0..8 */
    uint8_t  flags;     /* bit 0: extended ID, bit 1: RTR */
    uint8_t  data[8];
} can_msg_t;

typedef struct can_ctx can_ctx_t;

int  can_open(can_ctx_t *ctx, const char *endpoint, int timeout_ms);
int  can_send(can_ctx_t *ctx, const can_msg_t *msg); /* 0 = ok, < 0 (-errno) = error */
int  can_recv(can_ctx_t *ctx, can_msg_t *msg);       /* 1 = frame, 0 = timeout, < 0 (-errno) = error */
void can_close(can_ctx_t *ctx);
```

- **Runtime Backend Dispatcher (`transport/src/can_transport.c`)**:
  - Exports the single public symbol set (`can_open`, `can_send`, `can_recv`, `can_close`).
  - Inspects `endpoint` at `can_open`: if it matches `<ip>:<port>` (contains `:`), selects the UDP multicast backend; otherwise treats `endpoint` as a SocketCAN interface name (e.g., `"vcan0"`).
  - Stores the backend enum/vtable and socket fd in `ctx` and dispatches to backend-prefixed internal functions (`sc_open`/`sc_send`/`sc_recv`/`sc_close` in `can_transport_socketcan.c`, and `udp_open`/`udp_send`/`udp_recv`/`udp_close` in `can_transport_udp.c`) so both backends compile and link cleanly into a single static library without symbol collisions.
- **SocketCAN Backend (`transport/src/can_transport_socketcan.c`)**:
  - Opens `socket(PF_CAN, SOCK_RAW, CAN_RAW)`, resolves `ifr_ifindex` via `ioctl(SIOCGIFINDEX)`, binds `struct sockaddr_can` to the target interface (`vcan0`), configures `SO_RCVTIMEO` from `timeout_ms`, and translates between `can_msg_t` and `struct can_frame`.
- **UDP Multicast Backend (`transport/src/can_transport_udp.c`)**:
  - Opens `socket(AF_INET, SOCK_DGRAM, 0)`, joins the multicast group via `IP_ADD_MEMBERSHIP` (e.g., `"239.255.0.1:5000"`), sets `SO_REUSEADDR` and `IP_MULTICAST_LOOP`, applies `SO_RCVTIMEO`, and serializes a fixed 16-byte network-byte-order wire frame:
    - `uint32_t can_id` (big-endian)
    - `uint8_t dlc`
    - `uint8_t flags`
    - `uint16_t reserved` (`0x0000`)
    - `uint8_t data[8]`
- **Architectural Distinction vs. `attacker/udp_bridge.py`**:
  - `can_transport`'s **UDP multicast** backend is a portable C transport alternative for the ECUs themselves when SocketCAN is unavailable (e.g., running ECU binaries on non-Linux hosts).
  - `attacker/udp_bridge.py` is a Pi-side **unicast UDP-to-`vcan0` injector** (port `5555`) built exclusively so the Python attacker on the Windows laptop can inject frames and `SIGSTOP`/`SIGCONT` triggers onto `canpi`'s `vcan0` bus where `ids_gateway.py` is listening.

### 3.2 Three C ECUs (`ecus/`)

All three ECUs share `ecus/crc8_j1850.{h,c}` and drive their periodic TX loops using absolute monotonic sleeps:

```c
/* Periodic scheduling loop pattern in engine_ecu, abs_ecu, cluster_ecu */
clock_gettime(CLOCK_MONOTONIC, &ts);
uint64_t next_ns = ts_to_ns(&ts) + period_ns;
while (running) {
    ns_to_ts(next_ns, &ts);
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    emit_frames();
    next_ns += period_ns;
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    uint64_t now_ns = ts_to_ns(&now_ts);
    if (now_ns > next_ns) {
        next_ns = now_ns + period_ns; /* Prevent catch-up burst after SIGSTOP/SIGCONT */
    }
}
```

- **Why missed-deadline resync is mandatory**: Without `if (now_ns > next_ns) next_ns = now_ns + period_ns;`, resuming an ECU with `SIGCONT` after a 10–20 s `suspension` attack would cause `clock_nanosleep(TIMER_ABSTIME)` to return immediately hundreds of times in a row, flooding `vcan0` with a false catch-up burst.
- **Engine ECU (`ecus/engine_ecu.c`)**:
  - Transmits `0x0C0` (`EngineData`, DLC 8) every `10 ms` (`100 fps`).
  - Generates smooth `EngineRPM` (`800..4500` rpm, step bounded well below `4000` rpm/s) and `CoolantTemp` (`70..95` degC, step bounded below `2` degC/s), increments `Engine_Alive` (`0..15`), zero-pads unused bits (`24..47`, `52..55`), and writes `Engine_CRC` in byte 7.
- **ABS ECU (`ecus/abs_ecu.c`)**:
  - Transmits `0x1A0` (`VehicleSpeed`, DLC 4) and `0x1B0` (`BrakeStatus`, DLC 4) every `20 ms` (`50 fps` each).
  - Generates coherent `Speed` (`0..120` km/h, `<= 40` km/h/s), `BrakePressure` (`0..120` bar, `<= 500` bar/s), and `PedalPressed` (`1` when braking, `0` when released), maintains independent `Speed_Alive` and `Brake_Alive` counters (`0..15`), zero-pads unused bits, and writes `Speed_CRC` / `Brake_CRC` in byte 3.
- **Cluster ECU (`ecus/cluster_ecu.c`)**:
  - Opens the configured endpoint (`vcan0` or `239.255.0.1:5000`) with `timeout_ms = 10`, consumes `0x0C0`, `0x1A0`, and `0x1B0` via `can_recv` (verifying CRC-8 before updating displayed state), and renders live Speed (`km/h`), RPM (`rpm`), and Brake (`Pressed`/`Released`, `bar`) to the terminal at `10 Hz`.
  - Transmits `0x3E0` (`ClusterStatus`, DLC 3) every `100 ms` (`10 fps`) with computed warning lamp bits (`CheckEngineLamp`, `ABSWarningLamp`, `BrakeWarningLamp`, `CoolantWarningLamp`), `Cluster_Alive`, zero-padded unused bits, and `Cluster_CRC` in byte 2.

### 3.3 `vcan0` Virtual CAN Bus (`scripts/setup_vcan0.sh`)

Kernel virtual CAN device on `canpi` created with:

```bash
sudo modprobe vcan
sudo ip link add dev vcan0 type vcan
sudo ip link set up vcan0
```

Any frame sent by `engine_ecu`, `abs_ecu`, `cluster_ecu`, `attacker.py`, or `udp_bridge.py` is broadcast in kernel space to all local `CAN_RAW` readers (`cluster_ecu`, `ids_gateway.py`, `candump`).

### 3.4 Python IDS Gateway (`gateway/ids_gateway.py`)

- **Canonical CLI (Live)**: `python3 gateway/ids_gateway.py --channel vcan0 --tolerance 0.5 --log logs/alerts.jsonl [--record logs/recordings/<run_id>.jsonl]`
- **Canonical CLI (Offline Replay)**: `python3 gateway/ids_gateway.py --offline logs/recordings/<run_id>.jsonl --tolerance {0.2,0.5,1.0} --log logs/alerts_replay.jsonl`
- Loads `dbc/vehicle.dbc` once at startup via `cantools.database.load_file("dbc/vehicle.dbc")` as the single source of truth for IDs, DLCs, `GenMsgCycleTime`, signal bit layouts, `[minimum, maximum]`, and `MaxRatePerSec`.
- Opens `vcan0` via `python-can` (`can.interface.Bus(channel="vcan0", interface="socketcan")`) in live mode, or reads pre-recorded JSON Lines frames in `--offline <recording>` mode.
- Runs a single deterministic event loop calling `frame = bus.recv(timeout=0.005)` in live mode (or iterating recorded frames and advancing simulated watchdog ticks in `--offline` mode):
  - When a frame arrives, timestamps `now_ns = time.monotonic_ns()` immediately (or uses the recorded Pi `ts_mono_ns` in `--offline` mode) and runs the 5-detector pipeline (`D3 -> D1 -> D2 -> D5 -> D4`).
  - If `--record <path>` is passed in live mode, appends every received frame and its Pi `CLOCK_MONOTONIC` `ts_mono_ns` to that run's JSON Lines recording file so E2 can replay the exact E1 traffic deterministically.
  - On every iteration (including `5 ms` timeouts when the bus or an ID goes quiet, or `5 ms` synthetic ticks between recorded frames in `--offline` mode), invokes `timing_detector.check_timeouts(now_ns)` so missing-frame suspension is detected within `(1 + tol) * T + 5 ms`.
- Writes structured JSON Lines alerts to `logs/alerts.jsonl` (flushed per alert or buffered `<= 50 ms`).

### 3.5 Python Attacker (`attacker/attacker.py`) & UDP Bridge (`attacker/udp_bridge.py`)

- **`attacker/attacker.py` + `attacker/scenarios.py`**:
  - **Canonical CLI**: `python3 attacker/attacker.py --mode {pi,udp} --channel vcan0` (or `--target <pi-ip>:5555` for `udp`) `--scenario {spoof,fuzz,flood,replay,suspension} --duration 60 --attack-start 10 --attack-end 30`
  - Supports `--mode pi` (local SocketCAN injection + writes `logs/ground_truth.jsonl` directly) and `--mode udp --target canpi:5555` (remote Windows laptop mode).
  - Implements 5 attack scenarios:
    1. **`spoof`**: Injects forged `0x0C0` (`EngineRPM = 7500`) or `0x1A0` (`Speed = 240 km/h`) while the legitimate ECU keeps transmitting.
    2. **`fuzz`**: Sends random unknown CAN IDs and/or random 8-byte payloads on valid DBC IDs at `~30 fps`.
    3. **`flood`**: Injects a high-rate burst (`>= 1,000 fps`, `>= 100 frames / 100 ms`) on `0x000` or `0x0C0`.
    4. **`replay`**: Captures legitimate frames from `vcan0` (carrying valid payload + matching CRC-8; in `--mode udp`, requests recent valid frames from `udp_bridge.py` via `CAPTURE_REQ` / `CAPTURE_RESP`) and re-injects them after a `2–5 s` delay.
    5. **`suspension`**: Silences a real ECU (`SIGSTOP` -> `10–20 s` pause -> `SIGCONT`). Zero CAN frames are injected. In `--mode pi`, `attacker.py` signals the local ECU PID; in `--mode udp`, `attacker.py` sends `ATTACK_START`/`ATTACK_END` control markers so `udp_bridge.py` executes `SIGSTOP`/`SIGCONT` on `canpi`.

- **`attacker/udp_bridge.py` (Pi-side UDP-to-`vcan0` bridge)**:
  - **Canonical CLI**: `python3 attacker/udp_bridge.py --listen 0.0.0.0:5555 --channel vcan0`
  - Binds UDP port `5555` on `canpi`, opens `vcan0` via `python-can`, and accepts newline-free JSON datagrams (max 1024 bytes):
    - **Frame packet**:
      ```json
      {"type": "FRAME", "run_id": "E4_spoof_01", "can_id": 192, "dlc": 8, "is_extended": false, "data_hex": "4c1d6e00000000aa"}
      ```
      On receipt: writes frame onto `vcan0`, captures `pi_rx_mono_ns = time.monotonic_ns()`, appends to `logs/bridge_rx.jsonl`, and updates active run `attack_start_mono_ns` / `attack_end_mono_ns` if not already set by control markers.
    - **Replay capture packets (`CAPTURE_REQ` / `CAPTURE_RESP`)**:
      ```json
      {"type": "CAPTURE_REQ", "run_id": "E4_replay_01", "can_id": 192, "count": 20}
      ```
      ```json
      {"type": "CAPTURE_RESP", "run_id": "E4_replay_01", "can_id": 192, "frames": [{"dlc": 8, "data_hex": "a00f4600000003d8"}]}
      ```
      On `CAPTURE_REQ`, `udp_bridge.py` sniffs up to `count` recent valid frames for `can_id` directly from `vcan0` on `canpi` and returns them in `CAPTURE_RESP` over UDP so `attacker.py --mode udp` (`replay`) can hold them for `2–5 s` and re-inject them via `FRAME` packets.
    - **Control marker packets** (`RUN_START`, `ATTACK_START`, `ATTACK_END`, `RUN_END`):
      ```json
      {"type": "ATTACK_START", "run_id": "E4_suspension_01", "experiment": "E4", "scenario": "suspension", "target_ecu": "engine_ecu", "target_can_id": "0x0C0", "params": {"timing_tolerance": 0.5}}
      ```
      On `ATTACK_START` when `scenario == "suspension"`, resolves the target ECU PID on `canpi` and sends `SIGSTOP` (`os.kill(pid, signal.SIGSTOP)`), recording `attack_start_mono_ns = time.monotonic_ns()` at the exact instant of the `SIGSTOP` call. On `ATTACK_END`, sends `SIGCONT` (`os.kill(pid, signal.SIGCONT)`) and records `attack_end_mono_ns`. On `RUN_END`, flushes the completed ground-truth record (`source_mode: "laptop_udp"`) to `logs/ground_truth.jsonl`.

### 3.6 Evaluation Harness (`eval/`)

- **`eval/run_experiments.py`** (CLI: `python3 eval/run_experiments.py --experiments E1 E2 E3` on `canpi`): Automates **E1** (`20 × 60 s` runs per attack + `10 × 5-min` clean runs with `--record` enabled per run), **E2** (replays the saved E1 recordings offline via `ids_gateway.py --offline <recording> --tolerance 0.2` and `1.0`, since `tol = 0.5` is E1 itself), and **E3** (`10 × 5-min` clean runs with `stress-ng --cpu 4 --timeout 300s` plus SoC thermal polling via `vcgencmd measure_temp` / `/sys/class/thermal/thermal_zone0/temp`), cleanly restarting/resetting ECUs and gateway between live runs. For **E4**, `canpi` runs the 3 ECUs, `ids_gateway.py`, and `udp_bridge.py` while the Windows laptop executes a simple PowerShell or Python loop script calling `attacker.py --mode udp --target canpi:5555` across `5 attacks × 20 runs` (no SSH into the laptop).
- **`eval/evaluate.py`** (CLI: `python3 eval/evaluate.py --alerts logs/alerts.jsonl --truth logs/ground_truth.jsonl --out logs/eval_summary.csv [--format table]`): Joins `logs/alerts.jsonl` and `logs/ground_truth.jsonl` exclusively on Pi `CLOCK_MONOTONIC` nanosecond timestamps to compute the five required metrics and write `logs/eval_summary.csv`.

---

## 4. End-to-End Data Paths & Clock Authority

### 4.1 Path A — Normal Operation & Pi-Local Measurement Path (E1, E2, E3)

```text
+-------------------+   SocketCAN    +---------+   python-can   +-----------------+
| engine_ecu (10ms) |--------------->|         |--------------->| ids_gateway.py  |
| abs_ecu    (20ms) |--------------->|  vcan0  |                | (D3->D1->D2->   |
| cluster_ecu(100ms)|<-------------->| (Linux  |                |  D5->D4 + 5ms   |
+-------------------+   RX/TX        | kernel) |                |  watchdog)      |
                                     +---------+                +--------+--------+
+-------------------+   SocketCAN         ^                              |
| attacker.py       |---------------------+                              v
| (--mode pi)       |  (or SIGSTOP/SIGCONT to ECU PID)          logs/alerts.jsonl
+---------+---------+                                                    |
          |                                                              |
          +--------------------> logs/ground_truth.jsonl <---------------+
                                           |
                                           v
                                  eval/evaluate.py ---> logs/eval_summary.csv
```

1. C ECUs encode DBC signals, increment 4-bit alive counters, compute CRC-8 SAE J1850, and call `can_send()` over SocketCAN onto `vcan0`.
2. `cluster_ecu` reads `0x0C0`/`0x1A0`/`0x1B0` from `vcan0` for live dashboard rendering; `ids_gateway.py` reads **every** frame on `vcan0`.
3. During Pi-local attacks, `attacker.py --mode pi` injects attack frames onto `vcan0` (or `SIGSTOP`/`SIGCONT` for `suspension`) and records `attack_start_mono_ns` / `attack_end_mono_ns` in `logs/ground_truth.jsonl`.
4. `ids_gateway.py` timestamps each received frame with `time.monotonic_ns()`, runs `D3 -> D1 -> D2 -> D5 -> D4`, and writes alerts to `logs/alerts.jsonl`.
5. `eval/evaluate.py` correlates `logs/alerts.jsonl` against `logs/ground_truth.jsonl`.

### 4.2 Path B — Remote Laptop-Over-Wi-Fi (UDP) Demo & E4 Measurement Path

```text
[ Windows Laptop ]                        [ Raspberry Pi 5 (canpi) ]
+------------------+   Wi-Fi (UDP)   +---------------+   SocketCAN   +-------+
| attacker.py      |<--------------->| udp_bridge.py |-------------->| vcan0 |
| --mode udp       |   (port 5555)   | (Pi MONOTONIC |   (or SIGSTOP/| +--+--+
| --target         |   FRAME, CTRL,  |  timestamping,|    SIGCONT;   |    |
|   canpi:5555     |   CAPTURE_REQ/  |  vcan0 sniff) |  replay sniff)|    v
+------------------+   CAPTURE_RESP  +-------+-------+               | ids_gateway.py
                                             +--> logs/bridge_rx.jsonl    |
                                             +--> logs/ground_truth.jsonl |
                                                                          v
                                                                 logs/alerts.jsonl
                                                                          |
                                                                          v
                                                                 eval/evaluate.py
```

1. `attacker.py --mode udp --target canpi:5555` on the Windows laptop sends `RUN_START`, `ATTACK_START`, `FRAME` packets (or `CAPTURE_REQ`/`CAPTURE_RESP` for `replay` and `ATTACK_START`/`ATTACK_END` markers for `suspension`), and `RUN_END` over Wi-Fi (UDP) to `canpi:5555`.
2. `udp_bridge.py` on `canpi` receives each datagram, writes CAN frames onto `vcan0` (or delivers `SIGSTOP`/`SIGCONT` to the target ECU on `canpi`), and logs Pi-side `CLOCK_MONOTONIC` timestamps into `logs/bridge_rx.jsonl` and `logs/ground_truth.jsonl`.
3. From `vcan0` onward (`ids_gateway.py -> logs/alerts.jsonl -> eval/evaluate.py`), Path B is identical to Path A.

### 4.3 `CLOCK_MONOTONIC` Clock Authority Contract

- **Single Clock Domain**: Every timestamp used for inter-arrival timing (`D2`), sliding windows (`D3`), rate-of-change (`D4`), alert logs (`logs/alerts.jsonl`), bridge injection logs (`logs/bridge_rx.jsonl`), ground truth (`logs/ground_truth.jsonl`), and detection delay calculations MUST come from **the Raspberry Pi 5's `CLOCK_MONOTONIC`** (`clock_gettime(CLOCK_MONOTONIC, ...)` in C; `time.monotonic_ns()` in Python).
- **Never use the Windows laptop clock**: Laptop-to-Pi clock skew and NTP drift can exceed the `5–20 ms` detection latencies being measured, which would produce negative or inflated detection delays in E4.
- **Never use `CLOCK_REALTIME` (`time.time_ns()`)**: Wall-clock NTP steps or adjustments during 5-minute runs or `stress-ng` runs would corrupt `dt_ns` intervals in `D2`/`D4` and detection-delay deltas.

---

## 5. Five Detectors & Pipeline Order

### 5.1 Deterministic Pipeline Order

For every frame read by `ids_gateway.py` at `now_ns = time.monotonic_ns()`:

```text
frame + now_ns
  │
  ▼
[ D3: flood ]         ── runs FIRST on ALL frames (including unknown IDs)
  │
  ▼
[ D1: unknown_id ]    ── if fired: emit alert & SHORT-CIRCUIT (skip D2, D5, D4)
  │ (valid DBC ID & DLC)
  ▼
[ D2: timing ]        ── inter-arrival dt_ns vs GenMsgCycleTime * (1 ± tol)
  │
  ▼
[ D5: sequence ]      ── CRC-8 SAE J1850 check + alive (+1 mod 16); gates prev_alive
  │
  ▼
[ D4: plausibility ]  ── DBC [min, max] + MaxRatePerSec; updates state ONLY if crc_ok & in-range
```

Additionally, on every `<= 5 ms` loop tick (whether a frame arrived or `bus.recv(timeout=0.005)` timed out), `D2` runs its **periodic missing-frame watchdog** across all previously seen DBC IDs.

### 5.2 Detector Specifications, Thresholds & Edge Cases

#### 1. D3 — `flood` (`gateway/detectors/flood.py`)
- **State**: `collections.deque[int]` storing `ts_mono_ns` of all received frames across all IDs; `last_alert_ns: int = 0`.
- **Algorithm**:
  1. Append `now_ns` to `deque`.
  2. Pop from left while `deque[0] < now_ns - 100_000_000` (`100 ms` sliding window).
  3. Normal load = `210` fps (`21` frames / `100 ms`).
  4. **Threshold**: Fire if `len(deque) > 40` (`> 400` fps, `~1.9×` nominal load, providing margin above Linux scheduler jitter).
- **Edge Cases**:
  - Runs **before D1** so a flood of unknown IDs (e.g., `0x000`) is still caught by `flood`.
  - **Log rate-limiting**: Emit at most 1 `flood` alert per `100 ms` window (`now_ns - last_alert_ns >= 100_000_000`) so a `5,000+` fps flood does not flood microSD disk I/O with thousands of redundant JSON lines.
- **Reason**: `"window_rate_exceeded"`.

#### 2. D1 — `unknown_id` (`gateway/detectors/unknown_id.py`)
- **Checks**:
  1. If `frame.is_extended_id` is `True` -> fire (`reason: "extended_id_not_allowed"`).
  2. If `frame.arbitration_id` not in `{0x0C0, 0x1A0, 0x1B0, 0x3E0}` -> fire (`reason: "id_not_in_dbc"`).
  3. If `frame.dlc != dbc_msg.length` -> fire (`reason: "dlc_mismatch"`).
- **Short-Circuit Rule**: If D1 fires, **skip D2, D5, and D4** for that frame—no valid DBC schema exists for decoding or timing it.

#### 3. D2 — `timing` (`gateway/detectors/timing.py`)
- **Parameters**: Expected period `T_ns = GenMsgCycleTime * 1_000_000` (`10 ms`, `20 ms`, `20 ms`, `100 ms`); tolerance `tol` (`0.5` default in E1/E3/E4; swept over `{0.2, 0.5, 1.0}` in E2).
- **On Frame Arrival (`on_frame`)**:
  - First frame for `can_id`: set `last_seen_ns[can_id] = now_ns`, `timeout_alerted[can_id] = False`; no alert.
  - Subsequent frames: `dt_ns = now_ns - last_seen_ns[can_id]`:
    - If `dt_ns < T_ns * (1.0 - tol)`: fire (`reason: "inter_arrival_too_short"`).
    - Else if `dt_ns > T_ns * (1.0 + tol)`: fire (`reason: "inter_arrival_too_long"`).
  - Always update `last_seen_ns[can_id] = now_ns` and reset `timeout_alerted[can_id] = False`.
- **Periodic Watchdog (`check_timeouts(now_ns)` every `<= 5 ms`)**:
  - For each DBC `can_id` already seen at least once:
    - If `(now_ns - last_seen_ns[can_id]) > T_ns * (1.0 + tol)` and `(not timeout_alerted[can_id] or now_ns - last_timeout_alert_ns[can_id] >= T_ns)`:
      - Fire (`reason: "missing_frame_timeout"`, `frame_hex: null`), set `timeout_alerted[can_id] = True`, and update `last_timeout_alert_ns[can_id] = now_ns`.
- **Edge Case (`tol = 1.0` in E2)**:
  - Lower bound becomes `T_ns * (1.0 - 1.0) = 0`. Since `dt_ns >= 0`, `inter_arrival_too_short` **never fires** at `tol = 1.0`, blinding D2 to high-rate interleaved spoofs (which must then be caught by D4/D5/D3).
  - Missing-frame suspension detection latency is bounded by `(1 + tol) * T + 5 ms` (e.g., `20 ms` for `0x0C0` at `tol = 0.5`), firing **while the ECU is silent** rather than waiting for `SIGCONT`.

#### 4. D5 — `sequence` (`gateway/detectors/sequence.py`)
- **Runs BEFORE D4** so `crc_ok` gates both `prev_alive` and D4 baseline updates.
- **Checks**:
  1. **CRC-8**: Compute `expected_crc = crc8_j1850(data[0 : dlc - 1])`; compare with `actual_crc = data[dlc - 1]`. If `actual_crc != expected_crc`, set `crc_ok = False` and fire (`reason: "crc_mismatch"`).
  2. **Alive Counter**: Extract 4-bit `*_Alive` (`0..15`). If `prev_alive[can_id]` is initialized:
     - If `alive == prev_alive[can_id]`: fire (`reason: "alive_repeat"`).
     - Else if `alive != (prev_alive[can_id] + 1) % 16`: fire (`reason: "alive_skip"`).
- **State Update Rule**: Update `prev_alive[can_id] = alive` **ONLY when `crc_ok` is `True`**. Fuzzed frames with corrupted bytes and bad CRCs never poison the expected alive sequence for the next genuine ECU frame.

#### 5. D4 — `plausibility` (`gateway/detectors/plausibility.py`)
- **Decoding**: Decode payload via `cantools` (`dbc_msg.decode(data, decode_choices=False)`).
- **Checks (excluding `*_Alive` and `*_CRC` signals)**:
  1. **Physical Bounds**: If `val < signal.minimum` or `val > signal.maximum`: fire (`reason: "signal_out_of_range"`).
  2. **Rate of Change (`MaxRatePerSec`, quantization-aware 1.0 s sliding window)**: For signals with `MaxRatePerSec > 0` (`EngineRPM: 4000`, `CoolantTemp: 2`, `Speed: 40`, `BrakePressure: 500`):
     - *Why quantization-awareness is required*: `CoolantTemp` has `signal.scale = 1 degC`, a `10 ms` (`0.01 s`) cycle time, and `MaxRatePerSec = 2 degC/s`. Comparing a normal `1 degC` integer step solely against the single preceding `10 ms` frame gives `1 / 0.01 = 100 degC/s > 2`, triggering false alarms on every legitimate 1-LSB transition.
     - **State**: Per `(can_id, signal.name)`, maintain a `1.0 s` `collections.deque` of valid `(ts_ns, val)` samples (pruning entries older than `now_ns - 1_000_000_000` while retaining the latest prior sample if needed).
     - **Dual-reference check**: On a new sample `(now_ns, val)`, evaluate against **both** `(prev_val, prev_ns)` (most recent sample in deque) and `(oldest_val, oldest_ns)` (oldest sample in the `1.0 s` window) using `dt_s = max((now_ns - ref_ts) / 1e9, 0.001)` (`1 ms` floor prevents division-by-zero on back-to-back burst frames):
       ```python
       for ref_ts, ref_val in (window[-1], window[0]):
           dt_s = max((now_ns - ref_ts) / 1e9, 0.001)
           if abs(val - ref_val) > max(signal.scale, max_rate_per_sec * dt_s):
               fire("plausibility", reason="max_rate_exceeded")
       ```
     - *Why this avoids 1-LSB quantization false alarms while catching both jumps and sustained spoofs*:
       - On a clean `0.2 degC/s` `CoolantTemp` ramp, a 1-LSB (`1 degC`) step against the `10 ms` predecessor satisfies `1 <= max(1.0, 2 * 0.01) = 1.0`, and against the `1.0 s` oldest sample satisfies `1 <= max(1.0, 2 * 1.0) = 2.0` -> **zero false alarms**.
       - An instantaneous spoof jump (`> signal.scale` and `> MaxRatePerSec * dt_s`) fails immediately against `(prev_val, prev_ns)`.
       - A gradual/sustained spoof stepping `+1 degC` every `100 ms` passes single-step checks (`1 <= 1.0`) but accumulates `10 degC` over `1.0 s`, failing against `(oldest_val, oldest_ns)` (`10 > max(1.0, 2 * 1.0)`).
- **Baseline State Update Rule**:
  - Append `(now_ns, val)` to the `1.0 s` window deque **ONLY when `crc_ok == True` AND `signal.minimum <= val <= signal.maximum`**.
  - This ensures neither fuzzed payloads (`crc_ok == False`) nor out-of-range spoof frames (`EngineRPM = 8500`) poison the rate-of-change baseline for legitimate traffic.

---

## 6. JSON Lines Schemas

### 6.1 Alert Log (`logs/alerts.jsonl`)

One UTF-8 JSON object per line, flushed per alert (or buffered `<= 50 ms`).

| Field | Type | Description / Allowed Values |
|---|---|---|
| `ts_mono_ns` | `int` | Pi `CLOCK_MONOTONIC` frame receive timestamp in nanoseconds (`time.monotonic_ns()`) |
| `ts_alert_ns` | `int` | Pi `CLOCK_MONOTONIC` timestamp after the raising detector ran (equals `ts_mono_ns` in `--offline` mode) |
| `detector` | `str` | `"unknown_id"` \| `"timing"` \| `"flood"` \| `"plausibility"` \| `"sequence"` |
| `severity` | `str` | `"WARN"` \| `"HIGH"` \| `"CRITICAL"` |
| `can_id` | `str` | Uppercase zero-padded 3-hex-digit CAN ID (e.g., `"0x0C0"`, `"0x1A0"`, `"0x1B0"`, `"0x3E0"`, `"0x000"`) |
| `can_id_dec` | `int` | Decimal CAN ID (`192`, `416`, `432`, `992`, etc.) |
| `reason` | `str` | `"id_not_in_dbc"` \| `"dlc_mismatch"` \| `"extended_id_not_allowed"` \| `"inter_arrival_too_short"` \| `"inter_arrival_too_long"` \| `"missing_frame_timeout"` \| `"window_rate_exceeded"` \| `"signal_out_of_range"` \| `"max_rate_exceeded"` \| `"crc_mismatch"` \| `"alive_repeat"` \| `"alive_skip"` |
| `frame_hex` | `str \| null` | Lowercase hex payload bytes (`null` for `"missing_frame_timeout"`) |
| `details` | `object` | Detector-specific metadata (`expected_period_ms`, `observed_dt_ms`, `tolerance`, `window_count`, `threshold`, `signal_name`, `value`, `allowed_min`, `allowed_max`, `rate_per_sec`, `max_rate_per_sec`, `expected_alive`, `actual_alive`, `expected_crc`, `actual_crc`) |

**Example 1 — Frame Alert (`sequence` / `alive_repeat`)**:
```json
{"ts_mono_ns": 1842910451234, "detector": "sequence", "severity": "HIGH", "can_id": "0x0C0", "can_id_dec": 192, "reason": "alive_repeat", "frame_hex": "a00f4600000003d8", "details": {"expected_alive": 4, "actual_alive": 3}}
```

**Example 2 — Watchdog Timeout Alert (`timing` / `missing_frame_timeout`)**:
```json
{"ts_mono_ns": 1842925500112, "detector": "timing", "severity": "HIGH", "can_id": "0x0C0", "can_id_dec": 192, "reason": "missing_frame_timeout", "frame_hex": null, "details": {"expected_period_ms": 10.0, "observed_dt_ms": 16.2, "tolerance": 0.5}}
```

### 6.2 Ground-Truth Log (`logs/ground_truth.jsonl`)

One JSON object per experiment run (written by `attacker.py` in `pi_local` mode, or by `udp_bridge.py` on `canpi` in `laptop_udp` mode):

```json
{"run_id": "E1_spoof_01", "experiment": "E1", "scenario": "spoof", "source_mode": "pi_local", "target_can_id": "0x0C0", "run_start_mono_ns": 1830000000000, "attack_start_mono_ns": 1842908000000, "attack_end_mono_ns": 1862908000000, "run_end_mono_ns": 1890000000000, "frames_injected": 400, "params": {"timing_tolerance": 0.5}}
```

| Field | Type | Description |
|---|---|---|
| `run_id` | `str` | Unique run identifier (e.g., `"E1_spoof_01"`, `"E4_suspension_07"`, `"E3_clean_03"`) |
| `experiment` | `str` | `"E1"` \| `"E2"` \| `"E3"` \| `"E4"` |
| `scenario` | `str` | `"clean"` \| `"spoof"` \| `"fuzz"` \| `"flood"` \| `"replay"` \| `"suspension"` |
| `source_mode` | `str` | `"pi_local"` \| `"laptop_udp"` |
| `target_can_id` | `str \| null` | Target CAN ID (`"0x0C0"`, `"0x1A0"`, etc., or `null` for clean/mixed fuzz) |
| `run_start_mono_ns` | `int` | Pi `CLOCK_MONOTONIC` start of the 60 s or 300 s run |
| `attack_start_mono_ns` | `int \| null` | Pi `CLOCK_MONOTONIC` start of attack (first frame on `vcan0` or `SIGSTOP` call; `null` for `clean`) |
| `attack_end_mono_ns` | `int \| null` | Pi `CLOCK_MONOTONIC` end of attack (last frame on `vcan0` or `SIGCONT` call; `null` for `clean`) |
| `run_end_mono_ns` | `int` | Pi `CLOCK_MONOTONIC` end of run |
| `frames_injected` | `int` | Number of attack frames written to `vcan0` (`0` for `clean` and `suspension`) |
| `params` | `object` | Run parameters (`timing_tolerance`, optional `stress_temp_c` in E3, etc.) |

### 6.3 Bridge Receive Log (`logs/bridge_rx.jsonl`)

Written by `attacker/udp_bridge.py` on `canpi` for every injected frame during E4 (`laptop_udp` mode) to verify per-frame Pi arrival/injection timing:

```json
{"run_id": "E4_spoof_01", "pi_rx_mono_ns": 2910445112008, "can_id": "0x0C0", "can_id_dec": 192, "dlc": 8, "data_hex": "4c1d6e00000000aa"}
```

### 6.4 Frame Recording Log (`logs/recordings/<run_id>.jsonl`)

Written by `gateway/ids_gateway.py --record` during E1 runs so every frame received on `vcan0` is saved with its Pi `CLOCK_MONOTONIC` timestamp for deterministic `--offline` E2 replay:

```json
{"ts_mono_ns": 1842910451234, "can_id_dec": 192, "dlc": 8, "is_extended": false, "data_hex": "a00f4600000003d8"}
```

---

## 7. Evaluation Harness & Experiments (E1–E4)

### 7.1 Experiment Matrix

- **Run Volume**: **20 × 60 s runs per attack** (attack active during a defined window inside the 60 s run, e.g., `t ∈ [10s, 30s]`) plus **10 × 5-minute (300 s) clean runs** (`50 min` clean baseline).
- **Experiments**:
  1. **E1 — Pi-Local Baseline**: All 5 scenarios (`spoof`, `fuzz`, `flood`, `replay`, `suspension`) executed locally on `canpi` with default `timing_tolerance = 0.5`, plus 10 × 5-min clean runs, with `--record` capturing each run's frames and Pi `CLOCK_MONOTONIC` timestamps to `logs/recordings/<run_id>.jsonl`.
  2. **E2 — Timing Tolerance Sweep (Offline Replay)**: Replays the saved E1 recordings through `gateway/ids_gateway.py --offline <recording> --tolerance 0.2` and `--tolerance 1.0` (`tol = 0.5` is E1 itself) to quantify false-alarm vs. detection-delay/blindness trade-offs in minutes instead of ~7.5 hours of redundant live runs.
  3. **E3 — CPU Stress & Thermal Resilience**: 10 × 5-min clean runs while `stress-ng --cpu 4 --timeout 300s` saturates all 4 Cortex-A76 cores; records SoC temperature (start / peak / end via `vcgencmd measure_temp` or `/sys/class/thermal/thermal_zone0/temp`) alongside clean false-alarm rate.
  4. **E4 — Remote Laptop Over Wi-Fi (UDP) vs. E1**: All 5 scenarios (20 × 60 s each, `tol = 0.5`) launched from the Windows laptop using a simple PowerShell or Python loop script calling `attacker.py --mode udp --target canpi:5555` against `canpi` running the ECUs, gateway, and `udp_bridge.py` (Pi `CLOCK_MONOTONIC` timestamps in `logs/ground_truth_e4.jsonl`), compared side-by-side against E1.

### 7.2 Required Metrics & Exact Formulas

For each `(experiment, scenario)` pair, `eval/evaluate.py` joins `logs/alerts.jsonl` against `logs/ground_truth.jsonl`:

1. **Detection Rate (%)**:
   A run $r$ is **detected** if at least one alert has `ts_mono_ns ∈ [attack_start_mono_ns, attack_end_mono_ns + 1_000_000_000]` (allowing up to 1 s tail for final timeout/window expiry).
   $$\text{Detection Rate (\%)} = 100 \times \frac{\text{detected\_runs}}{20}$$

2. **False Alarms / min (Clean)**:
   Measured over the 10 × 5-minute (`50 min` total) clean runs (and pre/post-attack clean segments where reported):
   $$\text{FA / min} = \frac{\text{total\_clean\_alerts}}{\sum (\text{run\_end\_mono\_ns} - \text{run\_start\_mono\_ns}) / (60 \times 10^9)}$$

3. **Median Detection Delay (ms)**:
   Over detected runs, delay = attack frame sent -> alert raised on the Pi, with `first_alert_ns(r)` = minimum alert `ts_alert_ns >= attack_start_mono_ns` inside the detection window:
   $$\text{delay\_ms}(r) = \frac{\text{first\_alert\_ns}(r) - \text{attack\_start\_mono\_ns}}{10^6}$$
   $$\text{Median Detection Delay} = \operatorname{median}_{r \in \text{detected}} \text{delay\_ms}(r)$$

4. **Worst Detection Delay (ms)**:
   $$\text{Worst Detection Delay} = \max_{r \in \text{detected}} \text{delay\_ms}(r)$$

5. **Detectors Fired**:
   Sorted set of unique `detector` values observed across all detected runs for that scenario.

---

## 8. Raspberry Pi 5 CPU, RAM, and Disk Budgets

Hardware target: **Raspberry Pi 5** (BCM2712 4× Cortex-A76 @ 2.4 GHz, **8 GB RAM**, **128 GB microSD**, Raspberry Pi OS Lite 64-bit).

| Resource | Component / Scope | Budget | Notes |
|---|---|---:|---|
| **CPU** | 3 C ECUs combined (`210 fps`) | `< 2%` of 1 core (`< 0.5%` total) | Blocking `clock_nanosleep` + integer/byte ops |
| **CPU** | Python IDS Gateway (`210 fps`) | `< 8%` of 1 core (`< 2.0%` total) | `python-can` + `cantools` decode + 5 detectors |
| **CPU** | Python IDS Gateway (`5,000 fps` flood) | `< 25%` of 1 core | `D3` + `D1` short-circuit avoid unnecessary decoding |
| **CPU** | UDP Bridge (`udp_bridge.py`) | `< 1%` normal / `< 10%` flood (1 core) | Unicast UDP recv -> `vcan0` write |
| **CPU** | **Total steady-state stack** | **`< 3%` of 4-core Pi 5** | `> 95%` headroom; E3 validates behavior at `100%` `stress-ng` load |
| **RAM** | Raspberry Pi OS Lite 64-bit baseline | `~250–350 MB` | Headless Lite image |
| **RAM** | 3 C ECUs combined | `< 15 MB` RSS (`< 5 MB` each) | Static buffers only, zero dynamic growth |
| **RAM** | Python IDS Gateway | `~40–65 MB` RSS | Bounded `100 ms` `deque` + fixed 4-ID state dicts |
| **RAM** | UDP Bridge + Eval Harness | `~50–80 MB` RSS | Streamed JSONL writes |
| **RAM** | **Total project stack** | **`< 180 MB` RSS** | **`< 2.5%` of `8,192 MB` RAM** |
| **Disk** | OS + toolchain (`gcc`, `python3`, `can-utils`, `stress-ng`, venv) | `~4–6 GB` | One-time installation on 128 GB microSD |
| **Disk** | Repo docs/source + compiled binaries | `< 50 MB` | Lightweight C/Python footprint |
| **Disk** | Runtime logs + E1 recordings (full E1–E4 suite) | `< 350 MB` | `~300 bytes/alert` (`D3` rate-limited) + `~180 MB` E1 JSONL recordings (`< 0.3%` of 128 GB) |

---

## 9. IDS Limitations & What AUTOSAR SecOC Adds

### 9.1 What This IDS Cannot Detect

Every detector in this system (`D1`–`D5`) relies on **structural, temporal, sequence, integrity, or physical-plausibility anomalies**. None of them verifies cryptographic identity. Consequently, this IDS **cannot detect** an attacker who:
1. **Silences the legitimate ECU** (e.g., via a CAN bus-off attack, ECU process termination, or physical node replacement), **and**
2. **Transmits forged frames that satisfy all five checks**:
   - **Valid timing** matching `GenMsgCycleTime` (`10 ms`, `20 ms`, `100 ms`),
   - **Valid sequential alive counter** (`+1 mod 16`),
   - **Valid CRC-8 SAE J1850** (trivial to compute because polynomial `0x1D`, init `0xFF`, and xor-out `0xFF` are unkeyed and public in `dbc/vehicle.dbc`), and
   - **Physically plausible signal values** staying inside `[min, max]` and `MaxRatePerSec` (for example, spoofing `Speed = 0 km/h` gradually or holding `BrakePressure = 0 bar` while braking).

Because every DBC rule passes and the real ECU is silent, all five detectors remain silent (`0%` detection).

### 9.2 What AUTOSAR SecOC Adds

To defeat an attacker who controls timing, counters, unkeyed CRCs, and plausible values, automotive architectures deploy **AUTOSAR SecOC (Secure Onboard Communication)**:

1. **Symmetric Message Authentication Code (MAC)**:
   - Typically **AES-128-CMAC** computed over the CAN ID, payload, and freshness value using a **shared secret key** provisioned only to the authorized sender and verifying receivers/gateway. Without the key, an attacker who knows `dbc/vehicle.dbc` cannot forge a valid MAC.
2. **Freshness Value (FV)**:
   - A monotonic counter (e.g., synchronized trip + reset counter maintained by a Freshness Value Manager) included in the MAC computation, preventing **replay attacks** even across 4-bit counter rollovers.
3. **Key Management & Hardware Roots of Trust**:
   - Secret keys are stored in **HSM (Hardware Security Module)** or **SHE (Secure Hardware Extension)** peripheral silicon rather than application flash, with secure provisioning and key rotation.
4. **Classic CAN 8-Byte Payload Trade-Offs vs. CAN-FD**:
   - Classic CAN frames carry at most **8 bytes**. In `dbc/vehicle.dbc`, `EngineData` (`0x0C0`) is already 8 bytes (though bytes `3..5` offer 24 unused bits) and `VehicleSpeed`/`BrakeStatus` are 4 bytes (expandable to 8 bytes).
   - Because a full 128-bit AES-CMAC plus 48–64-bit Freshness Value cannot fit in 8 bytes, classic CAN SecOC relies on **truncated MACs** (e.g., `24–32 bits`) and **truncated Freshness Values** (e.g., `4–8 bits` transmitted on-wire with upper bits reconstructed locally), trading cryptographic margin or signal density for compatibility.
   - Migrating to **CAN-FD** (up to **64 bytes** per frame) eliminates that squeeze, accommodating full-strength MACs + Freshness Values alongside multi-signal payloads.
