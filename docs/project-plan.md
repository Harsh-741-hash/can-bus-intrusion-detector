# Project Plan: CAN Bus Intrusion Detection System (IDS)

> This plan breaks the CAN bus IDS project into seven sequential phases. Every CAN ID, signal definition, attribute, and CRC parameter matches [`dbc/vehicle.dbc`](../dbc/vehicle.dbc). Phases 1–5 and the Phase 6 evaluation harness are implemented on `canpi`.
>
> Related docs: [`docs/README.md`](README.md) · [`docs/architecture.md`](architecture.md) · [`docs/readme-outline.md`](readme-outline.md)

---

## Overview: Phase-by-Phase Progression

This plan takes you from a bare **Raspberry Pi 5** (8 GB RAM, 128 GB microSD, **Raspberry Pi OS Lite 64-bit**, hostname `canpi`) and a **Windows laptop on the same LAN**—with **zero physical CAN hardware**—to a benchmarked CAN IDS (`E1`–`E4`), root `README.md`, and interview-ready mastery:

```text
Phase 1: Pi setup, vcan0, python-can, cantools, vehicle.dbc check
  │
Phase 2: can_transport (SocketCAN + UDP multicast) and CRC-8
  │
Phase 3: Three C ECUs on both backends (vcan0 and 239.255.0.1:5000)
  │
Phase 4: IDS gateway (--record / --offline) and the five detectors
  │
Phase 5: Attacker and laptop-to-Pi UDP bridge
  │
Phase 6: Evaluation harness and E1–E4 results
  │
Phase 7: Review and README (rebuild detector + 12 interview questions)
```

> **Phase Gate Rule**: Every phase defines prerequisites, concrete tasks, and an objective observable pass/fail check. **A phase starts only when the previous phase's check passes.**

### Canonical Planned Repository Paths Referenced Across Phases 1–7

- `dbc/vehicle.dbc` — Single source of truth (already present)
- `scripts/setup_vcan0.sh`, `scripts/run_ecus.sh`, `scripts/udp_mcast_rx.py`, `scripts/run_laptop_e4.ps1` — `vcan0` setup, ECU launch, multicast receiver, and laptop E4 loop helpers
- `transport/include/can_transport.h`, `transport/src/can_transport.c`, `can_transport_socketcan.c`, `can_transport_udp.c`
- `ecus/crc8_j1850.h`, `ecus/crc8_j1850.c`, `ecus/engine_ecu.c`, `ecus/abs_ecu.c`, `ecus/cluster_ecu.c`
- `gateway/ids_gateway.py`, `gateway/detectors/{crc8.py,unknown_id.py,timing.py,flood.py,plausibility.py,sequence.py}`
- `attacker/attacker.py`, `attacker/scenarios.py`, `attacker/udp_bridge.py`
- `eval/run_experiments.py`, `eval/evaluate.py`
- `tests/{test_crc8.py,test_detectors.py,test_transport.c}`
- `logs/{alerts.jsonl,ground_truth.jsonl,bridge_rx.jsonl,recordings/,eval_summary.csv}` (gitignored runtime outputs)

---

## Phase 1 — Pi Setup, `vcan0`, `python-can`, `cantools`, `vehicle.dbc` Check

### 1. Prerequisites
- Raspberry Pi 5 (8 GB RAM, 128 GB microSD) flashed with **Raspberry Pi OS Lite (64-bit)**, hostname set to `canpi`, SSH enabled, connected to the same LAN (Ethernet preferred) as your Windows laptop.
- Windows laptop with PowerShell / Windows Terminal (`ssh` client) and a copy/clone of `can_bus_intrusion_detector` containing `dbc/vehicle.dbc`.

### 2. What to Learn
- **Why `vcan0` exists and why it is host-local**: Linux `vcan` (virtual CAN) is a kernel loopback-like network interface (`PF_CAN` / `SOCK_RAW`) that copies every transmitted `struct can_frame` to all other open CAN sockets on the **same Linux kernel**. It does **not** encapsulate frames onto Ethernet or cross host boundaries by itself—which is why Phase 5 introduces `attacker/udp_bridge.py` for laptop-to-Pi attacks.
- **DBC File Anatomy (`dbc/vehicle.dbc`)**:
  - `BU_` (Bus Nodes): `Engine`, `ABS`, `Cluster`, `Gateway`.
  - `BO_` (Messages) and `SG_` (Signals): little-endian unsigned (`@1+`), standard 11-bit IDs, `(scale, offset)`, `[min|max]`, `"unit"`, receivers.
  - Custom attributes: `GenMsgCycleTime` (message period in ms) and `MaxRatePerSec` (maximum physically plausible signal slew rate per second).
  - `VAL_` (value tables) and `CM_` (comments defining alive counter wrapping `15 -> 0` and CRC-8 SAE J1850 in the last byte).
- **Normal Bus Load Math**:
  - `0x0C0` (`EngineData`, 10 ms) = `100 fps`
  - `0x1A0` (`VehicleSpeed`, 20 ms) = `50 fps`
  - `0x1B0` (`BrakeStatus`, 20 ms) = `50 fps`
  - `0x3E0` (`ClusterStatus`, 100 ms) = `10 fps`
  - **Total normal load = `100 + 50 + 50 + 10 = 210` frames/s** (`21` frames per `100 ms` window on average).

### 3. Concrete Tasks
1. **SSH into `canpi` and install OS packages**:
   ```bash
   ssh pi@canpi
   sudo apt update && sudo apt install -y \
     build-essential gcc make git can-utils stress-ng python3-venv python3-pip
   ```
2. **Create the Python virtual environment and install dependencies** (matching `requirements.txt`):
   ```bash
   cd ~/can_bus_intrusion_detector
   python3 -m venv .venv
   source .venv/bin/activate
   pip install --upgrade pip
   pip install python-can cantools pytest
   ```
3. **Configure and test `vcan0`** (captured in `scripts/setup_vcan0.sh`):
   ```bash
   sudo modprobe vcan
   sudo ip link add dev vcan0 type vcan
   sudo ip link set up vcan0
   ip -details link show vcan0
   ```
   Test local loopback with `can-utils` in two SSH terminals:
   - Terminal 1: `candump vcan0`
   - Terminal 2: `cansend vcan0 0C0#11223344556600AA`
4. **Inspect and verify every entry in `dbc/vehicle.dbc` using `cantools`**:
   ```bash
   cantools dump dbc/vehicle.dbc
   ```
   Write a quick one-liner or interactive Python check to confirm all IDs, DLCs, `GenMsgCycleTime`, `MaxRatePerSec`, `VAL_`, and comments against the table below:

   | CAN ID (Hex / Dec) | Name | DLC | Sender | `GenMsgCycleTime` | Nominal Rate | Signals (`Start\|Len@1+ (Scale,Offset) [Min\|Max]`) | `MaxRatePerSec` |
   |---|---|---:|---|---:|---:|---|---|
   | `0x0C0` / `192` | `EngineData` | 8 | `Engine` | `10` ms | 100 fps | `EngineRPM 0\|16@1+ (1,0) [0\|8000]`, `CoolantTemp 16\|8@1+ (1,-40) [-40\|150]`, `Engine_Alive 48\|4@1+ (1,0) [0\|15]`, `Engine_CRC 56\|8@1+ (1,0) [0\|255]` | `EngineRPM: 4000`<br>`CoolantTemp: 2` |
   | `0x1A0` / `416` | `VehicleSpeed` | 4 | `ABS` | `20` ms | 50 fps | `Speed 0\|16@1+ (0.01,0) [0\|300]`, `Speed_Alive 16\|4@1+ (1,0) [0\|15]`, `Speed_CRC 24\|8@1+ (1,0) [0\|255]` | `Speed: 40` |
   | `0x1B0` / `432` | `BrakeStatus` | 4 | `ABS` | `20` ms | 50 fps | `BrakePressure 0\|12@1+ (0.1,0) [0\|250]`, `PedalPressed 12\|1@1+ (1,0) [0\|1]` (`0 "Released"`, `1 "Pressed"`), `Brake_Alive 16\|4@1+ (1,0) [0\|15]`, `Brake_CRC 24\|8@1+ (1,0) [0\|255]` | `BrakePressure: 500` |
   | `0x3E0` / `992` | `ClusterStatus` | 3 | `Cluster` | `100` ms | 10 fps | `CheckEngineLamp 0\|1`, `ABSWarningLamp 1\|1`, `BrakeWarningLamp 2\|1`, `CoolantWarningLamp 3\|1`, `Cluster_Alive 8\|4`, `Cluster_CRC 16\|8` | *(none)* |

   Verify `python-can` can send/receive a frame on `vcan0` via `can.interface.Bus(channel="vcan0", interface="socketcan")`.

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. `uname -m` prints `aarch64`, `hostname` prints `canpi`, and `gcc --version`, `stress-ng --version`, and `candump -h` all succeed.
  2. `ip link show vcan0` reports `state UNKNOWN` (normal for virtual CAN) with `UP` flag, and `candump vcan0` prints `vcan0  0C0   [8]  11 22 33 44 55 66 00 AA` immediately when `cansend` runs.
  3. `python -c "import can, cantools; db = cantools.database.load_file('dbc/vehicle.dbc'); print(len(db.messages), sum(1000/m.cycle_time for m in db.messages))"` outputs **`4 210.0`**.
  4. `cantools dump dbc/vehicle.dbc` displays exact `GenMsgCycleTime` (`10`, `20`, `20`, `100`) and `MaxRatePerSec` (`4000`, `2`, `40`, `500`).
- **Fail condition**: Missing `vcan` kernel module, `cantools` import error, or any discrepancy in message count (`!= 4`) or normal load (`!= 210.0`).

---

## Phase 2 — `can_transport` (SocketCAN + UDP Multicast) & CRC-8

### 1. Prerequisites
- Phase 1 passed (`canpi` toolchain, `vcan0` active, Python venv ready, `dbc/vehicle.dbc` verified).

### 2. What to Learn
- **Unified Transport Abstraction & Dispatcher Pattern (`can_transport.c`)**:
  - Keeping ECUs transport-agnostic requires a single C API (`can_open`, `can_send`, `can_recv`, `can_close`) in `transport/include/can_transport.h`.
  - To compile and link both backends into one library without duplicate symbol errors, **`can_transport.c` owns the public symbols** (`can_open`, `can_send`, `can_recv`, `can_close`). It inspects the `endpoint` string at runtime (`ip:port` containing `:` -> UDP multicast; interface name such as `"vcan0"` -> SocketCAN), stores the active backend enum + socket fd in `can_ctx_t`, and dispatches to internal prefixed symbols:
    - SocketCAN (`can_transport_socketcan.c`): `sc_open`, `sc_send`, `sc_recv`, `sc_close`
    - UDP multicast (`can_transport_udp.c`): `udp_open`, `udp_send`, `udp_recv`, `udp_close`
- **SocketCAN vs UDP Multicast Wire Format**:
  - SocketCAN uses `PF_CAN`, `SOCK_RAW`, `CAN_RAW`, `SIOCGIFINDEX` `ioctl`, `SO_RCVTIMEO`, and `struct can_frame`.
  - UDP multicast uses `AF_INET`, `SOCK_DGRAM`, `SO_REUSEADDR`, `IP_ADD_MEMBERSHIP`, and a fixed 16-byte network-byte-order wire frame:
    - `uint32_t can_id` (4 bytes, big-endian)
    - `uint8_t dlc` (1 byte)
    - `uint8_t flags` (1 byte)
    - `uint16_t reserved` (2 bytes, `0`)
    - `uint8_t data[8]` (8 bytes)
  - *Important distinction*: `can_transport`'s UDP multicast backend lets the C ECUs run portably on hosts without SocketCAN; `attacker/udp_bridge.py` (Phase 5) is a separate Pi-side unicast UDP-to-`vcan0` injector for remote laptop attacks.
- **CRC-8 SAE J1850 Algorithm**:
  - Parameters: Polynomial = `0x1D`, Initial value = `0xFF`, Input reflected = `false`, Output reflected = `false`, Final XOR = `0xFF`.
  - Computed over bytes `0 .. (DLC - 2)` (every byte preceding the last byte) and stored in byte `DLC - 1`.
  - Canonical verification vectors (must match identically in both C and Python):
    - `crc8_j1850(b"123456789") == 0x4B`
    - `crc8_j1850(bytes(7)) == 0x0A`

### 3. Concrete Tasks
1. **Define `transport/include/can_transport.h` interface contract**:
   ```c
   typedef struct {
       uint32_t can_id;
       uint8_t  dlc;
       uint8_t  flags;   /* bit 0: extended ID, bit 1: RTR */
       uint8_t  data[8];
   } can_msg_t;

   int  can_open(can_ctx_t *ctx, const char *endpoint, int timeout_ms);
   int  can_send(can_ctx_t *ctx, const can_msg_t *msg); /* 0 on success, < 0 (-errno) on error */
   int  can_recv(can_ctx_t *ctx, can_msg_t *msg);       /* 1 on frame, 0 on timeout, < 0 (-errno) on error */
   void can_close(can_ctx_t *ctx);
   ```
2. **Design & implement `transport/src/can_transport.c`, `can_transport_socketcan.c`, and `can_transport_udp.c`** plus `transport/Makefile`:
   - SocketCAN path opens `socket(PF_CAN, SOCK_RAW, CAN_RAW)`, resolves `if_nametoindex` / `SIOCGIFINDEX`, binds `struct sockaddr_can`, and sets `SO_RCVTIMEO`.
   - UDP multicast path parses `<mcast_ip>:<port>`, binds `INADDR_ANY:port`, joins `IP_ADD_MEMBERSHIP`, sets `IP_MULTICAST_LOOP` = `1` (so local processes on the same host receive frames), and serializes/deserializes the 16-byte wire header with `htonl`/`ntohl`.
3. **Implement CRC-8 SAE J1850 in both C (`ecus/crc8_j1850.{h,c}`) and Python (`gateway/detectors/crc8.py`)**:
   ```text
   crc8_j1850(buf, len):
     crc = 0xFF
     for byte in buf[0..len-1]:
       crc ^= byte
       for bit in 0..7:
         crc = ((crc << 1) ^ 0x1D) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
     return crc ^ 0xFF
   ```
4. **Create unit tests** (`tests/test_transport.c` and `tests/test_crc8.py`):
   - `test_transport.c` tests loopback send/recv over both `"vcan0"` and `"239.255.0.1:5000"`, asserting `can_recv(...) == 1` with matching `can_id`/`dlc`/`flags`/`data[]` on frame arrival and `can_recv(...) == 0` when `timeout_ms` expires on an idle bus (`< 0` `-errno` only on socket error).
   - `test_crc8.py` asserts `crc8_j1850(b"123456789") == 0x4B` and `crc8_j1850(bytes(7)) == 0x0A`, plus C-vs-Python parity on sample payloads for `0x0C0`, `0x1A0`, `0x1B0`, `0x3E0`.

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. `make -C transport` builds with zero warnings (`-Wall -Wextra -Werror`) and zero duplicate-symbol linker errors.
  2. Running `./tests/test_transport vcan0` and `./tests/test_transport 239.255.0.1:5000` both print `PASS` (`can_recv` returns `1` with sent frame == received `can_id`, `dlc`, `flags`, `data[]`, and idle `can_recv` returns `0` after `timeout_ms`).
  3. C CRC test prints:
     - `crc8("123456789") = 0x4B (expected 0x4B) [PASS]`
     - `crc8(zeros[7]) = 0x0A (expected 0x0A) [PASS]`
  4. `pytest tests/test_crc8.py` exits `0` with all tests passing.
- **Fail condition**: Linker errors, `can_recv` blocking indefinitely instead of timing out, or any mismatch with `0x4B` / `0x0A`.

---

## Phase 3 — The Three C ECUs on Both Backends

### 1. Prerequisites
- Phase 2 passed (`libcantransport` and `crc8_j1850` compiled and verified on both `vcan0` and `239.255.0.1:5000`).

### 2. What to Learn
- **Absolute Monotonic Timing vs Relative Sleep**:
  - Using `usleep(10000)` or `nanosleep(rel)` accumulates wake-up jitter and compute time into permanent period drift.
  - Using `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_ts, NULL)` targets fixed wall-monotonic grid points (`next_ns += period_ns`), eliminating cumulative drift.
- **Missed-Deadline Resync (Preventing Post-`SIGSTOP` Catch-Up Bursts)**:
  - During the `suspension` attack (Phase 5), an ECU process is frozen with `SIGSTOP` for 10–20 s and later resumed with `SIGCONT`.
  - If `next_ns` simply increments by `+period_ns` after waking up, `next_ns` is still 10–20 s in the past, causing `clock_nanosleep(..., TIMER_ABSTIME)` to return immediately **1,000+ times in a row**—creating a massive false flood burst!
  - Fix (mandatory in all three ECUs):
    ```c
    clock_gettime(CLOCK_MONOTONIC, &now);
    now_ns = timespec_to_ns(&now);
    next_ns += period_ns;
    if (now_ns > next_ns) {
        next_ns = now_ns + period_ns; /* resync: skip missed slots, never burst */
    }
    ```
- **Exact Bit Packing & Zero-Padding for Unused Bits**:
  - Unused bits (`0x0C0` bytes 3–5 and bits 52–55; `0x1A0` bits 20–23; `0x1B0` bits 13–15 and 20–23; `0x3E0` bits 4–7 and 12–15) MUST be zero-padded before computing `crc8_j1850(data, dlc - 1)` so `cantools` and the C packer agree bit-for-bit.

### 3. Concrete Tasks
1. **Implement `ecus/engine_ecu.c`** (`0x0C0`, DLC `8`, period `10 ms` / `100 fps`):
   - Smoothly drives `EngineRPM` in `800..4500` rpm (rate `<= 4000` rpm/s, e.g., smooth sine/ramp `<= 500` rpm/s) and `CoolantTemp` in `70..95` degC (`raw = temp + 40`, rate `<= 2` degC/s, e.g., `0.2` degC/s).
   - Packs `EngineRPM` (bits `0..15`), `CoolantTemp` (bits `16..23`), zeros bytes `3..5`, packs `Engine_Alive` (bits `48..51`, lower nibble of byte 6, incrementing `+1 mod 16`), and writes `Engine_CRC = crc8_j1850(data, 7)` into byte 7.
2. **Implement `ecus/abs_ecu.c`** (`0x1A0` & `0x1B0`, DLC `4` each, period `20 ms` / `50 fps` each):
   - Smoothly drives `Speed` (`0..120` km/h, `raw = round(speed / 0.01)`, rate `<= 40` km/h/s) on `0x1A0` with independent `Speed_Alive` (bits `16..19`) and `Speed_CRC` (byte 3).
   - Smoothly drives coherent `BrakePressure` (`0..120` bar, `raw = round(bar / 0.1)`, rate `<= 500` bar/s) and `PedalPressed` (bit `12`: `1` when `BrakePressure > 2.0` bar else `0`) on `0x1B0` with independent `Brake_Alive` (bits `16..19`) and `Brake_CRC` (byte 3).
3. **Implement `ecus/cluster_ecu.c`** (subscribes to `0x0C0`, `0x1A0`, `0x1B0` via `can_recv`; transmits `0x3E0`, DLC `3`, period `100 ms` / `10 fps`):
   - Uses a short `can_recv` timeout (e.g., `10 ms`) while tracking the `100 ms` `CLOCK_MONOTONIC` deadline to render a live terminal readout (`Speed`, `RPM`, `CoolantTemp`, `BrakePressure`, `PedalPressed`) at `10 Hz` and transmit `0x3E0` (`CheckEngineLamp`, `ABSWarningLamp`, `BrakeWarningLamp`, `CoolantWarningLamp`, `Cluster_Alive`, `Cluster_CRC`).
4. **Create `ecus/Makefile` and `scripts/run_ecus.sh`**:
   - Cleanly launches `engine_ecu`, `abs_ecu`, `cluster_ecu` against `${1:-vcan0}` (supporting both `vcan0` and `239.255.0.1:5000`) and records PIDs / cleans up on `SIGINT`/`SIGTERM`.
5. **Run all three ECUs on the UDP multicast backend (`239.255.0.1:5000`) with a small receiver**:
   - Write a small receiver/logger (e.g., `scripts/udp_mcast_rx.py` or a C `canlog` utility) that joins multicast group `239.255.0.1:5000`, decodes each 16-byte big-endian `can_transport` wire frame (`uint32_t can_id`, `uint8_t dlc`, `uint8_t flags`, `uint16_t reserved`, `uint8_t data[8]`), prints decoded CAN IDs/DLCs/payloads, and reports total frames/s over a 10 s window.
   - Launch `./scripts/run_ecus.sh 239.255.0.1:5000` and verify live multicast reception.

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. `make -C ecus` compiles cleanly (`-Wall -Wextra -Werror`).
  2. Running `./scripts/run_ecus.sh vcan0` displays live updating Speed/RPM/Brake values in `cluster_ecu` terminal output.
  3. Measuring `vcan0` frame rate over 10 seconds with `cantools` or `canbusload` / Python counter shows **`210.0 ± 1.0` frames/s** (`100` `0x0C0` + `50` `0x1A0` + `50` `0x1B0` + `10` `0x3E0`).
  4. Decoding 5 seconds of live `vcan0` traffic with `cantools` shows **0 CRC failures**, **0 alive-counter skips**, and all signals strictly within DBC `[min, max]` and `MaxRatePerSec`.
  5. Sending `kill -STOP <engine_pid>`, waiting `5s`, then `kill -CONT <engine_pid>` produces **0 burst frames** on `candump vcan0` (inter-frame interval resumes cleanly at `10 ms`).
  6. Running all three ECUs with endpoint **`239.255.0.1:5000`** (`./scripts/run_ecus.sh 239.255.0.1:5000`) shows **`210 ± 1` frames/s** on that multicast group in the small 16-byte wire-frame receiver/logger, with valid decoded `0x0C0`, `0x1A0`, `0x1B0`, and `0x3E0` frames.
- **Fail condition**: Total bus rate on either `vcan0` or `239.255.0.1:5000` deviates outside `210 ± 1` fps, the 16-byte multicast receiver fails to decode frames, any CRC/alive mismatch occurs under clean run, or `SIGCONT` emits a catch-up burst.

---

## Phase 4 — IDS Gateway & the Five Detectors

### 1. Prerequisites
- Phase 3 passed (all 3 C ECUs generating valid `210 ± 1` fps traffic on both `vcan0` and `239.255.0.1:5000` with clean CRC-8 and alive counters).

### 2. What to Learn
- **Deterministic Pipeline Order**:
  `D3 (flood) -> D1 (unknown_id) -> D2 (timing) -> D5 (sequence) -> D4 (plausibility)`
  Why this exact order matters:
  1. **D3 (`flood`) runs first on every frame** (even unknown IDs) so an unknown-ID flood (`0x000` at 2,000 fps) triggers `flood` immediately before D1 short-circuits.
  2. **D1 (`unknown_id`) short-circuits D2/D5/D4** on unknown IDs, extended IDs, or wrong DLCs because no DBC schema exists to decode them.
  3. **D5 (`sequence`) runs before D4 (`plausibility`)** so `crc_ok` from D5 gates baseline state updates in both D5 and D4.
- **5 ms Watchdog Tick for Missing Frames**:
  - `bus.recv(timeout=0.005)` wakes up at least every `5 ms` even when a target ECU goes completely silent (`suspension`).
  - On every tick, D2 checks all previously seen IDs: if `(now_ns - last_seen_ns[can_id]) > T_ns * (1.0 + tol)`, it fires `timing` (`reason: "missing_frame_timeout"`, `frame_hex: null`) without waiting for the ECU to resume.
- **Anti-Poisoning & Quantization-Aware State Update Rules**:
  - **D5**: Update `prev_alive[can_id]` **only when `crc_ok == True`**.
  - **D4 (`1.0 s` sliding window)**: Maintain a `1.0 s` `collections.deque` of valid `(ts_ns, val)` samples where `crc_ok and in_range` (pruning entries older than `now_ns - 1_000_000_000` while retaining the latest prior sample). On a new sample, check `abs(val - ref_val) > max(signal.scale, MaxRatePerSec * dt_s)` against both `(prev_val, prev_ns)` and `(oldest_val, oldest_ns)`, with `dt_s = max((now_ns - ref_ts) / 1e9, 0.001)` (1 ms floor). Append `(now_ns, val)` **only when `crc_ok == True` AND `signal.minimum <= val <= signal.maximum`**. This prevents `CoolantTemp` (`1 degC` LSB at `100 Hz`, `MaxRatePerSec = 2`) from false-alarming on clean 1-LSB quantization steps while still catching sustained or sharp jumps.
- **MicroSD I/O Protection**: Rate-limit duplicate `flood` alerts to at most **1 alert per 100 ms window** (`> 40` frames in 100 ms sliding `deque`), preventing a 5,000 fps flood from thrashing the Pi's microSD card.

### 3. Concrete Tasks
1. **Implement the 5 detector modules under `gateway/detectors/`**:
   - `flood.py` (`D3`): `collections.deque` of `ts_mono_ns`; prune `< now_ns - 100_000_000`; alert `window_rate_exceeded` if `len(dq) > 40` (max 1 log write / 100 ms).
   - `unknown_id.py` (`D1`): check `is_extended_id` (`extended_id_not_allowed`), `arbitration_id not in dbc_map` (`id_not_in_dbc`), `dlc != msg.length` (`dlc_mismatch`).
   - `timing.py` (`D2`): `T_ns = GenMsgCycleTime * 1_000_000`, configurable `--tolerance` (default `0.5`). Fires `inter_arrival_too_short` (`< T_ns * (1 - tol)`), `inter_arrival_too_long` (`> T_ns * (1 + tol)`), and watchdog `missing_frame_timeout`.
   - `sequence.py` (`D5`): verify `crc8_j1850(data[:-1]) == data[-1]` (`crc_mismatch`); check `*_Alive` (`alive_repeat` if `== prev`, `alive_skip` if `!= (prev + 1) % 16`). Update `prev_alive` only if `crc_ok`.
   - `plausibility.py` (`D4`): decode via `cantools` (`decode_choices=False`); check `[min, max]` (`signal_out_of_range`); for signals with `MaxRatePerSec > 0`, maintain a `1.0 s` `deque` of valid `(ts_ns, val)` samples (`crc_ok and in_range`), checking `abs(val - ref_val) > max(signal.scale, MaxRatePerSec * dt_s)` against `(prev_val, prev_ns)` and `(oldest_val, oldest_ns)` (`max_rate_exceeded`), and append `(now_ns, val)` only if `crc_ok and in_range`.
2. **Implement `gateway/ids_gateway.py`**:
   - Canonical CLI (live): `python gateway/ids_gateway.py --channel vcan0 --tolerance 0.5 --log logs/alerts.jsonl [--record logs/recordings/<run_id>.jsonl]` (loads `dbc/vehicle.dbc` by default).
   - Canonical CLI (offline replay): `python gateway/ids_gateway.py --offline logs/recordings/<run_id>.jsonl --tolerance {0.2,0.5,1.0} --log logs/alerts_replay.jsonl` (feeds a saved JSONL recording—including simulated `5 ms` watchdog ticks between recorded timestamps—through the exact same detector pipeline without opening `vcan0`).
   - Uses `time.monotonic_ns()` (`CLOCK_MONOTONIC`) for `ts_mono_ns` when recording live frames and emitting alerts.
   - Recording line schema (`--record`):
     ```json
     {"ts_mono_ns": 1842910451234, "can_id_dec": 192, "dlc": 8, "is_extended": false, "data_hex": "a00f4600000003d8"}
     ```
   - Emits JSON Lines alerts matching the canonical schema:
     ```json
     {
       "ts_mono_ns": 1842910451234,
       "detector": "sequence",
       "severity": "HIGH",
       "can_id": "0x0C0",
       "can_id_dec": 192,
       "reason": "alive_repeat",
       "frame_hex": "a00f4600000003d8",
       "details": {"expected_alive": 4, "actual_alive": 3}
     }
     ```
3. **Implement `tests/test_detectors.py`** with synthetic frame sequences covering all 12 `reason` codes, D1 short-circuit, D3 rate-limiting, D5/D4 anti-poisoning rules, D4 quantization-aware 1.0 s window (`CoolantTemp` 1-LSB clean step), 5 ms watchdog timeout, and `--record` / `--offline` replay parity.

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. `pytest tests/test_detectors.py` passes all unit tests (all 5 detectors and edge cases).
  2. Running the 3 ECUs + `python gateway/ids_gateway.py --channel vcan0 --tolerance 0.5 --log logs/alerts.jsonl --record logs/recordings/smoke.jsonl` for **60 seconds** produces valid JSONL output (`logs/recordings/smoke.jsonl` non-empty) and no unexpected alerts on clean traffic.
  3. Injecting one manual bad frame via `cansend vcan0 7FF#112233` immediately appends a valid JSON line with `"detector": "unknown_id"`, `"reason": "id_not_in_dbc"`, `"can_id": "0x7FF"`, and integer `ts_mono_ns`.
  4. Pausing `engine_ecu` with `kill -STOP` produces a `"detector": "timing"`, `"reason": "missing_frame_timeout"`, `"frame_hex": null` alert within the `(1 + tol) * T + 5 ms` watchdog bound.
  5. Replaying `logs/recordings/smoke.jsonl` via `python gateway/ids_gateway.py --offline logs/recordings/smoke.jsonl --tolerance 0.5 --log logs/alerts_replay.jsonl` produces the exact same alerts as the live smoke run.
- **Fail condition**: Unit tests fail, invalid JSON lines are written, `--offline` replay diverges from the live `--record` run, or `SIGSTOP` fails to trigger a watchdog alert.

---

## Phase 5 — Attacker & Laptop-to-Pi UDP Bridge

### 1. Prerequisites
- Phase 4 passed (`ids_gateway.py` with `--record`/`--offline` and all 5 detectors verified on `canpi`).

### 2. What to Learn
- **The 5 Attack Scenarios & Which Detectors Catch Each**:
  1. `spoof`: Injects forged `0x0C0` (`EngineRPM = 7500`) or `0x1A0` (`Speed = 240 km/h`) while the real ECU runs -> `timing`, `plausibility`, `sequence`.
  2. `fuzz`: Sends random unknown IDs and/or random 8-byte payloads on valid IDs at ~30 fps -> `unknown_id`, `sequence`, `plausibility`, `timing`.
  3. `flood`: Injects `>= 1,000` fps (`>= 100` frames / 100 ms) of `0x000` or `0x0C0` -> `flood` (+ `unknown_id` or `timing`/`sequence`).
  4. `replay`: Sniffs valid `(can_id, dlc, data)` frames from `vcan0` and re-injects them 2–5 s later. CRC-8 passes because the payload matches its own trailing CRC byte, yet `sequence` (`alive_repeat`/`alive_skip`), `timing`, and `plausibility` (`MaxRatePerSec`) still catch it.
  5. `suspension`: Sends `SIGSTOP` to a real ECU, waits `10–20 s`, then sends `SIGCONT` -> zero frames injected; caught during pause by `timing` (`missing_frame_timeout`) and on resume by `timing` (`inter_arrival_too_long`) without any catch-up burst.
- **Clock Authority Rule (Why Laptop Clocks Are Never Trusted)**:
  - Even on a LAN, Windows laptop clocks and Pi `CLOCK_REALTIME` differ by milliseconds to seconds due to NTP skew and Ethernet/UDP transit delay.
  - Therefore, in `--mode udp` (E4), **`udp_bridge.py` on `canpi` is the sole time authority**: it records `time.monotonic_ns()` on the Pi when each frame hits `vcan0` (and at Pi-side `SIGSTOP`/`SIGCONT` calls for `suspension`), writing `logs/ground_truth.jsonl` and `logs/bridge_rx.jsonl` locally on `canpi`.

### 3. Concrete Tasks
1. **Implement `attacker/scenarios.py` and `attacker/attacker.py`**:
   - Canonical CLI: `python attacker/attacker.py --mode {pi|udp} --channel vcan0` (or `--target canpi:5555` for `udp`) `--scenario {spoof,fuzz,flood,replay,suspension} --duration 60 --attack-start 10 --attack-end 30` (plus `--run-id`, `--experiment`).
   - Supports `--mode pi` (local SocketCAN on `vcan0` + local `SIGSTOP`/`SIGCONT` + writes `logs/ground_truth.jsonl`) and `--mode udp` (runs from Windows laptop over Ethernet, sends packets to `udp_bridge.py`).
   - Ground-truth schema (`logs/ground_truth.jsonl`):
     ```json
     {
       "run_id": "E1_spoof_01",
       "experiment": "E1",
       "scenario": "spoof",
       "source_mode": "pi_local",
       "target_can_id": "0x0C0",
       "run_start_mono_ns": 1830000000000,
       "attack_start_mono_ns": 1842908000000,
       "attack_end_mono_ns": 1862908000000,
       "run_end_mono_ns": 1890000000000,
       "frames_injected": 400,
       "params": {"timing_tolerance": 0.5}
     }
     ```
2. **Implement `attacker/udp_bridge.py` on `canpi`**:
   - Canonical CLI: `python attacker/udp_bridge.py --listen 0.0.0.0:5555 --channel vcan0`.
   - Handles **Frame packets** (`type: "FRAME"`, `can_id`, `dlc`, `data_hex`): injects onto `vcan0`, timestamps `time.monotonic_ns()` into `logs/bridge_rx.jsonl`, updates `attack_start_mono_ns` / `attack_end_mono_ns` and `frames_injected`.
   - Handles **Replay capture packets** (`type: "CAPTURE_REQ"` / `"CAPTURE_RESP"`, `can_id`, `count`): allows `--mode udp` (`replay`) on the laptop to request recent valid frames sniffed from `vcan0` on `canpi`, wait `2–5 s`, and replay those captured frames back over UDP (`"FRAME"`).
   - Handles **Control marker packets** (`type: "RUN_START" | "ATTACK_START" | "ATTACK_END" | "RUN_END"`): timestamps `run_start_mono_ns`, `attack_start_mono_ns`, `attack_end_mono_ns`, `run_end_mono_ns` using Pi `time.monotonic_ns()`; for `scenario == "suspension"`, executes `os.kill(target_pid, SIGSTOP)` on `ATTACK_START` and `os.kill(target_pid, SIGCONT)` on `ATTACK_END`, and writes the completed `source_mode: "laptop_udp"` entry to `logs/ground_truth.jsonl`.
3. **Create a simple laptop loop helper (`scripts/run_laptop_e4.ps1` or Python loop) and run dry-runs**:
   - Dry-run all 5 scenarios in `--mode pi --channel vcan0`, then run `spoof` and `suspension` from the Windows laptop in `--mode udp --target canpi:5555` (no SSH from Pi into the laptop required).

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. Running all 5 scenarios with `--mode pi --channel vcan0 --duration 60 --attack-start 10 --attack-end 30` produces 5 valid records in `logs/ground_truth.jsonl` (`attack_start_mono_ns < attack_end_mono_ns`), and `logs/alerts.jsonl` contains alerts from the expected detectors for each scenario.
  2. Running `python attacker/attacker.py --mode udp --target canpi:5555 --scenario spoof --duration 60 --attack-start 10 --attack-end 30` from the **Windows laptop** triggers live alerts in `canpi`'s `logs/alerts.jsonl` and produces a `source_mode: "laptop_udp"` record in `canpi`'s `logs/ground_truth.jsonl` plus per-frame timestamps in `logs/bridge_rx.jsonl`.
  3. Running `python attacker/attacker.py --mode udp --target canpi:5555 --scenario suspension --duration 60 --attack-start 10 --attack-end 30` from the **Windows laptop** pauses `engine_ecu` on `canpi` via `udp_bridge.py`, triggers `timing` (`missing_frame_timeout`), and writes valid `attack_start_mono_ns` / `attack_end_mono_ns` with `frames_injected == 0`.
- **Fail condition**: UDP packet blocked by firewall, `laptop_udp` writing Windows wall-clock timestamps, or `replay` failing to trigger `sequence`/`timing`.

---

## Phase 6 — Evaluation Harness & E1–E4 Results

### 1. Prerequisites
- Phase 5 passed (ECUs, IDS gateway with `--record`/`--offline`, local attacker, and laptop-to-Pi UDP bridge all verified end-to-end).

### 2. What to Learn
- **Experiment Matrix (`20 × 60 s` per attack + `10 × 5-min` clean runs)**:
  - **E1**: All 5 attacks locally on `canpi` (`timing_tolerance = 0.5`) + `10 × 5-min` clean runs, with gateway `--record` saving every received frame + Pi `CLOCK_MONOTONIC` timestamp per run to `logs/recordings/<run_id>.jsonl`.
  - **E2 (Offline Replay)**: Replays the recorded **E1** runs through `gateway/ids_gateway.py --offline <recording>` at `tol = 0.2` and `tol = 1.0` (`tol = 0.5` is **E1** itself) instead of ~7.5 hours of redundant live runs.
    - Understand the `tol = 1.0` edge case: lower bound `T * (1.0 - 1.0) = 0`, so `inter_arrival_too_short` never triggers!
  - **E3**: `10 × 5-min` (`300 s`) clean traffic under `stress-ng --cpu 4 --timeout 300s`, recording SoC temperature (`vcgencmd measure_temp` / `/sys/class/thermal/thermal_zone0/temp`) at start / peak / end.
  - **E4 (Laptop Loop, No Laptop SSH)**: All 5 attacks (`5 attacks × 20 runs` for `60 s` each, `tol = 0.5`) triggered from the **Windows laptop** via a simple PowerShell or Python loop calling `attacker.py --mode udp --target canpi:5555`, while `canpi` runs the ECUs, `ids_gateway.py`, and `udp_bridge.py` (compared side-by-side against **E1**).
- **Evaluation Metric Definitions (`eval/evaluate.py`)**:
  1. **Detection Rate (%)**: `%` of the 20 runs with `>= 1` alert in `[attack_start_mono_ns, attack_end_mono_ns + 1_000_000_000]`.
  2. **False Alarms / min (Clean)**: `clean_alerts / total_clean_minutes` across the `10 × 5-min` (`50 min`) clean runs.
  3. **Median Detection Delay (ms)**: `median((first_alert_ts_alert_ns - attack_start_mono_ns) / 1e6)` over detected runs (delay = attack frame sent -> alert raised on the Pi).
  4. **Worst Detection Delay (ms)**: `max((first_alert_ts_alert_ns - attack_start_mono_ns) / 1e6)` over detected runs.
  5. **Detectors Fired**: unique `detector` names observed in the attack window.
- **Raspberry Pi 5 Resource Budgets**:
  - **CPU**: 3 C ECUs `< 2%` of 1 core; IDS Gateway `< 8%` of 1 core normal (`< 25%` during 5,000 fps flood); total steady-state stack `< 3%` of 4-core Pi 5 capacity.
  - **RAM**: Total project stack `< 180 MB` RSS out of `8,192 MB` (`< 2.5%`: ECUs `< 15 MB`, IDS Gateway `~40–65 MB`, Bridge/Harness `~50–80 MB`).
  - **Disk (128 GB microSD)**: Repo + binaries `< 50 MB`; full E1–E4 logs + E1 recordings `< 350 MB` (`< 0.3%` of 128 GB).

### 3. Concrete Tasks
1. **Implement `eval/run_experiments.py` and `eval/evaluate.py`**:
   - Canonical CLIs:
     - `python eval/run_experiments.py --experiments E1 E2 E3` (on `canpi`)
     - `python eval/evaluate.py --alerts logs/alerts.jsonl --truth logs/ground_truth.jsonl --out logs/eval_summary.csv [--format table]`
   - Automates clean ECU resets between runs, runs **E1** with `--record` enabled per run, runs **E2** by replaying E1 recordings via `ids_gateway.py --offline <recording> --tolerance 0.2` and `1.0` (`tol = 0.5` is E1 itself), and runs **E3** (`stress-ng --cpu 4 --timeout 300s` + `vcgencmd measure_temp`).
   - For **E4**, start the ECUs, `ids_gateway.py`, and `udp_bridge.py` on `canpi`, then run the simple PowerShell or Python loop script on the Windows laptop calling `attacker.py --mode udp --target canpi:5555` for `5 attacks × 20 runs` (no SSH into the laptop).
   - Joins `logs/alerts.jsonl` and `logs/ground_truth.jsonl` on Pi `CLOCK_MONOTONIC` timestamps and writes `logs/eval_summary.csv`.
2. **Execute the full benchmark suite and review runtime**:
   - **Run-time estimate**:
     - **E1** (live): `5 × 20 × 60 s` (`100 min`) + `10 × 5 min` clean (`50 min`) = `150 min` (`~2.5 hours`)
     - **E2** (offline `--offline` replay of E1 recordings at `tol = 0.2` and `1.0`): `~2–10 minutes` total (instead of `~7.5 hours` of new live runs)
     - **E3** (live `stress-ng`): `10 × 5 min` = `50 min` (`~0.85 hours`)
     - **E4** (live laptop UDP loop): `5 × 20 × 60 s` = `100 min` (`~1.7 hours`)
     - **Total estimated execution time**: **`~5.1 hours`** across all four experiments (plus brief `--smoke` validation first).
3. **Measure Pi 5 CPU, RAM, and disk usage** during steady state, 5,000 fps flood, and E3 `stress-ng`:
   ```bash
   ps -C engine_ecu,abs_ecu,cluster_ecu,python3 -o pid,comm,%cpu,rss
   du -sh ~/can_bus_intrusion_detector ~/can_bus_intrusion_detector/logs
   vcgencmd measure_temp
   ```
4. **Analyze every real result**: If any attack scores `< 100%` detection or any clean run records `> 0` false alarms, inspect the JSONL logs and write a concise one-line explanation identifying which detector missed or false-triggered and why.

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. `logs/eval_summary.csv` has **every row for E1–E4 filled from real runs** (`E1` 5 attacks + clean, `E2` `tol = 0.2` & `1.0` replayed + `0.5` from E1, `E3` clean under `stress-ng` with `temp_start_c`, `temp_peak_c`, `temp_end_c`, and `E4` 5 laptop-UDP attacks).
  2. **Any attack below 100% detection or any false alarm has a one-line explanation** (which detector missed it or fired, and why). Do **not** require `100%` detection, `0.00` false alarms/min, or E4 parity.
  3. Measured Pi 5 steady-state stack CPU, RSS, and `logs/` disk usage are recorded alongside budgets, and all detection delays use Pi `CLOCK_MONOTONIC` (no negative delays).
- **Fail condition**: Missing E1–E4 rows in `logs/eval_summary.csv`, unrecorded temperature in E3, missing one-line explanation for any `< 100%` detection or false alarm, unthrottled flood logs exceeding disk budget, or clock skew causing negative detection delays (`first_alert_ts_mono_ns < attack_start_mono_ns`).

---

## Phase 7 — Review & README

### 1. Prerequisites
- Phase 6 passed (`logs/eval_summary.csv` has every row for `E1`–`E4` filled from real runs, any `< 100%` detection or false alarm has a one-line explanation, and Pi 5 budgets are measured).

### 2. What to Learn
- **What This IDS Cannot Detect (Fundamental Architectural Ceiling)**:
  - If an attacker **silences the legitimate ECU** (bus-off attack, process termination, or physical node swap) and transmits forged frames that simultaneously satisfy:
    1. **Valid timing** matching `GenMsgCycleTime`,
    2. **Valid sequential alive counter** (`+1 mod 16`),
    3. **Valid CRC-8 SAE J1850** (trivial because polynomial `0x1D`, init `0xFF`, xor-out `0xFF` are public in `dbc/vehicle.dbc` and unkeyed), and
    4. **Physically plausible signal values** within `[min, max]` and `MaxRatePerSec`,
  - **Every one of the 5 detectors stays completely silent** (`0%` detection).
- **What AUTOSAR SecOC Adds (and Its Classic 8-Byte CAN Trade-offs)**:
  - **Symmetric MAC (AES-128-CMAC)** computed with a **shared secret key** provisioned only to the authorized sender and receiver/gateway—without the key, an attacker cannot forge valid frames even with full DBC knowledge.
  - **Freshness Value (FV)** (monotonic trip + reset counter) included inside the MAC input to defeat replay attacks even across counter wraps.
  - **Key Management** (secure storage in HSM/SHE, provisioning, rotation).
  - **Classic 8-byte CAN Payload Trade-off**: Classic CAN carries at most 8 bytes. `EngineData` (`0x0C0`) already occupies 8 bytes (only bytes 3–5 / 24 bits are unused), while `VehicleSpeed` (`0x1A0`) and `BrakeStatus` (`0x1B0`) use 4 bytes. SecOC on classic CAN must use a **truncated MAC** (e.g., 24–32 bits) + **truncated FV** (e.g., 4–8 bits)—either squeezing into unused bits (`0x0C0` bytes 3–5) / expanding 4-byte frames to 8 bytes—or migrate to **CAN-FD** (64-byte payloads) for full-strength MAC + FV without starving signals.

### 3. Concrete Tasks
1. **End-to-End Architecture & Failure-Mode Review (30 min)**:
   - Trace both data paths (`ECUs -> vcan0 -> gateway -> alerts.jsonl -> evaluate.py` and `laptop -> udp_bridge.py -> vcan0`) on a whiteboard/paper without looking at code.
2. **Closed-Book Timed Detector Rebuild (25 min)**:
   - Move `gateway/detectors/sequence.py` (or `timing.py`) aside to a temporary backup (`*.bak`) outside the repo.
   - Open a blank file and **rebuild it from memory** in `<= 25 minutes` (no notes, no internet):
     - If rebuilding `sequence.py`: implement CRC-8 SAE J1850 (`0x1D`/`0xFF`/`0xFF`), `crc_mismatch`, `alive_repeat`, `alive_skip`, and the `crc_ok`-gated `prev_alive` rule.
     - If rebuilding `timing.py`: implement `T_ns = GenMsgCycleTime * 1_000_000`, `inter_arrival_too_short`, `inter_arrival_too_long`, `tol = 1.0` lower-bound behavior, and the 5 ms `missing_frame_timeout` watchdog.
   - Run `pytest tests/test_detectors.py` and replay one recorded attack log via `--offline` against your rebuilt module, then restore/keep the clean verified file.
3. **Populate the Root `README.md` (from `docs/readme-outline.md`)**:
   - Fill every cell of the E1–E4 results table and Pi 5 resource table directly from `logs/eval_summary.csv` and Phase 6 measurements (replacing all `<measured in the evaluation phase>` placeholders), including one-line explanations for any missed detections or false alarms and the SecOC limitations section.
4. **Answer All 12 Interview Questions Out Loud (45 min)**:
   Speak each answer aloud in `60–90 seconds` using a timer, then verify against the self-check rubric below:

   1. **Why is `vcan0` restricted to one Linux host, and how does the laptop-to-Pi UDP bridge overcome that without hardware?**
      - *Self-check*: `vcan0` is a Linux kernel-local virtual interface (`PF_CAN` loopback across processes on one kernel); it has no L2/L3 network transport. `attacker/udp_bridge.py` listens on UDP port `5555` on `canpi`, receives serialized frame/control packets over Ethernet from the Windows laptop, and writes CAN frames onto `canpi`'s `vcan0` (or sends `SIGSTOP`/`SIGCONT` for `suspension`).
   2. **Why must all detection delays (including laptop-launched E4 attacks) use the Pi's `CLOCK_MONOTONIC` rather than `CLOCK_REALTIME`/NTP or the laptop's clock?**
      - *Self-check*: `CLOCK_REALTIME` can jump backward/forward on NTP steps; laptop vs Pi clocks have skew and Ethernet transit jitter. `CLOCK_MONOTONIC` (`time.monotonic_ns()`) is strictly non-decreasing on one host, so recording both `ground_truth.jsonl` (`udp_bridge.py` at `vcan0` write / `SIGSTOP`) and `alerts.jsonl` (`ids_gateway.py`) on `canpi`'s `CLOCK_MONOTONIC` yields exact, skew-free detection delays.
   3. **How does the `can_transport` C API (`can_open`, `can_send`, `can_recv`, `can_close`) abstract SocketCAN and UDP multicast behind one interface?**
      - *Self-check*: `can_transport.h` exposes one API; `can_transport.c` inspects the endpoint (`"vcan0"` vs `"ip:port"`), sets the active backend in `can_ctx_t`, and dispatches to `sc_*` (`can_transport_socketcan.c` via `PF_CAN`/`SOCK_RAW`) or `udp_*` (`can_transport_udp.c` via `AF_INET`/`SOCK_DGRAM` + `IP_ADD_MEMBERSHIP` + 16-byte big-endian wire header) without duplicate symbols.
   4. **Walk through the exact byte/bit layout, scale/offset, alive counter, and CRC-8 SAE J1850 placement for `EngineData` (`0x0C0`) and `BrakeStatus` (`0x1B0`) in `dbc/vehicle.dbc`.**
      - *Self-check*: Both little-endian (`@1+`). `0x0C0` (DLC 8, 10 ms): `EngineRPM` `0|16 (1,0) [0|8000]`, `CoolantTemp` `16|8 (1,-40) [-40|150]`, bytes 3–5 zero, `Engine_Alive` `48|4`, bits 52–55 zero, `Engine_CRC` `56|8` (byte 7). `0x1B0` (DLC 4, 20 ms): `BrakePressure` `0|12 (0.1,0) [0|250]`, `PedalPressed` `12|1`, bits 13–15 zero, `Brake_Alive` `16|4`, bits 20–23 zero, `Brake_CRC` `24|8` (byte 3). CRC-8 `0x1D`/`0xFF`/`0xFF` over bytes `0..DLC-2`.
   5. **Why does CRC-8 catch random bit errors and fuzzing yet provide zero cryptographic authentication?**
      - *Self-check*: CRC-8 is a linear, **unkeyed** polynomial checksum (`0x1D`/`0xFF`/`0xFF`) documented in `dbc/vehicle.dbc`. Random fuzz bytes fail the 1-in-256 check, so D5 catches them—but any attacker who reads the DBC can compute the exact valid CRC-8 for forged payloads.
   6. **How does the Timing detector catch both injected high-rate spoofs and silent ECU suspension attacks?**
      - *Self-check*: High-rate spoofs interleaved with the real ECU shrink `dt_ns < T_ns * (1 - tol)` (`inter_arrival_too_short`). Silent suspension produces zero frames, so the 5 ms `bus.recv(timeout=0.005)` watchdog detects `(now_ns - last_seen_ns) > T_ns * (1 + tol)` (`missing_frame_timeout`) in `<= (1 + tol)*T + 5 ms`, and `SIGCONT` resume triggers `inter_arrival_too_long` (while `TIMER_ABSTIME` resync prevents catch-up bursts).
   7. **In Experiment E2 (`tol = 0.2 / 0.5 / 1.0`, replayed offline from E1 recordings), what precision vs. recall/delay trade-offs occur, and why does `tol = 1.0` blind the lower-bound inter-arrival check?**
      - *Self-check*: `tol = 0.2` tightens bounds for faster/more sensitive anomaly detection at the potential cost of more false alarms under scheduler jitter; `tol = 0.5` is the E1 baseline; at `tol = 1.0`, `T * (1.0 - 1.0) = 0`, so no positive `dt_ns` can ever be `< 0`—completely blinding `inter_arrival_too_short` while doubling timeout latency to `2*T + 5 ms`. Using `--record` in E1 and `--offline` in E2 evaluates identical traffic deterministically in minutes instead of ~7.5 hours of live re-runs.
   8. **How is the 210 frames/s normal bus load derived from `vehicle.dbc`, and how did you choose and validate the 100 ms Flood detector threshold?**
      - *Self-check*: `1000/10 (0x0C0) + 1000/20 (0x1A0) + 1000/20 (0x1B0) + 1000/100 (0x3E0) = 100 + 50 + 50 + 10 = 210 fps` (`21` frames / 100 ms). Threshold `> 40` frames / 100 ms (`> 400` fps, ~1.9× nominal) absorbs Linux timer jitter (tested in E3 under `stress-ng`; report measured FA/min) while catching `>= 1,000` fps bursts immediately, with 1-alert-per-100 ms rate-limiting to protect microSD I/O.
   9. **Why does combining DBC `[min, max]` bounds with `MaxRatePerSec` catch interleaved spoofing even when forged values sit inside `[min, max]`?**
      - *Self-check*: A forged `EngineRPM = 7500` or `Speed = 240 km/h` is legal inside `[0, 8000]` / `[0, 300]`, so range-only checks pass. Checking `abs(val - ref_val) > max(signal.scale, MaxRatePerSec * dt_s)` across the `1.0 s` `crc_ok and in_range` sliding window (`4000` rpm/s, `40` km/h/s) catches physically impossible jumps between the real ECU's value and the spoofed value while preventing 1-LSB quantization false alarms on `CoolantTemp`.
   10. **When an attacker replays a previously captured valid frame (payload + matching CRC-8), why does CRC-8 pass and which detectors still fire?**
       - *Self-check*: Because the captured byte array already carries the valid CRC-8 for those exact payload bytes, `crc8_j1850(data[:-1]) == data[-1]` passes. However, `sequence` catches the out-of-order alive counter (`alive_repeat` or `alive_skip`), `timing` catches the extra frame (`inter_arrival_too_short`), and `plausibility` catches any `MaxRatePerSec` jump relative to current ECU state.
   11. **What did Experiments E3 (`stress-ng` + SoC temperature) and E4 (Ethernet/UDP bridge vs. local Pi) reveal about scheduler jitter, network latency, and Pi 5 CPU/RAM/microSD budgets?**
       - *Self-check*: E3 tests whether `100%` 4-core CPU contention + elevated SoC temperature induces `timing` false alarms while tracking Pi 5 budgets (`< 3%` steady-state stack CPU, `< 180 MB` RSS out of 8 GB, `< 350 MB` logs + recordings on 128 GB microSD). E4 compares laptop-loop UDP-bridged attacks against E1 using Pi `CLOCK_MONOTONIC` at `udp_bridge.py`, isolating detection latency on `canpi` from Ethernet transit delay and explaining any measured delta.
   12. **Describe the attack that completely defeats all five detectors, and explain what AUTOSAR SecOC (CMAC, Freshness Value, key management) adds along with its classic 8-byte CAN payload trade-offs.**
       - *Self-check*: Silencing the real ECU + transmitting forged frames with exact `GenMsgCycleTime` timing, `+1 mod 16` alive counter, recomputed CRC-8, and plausible `[min, max]` + `MaxRatePerSec` values defeats all 5 detectors. AUTOSAR SecOC adds keyed AES-128-CMAC authentication, Freshness Value anti-replay, and HSM/SHE key management—requiring truncated MAC+FV in unused classic CAN bits (`0x0C0` bytes 3–5 or expanding `0x1A0`/`0x1B0` to 8 bytes) or migrating to 64-byte CAN-FD.

### 4. Objective Observable Pass/Fail Check
- **Pass criteria**:
  1. Closed-book rebuilt detector (`sequence.py` or `timing.py`) written in `<= 25 minutes` passes **`pytest tests/test_detectors.py`** with zero edits to the test suite.
  2. Root `README.md` is complete per `docs/readme-outline.md` with real measured values from `logs/eval_summary.csv` (zero `<measured in the evaluation phase>` placeholders remaining) and one-line explanations for any `< 100%` detection or false alarms.
  3. You can state the **exact IDS blind spot** (silenced ECU + valid timing, alive counter, CRC-8, and plausible values) and **AUTOSAR SecOC trade-offs** (CMAC, FV, key management, 8-byte classic CAN truncation vs CAN-FD) fluently without prompts.
  4. All **12 interview questions** answered aloud in `60–90 seconds` each, hitting every self-check point accurately (verified against `dbc/vehicle.dbc` and `logs/eval_summary.csv`).
- **Fail condition**: Rebuilt detector fails `pytest`, root `README.md` retains unpopulated placeholders or omits explanations for missed detections/false alarms, or answers skip the `tol = 1.0` blind spot, D5-before-D4 rule, or SecOC 8-byte payload constraint.
