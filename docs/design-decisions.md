# Design decisions

Why this detector is built the way it is, and what each choice cost. The experiments (E1 to E4) are described in [results.md](results.md). D1 to D5 are the detectors: D1 unknown ID, D2 timing, D3 flood, D4 plausibility, D5 sequence.

## 1. Fixed Detector Pipeline Order (`D3 -> D1 -> D2 -> D5 -> D4`)

Every received frame passes through the detectors in one deterministic order:

1. **Flood (`D3`) runs first on every frame**, including unknown IDs and malformed DLCs. An unknown-ID flood (`0x000` at ~1,400 fps) therefore trips `flood` immediately before `D1` short-circuits decoding. Because `D3` maintains a single bus-wide 100 ms sliding window across all CAN IDs, any frame arriving on a rate-limit tick during a flood—including legitimate `0x0C0`, `0x1A0`, or `0x1B0` frames—is tagged with `window_rate_exceeded`.
2. **Unknown ID (`D1`) short-circuits `D2`/`D5`/`D4`** because frames outside `dbc/vehicle.dbc`, extended IDs, or wrong DLCs have no DBC period, counter, or signal layout.
3. **Timing (`D2`)** checks inter-arrival gaps and runs on a 5 ms `bus.recv` timeout tick to detect silent ECU suspension (`missing_frame_timeout`) without waiting for the ECU to resume.
4. **Sequence (`D5`) runs before Plausibility (`D4`)** so `crc_ok` gates baseline state updates in both detectors. Forged frames with bad CRCs cannot poison `prev_alive` or the plausibility lookback window.

**Trade-off:** Short-circuiting keeps per-frame CPU low during floods (steady-state gateway is 3.6% of one Pi 5 core), at the cost of suppressing `D2`/`D5`/`D4` telemetry on malformed frames.

## 2. Timing Tolerance Choice (`0.5` Baseline; `0.2` / `0.5` / `1.0` Sweep)

Nominal load is 210 frames/s across 10 ms, 20 ms, and 100 ms periods. A baseline tolerance of `0.5` sets `[5 ms, 15 ms]` bounds for `0x0C0`—wide enough to absorb normal Linux timer jitter (0 false alarms/min across 50 min clean E1 traffic) while catching interleaved spoofs (`inter_arrival_too_short`) and paused ECUs (`missing_frame_timeout` in ~14–15 ms).

**Trade-off:** Sweeping E2 shows tighter tolerance (`0.2`) raises out-of-window alerts (0.276 vs. 0.169 FA/min), while `1.0` drops the lower bound `T * (1 - 1.0)` to `0`—completely blinding `inter_arrival_too_short` and doubling timeout latency to ~20 ms. Under 4-core `stress-ng` load (E3), even `0.5` produced 1.800 timing FA/min at default scheduler priority; elevating the gateway to `SCHED_FIFO` (`chrt -f 50`) eliminated them in one 5-minute run.

## 3. `CLOCK_MONOTONIC` as Sole Clock Authority

All timing in C ECUs (`clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` with missed-deadline resync), the Python gateway, `udp_bridge.py`, and `eval/evaluate.py` uses the Raspberry Pi 5's `CLOCK_MONOTONIC`. Wall-clock `CLOCK_REALTIME` can jump on NTP steps, and the Windows laptop's clock differs from the Pi by more than the 0.1–20 ms detection delays being measured.

**Trade-off:** Remote E4 detection delays measure *Pi-local* response time (`udp_bridge.py` `tx_bus.send()` -> alert raised), not end-to-end network transit time across Wi-Fi.

## 4. Offline Replay (`--record` / `--offline`) for E2

E1 records every frame with its Pi `CLOCK_MONOTONIC` timestamp to JSON Lines. E2 replays those exact recordings through `ids_gateway.py --offline` (including simulated 5 ms watchdog ticks) at `tol = 0.2` and `1.0` (`tol = 0.5` is E1 itself).

**Trade-off:** E2 evaluates identical traffic deterministically in minutes instead of ~7.5 hours of live re-runs, at the cost of storing 235 MB of recordings in `logs/recordings/` (gitignored) and not capturing live scheduling jitter differences across tolerances.

## 5. Pi-Side UDP Bridge for E4

Linux `vcan0` is kernel-local and cannot cross a network natively. To run a remote compromised node from Windows without CAN hardware, `attacker.py --mode udp` sends frame and control datagrams to `attacker/udp_bridge.py` on `canpi:5555`, which writes onto `vcan0` and owns ground-truth timestamps.

**Trade-off:** Using single unacknowledged UDP datagrams kept the bridge tiny and avoided TCP head-of-line blocking during 1,400 fps floods, but over a Wi-Fi hotspot it dropped 0.96%–2.77% of data frames and lost control markers on 24/100 runs. In future work, the control channel (`RUN_START`, `ATTACK_START`, `ATTACK_END`, `RUN_END`) should use ACK + retry or TCP.

## 6. Unkeyed CRC-8 vs. AUTOSAR SecOC

`dbc/vehicle.dbc` specifies CRC-8 SAE J1850 (`0x1D` / `0xFF` / `0xFF`) and a 4-bit alive counter. Both catch accidental corruption, random fuzzing, and naive replays—but because CRC-8 is unkeyed and public, an attacker who silences the real ECU and emits valid timing, counters, CRCs, and plausible values bypasses all five detectors. Production vehicles close this gap with **AUTOSAR SecOC** (keyed AES-128-CMAC, monotonic Freshness Value, HSM/SHE keys), accepting truncated MAC/FV trade-offs on 8-byte classic CAN or migrating to 64-byte CAN-FD.
