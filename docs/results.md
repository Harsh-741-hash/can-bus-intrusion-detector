# Results in detail

All runs were made on a Raspberry Pi 5 with the detector code at commit `1f6915b`. The [summary CSV](../logs/eval_summary.csv) has every row. The raw logs are too large for the repository.

There are four experiments:

- **E1:** attacks started on the Pi, 20 runs for each type, plus 10 runs of 5 minutes with normal traffic
- **E2:** the recordings from E1, checked again with other timing tolerances
- **E3:** normal traffic while `stress-ng` keeps all four cores busy
- **E4:** attacks from a Windows laptop over Wi-Fi

"Outside alerts" are alerts during an attack run but outside the attack itself. They are given per minute.

## E1: attacks from the Pi

| Attack | Runs | Detected | Outside alerts/min | Median delay (ms) | Worst (ms) |
|---|---:|---:|---:|---:|---:|
| Spoofed values | 20 | 100% | 0.000 | 0.154 | 0.189 |
| Random frames | 20 | 100% | 0.844 | 0.143 | 0.184 |
| Flood | 20 | 100% | 0.000 | 0.147 | 0.201 |
| Replayed frames | 20 | 100% | 0.000 | 0.154 | 0.201 |
| Unit paused | 20 | 100% | 0.000 | 14.243 | 15.123 |
| Normal traffic, 50 min | 10 | | 0.000 | | |

**Where the 0.844 comes from.** All of it is 11 alerts in a single run, `E1_fuzz_02`. The gateway stalled for about 34 to 53 ms, 5.84 s before the attack began, and then caught up. That made ten normal frames look late or early and one speed change look too fast.

Another 25 alerts came within 100 ms after an attack ended, from random frames that were still on their way. They are not counted as outside alerts. There were none later than that.

## E2: timing tolerance

| Tolerance | Attacks detected | Outside alerts/min | Median delay (ms) | Worst (ms) |
|---|---:|---:|---:|---:|
| 20% | 100% | 0.276 | 0.117 | 14.987 |
| 50% (E1 itself) | 100% | 0.169 | 0.151 | 15.123 |
| 100% | 100% | 0.092 | 0.117 | 19.987 |

None of them raised an alert on the normal recordings. At 100% the lower limit is zero, so a frame can no longer be too early, and a silent unit takes about 20 ms to notice. The 20% and 100% rows are replays, so their delays do not include the time a live gateway needs. Do not compare them directly with the 50% row.

## E3: busy processor

With all four cores loaded and the gateway at normal priority, there were 90 false alarms in 50 minutes, or **1.8 a minute**. All were timing alerts on `0x0C0`, the fastest message, which may arrive 5 to 15 ms after the one before it:

| Kind | Count | Median gap |
|---|---:|---:|
| Too late | 42 | 16.24 ms |
| Too early | 38 | 3.75 ms |
| Missing | 10 | 15.44 ms |

A late frame followed by an early one adds up to 19.99 ms, almost exactly two periods. So the engine unit kept its schedule, and it was the gateway that had been held up.

One 5-minute run with the gateway at real-time priority (`chrt -f 50`) had no false alarms, at the same peak temperature of 60.6 °C. That points to scheduling and not to heat, but it was only one run.

## E4: attacks over Wi-Fi

The laptop sent 100 attacks, 20 of each type, over a phone hotspot. `attacker/udp_bridge.py` on the Pi put the frames on the bus.

| Attack | Scored runs | Detected | Median delay (ms) | Worst (ms) |
|---|---:|---:|---:|---:|
| Spoofed values | 15 | 100% | 0.103 | 0.144 |
| Random frames | 14 | 100% | 0.094 | 0.167 |
| Flood | 19 | 100% | 0.086 | 0.139 |
| Replayed frames | 14 | 100% | 0.101 | 0.153 |
| Unit paused | 14 | 100% | 8.734 | 18.443 |

The delay starts when the bridge puts the frame on the bus. It does not include the time over Wi-Fi.

### Why only 76 of 100 runs could be scored

The laptop marks the start and end of each run with single UDP packets, and nothing sends them again if they get lost.

- In 12 runs the start was lost, so the bridge did not know which attack it was. All 12 were still detected, but they are left out of the table.
- In 6 runs the frames arrived, but the packet that ends the run or its confirmation was lost, so no record was written.
- 6 runs with a paused unit left no record at all, because that attack sends no frames.

In `E4_suspension_07` the packet that ends the attack was lost, and the engine unit stayed paused for 51.87 s until the end of the run woke it.

### Lost frames

| Attack | Runs with a confirmation | Frames lost | Worst run |
|---|---:|---:|---:|
| Spoofed values | 17 | 185 of 6,667 (2.77%) | 29.52% |
| Random frames | 18 | 276 of 10,559 (2.61%) | 10.09% |
| Flood | 19 | 5,206 of 542,639 (0.96%) | 1.85% |
| Replayed frames | 18 | 125 of 7,012 (1.78%) | 19.85% |

### Alerts after the attack

A flood kept raising alerts for up to 83 ms after it ended, because the check looks back 100 ms. Spoofed and replayed values did so for up to a second, because the plausibility check compares with the last second of values.

## What it needs

Measured on the Pi while running normally:

| Program | CPU (of one core) | Memory |
|---|---:|---:|
| `engine_ecu` | 0.0% | 1,408 KB |
| `abs_ecu` | 0.0% | 1,488 KB |
| `cluster_ecu` | 0.0% | 1,536 KB |
| `ids_gateway.py` | 3.6% | 33,376 KB |

All experiments together left about 940 MB of logs.
