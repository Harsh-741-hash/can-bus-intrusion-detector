# CAN bus intrusion detection on a Raspberry Pi 5

[![CI](https://github.com/Harsh-741-hash/can-bus-intrusion-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/Harsh-741-hash/can-bus-intrusion-detector/actions/workflows/ci.yml)

The parts of a car talk to each other over a CAN bus, and CAN does not check who sent a message. This project simulates a small car network, attacks it in five ways, and measures how well a Python gateway notices.

Three C programs play the engine, brake and dashboard units. They share Linux's virtual CAN bus, `vcan0`, so no CAN hardware is needed. Attacks come from the Pi itself or from a Windows laptop over Wi-Fi.

![The three units, the gateway and an attack in a terminal](docs/demo.gif)

**What came out of it**

- In 100 attack runs on the Pi, 20 for each type, every attack was detected.
- In 50 minutes of normal traffic there were no false alarms.
- With all four CPU cores under load there were 1.8 false alarms a minute. In one 5-minute run with real-time priority for the gateway, there were none.
- An attacker who silences a real unit and imitates it perfectly is **not** detected. [Limits](#limits) explains why.

A longer demo (67 seconds):

https://github.com/user-attachments/assets/189c731a-0b21-4721-818e-4f43deef1d88

## How it works

The three units send 210 frames a second between them. Their messages, value ranges and timing are defined in [dbc/vehicle.dbc](dbc/vehicle.dbc).

| ID | Message | Sent by | Every |
|---|---|---|---:|
| `0x0C0` | engine speed, coolant temperature | engine | 10 ms |
| `0x1A0` | vehicle speed | ABS | 20 ms |
| `0x1B0` | brake pressure and pedal | ABS | 20 ms |
| `0x3E0` | warning lamps | dashboard | 100 ms |

The gateway reads every frame and runs five checks, in this order:

| Check | Raises an alert when |
|---|---|
| Flood | more than 40 frames arrive within 100 ms, where 21 is normal |
| Unknown ID | the ID or the length is not in the DBC file. The other checks are then skipped. |
| Timing | a frame comes too early or too late, or a unit goes silent |
| Sequence | the CRC-8 is wrong, or the 4-bit counter repeats or skips |
| Plausibility | a value is out of range, or changes faster than it physically could |

`vcan0` only exists inside one computer. For attacks from the laptop, a small bridge on the Pi receives UDP packets and puts the frames on the bus. All times come from the Pi's own clock.

## Results

Attacks started on the Pi, with a timing tolerance of 50%:

| Attack | Runs | Detected | Median delay | Worst delay | Checks that fired |
|---|---:|---:|---:|---:|---|
| Spoofed values | 20 | 20 | 0.154 ms | 0.189 ms | plausibility, sequence, timing |
| Random frames | 20 | 20 | 0.143 ms | 0.184 ms | plausibility, sequence, timing, unknown ID |
| Flood | 20 | 20 | 0.147 ms | 0.201 ms | flood, unknown ID |
| Replayed frames | 20 | 20 | 0.154 ms | 0.201 ms | plausibility, sequence, timing |
| Unit paused | 20 | 20 | 14.243 ms | 15.123 ms | timing |

The delay runs from just before the attack frame is sent, or the unit is paused, until the alert is raised. A paused unit takes longer because the gateway has to wait for a frame that never comes.

**From the laptop:** 100 attacks went over a phone hotspot. Wi-Fi lost some of the packets that mark the start and end of a run, so only 76 runs could be scored. All 76 were detected.

[docs/results.md](docs/results.md) has the other experiments, the lost packets and where each false alarm came from. The summary data is in [logs/eval_summary.csv](logs/eval_summary.csv).

## Try it

Tested on a Raspberry Pi 5 with Raspberry Pi OS Lite, 64-bit.

```bash
git clone https://github.com/Harsh-741-hash/can-bus-intrusion-detector.git
cd can-bus-intrusion-detector

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
make

# These tests need no CAN bus
./tests/test_crc8
pytest -q

# Create vcan0 and test it
sudo ./scripts/setup_vcan0.sh
./tests/test_transport vcan0
```

Then start these in three terminals, with the virtual environment active in the last two:

```bash
./scripts/run_ecus.sh vcan0
```

```bash
python gateway/ids_gateway.py --channel vcan0 --tolerance 0.5 --log logs/alerts.jsonl
```

```bash
python attacker/attacker.py --mode pi --channel vcan0 --scenario spoof --duration 20 --attack-start 5 --attack-end 15
```

## Limits

- **A perfect imitation gets through.** The CRC has no secret key, so anyone with the DBC file can compute it. Someone who silences a unit and then sends frames with the right timing, counter, CRC and believable values passes all five checks. Production cars can close this gap with AUTOSAR SecOC, which adds an authentication code made with a secret key to each message.
- **The bus is simulated.** There is no real CAN wiring, so bus errors and arbitration on a physical bus are not covered.
- **The attacks are my own five scenarios.** Detecting all of them does not mean detecting every attack.
- **The laptop's control messages are not repeated when Wi-Fi loses them.** That cost 24 of 100 runs their labels. They should be acknowledged and sent again.

## Where things are

| Folder | What is in it |
|---|---|
| `ecus/`, `transport/` | the three units in C, and the code that sends their frames |
| `gateway/` | the gateway and its five checks |
| `attacker/` | the attacks, and the bridge for the laptop |
| `eval/`, `logs/` | scripts that run and score the experiments, and the summary |
| `tests/`, `scripts/` | tests, setup and the demo |

More detail: [architecture](docs/architecture.md), [design decisions](docs/design-decisions.md), [all results](docs/results.md)

## License

MIT, see [LICENSE](LICENSE).

My other projects: [mini_rtos](https://github.com/Harsh-741-hash/mini_rtos), [qnx-telemetry-pipeline](https://github.com/Harsh-741-hash/qnx-telemetry-pipeline), [blackbox-flight-recorder](https://github.com/Harsh-741-hash/blackbox-flight-recorder)
