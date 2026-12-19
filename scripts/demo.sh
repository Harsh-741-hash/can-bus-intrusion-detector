#!/usr/bin/env bash
set -euo pipefail

# Automated 3-pane tmux demo for the CAN Bus IDS on Raspberry Pi 5 (vcan0).
# Does NOT touch detector logic, thresholds, or E1-E4 evaluation logs.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SESSION="can_demo"
PYTHON="$ROOT_DIR/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
    PYTHON="python3"
fi

DEMO_ALERTS="$ROOT_DIR/logs/demo_alerts.jsonl"
DEMO_TRUTH="$ROOT_DIR/logs/demo_ground_truth.jsonl"
DEMO_PIDS="$ROOT_DIR/logs/demo_ecus.pids"
RUN_ECU_SCRIPT="/tmp/can_demo_ecus.sh"
RUN_GW_SCRIPT="/tmp/can_demo_gw.sh"
RUN_ATK_SCRIPT="/tmp/can_demo_atk.sh"

mkdir -p "$ROOT_DIR/logs"

cleanup() {
    tmux kill-session -t "$SESSION" 2>/dev/null || true
    # Ensure ECUs and gateway spawned by the demo are gone cleanly
    if [[ -f "$DEMO_PIDS" ]]; then
        while IFS='=' read -r _name pid; do
            if [[ -n "${pid:-}" ]] && kill -0 "$pid" 2>/dev/null; then
                kill -CONT "$pid" 2>/dev/null || true
                kill -TERM "$pid" 2>/dev/null || true
            fi
        done < "$DEMO_PIDS"
    fi
    pkill -TERM -f "$DEMO_ALERTS" 2>/dev/null || true
    rm -f "$DEMO_PIDS" "$RUN_ECU_SCRIPT" "$RUN_GW_SCRIPT" "$RUN_ATK_SCRIPT"
}
trap cleanup EXIT INT TERM

# Make sure vcan0 is up
if ! ip link show vcan0 >/dev/null 2>&1; then
    sudo "$ROOT_DIR/scripts/setup_vcan0.sh"
fi

# Clean previous demo temp files and stale session
tmux kill-session -t "$SESSION" 2>/dev/null || true
rm -f "$DEMO_ALERTS" "$DEMO_TRUTH" "$DEMO_PIDS"

# Pane 0 (left): 3 C ECUs on vcan0 with live Cluster console dashboard
cat > "$RUN_ECU_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "$ROOT_DIR"
export ECU_PID_FILE="$DEMO_PIDS"
clear
printf '\033[1;36m=== Live ECUs on vcan0 (210 fps nominal) ===\033[0m\n'
printf '\033[2mEngine 0x0C0 (10ms) | ABS 0x1A0/0x1B0 (20ms) | Cluster 0x3E0 (100ms)\033[0m\n\n'
exec "$ROOT_DIR/scripts/run_ecus.sh" vcan0
EOF
chmod +x "$RUN_ECU_SCRIPT"

# Pane 1 (top-right): IDS gateway piped through a readable 1-line display formatter
cat > "$RUN_GW_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "$ROOT_DIR"
clear
printf '\033[1;32m=== IDS Gateway Alerts (D3 -> D1 -> D2 -> D5 -> D4) ===\033[0m\n'
printf '\033[2m%-8s | %-12s | %-5s | %s\033[0m\n' 'TIME(s)' 'DETECTOR' 'ID' 'REASON'
printf '\033[2m%s\033[0m\n' '------------------------------------------------------------------'
exec "$PYTHON" -u "$ROOT_DIR/gateway/ids_gateway.py" \
    --channel vcan0 \
    --tolerance 0.5 \
    --log "$DEMO_ALERTS" | "$PYTHON" -u -c '
import json, sys, time

COLORS = {
    "flood": "\033[1;31m",
    "unknown_id": "\033[31m",
    "timing": "\033[33m",
    "sequence": "\033[35m",
    "plausibility": "\033[36m",
}
RESET = "\033[0m"
t0 = time.monotonic_ns()
last_print = {}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        continue
    ts_ns = rec["ts_mono_ns"]
    rel_s = (ts_ns - t0) / 1e9
    det = rec["detector"]
    cid = rec["can_id"]
    reason = rec["reason"]
    # Coalesce identical unknown_id bursts on screen (JSONL log keeps every alert)
    key = (det, cid, reason)
    now_m = time.monotonic()
    if det == "unknown_id" and (now_m - last_print.get(key, 0.0)) < 0.12:
        continue
    last_print[key] = now_m
    col = COLORS.get(det, "")
    print(f"{rel_s:7.3f}s | {col}{det:<12s}{RESET} | {cid:<5s} | {reason}", flush=True)
'
EOF
chmod +x "$RUN_GW_SCRIPT"

# Pane 2 (bottom-right): Scripted captions + 4 live attacks
cat > "$RUN_ATK_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "$ROOT_DIR"

banner() {
    local title="\$1"
    local sub="\${2:-}"
    clear
    printf '\n'
    printf '\033[1;33m>>> %s\033[0m\n' "\$title"
    if [[ -n "\$sub" ]]; then
        printf '\033[2m%s\033[0m\n\n' "\$sub"
    else
        printf '\n'
    fi
}

# Wait briefly for ECUs and gateway to initialize
sleep 2

banner "Normal traffic - no alerts" "210 fps clean traffic (0x0C0, 0x1A0, 0x1B0, 0x3E0)"
sleep 10

banner "Attack 1: spoof 0x0C0" "Forged EngineRPM=7500 with valid CRC-8 at 20 Hz (8 s)"
sleep 2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_spoof \
    --scenario spoof --duration 8 --attack-start 0 --attack-end 8 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[32m[OK]\033[0m Spoof stopped. Bus recovering...\n'
sleep 4

banner "Attack 2: flood" "Injecting 0x000 frames at ~1,400 fps (5 s)"
sleep 2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_flood \
    --scenario flood --duration 5 --attack-start 0 --attack-end 5 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[32m[OK]\033[0m Flood stopped. Bus recovering...\n'
sleep 4

banner "Attack 3: replay" "Capturing live 0x0C0 frames (3 s), then replaying (8 s)"
sleep 2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_replay \
    --scenario replay --duration 11 --attack-start 3 --attack-end 11 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[32m[OK]\033[0m Replay stopped. Bus recovering...\n'
sleep 4

banner "Attack 4: ECU suspension" "SIGSTOP engine_ecu for 5 s, then SIGCONT (no catch-up burst)"
sleep 2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_suspension \
    --scenario suspension --duration 5 --attack-start 0 --attack-end 5 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[32m[OK]\033[0m engine_ecu resumed cleanly.\n'
sleep 4

banner "Done - see README for E1-E4 results" "github.com/Harsh-741-hash/can-bus-intrusion-detector"
sleep 5

tmux kill-session -t "$SESSION" 2>/dev/null || true
EOF
chmod +x "$RUN_ATK_SCRIPT"

# Launch detached 160x40 session, split into 3 panes, and attach
COLS="${DEMO_COLS:-160}"
ROWS="${DEMO_ROWS:-40}"

tmux new-session -d -s "$SESSION" -x "$COLS" -y "$ROWS" "$RUN_ECU_SCRIPT"
tmux set-option -t "$SESSION" status off
tmux set-option -t "$SESSION" pane-border-status top
tmux set-option -t "$SESSION" pane-border-format " #{pane_title} "
tmux set-option -t "$SESSION" pane-border-style "fg=colour240"
tmux set-option -t "$SESSION" pane-active-border-style "fg=colour39"
tmux select-pane -t "$SESSION:0.0" -T "ECUs / Cluster (vcan0)"

# Split right column (44% width -> ~70 cols; left gets ~90 cols for 88-char cluster lines)
tmux split-window -h -t "$SESSION:0.0" -l 44% "$RUN_GW_SCRIPT"
tmux select-pane -t "$SESSION:0.1" -T "IDS Gateway Alerts"

# Split right column vertically: top 68% alerts, bottom 32% attacker captions
tmux split-window -v -t "$SESSION:0.1" -l 32% "$RUN_ATK_SCRIPT"
tmux select-pane -t "$SESSION:0.2" -T "Attacker Scenario"
tmux select-pane -t "$SESSION:0.2"

tmux attach-session -t "$SESSION"
