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
DEMO_MARKER="/tmp/can_demo_marker"
RUN_ECU_SCRIPT="/tmp/can_demo_ecus.sh"
RUN_GW_SCRIPT="/tmp/can_demo_gw.sh"
RUN_ATK_SCRIPT="/tmp/can_demo_atk.sh"

mkdir -p "$ROOT_DIR/logs"

cleanup() {
    tmux kill-session -t "$SESSION" 2>/dev/null || true
    if [[ -f "$DEMO_PIDS" ]]; then
        while IFS='=' read -r _name pid; do
            if [[ -n "${pid:-}" ]] && kill -0 "$pid" 2>/dev/null; then
                kill -CONT "$pid" 2>/dev/null || true
                kill -TERM "$pid" 2>/dev/null || true
            fi
        done < "$DEMO_PIDS"
    fi
    pkill -TERM -f "ids_gateway.py.*demo_alerts.jsonl" 2>/dev/null || true
    rm -f "$DEMO_PIDS" "$DEMO_MARKER" "$RUN_ECU_SCRIPT" "$RUN_GW_SCRIPT" "$RUN_ATK_SCRIPT"
}
trap cleanup EXIT INT TERM

# Ensure vcan0 is up
if ! ip link show vcan0 >/dev/null 2>&1; then
    sudo "$ROOT_DIR/scripts/setup_vcan0.sh"
fi

# Clean previous demo temp files and stale session
tmux kill-session -t "$SESSION" 2>/dev/null || true
rm -f "$DEMO_ALERTS" "$DEMO_TRUTH" "$DEMO_PIDS" "$DEMO_MARKER"
: > "$DEMO_MARKER"

# ------------------------------------------------------------------
# Title card (shown for 4.5 s before tmux opens; >= 3 s even at 1.5x)
# ------------------------------------------------------------------
tput civis 2>/dev/null || true
clear
ROWS_NOW="$(tput lines 2>/dev/null || echo 30)"
COLS_NOW="$(tput cols 2>/dev/null || echo 144)"
TOP_PAD=$(( (ROWS_NOW - 10) / 2 ))
if (( TOP_PAD < 1 )); then TOP_PAD=1; fi
LEFT_PAD=$(( (COLS_NOW - 68) / 2 ))
if (( LEFT_PAD < 2 )); then LEFT_PAD=2; fi
PAD_SP="$(printf '%*s' "$LEFT_PAD" '')"

for ((i=0; i<TOP_PAD; i++)); do printf '\n'; done
printf '%s\033[1;7;96m%-68s\033[0m\n' "$PAD_SP" "                                                                    "
printf '%s\033[1;7;96m  %-64s  \033[0m\n' "$PAD_SP" "CAN bus intrusion detector on Raspberry Pi 5"
printf '%s\033[1;7;96m%-68s\033[0m\n\n' "$PAD_SP" "                                                                    "
printf '%s\033[1;97m  Left:   \033[0m\033[97minstrument cluster (vcan0)\033[0m\n' "$PAD_SP"
printf '%s\033[1;97m  Right:  \033[0m\033[97mIDS alerts (D3 -> D1 -> D2 -> D5 -> D4)\033[0m\n' "$PAD_SP"
printf '%s\033[1;97m  Bottom: \033[0m\033[97mattack in progress\033[0m\n\n' "$PAD_SP"
printf '%s\033[96m  5 detectors | 210 fps nominal | zero physical CAN hardware\033[0m\n' "$PAD_SP"
sleep 4.5
tput cnorm 2>/dev/null || true

# Pane 0 (left): 3 C ECUs on vcan0 with live Cluster console dashboard
cat > "$RUN_ECU_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "$ROOT_DIR"
export ECU_PID_FILE="$DEMO_PIDS"
clear
printf '\033[1;96m=== Live ECUs on vcan0 (210 fps nominal) ===\033[0m\n'
printf '\033[97mEngine 0x0C0 (10ms) | ABS 0x1A0/0x1B0 (20ms) | Cluster 0x3E0 (100ms)\033[0m\n\n'
exec "$ROOT_DIR/scripts/run_ecus.sh" vcan0
EOF
chmod +x "$RUN_ECU_SCRIPT"

# Pane 1 (top-right): IDS gateway piped through a compact 1-line display formatter
# with live attack separator banners read from $DEMO_MARKER.
cat > "$RUN_GW_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "$ROOT_DIR"
clear
printf '\033[1;92m=== IDS Gateway Alerts (D3->D1->D2->D5->D4) ===\033[0m\n'
printf '\033[1;97m%-6s | %-12s | %-5s | %s\033[0m\n' 'TIME' 'DETECTOR' 'ID' 'REASON'
printf '\033[97m%s\033[0m\n' '-----------------------------------------------------'
exec "$PYTHON" -u "$ROOT_DIR/gateway/ids_gateway.py" \
    --channel vcan0 \
    --tolerance 0.5 \
    --log "$DEMO_ALERTS" | "$PYTHON" -u -c '
import json, select, sys, time

MARKER_PATH = "$DEMO_MARKER"
COLORS = {
    "flood": "\033[1;91m",
    "unknown_id": "\033[91m",
    "timing": "\033[1;93m",
    "sequence": "\033[1;95m",
    "plausibility": "\033[1;96m",
}
RESET = "\033[0m"
SEP = "\033[1;7;97m"

t0 = time.monotonic_ns()
last_print = {}
marker_pos = 0

def flush_markers():
    global marker_pos
    try:
        with open(MARKER_PATH, "r", encoding="utf-8") as mf:
            mf.seek(marker_pos)
            data = mf.read()
            marker_pos = mf.tell()
    except OSError:
        return
    if data:
        for line in data.splitlines():
            line = line.strip()
            if line:
                print(f"{SEP} {line:<53s} {RESET}", flush=True)

fd = sys.stdin.fileno()
buf = b""
import os
while True:
    flush_markers()
    r, _, _ = select.select([fd], [], [], 0.05)
    if not r:
        continue
    chunk = os.read(fd, 65536)
    if not chunk:
        break
    buf += chunk
    while b"\n" in buf:
        raw_line, buf = buf.split(b"\n", 1)
        flush_markers()
        s = raw_line.decode("utf-8", errors="ignore").strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            continue
        rel_s = (rec["ts_mono_ns"] - t0) / 1e9
        det = rec["detector"]
        cid = rec["can_id"]
        reason = rec["reason"]
        # Throttle display copies of unknown_id during floods (JSONL keeps every alert)
        key = (det, cid, reason)
        now_m = time.monotonic()
        if det == "unknown_id" and (now_m - last_print.get(key, 0.0)) < 0.14:
            continue
        last_print[key] = now_m
        col = COLORS.get(det, "")
        print(f"{rel_s:5.1f}s | {col}{det:<12s}{RESET} | {cid:<5s} | {reason}", flush=True)
'
EOF
chmod +x "$RUN_GW_SCRIPT"

# Pane 2 (bottom-right): High-contrast captions + 4 live attacks
cat > "$RUN_ATK_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cd "$ROOT_DIR"

mark() {
    printf '%s\n' "\$1" >> "$DEMO_MARKER"
}

banner() {
    local title="\$1"
    local sub="\${2:-}"
    local bg="\${3:-93}"
    clear
    printf '\n'
    printf '\033[1;7;%sm  %-51s  \033[0m\n\n' "\$bg" "\$title"
    if [[ -n "\$sub" ]]; then
        printf '\033[1;97m%s\033[0m\n\n' "\$sub"
    fi
}

# Brief warm-up so ECUs and gateway are ready before normal window
sleep 1.5

banner "Normal traffic - no alerts" "210 fps clean traffic (0x0C0, 0x1A0, 0x1B0, 0x3E0)" "92"
sleep 8.5

banner "Attack 1: spoof 0x0C0" "Forged EngineRPM=7500, valid CRC-8, 20 Hz (8 s)" "93"
mark "---- Attack 1: spoof 0x0C0 ----"
sleep 1.2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_spoof \
    --scenario spoof --duration 8 --attack-start 0 --attack-end 8 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[1;92m[OK]\033[0m \033[97mSpoof stopped. Bus recovering...\033[0m\n'
sleep 3

banner "Attack 2: flood" "Injecting 0x000 frames at ~1,400 fps (5 s)" "91"
mark "---- Attack 2: flood ----"
sleep 1.2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_flood \
    --scenario flood --duration 5 --attack-start 0 --attack-end 5 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[1;92m[OK]\033[0m \033[97mFlood stopped. Bus recovering...\033[0m\n'
sleep 3

banner "Attack 3: replay" "Capture live 0x0C0 (3 s), then replay (8 s)" "95"
mark "---- Attack 3: replay ----"
sleep 1.2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_replay \
    --scenario replay --duration 11 --attack-start 3 --attack-end 11 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[1;92m[OK]\033[0m \033[97mReplay stopped. Bus recovering...\033[0m\n'
sleep 3

banner "Attack 4: ECU suspension" "SIGSTOP engine_ecu (5 s), then SIGCONT" "96"
mark "---- Attack 4: ECU suspension ----"
sleep 1.2
"$PYTHON" "$ROOT_DIR/attacker/attacker.py" \
    --mode pi --channel vcan0 --experiment DEMO --run-id demo_suspension \
    --scenario suspension --duration 5 --attack-start 0 --attack-end 5 \
    --truth-log "$DEMO_TRUTH" --pid-file "$DEMO_PIDS" >/dev/null
printf '\033[1;92m[OK]\033[0m \033[97mengine_ecu resumed cleanly.\033[0m\n'
sleep 3

banner "Done - see README for E1-E4 results" "github.com/Harsh-741-hash/can-bus-intrusion-detector" "92"
sleep 7

tmux kill-session -t "$SESSION" 2>/dev/null || true
EOF
chmod +x "$RUN_ATK_SCRIPT"

# Launch 3-pane session (left 90 cols fits 88-char cluster line; right ~53 cols fits alerts)
COLS="${DEMO_COLS:-146}"
ROWS="${DEMO_ROWS:-30}"

tmux new-session -d -s "$SESSION" -x "$COLS" -y "$ROWS" "$RUN_ECU_SCRIPT"
tmux set-option -t "$SESSION" status off
tmux set-option -t "$SESSION" pane-border-status top
tmux set-option -t "$SESSION" pane-border-format " #{pane_title} "
tmux set-option -t "$SESSION" pane-border-style "fg=colour245"
tmux set-option -t "$SESSION" pane-active-border-style "fg=colour51"
tmux select-pane -t "$SESSION:0.0" -T "ECUs / Cluster (vcan0)"

tmux split-window -h -t "$SESSION:0.0" -l 56 "$RUN_GW_SCRIPT"
tmux select-pane -t "$SESSION:0.1" -T "IDS Gateway Alerts"

tmux split-window -v -t "$SESSION:0.1" -l 10 "$RUN_ATK_SCRIPT"
tmux select-pane -t "$SESSION:0.2" -T "Attacker Scenario"
tmux select-pane -t "$SESSION:0.2"

tmux attach-session -t "$SESSION"
