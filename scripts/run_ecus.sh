#!/usr/bin/env bash
set -euo pipefail

ENDPOINT="${1:-vcan0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ECU_DIR="$ROOT_DIR/ecus/build"
PID_FILE="${ECU_PID_FILE:-$ROOT_DIR/logs/ecus.pids}"

mkdir -p "$(dirname "$PID_FILE")"

if [[ ! -x "$ECU_DIR/engine_ecu" || ! -x "$ECU_DIR/abs_ecu" || ! -x "$ECU_DIR/cluster_ecu" ]]; then
    make -C "$ROOT_DIR/transport"
    make -C "$ROOT_DIR/ecus"
fi

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
    rm -f "$PID_FILE"
}
trap cleanup EXIT INT TERM

"$ECU_DIR/engine_ecu" "$ENDPOINT" &
ENGINE_PID=$!
PIDS+=("$ENGINE_PID")

"$ECU_DIR/abs_ecu" "$ENDPOINT" &
ABS_PID=$!
PIDS+=("$ABS_PID")

"$ECU_DIR/cluster_ecu" "$ENDPOINT" &
CLUSTER_PID=$!
PIDS+=("$CLUSTER_PID")

cat > "$PID_FILE" <<EOF
engine_ecu=$ENGINE_PID
abs_ecu=$ABS_PID
cluster_ecu=$CLUSTER_PID
EOF

wait
