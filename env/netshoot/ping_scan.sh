#!/bin/bash
# ping_scan.sh — Scans 172.21.5.0/24, checks port 502

SUBNET="172.21.5"
IP_STOP=10
PORT=502
PING_TIMEOUT=1
TCP_TIMEOUT=2
ALIVE=()
DEAD=()
MODBUS_OPEN=()
MODBUS_CLOSED=()

# ── Handle Ctrl+C ─────────────────────────────────────────────────────────────
trap '
    echo ""
    echo "----------------------------------------"
    echo "Sweep interrupted."
    print_summary
    exit 0
' SIGINT

# ── Summary ───────────────────────────────────────────────────────────────────
print_summary() {
    echo "  Hosts UP:        ${#ALIVE[@]}"
    echo "  Hosts DOWN:      ${#DEAD[@]}"
    echo "  Port 502 open:   ${#MODBUS_OPEN[@]}"
    echo "  Port 502 closed: ${#MODBUS_CLOSED[@]}"

    if [ ${#MODBUS_OPEN[@]} -gt 0 ]; then
        echo ""
        echo "Modbus devices found:"
        for HOST in "${MODBUS_OPEN[@]}"; do
            echo "  ${HOST}"
        done
    fi
}

# ── Main sweep ────────────────────────────────────────────────────────────────
echo "Starting ping sweep on ${SUBNET}.0/24..."
echo "Press Ctrl+C to stop at any time."
echo "========================================"

for i in $(seq 1 ${IP_STOP}); do
    HOST="${SUBNET}.${i}"

    if ping -c 1 -W "${PING_TIMEOUT}" "${HOST}" &>/dev/null; then
        ALIVE+=("${HOST}")

        if timeout 1 bash -c "echo >/dev/tcp/${HOST}/${PORT}" &>/dev/null; then
            echo ""
            echo "  [UP]   ${HOST}  ->  port ${PORT} OPEN"
            echo "  ────────────────────────────────────────"
            MODBUS_OPEN+=("${HOST}")
        else
            echo "  [UP]   ${HOST}  ->  port ${PORT} closed"
            MODBUS_CLOSED+=("${HOST}")
        fi
    else
        echo "  [DOWN] ${HOST}"
        DEAD+=("${HOST}")
    fi
done

echo ""
echo "========================================"
echo "Sweep complete."
print_summary
