#!/bin/bash
# ping_scan.sh — Scans 172.21.5.0/24, checks port 502, and parses Modbus FC43 response

SUBNET="172.21.5"
IP_STOP=10
PORT=502
PING_TIMEOUT=1
TCP_TIMEOUT=2
ALIVE=()
DEAD=()
MODBUS_OPEN=()
MODBUS_CLOSED=()

# Modbus FC43 Read Device Identification request
MODBUS_REQUEST="\x00\x01\x00\x00\x00\x05\xFF\x2B\x0E\x01\x00"

# ── Handle Ctrl+C ─────────────────────────────────────────────────────────────
trap '
    echo ""
    echo "----------------------------------------"
    echo "Sweep interrupted."
    print_summary
    exit 0
' SIGINT

# ── Helper: hex to decimal ────────────────────────────────────────────────────
hex_to_dec() {
    echo $((16#$1))
}

# ── Helper: hex to ASCII via temp file (avoids null byte warnings) ────────────
hex_to_ascii() {
    local TMPFILE
    TMPFILE=$(mktemp)
    printf '%s' "$1" | xxd -r -p > "$TMPFILE"
    local VAL
    VAL=$(cat "$TMPFILE" | tr -d '\0')
    rm -f "$TMPFILE"
    echo "$VAL"
}

# ── Modbus response parser ────────────────────────────────────────────────────
parse_modbus() {
    local HEX="$1"

    if [ -z "$HEX" ]; then
        echo "    [Modbus] No response received"
        return
    fi

    echo "    [Modbus] Raw response  : ${HEX^^}"

    # Guard: need at least MBAP header (12 chars)
    [ ${#HEX} -lt 12 ] && echo "    [Modbus] Response too short to parse" && return

    # ── MBAP Header ───────────────────────────────────────────────────────────
    local TRANSACTION_ID="${HEX:0:4}"
    local PROTOCOL_ID="${HEX:4:4}"
    local LENGTH="${HEX:8:4}"
    local UNIT_ID="${HEX:12:2}"
    local FUNC_CODE="${HEX:14:2}"

    echo "    [Modbus] Transaction ID: 0x${TRANSACTION_ID^^}  ($(hex_to_dec $TRANSACTION_ID))"
    echo "    [Modbus] Protocol ID   : 0x${PROTOCOL_ID^^}      ($(hex_to_dec $PROTOCOL_ID))"
    echo "    [Modbus] Length        : $(hex_to_dec $LENGTH) bytes"
    echo "    [Modbus] Unit ID       : 0x${UNIT_ID^^}"
    echo "    [Modbus] Function Code : 0x${FUNC_CODE^^}"

    # ── FC43 Device Identification ────────────────────────────────────────────
    if [ "${FUNC_CODE,,}" = "2b" ] && [ ${#HEX} -ge 28 ]; then
        local MEI_TYPE="${HEX:16:2}"
        local CONFORMITY="${HEX:20:2}"
        local OBJ_COUNT="${HEX:26:2}"

        echo "    [Modbus] MEI Type      : 0x${MEI_TYPE^^}"
        echo "    [Modbus] Conformity    : 0x${CONFORMITY^^}"
        echo "    [Modbus] Object Count  : $(hex_to_dec $OBJ_COUNT)"
        echo "    ── Device Identification ──────────────────"

        local OFFSET=28
        local OBJ_LABELS=( [0]="Vendor Name" [1]="Product Code" [2]="Version" )

        while [ $OFFSET -lt ${#HEX} ]; do
            [ $(( ${#HEX} - OFFSET )) -lt 4 ] && break

            local OBJ_ID="${HEX:$OFFSET:2}"
            OFFSET=$((OFFSET + 2))

            local OBJ_LEN_HEX="${HEX:$OFFSET:2}"
            OFFSET=$((OFFSET + 2))
            local OBJ_LEN=$(hex_to_dec "$OBJ_LEN_HEX")

            local OBJ_HEX="${HEX:$OFFSET:$((OBJ_LEN * 2))}"
            OFFSET=$((OFFSET + OBJ_LEN * 2))

            local OBJ_ID_DEC=$(hex_to_dec "$OBJ_ID")
            local LABEL="${OBJ_LABELS[$OBJ_ID_DEC]:-"Object 0x${OBJ_ID^^}"}"
            local OBJ_VAL
            OBJ_VAL=$(hex_to_ascii "$OBJ_HEX")

            echo "    [Modbus] ${LABEL}: ${OBJ_VAL}"
        done

    # ── FC03 Holding Registers ────────────────────────────────────────────────
    elif [ "${FUNC_CODE,,}" = "03" ] && [ ${#HEX} -ge 18 ]; then
        local BYTE_COUNT="${HEX:14:2}"
        local REGISTERS="${HEX:16}"
        echo "    [Modbus] Byte Count    : $(hex_to_dec $BYTE_COUNT)"
        echo "    [Modbus] Registers     : ${REGISTERS^^}"

    # ── Error response ────────────────────────────────────────────────────────
    elif [ $((16#${FUNC_CODE})) -gt 127 ]; then
        local ERROR_CODE="${HEX:16:2}"
        local ERROR_MESSAGES=(
            [1]="Illegal Function"
            [2]="Illegal Data Address"
            [3]="Illegal Data Value"
            [4]="Server Device Failure"
        )
        local ERROR_DEC=$(hex_to_dec "$ERROR_CODE")
        local ERROR_MSG="${ERROR_MESSAGES[$ERROR_DEC]:-"Unknown Error"}"
        echo "    [Modbus] Error         : ${ERROR_MSG} (0x${ERROR_CODE^^})"
    fi
}

# ── Query Modbus device ───────────────────────────────────────────────────────
query_modbus() {
    local HOST="$1"
    local TMPFILE
    TMPFILE=$(mktemp)

    ( echo -ne "${MODBUS_REQUEST}" | timeout "${TCP_TIMEOUT}" nc -w "${TCP_TIMEOUT}" "${HOST}" "${PORT}" > "${TMPFILE}" 2>/dev/null) 2>/dev/null

    local HEX=""
    if [ -s "${TMPFILE}" ]; then
        HEX=$(xxd -p "${TMPFILE}" | tr -d '\n')
    fi

    rm -f "${TMPFILE}"
    parse_modbus "$HEX"
}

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
            query_modbus "${HOST}"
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
