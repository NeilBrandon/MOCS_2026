#!/usr/bin/env python3
"""
write_bms_v2.py

Write a new value to the BMS Modbus holding register for setpoint, optionally
repeating the write a configurable number of times.

This is a pymodbus-free rewrite of write_bms.py. It speaks Modbus TCP directly
over a raw socket using only the Python standard library.

Register map (from env/virtual_device/bms.py):
    HR[6]  Setpoint       (raw integer degrees C)

Usage:
    python write_bms_v2.py --setpoint 22
    python write_bms_v2.py --host bms --port 502 --setpoint 21 --verify
    python write_bms_v2.py --setpoint 22 --count 10 --interval 0.5
"""

import argparse
import logging
import socket
import struct
import sys
import time


# ---------------------------------------------------------------------------
# Modbus constants / register map
# ---------------------------------------------------------------------------

# Holding register address per bms.py
REG_SETPOINT = 6

# Modbus unit id (slave id) — bms.py uses single=True, so 1 is the default
DEFAULT_UNIT_ID = 1

# Defaults come from env/virtual_device/config.py
DEFAULT_HOST = "bms"
DEFAULT_PORT = 502
DEFAULT_SETPOINT = 21

# Repeat-write defaults
DEFAULT_COUNT = 1
DEFAULT_INTERVAL = 0.0

# Modbus function codes
FC_READ_HOLDING_REGISTERS = 0x03
FC_WRITE_MULTIPLE_REGISTERS = 0x10

# Socket timeout in seconds
DEFAULT_TIMEOUT = 5.0


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
log = logging.getLogger("write_bms_thresholds")


# ---------------------------------------------------------------------------
# Minimal Modbus TCP client
# ---------------------------------------------------------------------------

class ModbusError(Exception):
    """Raised for Modbus protocol-level errors (exception responses, bad framing)."""


class ModbusTcpClient:
    """
    A small, purpose-built Modbus TCP client.

    Implements only the two function codes this script needs:
      * 0x03 Read Holding Registers
      * 0x10 Write Multiple Registers

    Frame layout (Modbus TCP / MBAP):
        [Transaction ID : 2][Protocol ID : 2][Length : 2][Unit ID : 1][PDU ...]
    Protocol ID is always 0 for Modbus. Length counts bytes after itself
    (Unit ID + PDU).
    """

    def __init__(self, host: str, port: int = 502, timeout: float = DEFAULT_TIMEOUT):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._tx_id = 0

    # -- connection management --------------------------------------------------

    def connect(self) -> bool:
        try:
            self._sock = socket.create_connection(
                (self.host, self.port), timeout=self.timeout
            )
            return True
        except OSError as e:
            log.error("Socket connect to %s:%s failed: %s", self.host, self.port, e)
            self._sock = None
            return False

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # -- low-level framing -----------------------------------------------------

    def _next_tx_id(self) -> int:
        # Wrap at 16 bits. Start at 1 so 0 is never used.
        self._tx_id = (self._tx_id % 0xFFFF) + 1
        return self._tx_id

    def _send_and_recv(self, unit_id: int, pdu: bytes) -> tuple[int, bytes]:
        """
        Wrap `pdu` in an MBAP header, send it, and return (function_code, payload)
        from the response PDU. Raises ModbusError on exception responses or bad
        framing. Raises OSError on socket issues.
        """
        if self._sock is None:
            raise ModbusError("Not connected")

        tx_id = self._next_tx_id()
        # MBAP: tx_id, protocol_id=0, length = 1 (unit id) + len(pdu), unit_id
        mbap = struct.pack(">HHHB", tx_id, 0, 1 + len(pdu), unit_id)
        self._sock.sendall(mbap + pdu)

        # Read MBAP header (7 bytes) first.
        header = self._recv_exact(7)
        resp_tx, resp_proto, resp_len, resp_unit = struct.unpack(">HHHB", header)

        if resp_proto != 0:
            raise ModbusError(f"Unexpected protocol id {resp_proto} (expected 0)")
        if resp_tx != tx_id:
            raise ModbusError(
                f"Transaction id mismatch: sent {tx_id}, got {resp_tx}"
            )
        if resp_unit != unit_id:
            raise ModbusError(
                f"Unit id mismatch: sent {unit_id}, got {resp_unit}"
            )
        if resp_len < 2:
            raise ModbusError(f"Response length {resp_len} too small")

        # Remaining bytes: resp_len - 1 (we already consumed the unit id byte).
        body = self._recv_exact(resp_len - 1)
        fc = body[0]
        payload = body[1:]

        # Exception response: function code has high bit set.
        if fc & 0x80:
            exc_code = payload[0] if payload else 0
            raise ModbusError(
                f"Modbus exception: function=0x{fc & 0x7F:02X}, "
                f"exception code=0x{exc_code:02X}"
            )

        return fc, payload

    def _recv_exact(self, n: int) -> bytes:
        """Read exactly n bytes from the socket, or raise."""
        assert self._sock is not None
        chunks: list[bytes] = []
        remaining = n
        while remaining > 0:
            chunk = self._sock.recv(remaining)
            if not chunk:
                raise ModbusError("Connection closed while reading response")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    # -- public operations -----------------------------------------------------

    def write_multiple_registers(
        self, address: int, values: list[int], unit_id: int = 1
    ) -> None:
        """Function code 0x10: write a contiguous block of holding registers."""
        if not values:
            raise ValueError("values must not be empty")
        if len(values) > 123:
            # Modbus spec caps this at 123 registers per request.
            raise ValueError("Cannot write more than 123 registers in one request")

        for v in values:
            if not 0 <= v <= 0xFFFF:
                raise ValueError(f"Register value {v} out of range (0..65535)")

        qty = len(values)
        byte_count = qty * 2
        pdu = struct.pack(
            ">BHHB", FC_WRITE_MULTIPLE_REGISTERS, address, qty, byte_count
        ) + b"".join(struct.pack(">H", v) for v in values)

        fc, payload = self._send_and_recv(unit_id, pdu)
        if fc != FC_WRITE_MULTIPLE_REGISTERS:
            raise ModbusError(f"Unexpected response function code 0x{fc:02X}")
        if len(payload) < 4:
            raise ModbusError("Write-multiple response truncated")

        resp_addr, resp_qty = struct.unpack(">HH", payload[:4])
        if resp_addr != address or resp_qty != qty:
            raise ModbusError(
                f"Write-multiple echo mismatch: "
                f"addr {resp_addr}/{address}, qty {resp_qty}/{qty}"
            )

    def read_holding_registers(
        self, address: int, count: int, unit_id: int = 1
    ) -> list[int]:
        """Function code 0x03: read a contiguous block of holding registers."""
        if not 1 <= count <= 125:
            raise ValueError("count must be between 1 and 125")

        pdu = struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, address, count)
        fc, payload = self._send_and_recv(unit_id, pdu)

        if fc != FC_READ_HOLDING_REGISTERS:
            raise ModbusError(f"Unexpected response function code 0x{fc:02X}")
        if not payload:
            raise ModbusError("Read-holding response empty")

        byte_count = payload[0]
        if byte_count != count * 2:
            raise ModbusError(
                f"Read-holding byte count mismatch: got {byte_count}, expected {count * 2}"
            )
        if len(payload) < 1 + byte_count:
            raise ModbusError("Read-holding response truncated")

        data = payload[1 : 1 + byte_count]
        return [struct.unpack(">H", data[i : i + 2])[0] for i in range(0, byte_count, 2)]


# ---------------------------------------------------------------------------
# CLI + orchestration (behaviorally identical to write_bms.py)
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Write the setpoint to the BMS Modbus holding register, "
            "optionally repeating the write a configurable number of times."
        )
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"BMS Modbus host (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"BMS Modbus TCP port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--unit-id",
        type=int,
        default=DEFAULT_UNIT_ID,
        help=f"Modbus unit/slave id (default: {DEFAULT_UNIT_ID})",
    )
    parser.add_argument(
        "--setpoint",
        type=int,
        default=DEFAULT_SETPOINT,
        help=f"Setpoint in degrees C, raw integer (default: {DEFAULT_SETPOINT})",
    )
    parser.add_argument(
        "--count",
        "-n",
        type=int,
        default=DEFAULT_COUNT,
        help=(
            f"Number of times to write the setpoint (default: {DEFAULT_COUNT}). "
            "Use a value > 1 to repeat the write in a loop."
        ),
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL,
        help=(
            f"Seconds to sleep between repeated writes (default: {DEFAULT_INTERVAL}). "
            "Ignored when --count is 1."
        ),
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Read back the register after writing to confirm the value.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    return parser.parse_args()


def validate_setpoint(setpoint: int) -> None:
    """Sanity-check the range of the setpoint value."""
    # Modbus holding registers are 16-bit unsigned; raw deg C should fit easily.
    if not 0 <= setpoint <= 0xFFFF:
        raise ValueError(
            f"setpoint={setpoint} is out of range for a 16-bit register (0-65535)."
        )


def write_setpoint(
    host: str,
    port: int,
    unit_id: int,
    setpoint: int,
    verify: bool,
    count: int = DEFAULT_COUNT,
    interval: float = DEFAULT_INTERVAL,
    timeout: float = DEFAULT_TIMEOUT,
) -> int:
    """Connect to the BMS and write the setpoint register, `count` times."""
    if count < 1:
        log.error("--count must be >= 1 (got %d)", count)
        return 1
    if interval < 0:
        log.error("--interval must be >= 0 (got %s)", interval)
        return 1

    log.info("Connecting to BMS Modbus server at %s:%s ...", host, port)
    client = ModbusTcpClient(host=host, port=port, timeout=timeout)

    if not client.connect():
        log.error("Unable to connect to %s:%s", host, port)
        return 1

    try:
        for i in range(1, count + 1):
            if count > 1:
                log.info("Write %d/%d -> HR[%d] = %d", i, count, REG_SETPOINT, setpoint)
            else:
                log.info("Writing HR[%d] = %d", REG_SETPOINT, setpoint)

            try:
                client.write_multiple_registers(
                    REG_SETPOINT, [setpoint], unit_id=unit_id
                )
            except ModbusError as e:
                log.error("Modbus write returned an error on attempt %d: %s", i, e)
                return 2

            if verify:
                try:
                    regs = client.read_holding_registers(
                        REG_SETPOINT, 1, unit_id=unit_id
                    )
                except ModbusError as e:
                    log.error("Readback failed on attempt %d: %s", i, e)
                    return 3
                log.info("Readback -> setpoint=%d", regs[0])

            # Sleep only between writes, not after the last one.
            if i < count and interval > 0:
                time.sleep(interval)

        log.info(
            "Wrote setpoint=%d C successfully (%d write%s).",
            setpoint,
            count,
            "" if count == 1 else "s",
        )
        return 0

    except (OSError, socket.timeout) as e:
        log.error("Modbus connection/socket error: %s", e)
        return 4
    except ModbusError as e:
        log.error("Modbus protocol exception: %s", e)
        return 5
    except Exception as e:
        log.error("Unexpected error: %s", e, exc_info=True)
        return 6
    finally:
        client.close()
        log.info("Connection closed.")


def main() -> int:
    args = parse_args()

    try:
        validate_setpoint(args.setpoint)
    except ValueError as e:
        log.error(str(e))
        return 1

    return write_setpoint(
        host=args.host,
        port=args.port,
        unit_id=args.unit_id,
        setpoint=args.setpoint,
        verify=args.verify,
        count=args.count,
        interval=args.interval,
        timeout=args.timeout,
    )


if __name__ == "__main__":
    sys.exit(main())
