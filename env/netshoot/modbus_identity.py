#!/usr/bin/env python3
"""
modbus_identity.py

Query a Modbus TCP device for its identity.

Primary path: function code 43 / MEI type 14 (Read Device Identification).
Fallback:     function code 3  (Read Holding Registers) against a configurable
              register range — useful for devices that don't implement FC 43.

Also supports a --scan-units mode that sweeps Modbus unit IDs (0-247 by default)
and reports which ones respond. This is handy when a Modbus TCP-to-RTU gateway
is in front of the device and unit ID 1 returns "illegal function".

Standard library only — designed to run inside the `netshoot` container with no
extra package installs.

Usage:
    python3 modbus_identity.py <ip> [--port 502] [--unit 1]
                               [--category basic|regular|extended]
                               [--timeout 3.0]
                               [--fallback-fc3]
                               [--fc3-start 0] [--fc3-count 16]
                               [--scan-units] [--scan-range 0-247]
                               [--scan-timeout 1.0]

Examples:
    python3 modbus_identity.py 192.168.1.50
    python3 modbus_identity.py 10.0.0.7 --unit 247 --category extended
    python3 modbus_identity.py 10.0.0.7 --fallback-fc3 --fc3-start 0 --fc3-count 32
    python3 modbus_identity.py 10.0.0.7 --scan-units
    python3 modbus_identity.py 10.0.0.7 --scan-units --scan-range 1-32
"""

import argparse
import socket
import struct
import sys

# Modbus function code 43 (0x2B) with MEI Type 14 (0x0E) = Read Device Identification
FC_READ_DEVICE_ID = 0x2B
FC_READ_HOLDING_REGS = 0x03
MEI_TYPE_DEVICE_ID = 0x0E

# "Read Device ID code" categories
READ_ID_CODES = {
    "basic":    0x01,  # Mandatory: VendorName, ProductCode, MajorMinorRevision
    "regular":  0x02,  # + VendorUrl, ProductName, ModelName, UserApplicationName
    "extended": 0x03,  # + private/optional objects
}

# Well-known Object IDs from the Modbus spec
OBJECT_NAMES = {
    0x00: "VendorName",
    0x01: "ProductCode",
    0x02: "MajorMinorRevision",
    0x03: "VendorUrl",
    0x04: "ProductName",
    0x05: "ModelName",
    0x06: "UserApplicationName",
}

# Human-readable Modbus exception codes
EXCEPTION_NAMES = {
    0x01: "ILLEGAL FUNCTION",
    0x02: "ILLEGAL DATA ADDRESS",
    0x03: "ILLEGAL DATA VALUE",
    0x04: "SLAVE DEVICE FAILURE",
    0x05: "ACKNOWLEDGE",
    0x06: "SLAVE DEVICE BUSY",
    0x07: "NEGATIVE ACKNOWLEDGE",
    0x08: "MEMORY PARITY ERROR",
    0x0A: "GATEWAY PATH UNAVAILABLE",
    0x0B: "GATEWAY TARGET DEVICE FAILED TO RESPOND",
}


class ModbusException(Exception):
    """Raised when the remote returns a Modbus exception response."""

    def __init__(self, function_code: int, exception_code: int):
        self.function_code = function_code
        self.exception_code = exception_code
        name = EXCEPTION_NAMES.get(exception_code, "UNKNOWN")
        super().__init__(
            f"Modbus exception: function=0x{function_code:02X}, "
            f"code=0x{exception_code:02X} ({name})"
        )


# ---------------------------------------------------------------------------
# Low-level framing
# ---------------------------------------------------------------------------

def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Receive exactly n bytes or raise."""
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Socket closed before full response received")
        data += chunk
    return data


def send_request(sock: socket.socket, transaction_id: int, unit_id: int,
                 pdu: bytes) -> bytes:
    """Send an MBAP-framed PDU and return the response payload (fc + data)."""
    length = len(pdu) + 1  # +1 for unit id byte
    mbap = struct.pack(">HHHB", transaction_id, 0x0000, length, unit_id)
    sock.sendall(mbap + pdu)

    header = recv_exact(sock, 7)
    txn_id, _proto, resp_length, _unit = struct.unpack(">HHHB", header)
    if txn_id != transaction_id:
        raise ValueError(f"Transaction ID mismatch (got {txn_id}, expected {transaction_id})")
    payload = recv_exact(sock, resp_length - 1)

    function_code = payload[0]
    if function_code & 0x80:
        exception_code = payload[1] if len(payload) > 1 else 0
        raise ModbusException(function_code, exception_code)
    return payload


# ---------------------------------------------------------------------------
# FC 43 — Read Device Identification
# ---------------------------------------------------------------------------

def _build_fc43_pdu(read_id_code: int, object_id: int) -> bytes:
    return struct.pack(">BBBB",
                       FC_READ_DEVICE_ID,
                       MEI_TYPE_DEVICE_ID,
                       read_id_code,
                       object_id)


def _parse_fc43_payload(payload: bytes) -> dict:
    # [0]=fc, [1]=MEI type, [2]=read id code, [3]=conformity level,
    # [4]=more follows, [5]=next object id, [6]=number of objects, then objects...
    if payload[0] != FC_READ_DEVICE_ID:
        raise ValueError(f"Unexpected function code: 0x{payload[0]:02X}")
    if payload[1] != MEI_TYPE_DEVICE_ID:
        raise ValueError(f"Unexpected MEI type: 0x{payload[1]:02X}")

    more_follows = payload[4]
    next_object_id = payload[5]
    number_of_objects = payload[6]

    objects = {}
    cursor = 7
    for _ in range(number_of_objects):
        if cursor + 2 > len(payload):
            raise ValueError("Truncated object header")
        obj_id = payload[cursor]
        obj_len = payload[cursor + 1]
        cursor += 2
        if cursor + obj_len > len(payload):
            raise ValueError("Truncated object value")
        raw = payload[cursor:cursor + obj_len]
        cursor += obj_len
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError:
            value = raw.hex()
        objects[obj_id] = value

    return {
        "more_follows": more_follows,
        "next_object_id": next_object_id,
        "objects": objects,
    }


def query_identity_fc43(sock: socket.socket, unit_id: int, read_id_code: int) -> dict:
    """Run FC 43 / MEI 14 against an already-open socket, following continuations."""
    all_objects = {}
    txn_id = 1
    next_object_id = 0x00

    while True:
        pdu = _build_fc43_pdu(read_id_code, next_object_id)
        payload = send_request(sock, txn_id, unit_id, pdu)
        parsed = _parse_fc43_payload(payload)
        all_objects.update(parsed["objects"])

        if parsed["more_follows"] != 0xFF:
            break
        next_object_id = parsed["next_object_id"]
        txn_id = (txn_id % 0xFFFF) + 1

    return all_objects


# ---------------------------------------------------------------------------
# FC 3 — Read Holding Registers (fallback / vendor-specific identity)
# ---------------------------------------------------------------------------

def query_holding_registers(sock: socket.socket, unit_id: int, start: int,
                            count: int, transaction_id: int = 1) -> list:
    """Read `count` holding registers starting at `start`, return list of uint16."""
    if count < 1 or count > 125:
        raise ValueError("FC 3 count must be between 1 and 125")
    pdu = struct.pack(">BHH", FC_READ_HOLDING_REGS, start, count)
    payload = send_request(sock, transaction_id, unit_id, pdu)

    if payload[0] != FC_READ_HOLDING_REGS:
        raise ValueError(f"Unexpected function code: 0x{payload[0]:02X}")
    byte_count = payload[1]
    reg_bytes = payload[2:2 + byte_count]
    if len(reg_bytes) != byte_count or byte_count != count * 2:
        raise ValueError("Truncated FC 3 response")
    return list(struct.unpack(f">{count}H", reg_bytes))


def format_fc3_result(registers: list, start: int) -> str:
    """Render FC 3 result as uint16 table, hex, and ASCII guess."""
    lines = []
    lines.append(f"  Raw uint16 registers (starting at {start} / 0x{start:04X}):")
    for i, reg in enumerate(registers):
        addr = start + i
        lines.append(f"    [{addr:5d} / 0x{addr:04X}]  {reg:5d}  0x{reg:04X}")

    raw = b"".join(struct.pack(">H", r) for r in registers)
    lines.append(f"  Hex bytes : {raw.hex(' ')}")

    # Best-effort ASCII: strip NULs, replace non-printables with '.'
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
    lines.append(f"  ASCII     : {printable}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scan mode
# ---------------------------------------------------------------------------

def scan_units(host: str, port: int, unit_range: range, timeout: float) -> list:
    """Probe a range of unit IDs. Returns list of dicts per unit with status."""
    results = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        for unit in unit_range:
            entry = {"unit": unit, "status": "no-response", "detail": ""}
            try:
                # FC 43 / basic / object 0 is a minimal, spec-defined probe.
                pdu = _build_fc43_pdu(READ_ID_CODES["basic"], 0x00)
                payload = send_request(sock, transaction_id=(unit + 1) & 0xFFFF,
                                       unit_id=unit, pdu=pdu)
                parsed = _parse_fc43_payload(payload)
                vendor = parsed["objects"].get(0x00, "")
                product = parsed["objects"].get(0x01, "")
                revision = parsed["objects"].get(0x02, "")
                entry["status"] = "ok-fc43"
                entry["detail"] = (
                    f"vendor={vendor!r} product={product!r} rev={revision!r}"
                )
            except ModbusException as e:
                # Live unit ID that refuses the request. Try FC 3 as a second
                # probe so we can still report "alive" if FC 43 isn't supported.
                try:
                    regs = query_holding_registers(sock, unit, 0, 1,
                                                   transaction_id=(unit + 1) & 0xFFFF)
                    entry["status"] = "ok-fc3"
                    entry["detail"] = (
                        f"FC43 rejected ({EXCEPTION_NAMES.get(e.exception_code, 'UNKNOWN')}); "
                        f"FC3@0 = {regs[0]} (0x{regs[0]:04X})"
                    )
                except ModbusException as e2:
                    entry["status"] = "exception"
                    entry["detail"] = (
                        f"FC43={EXCEPTION_NAMES.get(e.exception_code, 'UNKNOWN')}, "
                        f"FC3={EXCEPTION_NAMES.get(e2.exception_code, 'UNKNOWN')}"
                    )
                except (socket.timeout, TimeoutError):
                    entry["status"] = "mixed"
                    entry["detail"] = (
                        f"FC43={EXCEPTION_NAMES.get(e.exception_code, 'UNKNOWN')}, "
                        f"FC3 timed out"
                    )
                except (ValueError, ConnectionError, OSError) as e2:
                    entry["status"] = "mixed"
                    entry["detail"] = f"FC43 exception; FC3 error: {e2}"
            except (socket.timeout, TimeoutError):
                entry["status"] = "no-response"
                entry["detail"] = "timeout"
            except (ValueError, ConnectionError) as e:
                entry["status"] = "error"
                entry["detail"] = str(e)
            except OSError as e:
                entry["status"] = "error"
                entry["detail"] = f"socket: {e}"

            results.append(entry)

    return results


def print_scan_results(host: str, port: int, results: list) -> None:
    print(f"\nUnit-ID scan of {host}:{port}")
    print("-" * 60)
    print(f"  {'Unit':>4}  {'Status':<12}  Detail")
    print(f"  {'-'*4}  {'-'*12}  {'-'*40}")

    responders = []
    for r in results:
        status = r["status"]
        if status in ("ok-fc43", "ok-fc3", "exception", "mixed"):
            responders.append(r)
        # Print only responders and errors; suppress the sea of no-response rows
        # unless nothing responded at all.
        if status != "no-response":
            print(f"  {r['unit']:>4}  {status:<12}  {r['detail']}")

    if not responders:
        print(f"  (no live unit IDs found in scan range)")
    else:
        print(f"\n  {len(responders)} responder(s) found.")


# ---------------------------------------------------------------------------
# Pretty printing
# ---------------------------------------------------------------------------

def print_identity(host: str, objects: dict) -> None:
    print(f"\nModbus Device Identity for {host} (via FC 43)")
    print("-" * (34 + len(host)))
    if not objects:
        print("  (no objects returned)")
        return
    for obj_id in sorted(objects.keys()):
        name = OBJECT_NAMES.get(obj_id, f"Object_0x{obj_id:02X}")
        print(f"  [{obj_id:#04x}] {name:<22} : {objects[obj_id]}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_range(spec: str) -> range:
    """Parse 'a-b' or a single int into a range (inclusive of both ends)."""
    spec = spec.strip()
    if "-" in spec:
        lo_s, hi_s = spec.split("-", 1)
        lo, hi = int(lo_s), int(hi_s)
    else:
        lo = hi = int(spec)
    if not (0 <= lo <= 255 and 0 <= hi <= 255 and lo <= hi):
        raise argparse.ArgumentTypeError(
            f"Invalid range {spec!r}; expected 0-255 bounds with lo <= hi"
        )
    return range(lo, hi + 1)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Query Modbus TCP device identity via FC 43 (MEI 14), "
                    "with FC 3 fallback and a unit-ID scan mode.",
    )
    parser.add_argument("ip", help="Target device IP address or hostname")
    parser.add_argument("--port", type=int, default=502, help="Modbus TCP port (default 502)")
    parser.add_argument("--unit", type=int, default=1, help="Modbus unit/slave ID (default 1)")
    parser.add_argument(
        "--category",
        choices=list(READ_ID_CODES.keys()),
        default="basic",
        help="FC 43 Read Device ID category (default: basic)",
    )
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="Socket timeout for single-unit mode (default 3.0s)")

    # Fallback options
    parser.add_argument("--fallback-fc3", action="store_true",
                        help="If FC 43 is rejected with ILLEGAL FUNCTION, "
                             "automatically fall back to reading holding registers (FC 3).")
    parser.add_argument("--fc3-start", type=int, default=0,
                        help="Starting holding register for FC 3 fallback (default 0)")
    parser.add_argument("--fc3-count", type=int, default=16,
                        help="Number of holding registers to read in FC 3 fallback "
                             "(1-125, default 16)")

    # Scan mode
    parser.add_argument("--scan-units", action="store_true",
                        help="Sweep unit IDs on the target and report which respond.")
    parser.add_argument("--scan-range", type=parse_range, default=parse_range("0-247"),
                        help="Unit ID range to scan (default 0-247). Format: 'lo-hi' or single int.")
    parser.add_argument("--scan-timeout", type=float, default=1.0,
                        help="Per-request timeout during scan (default 1.0s)")

    args = parser.parse_args()

    # -------------------- scan-units mode --------------------
    if args.scan_units:
        try:
            results = scan_units(args.ip, args.port, args.scan_range, args.scan_timeout)
        except (socket.timeout, TimeoutError):
            print(f"ERROR: Timed out connecting to {args.ip}:{args.port}", file=sys.stderr)
            return 2
        except ConnectionRefusedError:
            print(f"ERROR: Connection refused by {args.ip}:{args.port}", file=sys.stderr)
            return 2
        except OSError as e:
            print(f"ERROR: Network error: {e}", file=sys.stderr)
            return 2
        print_scan_results(args.ip, args.port, results)
        return 0

    # -------------------- single-unit mode --------------------
    read_id_code = READ_ID_CODES[args.category]

    try:
        with socket.create_connection((args.ip, args.port), timeout=args.timeout) as sock:
            sock.settimeout(args.timeout)

            try:
                objects = query_identity_fc43(sock, args.unit, read_id_code)
                print_identity(args.ip, objects)
                return 0
            except ModbusException as e:
                # Fall back to FC 3 if allowed, specifically on ILLEGAL FUNCTION (0x01).
                if args.fallback_fc3 and e.exception_code == 0x01:
                    print(f"FC 43 rejected with ILLEGAL FUNCTION — falling back to FC 3...",
                          file=sys.stderr)
                    regs = query_holding_registers(
                        sock, args.unit, args.fc3_start, args.fc3_count
                    )
                    print(f"\nFC 3 Holding Register dump for {args.ip} "
                          f"(unit {args.unit})")
                    print("-" * 60)
                    print(format_fc3_result(regs, args.fc3_start))
                    print("\nNote: FC 3 identity is vendor-specific. Consult the "
                          "device's register map to decode vendor/model/firmware.")
                    return 0
                # Not fallback-eligible — surface the exception.
                print(f"ERROR: {e}", file=sys.stderr)
                if not args.fallback_fc3 and e.exception_code == 0x01:
                    print("  (hint: re-run with --fallback-fc3 to probe holding "
                          "registers, or try --scan-units to find a live unit ID)",
                          file=sys.stderr)
                return 3

    except (socket.timeout, TimeoutError):
        print(f"ERROR: Timed out connecting to {args.ip}:{args.port}", file=sys.stderr)
        return 2
    except ConnectionRefusedError:
        print(f"ERROR: Connection refused by {args.ip}:{args.port}", file=sys.stderr)
        return 2
    except (ValueError, ConnectionError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"ERROR: Network error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
