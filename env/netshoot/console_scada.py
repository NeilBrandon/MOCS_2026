#!/usr/bin/env python3
"""
console_scada.py

ncurses-based Console SCADA client for the Midwest OT Cybersecurity Summit lab.

Scans the three virtual Modbus TCP servers running on bms.py / epms.py /
cooling.py, identifies each via Function Code 43 (MEI 14 - Read Device
Identification), then polls their holding registers and renders the live
values in a curses TUI.

Design goals
------------
* Pure Python standard library - no pymodbus. This lets the script run
  unmodified inside the `netshoot` container (which already hosts
  modbus_identity.py) or from any host with network reach to the devices.
* Non-blocking UI. Each device has its own polling thread; a slow or dead
  device degrades gracefully without stalling the other panels.
* Register maps are defined declaratively and match the published maps in
  ModbusMaps/*.md, including signed-register handling for the cooling PID.

Usage
-----
    # Run from netshoot (container DNS resolves bms/epms/cooling):
    python3 console_scada.py

    # Run from the host, pointing at mapped IPs/ports:
    python3 console_scada.py \\
        --bms-host 172.21.5.10 --epms-host 172.21.5.11 \\
        --cooling-host 172.21.5.12 --interval 1.0

    # Poll faster (minimum 0.2s):
    python3 console_scada.py --interval 0.5

Keys
----
    q / Q / Esc   quit
    r / R         force immediate re-scan of all devices
    space         pause / resume polling
    b / B         show only the BMS panel
    e / E         show only the EPMS panel
    c / C         show only the COOLING panel
    a / A         show all panels (default)
"""

from __future__ import annotations

import argparse
import curses
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Modbus framing (MBAP over TCP) - stdlib only. Mirrors modbus_identity.py.
# ---------------------------------------------------------------------------

FC_READ_HOLDING_REGS = 0x03
FC_READ_DEVICE_ID = 0x2B
MEI_TYPE_DEVICE_ID = 0x0E
READ_ID_BASIC = 0x01

EXCEPTION_NAMES = {
    0x01: "ILLEGAL FUNCTION",
    0x02: "ILLEGAL DATA ADDRESS",
    0x03: "ILLEGAL DATA VALUE",
    0x04: "SLAVE DEVICE FAILURE",
    0x05: "ACKNOWLEDGE",
    0x06: "SLAVE DEVICE BUSY",
    0x08: "MEMORY PARITY ERROR",
    0x0A: "GATEWAY PATH UNAVAILABLE",
    0x0B: "GATEWAY TARGET DEVICE FAILED TO RESPOND",
}


class ModbusException(Exception):
    def __init__(self, function_code: int, exception_code: int):
        self.function_code = function_code
        self.exception_code = exception_code
        name = EXCEPTION_NAMES.get(exception_code, "UNKNOWN")
        super().__init__(f"fc=0x{function_code:02X} ex=0x{exception_code:02X} ({name})")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed early")
        data += chunk
    return data


def _send(sock: socket.socket, txn: int, unit: int, pdu: bytes) -> bytes:
    length = len(pdu) + 1  # +1 for unit byte
    mbap = struct.pack(">HHHB", txn, 0x0000, length, unit)
    sock.sendall(mbap + pdu)
    header = _recv_exact(sock, 7)
    r_txn, _proto, r_len, _unit = struct.unpack(">HHHB", header)
    if r_txn != txn:
        raise ValueError(f"txn mismatch: got {r_txn}, want {txn}")
    payload = _recv_exact(sock, r_len - 1)
    fc = payload[0]
    if fc & 0x80:
        ec = payload[1] if len(payload) > 1 else 0
        raise ModbusException(fc, ec)
    return payload


def read_holding_registers(sock: socket.socket, unit: int, start: int,
                           count: int, txn: int = 1) -> List[int]:
    if not (1 <= count <= 125):
        raise ValueError("count must be 1..125")
    pdu = struct.pack(">BHH", FC_READ_HOLDING_REGS, start, count)
    payload = _send(sock, txn, unit, pdu)
    if payload[0] != FC_READ_HOLDING_REGS:
        raise ValueError(f"unexpected fc=0x{payload[0]:02X}")
    byte_count = payload[1]
    reg_bytes = payload[2:2 + byte_count]
    if byte_count != count * 2 or len(reg_bytes) != byte_count:
        raise ValueError("truncated FC3 response")
    return list(struct.unpack(f">{count}H", reg_bytes))


def read_device_identity(sock: socket.socket, unit: int,
                         txn: int = 1) -> Dict[int, str]:
    """FC 43 / MEI 14, basic category. Returns {object_id: string}."""
    pdu = struct.pack(">BBBB", FC_READ_DEVICE_ID, MEI_TYPE_DEVICE_ID,
                      READ_ID_BASIC, 0x00)
    payload = _send(sock, txn, unit, pdu)
    if payload[0] != FC_READ_DEVICE_ID or payload[1] != MEI_TYPE_DEVICE_ID:
        raise ValueError("not an FC43/MEI14 response")
    n_objects = payload[6]
    cursor = 7
    out: Dict[int, str] = {}
    for _ in range(n_objects):
        obj_id = payload[cursor]
        obj_len = payload[cursor + 1]
        cursor += 2
        raw = payload[cursor:cursor + obj_len]
        cursor += obj_len
        try:
            out[obj_id] = raw.decode("utf-8")
        except UnicodeDecodeError:
            out[obj_id] = raw.hex()
    return out


def s16(u: int) -> int:
    """Unsigned 16-bit -> signed 16-bit (two's complement)."""
    return u - 0x10000 if u & 0x8000 else u


# ---------------------------------------------------------------------------
# Register maps - mirror ModbusMaps/*.md exactly.
# Each entry: (tag, address, scale, unit, signed, writable)
# ---------------------------------------------------------------------------

Reg = Tuple[str, int, float, str, bool, bool]

BMS_REGS: List[Reg] = [
    ("INLET_TEMP",    1, 10.0,  "C",   False, False),
    ("OUTLET_TEMP",   2, 10.0,  "C",   False, False),
    ("HUMIDITY",      3, 10.0,  "%RH", False, False),
    ("PRESSURE",      4, 10.0,  "kPa", False, False),
    ("DELTA_T",       5, 10.0,  "C",   False, False),
    ("SETPOINT",      6, 1.0,   "C",   False, True),
    ("WARN_TEMP",     7, 1.0,   "C",   False, True),
    ("CRIT_TEMP",     8, 1.0,   "C",   False, True),
]

EPMS_REGS: List[Reg] = [
    ("IT_LOAD",        1, 10.0,  "kW",    False, False),
    ("COOL_LOAD",      2, 10.0,  "kW",    False, False),
    ("UPS_OUTPUT",     3, 10.0,  "kW",    False, False),
    ("POWER_FACTOR",   4, 100.0, "",      False, False),
    ("VOLTAGE",        5, 10.0,  "V",     False, False),
    ("BATTERY_PCT",    6, 10.0,  "%",     False, False),
    ("PUE",            7, 100.0, "",      False, False),
    ("LOAD_PCT",       8, 10.0,  "%",     False, False),
    ("PHASE_A",        9, 10.0,  "kW",    False, False),
    ("PHASE_B",       10, 10.0,  "kW",    False, False),
    ("PHASE_C",       11, 10.0,  "kW",    False, False),
]

COOLING_REGS: List[Reg] = [
    ("CRAC1_CMD",      1, 1.0,   "",      False, True),
    ("CRAC2_CMD",      2, 1.0,   "",      False, True),
    ("CRAC3_CMD",      3, 1.0,   "",      False, True),
    ("ACTIVE_UNITS",   4, 1.0,   "",      False, False),
    ("INLET_TEMP_REF", 5, 10.0,  "C",     False, False),
    ("PID_ERROR",      6, 100.0, "C",     True,  False),
    ("PID_OUTPUT",     7, 100.0, "%",     True,  False),
    ("CAPACITY",       8, 10.0,  "%",     False, False),
    ("FLOW_RATE",      9, 100.0, "L/s",   False, False),
]


# ---------------------------------------------------------------------------
# Device state & background polling
# ---------------------------------------------------------------------------

@dataclass
class DeviceState:
    name: str                   # human label, e.g. "BMS"
    host: str
    port: int
    unit: int
    reg_map: List[Reg]
    read_start: int             # first register to read
    read_count: int             # number of registers to read
    identity: Dict[int, str] = field(default_factory=dict)
    values: Dict[int, int] = field(default_factory=dict)
    status: str = "INIT"        # INIT / ONLINE / OFFLINE / ERROR
    error: str = ""
    last_update: float = 0.0
    poll_count: int = 0
    error_count: int = 0


def identify_once(dev: DeviceState, timeout: float = 2.0) -> None:
    """Best-effort FC43 identity probe. Never raises."""
    try:
        with socket.create_connection((dev.host, dev.port), timeout=timeout) as s:
            s.settimeout(timeout)
            dev.identity = read_device_identity(s, dev.unit)
    except Exception:
        dev.identity = {}


def poll_loop(dev: DeviceState, stop_evt: threading.Event,
              pause_evt: threading.Event, interval: float,
              rescan_evt: threading.Event) -> None:
    """Continuously poll holding registers and update dev.values in place."""
    txn = 1
    while not stop_evt.is_set():
        if pause_evt.is_set():
            stop_evt.wait(0.2)
            continue
        if rescan_evt.is_set():
            identify_once(dev)

        txn = (txn % 0xFFFF) + 1
        try:
            with socket.create_connection((dev.host, dev.port), timeout=2.0) as s:
                s.settimeout(2.0)
                regs = read_holding_registers(
                    s, dev.unit, dev.read_start, dev.read_count, txn=txn
                )
            for i, v in enumerate(regs):
                dev.values[dev.read_start + i] = v
            dev.status = "ONLINE"
            dev.error = ""
            dev.last_update = time.time()
            dev.poll_count += 1
        except ModbusException as e:
            dev.status = "ERROR"
            dev.error = str(e)
            dev.error_count += 1
        except (socket.timeout, TimeoutError):
            dev.status = "OFFLINE"
            dev.error = "timeout"
            dev.error_count += 1
        except ConnectionRefusedError:
            dev.status = "OFFLINE"
            dev.error = "refused"
            dev.error_count += 1
        except (OSError, ConnectionError, ValueError) as e:
            dev.status = "OFFLINE"
            dev.error = f"{type(e).__name__}: {e}"
            dev.error_count += 1

        stop_evt.wait(interval)


# ---------------------------------------------------------------------------
# Curses UI
# ---------------------------------------------------------------------------

C_OK = 1     # green
C_BAD = 2    # red
C_TITLE = 3  # cyan bold
C_DIM = 4    # yellow
C_HEADER = 5 # magenta


def _init_colors() -> None:
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    curses.init_pair(C_OK, curses.COLOR_GREEN, bg)
    curses.init_pair(C_BAD, curses.COLOR_RED, bg)
    curses.init_pair(C_TITLE, curses.COLOR_CYAN, bg)
    curses.init_pair(C_DIM, curses.COLOR_YELLOW, bg)
    curses.init_pair(C_HEADER, curses.COLOR_MAGENTA, bg)


def _safe_addstr(win, y: int, x: int, text: str, attr: int = 0) -> None:
    """addstr that silently clips to window bounds."""
    try:
        max_y, max_x = win.getmaxyx()
        if y < 0 or y >= max_y or x >= max_x:
            return
        if x < 0:
            text = text[-x:]
            x = 0
        avail = max_x - x - 1
        if avail <= 0:
            return
        win.addstr(y, x, text[:avail], attr)
    except curses.error:
        pass


def _format_value(raw: Optional[int], scale: float, unit: str,
                  signed: bool) -> str:
    if raw is None:
        return "---"
    v = s16(raw) if signed else raw
    if scale == 1.0:
        return f"{int(v)} {unit}".strip()
    val = v / scale
    return f"{val:>8.2f} {unit}".strip()


def _draw_panel(win, top: int, left: int, width: int, height: int,
                dev: DeviceState) -> None:
    # Border
    try:
        sub = win.derwin(height, width, top, left)
        sub.box()
    except curses.error:
        return

    # Title row inside the box
    title = f" {dev.name} @ {dev.host}:{dev.port} u{dev.unit} "
    _safe_addstr(sub, 0, 2, title, curses.color_pair(C_TITLE) | curses.A_BOLD)

    # Identity line
    vendor = dev.identity.get(0x00, "?")
    product = dev.identity.get(0x03, dev.identity.get(0x01, "?"))
    rev = dev.identity.get(0x02, "?")
    ident = f"{vendor} / {product} / {rev}"
    _safe_addstr(sub, 1, 2, ident[: width - 4], curses.color_pair(C_HEADER))

    # Status line
    if dev.status == "ONLINE":
        stat_color = curses.color_pair(C_OK) | curses.A_BOLD
    elif dev.status == "INIT":
        stat_color = curses.color_pair(C_DIM)
    else:
        stat_color = curses.color_pair(C_BAD) | curses.A_BOLD
    age = (time.time() - dev.last_update) if dev.last_update else -1
    age_s = f"{age:4.1f}s" if age >= 0 else "  -  "
    stat_line = (
        f"[{dev.status:<7}] age={age_s}  polls={dev.poll_count}  "
        f"errs={dev.error_count}"
    )
    _safe_addstr(sub, 2, 2, stat_line, stat_color)
    if dev.error:
        _safe_addstr(sub, 3, 2, f"err: {dev.error}", curses.color_pair(C_BAD))

    # Header row
    hdr = f"  {'ADDR':>5} {'TAG':<15} {'VALUE':>16}  W"
    _safe_addstr(sub, 4, 2, hdr, curses.color_pair(C_HEADER) | curses.A_BOLD)
    _safe_addstr(sub, 5, 2, "  " + "-" * (width - 6),
                 curses.color_pair(C_HEADER))

    # Register rows
    row = 6
    for (tag, addr, scale, unit, signed, writable) in dev.reg_map:
        if row >= height - 1:
            break
        raw = dev.values.get(addr)
        val_s = _format_value(raw, scale, unit, signed)
        raw_s = f"0x{raw:04X}" if raw is not None else "  -- "
        marker = "W" if writable else " "
        line = f"  [{addr:>3}] {tag:<15} {val_s:>16}  {marker}"
        color = 0
        if dev.status == "ONLINE":
            color = curses.color_pair(C_OK)
        _safe_addstr(sub, row, 2, line, color)
        # Right-align raw hex in dim yellow if space permits
        if width > 52:
            _safe_addstr(sub, row, width - 10, raw_s,
                         curses.color_pair(C_DIM))
        row += 1


def ui_main(stdscr, devices: List[DeviceState],
            pause_evt: threading.Event,
            rescan_evt: threading.Event,
            stop_evt: threading.Event) -> None:
    curses.curs_set(0)
    stdscr.nodelay(True)
    stdscr.timeout(300)
    _init_colors()

    # Kick off an identity scan on startup
    rescan_evt.set()
    t0 = time.time()
    while time.time() - t0 < 2.5:
        if all(d.identity or d.status != "INIT" for d in devices):
            break
        time.sleep(0.1)
    rescan_evt.clear()

    # Focus filter: None = show all panels; otherwise a device name
    # ("BMS" / "EPMS" / "COOLING"). Switched via b/e/c; 'a' returns to all.
    focus: Optional[str] = None
    focus_keys = {
        ord('b'): "BMS",     ord('B'): "BMS",
        ord('e'): "EPMS",    ord('E'): "EPMS",
        ord('c'): "COOLING", ord('C'): "COOLING",
    }

    while not stop_evt.is_set():
        stdscr.erase()
        h, w = stdscr.getmaxyx()

        # Header bar
        banner = " CONSOLE SCADA -- Midwest OT Cybersecurity Summit 2026 "
        _safe_addstr(stdscr, 0, max(0, (w - len(banner)) // 2),
                     banner, curses.color_pair(C_TITLE) | curses.A_BOLD)
        clock = time.strftime("%Y-%m-%d %H:%M:%S")
        focus_tag = f"[focus: {focus}]" if focus else "[focus: ALL]"
        _safe_addstr(stdscr, 1, 2, f"{clock}  {focus_tag}",
                     curses.color_pair(C_DIM))
        hint = "q=quit  r=rescan  space=pause  b=BMS  e=EPMS  c=COOLING  a=ALL"
        if pause_evt.is_set():
            hint = "[PAUSED] " + hint
            _safe_addstr(stdscr, 1, max(0, w - len(hint) - 2), hint,
                         curses.color_pair(C_BAD) | curses.A_BOLD)
        else:
            _safe_addstr(stdscr, 1, max(0, w - len(hint) - 2), hint,
                         curses.color_pair(C_DIM))

        # Decide which devices to render based on focus
        visible = [d for d in devices if focus is None or d.name == focus]
        if not visible:  # stale focus somehow; fall back to all
            visible = devices
            focus = None

        # Layout: single device uses full area; otherwise side-by-side or stacked
        top = 3
        usable_h = h - top - 1
        panel_rows = max(len(d.reg_map) for d in visible) + 8

        if len(visible) == 1:
            _draw_panel(stdscr, top, 2, w - 4, usable_h, visible[0])
        elif (w >= 3 * 44) and (usable_h >= panel_rows):
            panel_w = (w - 4) // len(visible)
            for i, dev in enumerate(visible):
                left = 2 + i * panel_w
                _draw_panel(stdscr, top, left, panel_w,
                            min(panel_rows, usable_h), dev)
        else:
            panel_h = usable_h // len(visible)
            for i, dev in enumerate(visible):
                _draw_panel(stdscr, top + i * panel_h, 2,
                            w - 4, panel_h, dev)

        stdscr.refresh()

        # Input
        try:
            key = stdscr.getch()
        except curses.error:
            key = -1
        if key in (ord('q'), ord('Q'), 27):
            stop_evt.set()
            break
        elif key in (ord('r'), ord('R')):
            rescan_evt.set()
        elif key == ord(' '):
            if pause_evt.is_set():
                pause_evt.clear()
            else:
                pause_evt.set()
        elif key in focus_keys:
            focus = focus_keys[key]
        elif key in (ord('a'), ord('A')):
            focus = None
        elif key == curses.KEY_RESIZE:
            pass

        # Clear rescan latch after one cycle
        if rescan_evt.is_set():
            time.sleep(0.05)
            rescan_evt.clear()


# ---------------------------------------------------------------------------
# CLI / entrypoint
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="ncurses Console SCADA for the MOCS 2026 lab.",
    )
    p.add_argument("--bms-host", default="bms")
    p.add_argument("--bms-port", type=int, default=502)
    p.add_argument("--epms-host", default="epms")
    p.add_argument("--epms-port", type=int, default=502)
    p.add_argument("--cooling-host", default="cooling")
    p.add_argument("--cooling-port", type=int, default=502)
    p.add_argument("--unit", type=int, default=1,
                   help="Modbus unit ID for all devices (default 1)")
    p.add_argument("--interval", type=float, default=1.0,
                   help="Seconds between polls per device (min 0.2)")
    p.add_argument("--no-curses", action="store_true",
                   help="Do a one-shot scan + dump (no TUI). Useful for CI/smoke.")
    return p.parse_args()


def build_devices(args: argparse.Namespace) -> List[DeviceState]:
    return [
        DeviceState(
            name="BMS", host=args.bms_host, port=args.bms_port,
            unit=args.unit, reg_map=BMS_REGS,
            read_start=0, read_count=12,
        ),
        DeviceState(
            name="EPMS", host=args.epms_host, port=args.epms_port,
            unit=args.unit, reg_map=EPMS_REGS,
            read_start=0, read_count=12,
        ),
        DeviceState(
            name="COOLING", host=args.cooling_host, port=args.cooling_port,
            unit=args.unit, reg_map=COOLING_REGS,
            read_start=0, read_count=10,
        ),
    ]


def dump_once(devices: List[DeviceState]) -> None:
    """Plain-text one-shot scan. No curses."""
    for dev in devices:
        print(f"\n=== {dev.name}  {dev.host}:{dev.port}  unit={dev.unit} ===")
        identify_once(dev)
        if dev.identity:
            for oid in sorted(dev.identity):
                print(f"  ident[0x{oid:02X}] = {dev.identity[oid]!r}")
        else:
            print("  (identity unavailable)")
        try:
            with socket.create_connection((dev.host, dev.port), timeout=2.0) as s:
                s.settimeout(2.0)
                regs = read_holding_registers(
                    s, dev.unit, dev.read_start, dev.read_count
                )
            for i, v in enumerate(regs):
                dev.values[dev.read_start + i] = v
            for (tag, addr, scale, unit, signed, writable) in dev.reg_map:
                raw = dev.values.get(addr)
                val_s = _format_value(raw, scale, unit, signed)
                tag_s = f"{tag}{' (W)' if writable else ''}"
                raw_s = f"0x{raw:04X}" if raw is not None else "  -- "
                print(f"  HR[{addr:>3}] {tag_s:<18} raw={raw_s}  {val_s}")
        except Exception as e:
            print(f"  POLL ERROR: {type(e).__name__}: {e}")


def main() -> int:
    args = parse_args()
    args.interval = max(0.2, float(args.interval))
    devices = build_devices(args)

    if args.no_curses:
        dump_once(devices)
        return 0

    stop_evt = threading.Event()
    pause_evt = threading.Event()
    rescan_evt = threading.Event()

    threads: List[threading.Thread] = []
    for dev in devices:
        t = threading.Thread(
            target=poll_loop,
            args=(dev, stop_evt, pause_evt, args.interval, rescan_evt),
            daemon=True,
            name=f"poll-{dev.name}",
        )
        t.start()
        threads.append(t)

    try:
        curses.wrapper(ui_main, devices, pause_evt, rescan_evt, stop_evt)
    finally:
        stop_evt.set()
        for t in threads:
            t.join(timeout=1.5)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
