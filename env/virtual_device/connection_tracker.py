import threading
import logging

from pymodbus.server.async_io import ModbusTcpServer

log = logging.getLogger(__name__)


class ConnectionTracker:
    def __init__(self):
        self._count = 0
        self._lock = threading.Lock()

    def increment(self):
        with self._lock:
            self._count += 1
            count = self._count
        log.info(f"Modbus client connected. Active connections: {count}")

    def decrement(self):
        with self._lock:
            self._count = max(0, self._count - 1)
            count = self._count
        log.info(f"Modbus client disconnected. Active connections: {count}")

    @property
    def count(self):
        with self._lock:
            return self._count


_tracker = ConnectionTracker()


def get_connection_count() -> int:
    return _tracker.count


def _install_tracking() -> None:
    """Patch ModbusTcpServer.callback_new_connection at class level to wrap each
    connection handler's lifecycle callbacks. Called once at module import time."""
    original = ModbusTcpServer.callback_new_connection

    def tracked_callback_new_connection(self):
        handler = original(self)
        tracker = _tracker

        original_connected = handler.callback_connected
        original_disconnected = handler.callback_disconnected

        def tracked_connected():
            original_connected()
            tracker.increment()

        def tracked_disconnected(exc):
            original_disconnected(exc)
            tracker.decrement()

        handler.callback_connected = tracked_connected
        handler.callback_disconnected = tracked_disconnected
        return handler

    ModbusTcpServer.callback_new_connection = tracked_callback_new_connection


_install_tracking()
