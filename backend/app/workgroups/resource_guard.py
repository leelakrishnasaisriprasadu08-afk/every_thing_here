"""RAM-Aware Resource Guard for safe parallel local + cloud model scheduling."""

from contextlib import contextmanager
import ctypes
import os
import sys
import threading


def get_available_ram_mb() -> int:
    """Return available physical RAM in MB without external dependencies."""
    if sys.platform == "win32":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return int(stat.ullAvailPhys // (1024 * 1024))
    elif os.path.exists("/proc/meminfo"):
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    kb = int(line.split()[1])
                    return kb // 1024
    return 4096  # Conservative fallback


class LocalRAMGuard:
    """Bounds concurrent local model executions to prevent OOM crashes."""

    def __init__(self, max_local_slots: int | None = None) -> None:
        self._override_slots = max_local_slots
        self._lock = threading.Lock()
        self._semaphore = threading.Semaphore(self.max_slots)

    @property
    def max_slots(self) -> int:
        if self._override_slots is not None:
            return max(1, self._override_slots)
        avail_mb = get_available_ram_mb()
        return 2 if avail_mb > 12288 else 1

    @contextmanager
    def acquire_local_slot(self):
        self._semaphore.acquire()
        try:
            yield
        finally:
            self._semaphore.release()


local_ram_guard = LocalRAMGuard()
