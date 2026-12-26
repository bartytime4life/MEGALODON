"""Whole-PC processor and memory readings for the desktop. Read-only counters."""
import ctypes as c
from functools import lru_cache
import os
import sys
import time


class Memory(c.Structure):
    _fields_ = [("length", c.c_uint32), ("load", c.c_uint32), ("total", c.c_uint64), ("available", c.c_uint64),
                ("page_total", c.c_uint64), ("page_free", c.c_uint64), ("virtual_total", c.c_uint64),
                ("virtual_free", c.c_uint64), ("extended", c.c_uint64)]


def busy_percent(before, after):
    """Kernel time already includes idle time on Windows."""
    if before is None:
        return None
    idle, kernel, user = (b - a for a, b in zip(before, after, strict=True))
    total = kernel + user
    if min(idle, kernel, user) < 0 or total <= 0 or idle > total:
        return None
    return round(100 * (total - idle) / total, 1)


class Resources:
    def __init__(self):
        self.before = None
        self.kernel = c.WinDLL("kernel32.dll", winmode=0x800) if sys.platform == "win32" else None

    def sample(self):
        if self.kernel is None:
            return dict(cpu=None, memory_used=None, memory_total=None)
        times = [c.c_uint64() for _ in range(3)]
        cpu = None
        if self.kernel.GetSystemTimes(*(c.byref(t) for t in times)):
            now = tuple(t.value for t in times)
            cpu, self.before = busy_percent(self.before, now), now
        else:
            self.before = None
        memory = Memory(length=c.sizeof(Memory))
        known = self.kernel.GlobalMemoryStatusEx(c.byref(memory))
        return dict(cpu=cpu, memory_used=memory.total - memory.available if known else None,
                    memory_total=memory.total if known else None)


class ProcessMemory(c.Structure):
    """Windows PROCESS_MEMORY_COUNTERS_EX, including private committed bytes."""
    _fields_ = [("cb", c.c_uint32), ("faults", c.c_uint32)] + [
        (name, c.c_size_t) for name in (
            "peak_ws", "working_set", "peak_paged", "paged", "peak_nonpaged",
            "nonpaged", "pagefile", "peak_pagefile", "private",
        )
    ]


@lru_cache(maxsize=1)
def _process_kernel():
    return c.WinDLL("kernel32.dll", winmode=0x800)


def process_counters(handle):
    """Borrow the desktop or owned child's handle. Never enumerate or open processes."""
    kernel = _process_kernel()
    handle = c.c_void_p(handle)
    created, exited, system, user = (c.c_uint64() for _ in range(4))
    ok = kernel.GetProcessTimes(handle, c.byref(created), c.byref(exited),
                                c.byref(system), c.byref(user))
    seconds = (system.value + user.value) / 10_000_000 if ok else None
    mem = ProcessMemory(cb=c.sizeof(ProcessMemory))
    if kernel.K32GetProcessMemoryInfo(handle, c.byref(mem), mem.cb):
        return seconds, mem.working_set, mem.private
    return seconds, None, None


class ProcessProfile:
    """Two fixed slots sampled by the existing desktop worker. No event data."""
    def __init__(self):
        self.previous = {}

    def sample(self, child):
        rows = {}
        for key, owner in (("desktop", ProcessProfile), ("inspection", child)):
            last = self.previous.pop(key, None)
            if owner is None:
                continue
            try:
                handle = -1 if owner is ProcessProfile else int(owner._handle)
                seconds, resident, private = process_counters(handle)
                now = time.monotonic()
                cores = percent = None
                if seconds is not None:
                    self.previous[key] = (owner, now, seconds)
                    if last and last[0] is owner and now > last[1] and seconds >= last[2]:
                        used = (seconds - last[2]) / (now - last[1])
                        count = os.cpu_count()
                        cores = round(used, 3)
                        if count and used <= count:
                            percent = round(100 * used / count, 2)
                rows[key] = dict(cores=cores, cpu=percent, resident=resident, private=private)
            except Exception:
                # Optional diagnostics must never pause inspection or reuse stale values.
                self.previous.pop(key, None)
                rows[key] = None
        return rows


def firewall_profiles():
    """Local profile switches. A group policy can still override them."""
    if sys.platform != "win32":
        return {}
    import winreg
    base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    result = {}
    for name, key in (("Domain", "DomainProfile"), ("Private", "StandardProfile"), ("Public", "PublicProfile")):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "\\" + key) as handle:
                result[name] = winreg.QueryValueEx(handle, "EnableFirewall")[0] == 1
        except OSError:
            result[name] = None
    return result
