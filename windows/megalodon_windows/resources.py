"""Whole-PC processor and memory readings for the desktop. Read-only counters."""
import ctypes as c
import sys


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
