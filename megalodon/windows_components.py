"""One-shot local Windows records. Never enumerate files, remote hosts or device IDs."""

import ctypes as ct
import re
import time

from . import execution_boundary

_UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
_CLASSES = frozenset("Display System Net Bluetooth SCSIAdapter HDC DiskDrive MEDIA USB USBDevice "
                     "HIDClass Keyboard Mouse Camera Monitor Processor Firmware Battery SecurityDevices".split())
_D, _P = ct.c_uint32, ct.c_void_p


class _Info(ct.Structure):
    _fields_ = [("size", _D), ("guid", _D * 4), ("instance", _D), ("reserved", ct.c_size_t)]


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = args, result
    return fn


def _library(name):
    return ct.WinDLL(name, use_last_error=True, winmode=0x800)  # System32 only


def _reader():
    get = _bind(_library("advapi32.dll"), "RegGetValueW", _D, _P, _P, ct.c_wchar_p, _D, _P, _P, _P)

    def read(key, field):
        buf = ct.create_unicode_buffer(128)
        size = _D(ct.sizeof(buf))
        result = get(int(key), None, field, 2, None, buf, ct.byref(size))  # REG_SZ
        if result == 2:
            return ""
        if result:
            raise OSError
        return buf.value.strip()

    return read


def _safe(value, limit):
    return (0 < len(value) <= limit and re.fullmatch(r"[A-Za-z0-9 ._+()&,/-]+", value)
            and not re.search(r"[/]{2}|[A-Fa-f0-9]{16,}", value))


def _field(read, key, name, limit):
    try:
        value = read(key, name)
    except OSError:
        return "?"
    return value if _safe(value, limit) else "?"


def applications():
    execution_boundary.require_effects_allowed()
    import winreg

    read = _reader()
    deadline = time.monotonic() + 2
    rows, partial, opened = {}, False, False
    for root, scope, view, flag in (
        (winreg.HKEY_LOCAL_MACHINE, "Machine", "64", winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, "Machine", "32", winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, "User", "Shared", 0),
    ):
        try:
            with winreg.OpenKey(root, _UNINSTALL, 0, winreg.KEY_READ | flag) as parent:
                count = winreg.QueryInfoKey(parent)[0]
                opened = True
                partial |= count > 1024
                for i in range(min(count, 1024)):
                    if len(rows) >= 512 or time.monotonic() >= deadline:
                        return [True, sorted(rows.values())]
                    try:
                        name = winreg.EnumKey(parent, i)
                        with winreg.OpenKey(parent, name, 0, winreg.KEY_READ | flag) as key:
                            title = read(key, "DisplayName")
                            if not _safe(title, 80):
                                partial = True
                                continue
                            row = [title, _field(read, key, "Publisher", 48),
                                   _field(read, key, "DisplayVersion", 32), scope, view]
                            rows.setdefault(tuple(s.lower() for s in row), row)
                    except OSError:
                        partial = True
        except OSError:
            partial = True
    if not opened:
        raise OSError
    return [partial, sorted(rows.values())]


def memory():
    execution_boundary.require_effects_allowed()
    installed = _bind(_library("kernel32.dll"), "GetPhysicallyInstalledSystemMemory", _D, _P)
    kib = ct.c_uint64()
    if installed(ct.byref(kib)) and 0 < kib.value < 2**53:
        return [kib.value]
    return None


def _bindings():
    api = _library("setupapi.dll")
    return (
        _bind(api, "SetupDiGetClassDevsW", _P, _P, _P, _P, _D),
        _bind(api, "SetupDiDestroyDeviceInfoList", _D, _P),
        _bind(api, "SetupDiEnumDeviceInfo", _D, _P, _D, _P),
        _bind(api, "SetupDiGetDeviceRegistryPropertyW", _D, _P, _P, _D, _P, _P, _D, _P),
        _bind(api, "SetupDiOpenDevRegKey", _P, _P, _P, _D, _D, _D, _D),
        _bind(_library("cfgmgr32.dll"), "CM_Get_DevNode_Status", _D, _P, _P, _D, _D),
    )


def _state(status, instance):
    flags, problem = _D(), _D()
    if status(ct.byref(flags), ct.byref(problem), instance, 0):
        return "UNKNOWN"
    if flags.value & 0x400:  # DN_HAS_PROBLEM
        return "DISABLED" if problem.value == 22 else "PROBLEM"
    return "STARTED" if flags.value & 8 else "PRESENT"


def devices():
    execution_boundary.require_effects_allowed()
    import winreg

    create, destroy, enum, prop, driver, status = _bindings()
    read = _reader()
    deadline = time.monotonic() + 2
    handle = create(None, None, None, 6)  # DIGCF_PRESENT | DIGCF_ALLCLASSES
    if handle in (None, _P(-1).value):
        raise OSError
    rows = []
    partial = False
    try:
        info = _Info(ct.sizeof(_Info))
        ref = ct.byref(info)

        def field(index):
            buf, kind = ct.create_unicode_buffer(128), _D()
            if prop(handle, ref, index, ct.byref(kind), buf, ct.sizeof(buf), None) and kind.value == 1:
                return buf.value.strip()
            return ""

        for i in range(1024):
            if time.monotonic() >= deadline or len(rows) >= 256:
                return [True, sorted(rows)]
            if not enum(handle, i, ref):
                if ct.get_last_error() != 259:  # ERROR_NO_MORE_ITEMS
                    raise OSError
                return [partial, sorted(rows)]
            group = field(7)  # SPDRP_CLASS
            if group not in _CLASSES:
                partial |= not group
                continue
            title = field(0)  # SPDRP_DEVICEDESC, never friendly name
            if not _safe(title, 80):
                title = "?"
                partial = True
            values = ["?"] * 3
            key = driver(handle, ref, 1, 0, 2, 1)  # global driver key, query value only
            if key not in (None, _P(-1).value):
                try:
                    values = [_field(read, key, k, n) for k, n in
                              (("ProviderName", 48), ("DriverVersion", 32), ("DriverDate", 16))]
                finally:
                    winreg.CloseKey(key)
            rows.append([group, title, *values, _state(status, info.instance)])
        return [True, sorted(rows)]
    finally:
        destroy(handle)


# Optional one-shot projections. Never serialize provider objects or error text.
_HARDWARE = r"""
$ErrorActionPreference = 'Stop'
$ram = @(CimCmdlets\Get-CimInstance -ClassName Win32_PhysicalMemory -Property Capacity,ConfiguredClockSpeed |
    Select-Object -First 33)
$disks = @(CimCmdlets\Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_PhysicalDisk -Property Size,BusType,MediaType |
    Select-Object -First 33)
[Console]::WriteLine(('{0}|{1}' -f $ram.Count,$disks.Count))
foreach ($r in $ram) {
    [Console]::WriteLine(('{0}|{1}' -f [uint64]$r.Capacity,[uint32]$r.ConfiguredClockSpeed))
}
foreach ($d in $disks) {
    [Console]::WriteLine(('{0}|{1}|{2}' -f [uint64]$d.Size,[uint16]$d.BusType,[uint16]$d.MediaType))
}
"""


def hardware(raw):
    if len(raw) > 4096:
        raise ValueError
    header, *lines = raw.decode("ascii").splitlines()
    if not re.fullmatch(r"[0-9]{1,2}\|[0-9]{1,2}", header):
        raise ValueError
    modules, disks = map(int, header.split("|"))
    if max(modules, disks) > 33 or len(lines) != modules + disks:
        raise ValueError
    rows = []
    for i, line in enumerate(lines):
        if not re.fullmatch(r"[0-9]{1,16}\|[0-9]{1,5}" + (r"\|[0-9]{1,5}" if i >= modules else ""), line):
            raise ValueError
        size, *fields = map(int, line.split("|"))
        if size >= 2**53 or max(fields) > 65535:
            raise ValueError
        rows.append([size, *fields])
    return [max(modules, disks) > 32, rows[:min(32, modules)], rows[modules:modules + 32]]


def firmware():
    execution_boundary.require_effects_allowed()
    kind = _D()
    if _bind(_library("kernel32.dll"), "GetFirmwareType", _D, _P)(ct.byref(kind)):
        return {1: ["BIOS"], 2: ["UEFI"]}.get(kind.value)
    return None


def process_sample():
    """Current Python process only. No process list or file names."""
    execution_boundary.require_effects_allowed()
    kernel = _library("kernel32.dll")
    process = _bind(kernel, "GetCurrentProcess", _P)()
    io = (ct.c_uint64 * 6)()

    class Memory(ct.Structure):
        _fields_ = [("size", _D), ("faults", _D), ("peak", ct.c_size_t), ("rest", ct.c_size_t * 7)]

    mem = Memory(ct.sizeof(Memory))
    if not _bind(kernel, "GetProcessIoCounters", _D, _P, _P)(process, ct.byref(io)):
        return None
    if not _bind(kernel, "K32GetProcessMemoryInfo", _D, _P, _P, _D)(process, ct.byref(mem), mem.size):
        return None
    return io[3], io[4], mem.peak
