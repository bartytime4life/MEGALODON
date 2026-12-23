"""Read-only IP Helper snapshots. No packet capture, DNS lookups or elevation."""
from __future__ import annotations

import ctypes as c
import ipaddress
import ntpath
import socket
import struct
import sys
import unicodedata
from dataclasses import dataclass

from megalodon.execution_boundary import require_effects_allowed

U32, U64 = c.c_uint32, c.c_uint64
PVOID = c.c_void_p
TCP_STATES = ("Unknown", "Closed", "Listening", "SYN sent", "SYN received",
              "Established", "FIN wait 1", "FIN wait 2", "Close wait", "Closing",
              "Last ACK", "Time wait", "Deleting")
# MIB_*ROW_OWNER_PID. Byte strings retain network byte order. The high
# two bytes of a four-byte port field are undefined and must be ignored.
TABLES = {
    "TCPv4": (socket.AF_INET, 5, struct.Struct("<I4s2s2x4s2s2xI")),
    "TCPv6": (socket.AF_INET6, 5, struct.Struct("<16s4s2s2x16s4s2s2xII")),
    "UDPv4": (socket.AF_INET, 1, struct.Struct("<4s2s2xI")),
    "UDPv6": (socket.AF_INET6, 1, struct.Struct("<16s4s2s2xI")),
}


@dataclass(frozen=True, slots=True)
class Endpoint:
    proto: str
    host: str
    port: int
    remote: str
    peer_port: int
    state: str
    pid: int


@dataclass(frozen=True, slots=True)
class Adapter:
    key: int
    name: str
    received: int
    sent: int
    physical: bool


@dataclass(slots=True)
class Snapshot:
    endpoints: list[Endpoint]
    programs: dict[int, str]
    adapters: list[Adapter]
    gaps: tuple[str, ...] = ()


class IfRow(c.Structure):
    # Windows SDK netioapi.h MIB_IF_ROW2. Keep the complete stride, including
    # counters we do not use, so subsequent rows are correctly aligned.
    _fields_ = [
        ("luid", U64), ("index", U32), ("guid", c.c_ubyte * 16),
        ("alias", c.c_wchar * 257), ("description", c.c_wchar * 257),
        ("addr_len", U32), ("addresses", c.c_ubyte * 64),
        ("mtu", U32), ("kind", U32), ("media", U32 * 5),
        ("flags", c.c_ubyte), ("status", U32), ("admin", U32), ("connected", U32),
        ("network", c.c_ubyte * 16), ("connection", U32), ("speeds", U64 * 2),
        ("rx", U64), ("rx_other", U64 * 8), ("tx", U64), ("tx_other", U64 * 8),
    ]


class IfTable(c.Structure):
    _fields_ = [("count", U32), ("first", IfRow)]


def clean(value):
    return "".join(ch if ch.isprintable() and unicodedata.category(ch) != "Cf"
                   else "?" for ch in value)[:256]


def address(raw, scope=b""):
    host = ipaddress.ip_address(raw)
    zone = int.from_bytes(scope, "big")
    return str(host) + (f"%{zone}" if zone else "")


def parse_table(kind, data):
    layout = TABLES[kind][2]
    if len(data) < 4:
        raise ValueError("Missing table count")
    count, = struct.unpack_from("<I", data)
    if count > 65536 or 4 + layout.size * count > len(data):
        raise ValueError("Invalid endpoint table length")
    result = []
    for i in range(count):
        row = layout.unpack_from(data, 4 + layout.size * i)
        zone = peer_zone = b""
        if kind == "TCPv4":
            state, host, port, peer, rport, pid = row
        elif kind == "TCPv6":
            host, zone, port, peer, peer_zone, rport, state, pid = row
        else:
            if kind == "UDPv4":
                host, port, pid = row
            else:
                host, zone, port, pid = row
            result.append(Endpoint(kind, address(host, zone), int.from_bytes(port, "big"),
                                   "", 0, "Bound", pid))
            continue
        # A listener has no remote endpoint. The fields are undefined.
        result.append(Endpoint(kind, address(host, zone), int.from_bytes(port, "big"),
                               address(peer, peer_zone) if state != 2 else "",
                               int.from_bytes(rport, "big") if state != 2 else 0,
                               TCP_STATES[state] if state < len(TCP_STATES) else "Unknown", pid))
    return result


def read_table(query, kind):
    family, table_class, _ = TABLES[kind]
    size = U32()
    buffer = None
    for _ in range(5):
        status = query(buffer, c.byref(size), False, family, table_class, 0)
        if status == 0 and buffer is not None:
            return parse_table(kind, buffer)
        if status != 122 or not 4 <= size.value <= 8 * 1024 * 1024:
            raise OSError(status, "Cannot read IP Helper table")
        # The number of endpoints can change between size and data calls.
        buffer = c.create_string_buffer(size.value)
    raise OSError("Endpoint table changed repeatedly")


class WindowsSource:
    def __init__(self):
        require_effects_allowed()
        if sys.platform != "win32" or c.sizeof(PVOID) != 8:
            raise OSError("Windows x64 is required")
        if (c.sizeof(IfRow), IfRow.rx.offset, IfRow.tx.offset, IfTable.first.offset) != (1352, 1208, 1280, 8):
            raise OSError("Unexpected Windows table layout")
        ip = c.WinDLL("iphlpapi.dll", winmode=0x800)
        kernel = c.WinDLL("kernel32.dll", winmode=0x800)
        self.tcp, self.udp = ip.GetExtendedTcpTable, ip.GetExtendedUdpTable
        for query in (self.tcp, self.udp):
            query.argtypes = [PVOID, c.POINTER(U32), c.c_int, U32, c.c_int, U32]
            query.restype = U32
        self.get_if, self.free = ip.GetIfTable2, ip.FreeMibTable
        self.get_if.argtypes, self.get_if.restype = [c.POINTER(PVOID)], U32
        self.free.argtypes, self.free.restype = [PVOID], None
        self.open, self.image, self.close = kernel.OpenProcess, kernel.QueryFullProcessImageNameW, kernel.CloseHandle
        self.open.argtypes, self.open.restype = [U32, c.c_int, U32], PVOID
        self.image.argtypes, self.image.restype = [PVOID, U32, c.c_wchar_p, c.POINTER(U32)], c.c_int
        self.close.argtypes, self.close.restype = [PVOID], c.c_int

    def program(self, pid):
        if pid in (0, 4):
            return "System" if pid == 4 else ""
        handle = self.open(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ""
        try:
            size = U32(2048)
            path = c.create_unicode_buffer(size.value)
            if self.image(handle, 0, path, c.byref(size)):
                return clean(ntpath.basename(path.value))
            return ""
        finally:
            self.close(handle)

    def adapters(self):
        ptr = PVOID()
        status = self.get_if(c.byref(ptr))
        if status or not ptr.value:
            raise OSError(status, "Cannot read adapter counters")
        try:
            count = U32.from_address(ptr.value).value
            if count > 8192:
                raise ValueError("Adapter table limit")
            rows = (IfRow * count).from_address(ptr.value + IfTable.first.offset)
            # Up, non-loopback interfaces. Do not add virtual adapter rates
            # to physical rates, which can count the same traffic twice.
            return [Adapter(r.luid, clean(r.alias) or f"Interface {r.index}",
                            r.rx, r.tx, bool(r.flags & 1)) for r in rows
                    if r.status == 1 and r.kind != 24 and not (r.flags & 2)]
        finally:
            self.free(ptr)

    def sample(self):
        require_effects_allowed()
        rows, gaps, apps = [], [], {}
        for kind in TABLES:
            try:
                rows.extend(read_table(self.tcp if kind.startswith("TCP") else self.udp, kind))
            except (OSError, ValueError):
                gaps.append(kind)
        try:
            interfaces = self.adapters()
        except (OSError, ValueError):
            interfaces = []
            gaps.append("adapter counters")
        for pid in dict.fromkeys(r.pid for r in rows):
            if len(apps) >= 2048:
                gaps.append("process limit")
                break
            apps[pid] = self.program(pid)
        return Snapshot(rows, apps, interfaces, tuple(gaps))
