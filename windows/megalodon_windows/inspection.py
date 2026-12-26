"""Suricata IDS for an explicitly selected Windows adapter. Never an inline filter."""
from __future__ import annotations

from collections import deque
import ctypes as ct
from ctypes import wintypes as wt
from datetime import datetime
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
import tempfile
import time
import uuid

from megalodon.execution_boundary import require_effects_allowed

ENGINE = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Suricata" / "suricata.exe"
ENGINE_HASH = "0743bfbe436cb60ee183897c7649928daa62e355ae718754a5d21a4a8acae47d"
ROOT = Path(sys.prefix).resolve().parent.parent / "inspection"
BOOT_ROOT = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "MEGALODON Boot Monitor"
POLICY = """
stats:
  enabled: yes
  interval: 5
heartbeat:
  output-flush-interval: 2
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: sensor.json
      buffer-size: 0
      metadata: no
      types:
        - alert:
            metadata: no
            payload: no
            payload-printable: no
            packet: no
            http-body: no
            http-body-printable: no
            websocket-payload: no
            tagged-packets: no
        - stats:
            totals: yes
            threads: no
            deltas: no
logging:
  default-log-level: notice
  outputs:
  - console:
      enabled: yes
pcap:
  - interface: default
    promisc: no
    snaplen: 65535
    checksum-checks: auto
    threads: 1
pcap-file:
  checksum-checks: auto
unix-command:
  enabled: no
security:
  lua:
    allow-rules: false
coredump:
  max-dump: 0
stream:
  memcap: 64mb
  reassembly:
    memcap: 256mb
    depth: 1mb
detect:
  profile: medium
  sgh-mpm-context: auto
"""


def regular(path):
    return path.is_file() and not path.is_symlink() and not path.is_junction()


def digest(path):
    with path.open("rb") as fp:
        return sha256(fp.read()).hexdigest()

def inspection_rules():
    """Prefer the protected daily snapshot when the boot monitor is installed."""
    for pointer in (BOOT_ROOT / "current.json", BOOT_ROOT / "current.json.previous"):
        try:
            if not regular(pointer) or pointer.stat().st_size > 65536:
                continue
            data = json.loads(pointer.read_text(encoding="utf-8"))
            if not re.fullmatch(r"[a-f0-9]{32}", data["generation"]):
                continue
            folder = BOOT_ROOT / "snapshots" / data["generation"]
            rules = folder / "active.rules"
            if folder.is_symlink() or folder.is_junction() or not regular(rules):
                continue
            if digest(rules) == data["rulesHash"].lower():
                return rules
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
    rules, manifest = ROOT / "active.rules", ROOT / "rules.json"
    if not regular(rules) or not regular(manifest) or digest(rules) != json.loads(manifest.read_text())["sha256"]:
        raise ValueError("Recheck inspection rules")
    return rules


def check_engine():
    if not regular(ENGINE) or digest(ENGINE) != ENGINE_HASH:
        raise ValueError("Expected the verified Suricata 8.0.9 Windows engine")


def make_config(folder, homes):
    # Reuse the vendor's address group definitions and protocol parsers.
    # Only the output block above is used. No PCAP, flow, DNS or body logs.
    base = (ENGINE.parent / "suricata.yaml").read_text(encoding="utf-8")
    def section(key):
        part = base.split("\n" + key + ":\n", 1)[1]
        return key + ":\n" + re.split(r"(?m)^[a-zA-Z0-9-]+:", part, maxsplit=1)[0]
    hosts = sorted(set(str(ipaddress.ip_address(h)) for h in homes))
    if not hosts:
        raise ValueError("No local addresses on this adapter")
    groups = re.sub(r"(?m)^    HOME_NET:.*$", '    HOME_NET: "[' + ",".join(hosts) + ']"', section("vars"))
    config = '%YAML 1.1\n---\nsuricata-version: "8.0"\n' + groups + POLICY + section("app-layer")
    for key, filename in (("classification-file", "classification.config"),
                          ("reference-config-file", "reference.config")):
        config += f'\n{key}: "{(ENGINE.parent / filename).as_posix()}"\n'
    path = folder / "sensor.yaml"
    path.write_text(config, encoding="utf-8")
    return path


def adapter_info(luid):
    """Use the adapter LUID already selected in the monitor. No name guessing."""
    api = ct.WinDLL("iphlpapi.dll", winmode=0x800)
    guid = (ct.c_ubyte * 16)()
    if api.ConvertInterfaceLuidToGuid(ct.byref(ct.c_uint64(luid)), ct.byref(guid)):
        raise OSError("Adapter no longer available")
    # MIB_UNICASTIPADDRESS_ROW has a SOCKADDR_INET, LUID, index, origin,
    # lifetimes, prefix, source flag, DAD state, scope and creation time.
    class Row(ct.Structure):
        _fields_ = [("addr", ct.c_ubyte * 28), ("id", ct.c_uint64),
                    ("fields", ct.c_uint32 * 5), ("prefix", ct.c_uint8),
                    ("skip", ct.c_uint8), ("dad", ct.c_uint32), ("scope", ct.c_uint32),
                    ("created", ct.c_int64)]
    p = ct.c_void_p()
    if ct.sizeof(Row) != 80 or api.GetUnicastIpAddressTable(0, ct.byref(p)) or not p.value:
        raise OSError("Adapter address query failed")
    hosts = []
    try:
        count = ct.c_uint32.from_address(p.value).value
        if count > 16384:
            raise ValueError("Too many local addresses")
        for row in (Row * count).from_address(p.value + 8):
            family = int.from_bytes(row.addr[:2], "little")
            if row.id == luid and family in (2, 23) and row.dad in (3, 4):
                address = ipaddress.ip_address(bytes(row.addr[4:8] if family == 2 else row.addr[8:24]))
                if not address.is_loopback and not address.is_unspecified:
                    hosts.append(str(address))
    finally:
        api.FreeMibTable(p)
    device = "\\Device\\NPF_{" + str(uuid.UUID(bytes_le=bytes(guid))).upper() + "}"
    return device, hosts


def command(folder, rules, hosts):
    return [str(ENGINE), "-c", str(make_config(folder, hosts)), "-S", str(rules),
            "-l", str(folder), "--init-errors-fatal", "--runmode", "single"]


def bind_job(process):
    """Close the sensor with the UI even after an unexpected parent exit."""
    kernel = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    kernel.CreateJobObjectW.restype = wt.HANDLE
    kernel.SetInformationJobObject.argtypes = (wt.HANDLE, wt.INT, wt.LPVOID, wt.DWORD)
    kernel.AssignProcessToJobObject.argtypes = (wt.HANDLE, wt.HANDLE)
    kernel.CloseHandle.argtypes = (wt.HANDLE,)
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ct.WinError(ct.get_last_error())
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION on 64-bit Windows.
    limits = ct.create_string_buffer(144)
    ct.c_uint32.from_buffer(limits, 16).value = 0x2000  # KILL_ON_JOB_CLOSE
    if not kernel.SetInformationJobObject(job, 9, limits, ct.sizeof(limits)) or not kernel.AssignProcessToJobObject(job, int(process._handle)):
        code = ct.get_last_error()
        kernel.CloseHandle(job)
        raise ct.WinError(code)
    return lambda: kernel.CloseHandle(job)


class Events:
    def __init__(self):
        self.rows = deque(maxlen=250)
        # Parallel, session-local metadata. No second log or additional endpoint fields.
        self.ssh = deque(maxlen=self.rows.maxlen)
        self.clock_issue = False
        self.previous = None
        self.healthy_since = self.last_stats_epoch = None
        self.unclassified_ssh = False
        self.packets = self.drops = None
        self.alerts = 0
        self.last = None
        self.offset = 0

    def accept(self, record):
        kind = record.get("event_type")
        if kind == "stats":
            stats = record["stats"]
            old_packets = self.packets
            self.packets = int(stats["decoder"]["pkts"])
            self.drops = stats.get("capture", {}).get("kernel_drops")
            self.last_stats_epoch = self.observe_clock(record.get("timestamp"))
            tick = time.monotonic()
            if (type(self.drops) is not int or self.drops != 0 or old_packets is None
                    or self.packets <= old_packets or tick - self.last > 25):
                self.healthy_since = None
            elif self.healthy_since is None:
                self.healthy_since = tick
            self.last = tick
        elif kind == "alert":
            alert = record["alert"]
            # Strict projection. Do not import payload, flow, hostname or URL fields.
            title = "".join(c for c in alert["signature"][:155] if c.isprintable())
            epoch = self.observe_clock(record.get("timestamp"))
            stamp = "Unknown" if epoch is None else datetime.fromtimestamp(epoch).strftime("%H:%M:%S")
            sid = alert["signature_id"]
            if type(sid) is not int or not 1 <= sid <= 4294967295:
                raise ValueError("Invalid signature")
            pair = []
            for key in ("src_ip", "dest_ip"):
                value = record[key]
                if not isinstance(value, str) or len(value) > 45 or "%" in value:
                    raise ValueError("Invalid address")
                pair.append(str(ipaddress.ip_address(value)))
            rev, level = alert.get("rev"), alert.get("severity")
            match = (sid == 2001219 and type(alert.get("gid")) is int and alert["gid"] == 1
                     and type(rev) is int and 0 < rev <= 4294967295
                     and type(level) is int and level in (1, 2, 3)
                     and record.get("proto") == "TCP" and type(record.get("dest_port")) is int
                     and record["dest_port"] == 22)
            if sid == 2001219 and not match:
                self.unclassified_ssh = True
            self.alerts += 1
            self.rows.appendleft((stamp, "Alert", f"SID {sid}", title, *pair))
            self.ssh.appendleft((rev, level, epoch) if match else None)

    def observe_clock(self, value):
        """Compare absolute sensor time with receipt. Never guess a zone or repair a clock."""
        try:
            if not isinstance(value, str) or len(value) > 48:
                raise ValueError
            dt = datetime.fromisoformat(value)
            if dt.tzinfo is None or not 1970 <= dt.year <= 9998:
                raise ValueError
            epoch = dt.timestamp()
            wall, tick = time.time(), time.monotonic()
            if abs(epoch - wall) > 60:
                self.clock_issue = True
            if self.previous:
                old, receipt, elapsed = self.previous
                if epoch < old or abs((wall - receipt) - (tick - elapsed)) > 5:
                    self.clock_issue = True
            self.previous = epoch, wall, tick
            return epoch
        except (ValueError, OverflowError, OSError):
            self.clock_issue = True
            return None

    def ssh_review(self, active):
        """Indices refer to the retained desktop rows, newest first, never boot receipts."""
        groups = {}
        for index, (row, meta) in enumerate(zip(self.rows, self.ssh, strict=True)):
            if meta:
                rev, level, epoch = meta
                groups.setdefault((row[4], row[5], rev), []).append((index, level, epoch))
        if not groups:
            return []
        now = time.monotonic()
        fresh = active and self.last is not None and 0 <= now - self.last <= 25
        clock = self.clock_issue
        if self.previous:
            _, wall, tick = self.previous
            clock |= abs((time.time() - wall) - (now - tick)) > 5
        reviews = []
        for (_, _, rev), events in groups.items():
            gaps = [] if clock else [a[2] - b[2] for a, b in zip(events, events[1:], strict=False)]
            gap = median(gaps) if gaps and min(gaps) > 0 else None
            regular = gap is not None and len(gaps) >= 3 and all(abs(g - gap) <= gap * .1 for g in gaps)
            # Silence cannot establish resolution. Require a continuously timed stats stream.
            quiet = (fresh and not clock and regular and not self.unclassified_ssh and self.healthy_since is not None
                     and self.last - self.healthy_since >= max(60, 3 * gap)
                     and self.last_stats_epoch - events[0][2] >= max(60, 3 * gap))
            reviews.append(dict(rev=rev, records=events, clock=clock, fresh=fresh, quiet=quiet,
                                median=round(gap, 3) if gap is not None else None, regular=regular))
        return reviews

    def consume(self, path):
        if not path.exists():
            return
        if not regular(path) or path.stat().st_size > 64 * 1024 * 1024:
            raise ValueError("Sensor session log limit")
        with path.open("rb") as fp:
            fp.seek(self.offset)
            for _ in range(512):
                line = fp.readline(256 * 1024)
                if not line.endswith(b"\n"):
                    if len(line) >= 256 * 1024:
                        raise ValueError("Unexpected sensor record")
                    break
                self.accept(json.loads(line))
                self.offset = fp.tell()


class Inspector:
    def __init__(self):
        self.process = self.job = self.folder = self.key = None
        self.hosts = frozenset()
        self.events = Events()
        self.status = "Inspection off"

    def start(self, key):
        require_effects_allowed()
        if self.process:
            return
        check_engine()
        if not ROOT.is_dir() or ROOT.is_symlink() or ROOT.is_junction():
            raise ValueError("Private folder required")
        rules = inspection_rules()
        device, hosts = adapter_info(key)
        self.events = Events()
        self.folder = Path(tempfile.mkdtemp(prefix="session-", dir=ROOT))
        try:
            args = command(self.folder, rules, hosts) + ["-i", device]
            self.process = subprocess.Popen(args, cwd=ENGINE.parent, stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                            creationflags=subprocess.CREATE_NO_WINDOW)
            self.job = bind_job(self.process)
            self.key = key
            self.hosts = frozenset(hosts)
            self.started = time.monotonic()
            self.status = "Starting inspection • approve Npcap if prompted"
        except Exception:
            self.stop("Inspection start failed")
            raise

    def poll(self, key):
        if not self.process:
            return
        if key != self.key:
            self.stop("Adapter changed • restart inspection")
            return
        if self.process.poll() is not None:
            self.stop("Engine exited • check Npcap access and rules")
            return
        try:
            _, hosts = adapter_info(key)
        except (OSError, ValueError):
            self.stop("Adapter addresses unavailable • restart inspection")
            return
        # HOME_NET is fixed at start. An address that only goes away leaves the
        # remaining ones covered, but a new one would be missed by the rules.
        if not self.hosts.issuperset(hosts):
            self.stop("Adapter addresses changed • restart inspection")
            return
        try:
            self.events.consume(self.folder / "sensor.json")
        except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
            self.stop("Stopped • sensor output error or limit")
            return
        e = self.events
        if e.last is None:
            if time.monotonic() - self.started > 120:
                self.stop("No sensor heartbeat • check Npcap access")
        elif time.monotonic() - e.last > 25:
            self.stop("Sensor stalled • start a new inspection")
        else:
            drops = "unknown" if e.drops is None else str(e.drops)
            self.status = f"{e.packets:,} packets   /   {e.alerts:,} alerts   /   Drops {drops}"

    def stop(self, reason="Inspection off"):
        self.status = reason
        if self.job:
            self.job()
            self.job = None
        if self.process:
            if self.process.poll() is None:
                self.process.terminate()
            self.process.wait(timeout=5)
            self.process = None
        self.key = None
        if self.folder:
            # Defender or the driver can keep the closed file open briefly.
            for attempt in range(10):
                try:
                    for name in ("sensor.yaml", "sensor.json"):
                        (self.folder / name).unlink(missing_ok=True)
                    self.folder.rmdir()
                    break
                except OSError:
                    if attempt == 9:
                        self.status += " • session files remain"
                    else:
                        time.sleep(0.1)
            self.folder = None
