"""MEGALODON session state. Synthetic packet events never enter Windows history."""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime
import ipaddress
import sqlite3
import time

from megalodon import listener_watch
from megalodon.capture import iter_sample
from megalodon.config import DetectionSettings
from megalodon.detector import Detector
from megalodon.execution_boundary import require_effects_allowed
from megalodon.host_telemetry import INTERVAL, _delta
from megalodon.threat_detector import ThreatDetector

from .native import WindowsSource


def shown(host, port):
    if not host:
        return "—"
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def peer_ip(host):
    addr = ipaddress.ip_address(host.partition("%")[0])
    return getattr(addr, "ipv4_mapped", None) or addr


def scope(host):
    if not host:
        return "—"
    return address_scope(peer_ip(host))


def address_scope(addr):
    """Classify a peer already normalized by peer_ip."""
    if addr.is_unspecified:
        return "All addresses"
    if addr.is_loopback:
        return "Loopback"
    if addr.is_link_local:
        return "Link local"
    return "Public" if addr.is_global else "Private / reserved"


def listener_snapshot(snap):
    # Only TCP LISTEN has unambiguous listening semantics on Windows.
    # Group bindings by port using MEGALODON's listener comparison schema.
    grouped = defaultdict(list)
    for ep in snap.endpoints:
        if ep.state == "Listening":
            grouped[ep.port].append(ep)
    listeners = {}
    for port, rows in grouped.items():
        hosts = {r.host for r in rows}
        addresses = sorted(shown(h, port) for h in hosts)
        apps = {snap.programs.get(r.pid, "") for r in rows}
        programs = [dict(path=n, name=n.casefold().removesuffix(".exe"))
                    for n in sorted(apps) if n]
        listeners[f"tcp:{port}"] = dict(
            protocol="tcp", port=port, addresses=addresses, addresses_complete=True,
            scope=listener_watch._scope([peer_ip(h) for h in hosts]),
            programs=programs, owners_known="" not in apps)
    return {"listeners": listeners}


class Review:
    """Compare successive complete TCP samples. Drop the baseline on a gap."""
    def __init__(self):
        self.previous = None
        self.active = set()
        self.items = deque(maxlen=250)
        self.seen = set()

    def reset_baseline(self):
        self.previous = None
        self.active.clear()
        self.seen.clear()

    def update(self, snap, timestamp):
        if any(g.startswith("TCP") for g in snap.gaps):
            self.reset_baseline()
            return
        now = listener_snapshot(snap)
        findings, _ = listener_watch.compare(self.previous or now, now)
        active = set()
        for item in findings:
            rule = item["rule_id"]
            names = ", ".join(p["path"] for p in item["programs"]) or "Unknown"
            key = (rule, item["port"], tuple(item["addresses"]), names)
            active.add(key)
            if key in self.active:
                continue
            label = {"NEW_LISTENER": "New TCP listener", "LISTENER_EXPOSED": "Wider bind",
                     "LISTENER_PROGRAM_CHANGED": "Listener app changed",
                     "AI_SERVICE_EXPOSED": "Possible AI service bind",
                     "ADB_EXPOSED": "Possible ADB bind"}.get(rule, rule)
            detail = ", ".join(item["addresses"])
            if item["detail"].get("recognized_by") == "port":
                detail += "  (port hint only)"
            self.items.appendleft((timestamp, item["severity"], label, names, detail))
        self.active = active
        # An established socket is not evidence of direction. Use neutral
        # wording for changes in observed programs, never an outbound verdict.
        loopbacks = {}
        for ep in snap.endpoints:
            name = snap.programs.get(ep.pid)
            if not name or ep.state != "Established":
                continue
            # Only the address classification is shared, and only within this snapshot.
            local = loopbacks.get(ep.remote)
            if local is None:
                local = peer_ip(ep.remote).is_loopback
                if len(loopbacks) < 256:
                    loopbacks[ep.remote] = local
            if local:
                continue
            if name.casefold() not in self.seen and len(self.seen) < 4096:
                self.seen.add(name.casefold())
                if self.previous is not None:
                    self.items.appendleft((timestamp, "INFO", "First connection for app", name,
                                           shown(ep.remote, ep.peer_port)))
        self.previous = now


class Totals:
    """Optional, local 24-hour count history. No names, IPs, ports or PIDs."""
    def __init__(self, path):
        require_effects_allowed()
        if path.is_symlink() or path.is_junction():
            raise ValueError("Expected a local file")
        self.con = sqlite3.connect(path, timeout=0.2)
        self.con.execute("PRAGMA trusted_schema=OFF")
        self.con.execute("CREATE TABLE IF NOT EXISTS totals (at INTEGER PRIMARY KEY, "
                         "established INTEGER, listeners INTEGER, udp INTEGER)")
        self.last = None

    def record(self, at, counts):
        if self.last is not None and 0 <= at - self.last < 30:
            return
        with self.con:
            self.con.execute("DELETE FROM totals WHERE at < ? OR at > ?", (at - 86400, at))
            self.con.execute("INSERT OR REPLACE INTO totals VALUES (?,?,?,?)", (at, *counts))
        self.last = at

    def rows(self):
        # SQLite integer affinity still permits text, blobs and real numbers.
        # Reject the entire reading without materializing arbitrary cell contents.
        rows = list(self.con.execute("""
            SELECT CASE WHEN typeof(at) = 'integer' THEN at ELSE -1 END,
                   CASE WHEN typeof(established) IN ('integer','null') THEN established ELSE -1 END,
                   CASE WHEN typeof(listeners) IN ('integer','null') THEN listeners ELSE -1 END,
                   CASE WHEN typeof(udp) IN ('integer','null') THEN udp ELSE -1 END
            FROM totals ORDER BY at DESC LIMIT 2881
        """))
        # Each protocol combines at most two native tables of 65,536 entries.
        for at, established, listeners, udp in rows:
            if (not 0 <= at <= 253402300799
                    or (established is not None and not 0 <= established <= 131072)
                    or (listeners is not None and not 0 <= listeners <= 131072)
                    or (udp is not None and not 0 <= udp <= 131072)):
                raise ValueError("Invalid saved counts")
        return rows

    def close(self):
        self.con.close()


class Live:
    def __init__(self, source=None):
        require_effects_allowed()
        self.source = source if source is not None else WindowsSource()
        self.review = Review()
        self.previous = {}
        self.history = defaultdict(lambda: deque(maxlen=60))
        self.last = None
        self.chosen = None
        self.counts = (None, None, None)
        self.snap = None

    def sample(self, clock=time.monotonic):
        snap = self.source.sample()
        now = clock()
        if self.last is None or not 0 < now - self.last <= 5 * INTERVAL:
            self.previous.clear()
            self.review.reset_baseline()
            self.history.clear()
        elapsed = 0 if self.last is None else now - self.last
        active = {a.key: a for a in snap.adapters}
        for key in set(self.history) - active.keys():
            del self.history[key]
        for a in snap.adapters:
            old = self.previous.get(a.key)
            rx = _delta(a.received, old.received if old else None, elapsed)
            tx = _delta(a.sent, old.sent if old else None, elapsed)
            self.history[a.key].append((rx, tx))
        if self.chosen not in active:
            self.chosen = max(active, key=lambda k: (active[k].physical,
                              active[k].received + active[k].sent), default=None)
        self.last, self.previous = now, active
        self.snap = snap
        self.timestamp = int(time.time())
        self.review.update(snap, datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S"))
        tcp_bad = any(g.startswith("TCP") for g in snap.gaps)
        udp_bad = any(g.startswith("UDP") for g in snap.gaps)
        established = listening = bound = 0
        if not (tcp_bad and udp_bad):
            for endpoint in snap.endpoints:
                if endpoint.state == "Established":
                    established += 1
                elif endpoint.state == "Listening":
                    listening += 1
                elif endpoint.state == "Bound":
                    bound += 1
        self.counts = (None if tcp_bad else established, None if tcp_bad else listening,
                       None if udp_bad else bound)
        return snap

    def rows(self, tab):
        if tab == "Review":
            return list(self.review.items)
        result = []
        for r in self.snap.endpoints:
            category = {"Listening": "Listeners", "Bound": "UDP"}.get(r.state, "Connections")
            if category != tab:
                continue
            app = self.snap.programs.get(r.pid) or ("Unknown" if r.pid else "Unassigned")
            result.append((app, r.pid or "—", r.proto, shown(r.host, r.port),
                           shown(r.remote, r.peer_port), r.state, scope(r.remote or r.host)))
        return sorted(result, key=lambda x: (x[5] != "Established", x[6] == "Loopback", x[0].casefold(), x[4]))


class Demo:
    """Use the installed project's deterministic fixture and real packet rules."""
    def __init__(self):
        self.events, self.findings = [], []
        detector, threat = Detector(DetectionSettings()), ThreatDetector()
        per_second = defaultdict(int)
        for event in iter_sample(include_demo_threat=True):
            if not self.events:
                start = event.observed_at
            seconds = (event.observed_at - start).total_seconds()
            per_second[int(seconds)] += event.byte_count
            stamp = f"+{seconds:.2f} s"
            src, dst = shown(event.src_ip, event.src_port), shown(event.dst_ip, event.dst_port)
            self.events.append((stamp, event.protocol, src, dst, f"{event.byte_count:,}",
                                " ".join(sorted(event.tcp_flags)) or "—"))
            for item in detector.analyze(event) + threat.analyze(event):
                self.findings.append((stamp, item.severity, item.rule_id, src, dst))
        self.series = [(per_second[n], None) for n in range(max(per_second) + 1)]
