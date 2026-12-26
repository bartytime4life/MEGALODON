"""Offline SSH feed experiment. Run this file with --bench for a synthetic comparison.

No IPC, live producer, capture, persistent storage or response path. Only the fixed
IPv4 documentation networks and SSH alert profile below are supported.
"""
from datetime import datetime, timezone
from ipaddress import IPv4Address
import json
from pathlib import Path
from statistics import median
from struct import Struct
import sys
import time
import tracemalloc
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "windows")]
from megalodon_windows.inspection import Events


# Synthetic adapter, session, rule generation and config IDs. No claim of authenticity.
SOURCE = (11, 22, 33, 44)
HEADER = Struct("!4s4QQI")  # schema, source IDs, heartbeat ms, drops
ROW = Struct("!QQ4s4sIB")  # sequence, UTC ms, sender, receiver, revision, severity
LIMIT = 250
NOW = 1800000000000


def read_batch(data, *, expected_source, first, count, now):
    """Decode all or none. The independent reference supplies both sequence bounds."""
    if (type(data) is not bytes or type(count) is not int or not 1 <= count <= LIMIT
            or len(data) != HEADER.size + ROW.size * count
            or type(first) is not int or not 1 <= first <= 2**64 - count
            or type(now) is not int or not 0 < now < 4102444800000):
        raise ValueError("Invalid batch bounds")
    tag, *ids, heartbeat, drops = HEADER.unpack_from(data)
    if (tag != b"SSH1" or type(expected_source) is not tuple or len(expected_source) != 4
            or any(type(v) is not int or v <= 0 for v in expected_source)
            or tuple(ids) != expected_source or drops or not 0 <= now - heartbeat < 25000):
        raise ValueError("Unknown source or coverage")
    records = []
    previous = 0
    for index in range(count):
        seq, stamp, src, dst, rev, level = ROW.unpack_from(data, HEADER.size + index * ROW.size)
        if (seq != first + index or not 0 < stamp <= heartbeat
                or stamp < previous or now - stamp >= 25000
                or not rev or level not in (1, 2, 3)
                or src[:3] != b"\xc0\x00\x02" or dst[:3] != b"\xc6\x33\x64"):
            raise ValueError("Invalid SSH fixture or discontinuity")
        previous = stamp
        records.append((stamp, src, dst, rev, level))
    return tuple(records)


def event(stamp, src, dst, rev, level):
    return dict(event_type="alert", timestamp=datetime.fromtimestamp(stamp / 1000, timezone.utc).isoformat(),
                src_ip=str(IPv4Address(src)), dest_ip=str(IPv4Address(dst)), proto="TCP", dest_port=22,
                alert=dict(gid=1, signature_id=2001219, signature="Fixture", rev=rev, severity=level))


def fixture(count):
    return tuple(json.dumps(event(NOW - 10 * (count - i), f"192.0.2.{1 + i % 2}",
                                  "198.51.100.9", 20, 1 + i % 3)) for i in range(count))


def encode(rows, first=1):
    """Only for this local fixture generator. Never map another rule into SSH."""
    if not 1 <= len(rows) <= LIMIT:
        raise ValueError("Invalid fixture size")
    result = bytearray(HEADER.pack(b"SSH1", *SOURCE, NOW, 0))
    for i, row in enumerate(rows, first):
        alert = row["alert"]
        if (row["event_type"], row["proto"], row["dest_port"], alert["gid"],
                alert["signature_id"], alert["signature"]) != ("alert", "TCP", 22, 1, 2001219, "Fixture"):
            raise ValueError("Unsupported fixture")
        dt = datetime.fromisoformat(row["timestamp"])
        if dt.tzinfo is None or dt.microsecond % 1000:
            raise ValueError("Unsupported timestamp")
        result.extend(ROW.pack(i, round(dt.timestamp() * 1000), IPv4Address(row["src_ip"]).packed,
                               IPv4Address(row["dest_ip"]).packed, alert["rev"], alert["severity"]))
    return bytes(result)


def local_view(rows):
    """Immutable in-process control. Cannot cross the boot/desktop process boundary."""
    def fields(r):
        a = r["alert"]
        return (r["timestamp"], r["src_ip"], r["dest_ip"], r["proto"], r["dest_port"],
                a["gid"], a["signature_id"], a["rev"], a["severity"], a["signature"])

    return tuple(map(fields, rows))


def expand(view):
    for stamp, src, dst, proto, port, gid, sid, rev, severity, title in view:
        yield dict(event_type="alert", timestamp=stamp, src_ip=src, dest_ip=dst, proto=proto,
                   dest_port=port, alert=dict(gid=gid, signature_id=sid, rev=rev,
                                             severity=severity, signature=title))


def run(lines, mode):
    # Model two metadata consumers. Only JSON parsing and projection are compared.
    boot = [json.loads(line) for line in lines]
    tail = tuple((r["alert"]["signature_id"], r["alert"]["severity"]) for r in boot[-20:])
    if mode == "binary":
        batch = read_batch(encode(boot), expected_source=SOURCE, first=1, count=len(lines), now=NOW)
        rows = (event(*record) for record in batch)
    elif mode == "local":
        rows = expand(local_view(boot))
    elif mode == "dual":
        rows = (json.loads(line) for line in lines)
    else:
        raise ValueError("Unknown mode")
    del boot
    desktop = Events()
    for row in rows:
        desktop.accept(row)
    return tail, tuple(desktop.rows), tuple(desktop.ssh)


class FeedTests(unittest.TestCase):
    def setUp(self):
        self.rows = list(map(json.loads, fixture(3)))
        self.data = encode(self.rows)
        self.context = dict(expected_source=SOURCE, first=1, count=3, now=NOW)

    def test_projection(self):
        for count in (1, 24, LIMIT):
            lines = fixture(count)
            for mode in ("local", "binary"):
                self.assertEqual(run(lines, "dual"), run(lines, mode))
        self.assertEqual(len(read_batch(self.data, **self.context)), 3)
        self.rows[0]["hostname"] = "ignored"
        self.assertEqual(encode(self.rows), self.data)
        self.rows[0]["proto"] = "UDP"
        with self.assertRaises(ValueError):
            encode(self.rows)

    def reject(self, data, **changes):
        with self.assertRaises(ValueError):
            read_batch(data, **(self.context | changes))

    def test_reader_uses_independent_sequence_cursor(self):
        next_batch = encode(self.rows, first=4)
        self.reject(next_batch)
        self.reject(self.data, first=4)
        records = read_batch(next_batch, **(self.context | dict(first=4)))
        self.assertEqual(records, read_batch(self.data, **self.context))

    def test_bounds_and_health(self):
        for data in (b"", self.data[:-1], self.data + b"x", bytearray(self.data), b"X" + self.data[1:]):
            self.reject(data)
        for changes in (dict(first=2), dict(count=251), dict(count=True), dict(now=NOW + 25000),
                        dict(now=NOW - 1), dict(now=NOW + 24970), dict(expected_source=None)):
            self.reject(self.data, **changes)
        for i in range(4):
            self.reject(self.data, expected_source=SOURCE[:i] + (99,) + SOURCE[i+1:])
        self.reject(HEADER.pack(b"SSH1", *SOURCE, NOW, 1) + self.data[HEADER.size:])

    def test_corrupt_last_record_rejects_whole_batch(self):
        last = ROW.unpack(self.data[-ROW.size:])
        for index, value in ((0, 2), (0, 4), (1, NOW + 1), (1, NOW - 30),
                             (2, bytes(4)), (3, bytes(4)), (4, 0), (5, 4)):
            row = list(last)
            row[index] = value
            self.reject(self.data[:-ROW.size] + ROW.pack(*row))


def profile(mode):
    """Run each mode in a fresh Linux interpreter. Counts exclude warmup I/O."""
    import resource

    lines = fixture(LIMIT)
    run(lines, mode)
    before = resource.getrusage(resource.RUSAGE_SELF)
    samples = []
    for _ in range(100):
        start = time.process_time_ns()
        run(lines, mode)
        samples.append(time.process_time_ns() - start)
    after = resource.getrusage(resource.RUSAGE_SELF)
    print(mode, "median CPU ms", round(median(samples) / 1e6, 3), "process peak KiB", after.ru_maxrss,
          "block I/O", after.ru_inblock - before.ru_inblock, after.ru_oublock - before.ru_oublock)


def benchmark():
    lines = fixture(LIMIT)
    modes = ("dual", "binary", "local")
    if not run(lines, "dual") == run(lines, "binary") == run(lines, "local"):
        raise RuntimeError("Projection mismatch")
    results = {mode: [] for mode in modes}
    for i in range(30):
        offset = i % len(modes)
        for mode in modes[offset:] + modes[:offset]:
            start = time.process_time_ns()
            run(lines, mode)
            results[mode].append(time.process_time_ns() - start)
    print("Synthetic alerts", LIMIT, "batch bytes", HEADER.size + LIMIT * ROW.size)
    for mode, samples in results.items():
        tracemalloc.start()
        try:
            run(lines, mode)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        print(mode, "median CPU ms", round(median(samples) / 1e6, 3),
              "peak Python bytes", peak)


if __name__ == "__main__":
    if sys.argv[1:] == ["--bench"]:
        benchmark()
    elif sys.platform == "linux" and len(sys.argv) == 3 and sys.argv[1] == "--profile":
        profile(sys.argv[2])
    else:
        unittest.main()
