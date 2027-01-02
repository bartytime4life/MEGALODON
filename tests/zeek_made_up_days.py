"""Made-up days of home Zeek logs, with answers that follow from how each day is built (issue #445).

The flows copy the fields and spelling of `fixtures/zeek_home_traffic/home.jsonl`, which Zeek 8.0.12 wrote. Times,
addresses and counts are made up. They show what the import does with a day of this size, not what a real day holds.
"""
import gzip
import json
from pathlib import Path

START = 1_800_000_000   # A made-up midnight. Every time below is an offset from it.
HOUR, DAY = 3600, 86400
_HOME = [json.loads(line) for line in
         (Path(__file__).parent / "fixtures/zeek_home_traffic/home.jsonl").read_text().splitlines()]
TCP, UDP, OTHER = (next(f for f in _HOME if f["proto"] == name) for name in ("tcp", "udp", "unknown_transport"))
COLUMNS = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes",
           "resp_bytes", "conn_state", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes")
TYPES = ("time", "string", "addr", "port", "addr", "port", "enum", "string", "interval", "count", "count", "string",
         "count", "count", "count", "count")


def flow(kind, at, number, source, target, port, **more):
    return {**kind, "ts": START + at, "uid": f"C{number:015d}", "id.orig_h": source, "id.resp_h": target,
            "id.resp_p": port, **more}


def spread(count, start=0, end=DAY):
    """`count` ordinary flows, evenly spread: one in 50 is IGMP, 11 of every 20 are TCP. Nothing in them is a pattern:
    a pair that repeats does so at uneven times, no computer reaches 16 others on one port within a minute, and no
    minute holds 20 name lookups from one computer."""
    for n in range(count):
        at = start + n * (end - start) / count
        source = f"192.0.2.{10 + n % 97}"
        if n % 50 == 49:
            yield flow(OTHER, at, n, source, "198.51.100.1", OTHER["id.resp_p"])
        else:
            kind = TCP if n % 20 < 11 else UDP
            step = n // 97
            yield flow(kind, at, n, source, f"198.51.100.{1 + step * (step + 1) // 2 % 199}",
                       443 if kind is TCP else 1000 + n % 7)


def lookups(minutes, per_minute, source="192.0.2.10", first=0):
    """Name lookups from one computer, `per_minute` in every minute, at uneven seconds."""
    for minute in range(minutes):
        for n in range(per_minute):
            at = first + minute * 60 + n * 59 / per_minute + (n * n * 7 + minute * 13) % 10 / 10
            yield flow(UDP, at, minute * per_minute + n, source, "198.51.100.53", 53)


def as_json(flows):
    return "".join(json.dumps(f) + "\n" for f in flows).encode("ascii")


def as_tsv(flows):
    head = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tconn",
            "#open\t2027-01-15-08-00-00", "#fields\t" + "\t".join(COLUMNS), "#types\t" + "\t".join(TYPES)]
    rows = ["\t".join("-" if f.get(c) is None else f"{f[c]:.6f}" if c in ("ts", "duration") else str(f[c])
                      for c in COLUMNS) for f in flows]
    return "\n".join([*head, *rows, "#close\t2027-01-15-09-00-00", ""]).encode("ascii")


def hourly(flows, form="json", missing=()):
    """One compressed file for each hour, as a rotating Zeek leaves them. A flow is written when it ends."""
    hours = {}
    for f in flows:
        hours.setdefault(int((f["ts"] + (f.get("duration") or 0) - START) // HOUR), []).append(f)
    write = {"json": as_json, "tsv": as_tsv}[form]
    return {f"conn.{hour:02d}.log.gz": gzip.compress(write(rows), mtime=0)
            for hour, rows in sorted(hours.items()) if hour not in missing}
