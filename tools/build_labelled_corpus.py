"""Rebuild the bundled synthetic labelled corpus (megalodon/reference/labelled-v1).

The cases are written from behaviour descriptions, not from the detector: each
one is labelled for what it contains before any rule runs. Several are built to
sit where the fixed rules are known to be weak (slow, distributed, or
legitimately long), so the receipt shows misses and false alarms instead of a
perfect score. Output is deterministic; a test checks the checked-in bytes.

    python tools/build_labelled_corpus.py            # rewrite the corpus
    python tools/build_labelled_corpus.py --check    # exit 1 if it differs
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys

OUT = Path(__file__).resolve().parents[1] / "megalodon" / "reference" / "labelled-v1"
BASE = datetime(2020, 1, 1, tzinfo=timezone.utc)
IFACE = "synthetic-labelled-v1"
RULES = ("SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING")


def ts(seconds: float) -> str:
    return (BASE + timedelta(microseconds=round(seconds * 1_000_000))).isoformat(timespec="microseconds").replace("+00:00", "Z")


def tcp(t, src, dst, sport, dport, flags):
    return {"byte_count": 60, "dst_ip": dst, "dst_port": dport, "interface": IFACE, "metadata": {},
            "observed_at": ts(t), "protocol": "TCP", "src_ip": src, "src_port": sport, "tcp_flags": sorted(flags)}


def dns(t, src, length, sport=53000):
    return {"byte_count": 60 + length, "dns_query_length": length, "dst_ip": "198.51.100.53", "dst_port": 53,
            "interface": IFACE, "metadata": {}, "observed_at": ts(t), "protocol": "DNS", "src_ip": src,
            "src_port": sport, "tcp_flags": []}


def handshake(t, client, server, sport, dport):
    return [tcp(t, client, server, sport, dport, {"SYN"}), tcp(t + 0.01, server, client, dport, sport, {"SYN", "ACK"}),
            tcp(t + 0.02, client, server, sport, dport, {"ACK"})]


def ordered(rows):
    return sorted(rows, key=lambda row: (row["observed_at"], row["src_ip"], row.get("src_port") or 0))


def cases():
    c = {}
    # SYN floods and look-alikes
    c["syn-burst-single-source"] = ("A single source sends 150 SYN-only packets to one web server in 5 seconds.",
        {"SYN_FLOOD": "positive", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [tcp(i * 5 / 150, "203.0.113.10", "198.51.100.80", 40000 + i, 80, {"SYN"}) for i in range(150)])
    c["syn-flood-distributed"] = ("Ten sources each send 30 SYN-only packets to one server within 10 seconds (300 in all).",
        {"SYN_FLOOD": "positive", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [tcp(s * 0.03 + i * 0.33, f"203.0.113.{20 + s}", "198.51.100.80", 41000 + i, 80, {"SYN"})
         for s in range(10) for i in range(30)])
    c["syn-flood-slow"] = ("One source sends 120 SYN-only packets to one server spread evenly over 60 seconds.",
        {"SYN_FLOOD": "positive", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [tcp(i * 0.5, "203.0.113.40", "198.51.100.80", 42000 + i, 443, {"SYN"}) for i in range(120)])
    c["web-handshakes-routine"] = ("A client completes 40 ordinary TCP handshakes with three web servers over 20 seconds.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [row for i in range(40) for row in handshake(i * 0.5, "192.0.2.10", f"198.51.100.{90 + i % 3}", 43000 + i, 443)])
    c["browser-many-connections"] = ("A client opens 110 short connections to many web servers on port 443 within 10 seconds; "
        "only the SYNs are visible to the sensor.",
        {"SYN_FLOOD": "indeterminate", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [tcp(i * 0.09, "192.0.2.11", f"198.51.100.{i % 200 + 1}", 44000 + i, 443, {"SYN"}) for i in range(110)])
    # Port scans and look-alikes
    c["scan-fast-tcp"] = ("One source probes 50 distinct TCP ports on one host in 2 seconds.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "positive", "DNS_TUNNELING": "negative"},
        [tcp(i * 0.04, "203.0.113.50", "198.51.100.20", 45000, 1 + i * 7, {"SYN"}) for i in range(50)])
    c["scan-authorized-inventory"] = ("An authorized inventory scanner probes 30 distinct TCP ports on one host in 3 seconds. "
        "Authorization does not change the behaviour label.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "positive", "DNS_TUNNELING": "negative"},
        [tcp(i * 0.1, "192.0.2.200", "192.0.2.30", 46000, [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
            465, 587, 631, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200][i], {"SYN"})
         for i in range(30)])
    c["scan-slow"] = ("One source probes 30 distinct TCP ports on one host, one every 3 seconds.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "positive", "DNS_TUNNELING": "negative"},
        [tcp(i * 3, "203.0.113.60", "198.51.100.21", 47000, 100 + i, {"SYN"}) for i in range(30)])
    c["scan-distributed"] = ("Four sources each probe 8 distinct ports of one host in 4 seconds (32 ports in all).",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "positive", "DNS_TUNNELING": "negative"},
        [tcp(s * 0.05 + i * 0.5, f"203.0.113.{70 + s}", "198.51.100.22", 48000, 200 + s * 8 + i, {"SYN"})
         for s in range(4) for i in range(8)])
    c["ftp-passive-data"] = ("A client of a passive-mode file server opens data connections to 24 distinct high ports "
        "of that server within 4 seconds.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [tcp(i * 0.16, "192.0.2.12", "198.51.100.30", 49000 + i, 50000 + i * 3, {"SYN"}) for i in range(24)])
    c["service-repeat-one-port"] = ("A client connects 200 times to one database port over 20 seconds.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [tcp(i * 0.1, "192.0.2.13", "198.51.100.31", 30000 + i, 5432, {"SYN"}) for i in range(200)])
    # DNS tunnels and look-alikes
    c["dns-tunnel-long-labels"] = ("One host sends 40 DNS queries of 120 characters each to one resolver in 20 seconds.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "positive"},
        [dns(i * 0.5, "192.0.2.66", 120, 53100 + i) for i in range(40)])
    c["dns-tunnel-short-labels"] = ("One host sends 300 DNS queries of 40 characters each, carrying data in short labels.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "positive"},
        [dns(i * 0.2, "192.0.2.67", 40, 53500 + i % 400) for i in range(300)])
    c["dns-routine-short"] = ("A household resolver client sends 60 ordinary queries of 12 to 30 characters.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [dns(i, "192.0.2.14", 12 + (i * 7) % 19, 54000 + i) for i in range(60)])
    c["dns-long-legitimate"] = ("A client resolves 12 long but ordinary service names of 55 to 70 characters, "
        "as cloud and mail-authentication lookups produce.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"},
        [dns(i * 2, "192.0.2.15", 55 + i, 54100 + i) for i in range(12)])
    c["dns-single-long"] = ("One 72-character query with no surrounding context.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "indeterminate"},
        [dns(0, "192.0.2.16", 72)])
    # A case with rows admission must refuse, to show loss reported beside the counts.
    rows = [tcp(i * 0.04, "203.0.113.80", "198.51.100.23", 45500, 1000 + i, {"SYN"}) for i in range(40)]
    c["scan-with-damaged-rows"] = ("A fast scan of 40 ports in which 3 rows were damaged in transit and cannot be admitted.",
        {"SYN_FLOOD": "negative", "PORT_SCAN": "positive", "DNS_TUNNELING": "negative"},
        rows[:10] + ["{\"src_ip\": \"not an address\"}", "not json at all", "{\"protocol\": \"TCP\"}"] + rows[10:])
    c["mixed-background-unlabelled"] = ("Mixed web and DNS background that the labeller did not review for scanning.",
        {"SYN_FLOOD": "negative", "DNS_TUNNELING": "negative"},
        [row for i in range(20) for row in handshake(i, "192.0.2.17", "198.51.100.95", 55000 + i, 443)]
        + [dns(i + 0.5, "192.0.2.17", 18, 56000 + i) for i in range(20)])
    return c


def render() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    entries = []
    for case_id, (note, labels, rows) in cases().items():
        dict_rows = ordered([row for row in rows if isinstance(row, dict)])
        if any(not isinstance(row, dict) for row in rows):
            dict_rows = rows  # keep damaged rows where they fell
        lines = [row if isinstance(row, str) else json.dumps(row, sort_keys=True, separators=(",", ":"))
                 for row in dict_rows]
        data = ("\n".join(lines) + "\n").encode()
        name = f"{case_id}.jsonl"
        files[name] = data
        entries.append({"id": case_id, "file": name, "sha256": hashlib.sha256(data).hexdigest(),
                        "records": len(lines), "labels": labels, "note": note})
    manifest = {
        "schema": "megalodon-labelled-corpus-v1",
        "corpus_id": "synthetic-labelled-v1",
        "origin": "synthetic",
        "population": "18 synthetic cases written to probe the three fixed core rules at their known edges: "
                      "bursts, slow and distributed variants, and legitimate look-alikes.",
        "labelling_rules": [
            "A label states the behaviour a case contains, decided from its written description before any rule runs.",
            "positive: the case contains the behaviour the rule is named for (a SYN flood, a port scan, a DNS tunnel), "
            "whatever its speed, spread or authorization.",
            "negative: the case does not contain that behaviour.",
            "indeterminate: the visible metadata cannot decide it either way.",
            "A rule with no label for a case was not reviewed for that case and is counted as unlabelled.",
        ],
        "labeller": "tools/build_labelled_corpus.py (synthetic, written with the case descriptions)",
        "limitations": [
            "Synthetic cases chosen to exercise edges; their mix is not the mix of any real network.",
            "Rates here describe these 18 cases only and are not population error rates.",
            "Documentation addresses only (RFC 5737, RFC 3849); no real telemetry is present.",
        ],
        "detector_profile": {"alert_cooldown_seconds": 30, "dns_query_length": 50, "max_events_per_source_window": 4096,
                             "max_tracked_sources": 4096, "port_scan_distinct_ports": 20, "port_scan_window_seconds": 5,
                             "syn_flood_threshold": 100, "syn_flood_window_seconds": 10},
        "detector_clock": "2030-01-01T00:00:00.000000Z",
        "capture_loss": {"status": "not_recorded"},
        "cases": entries,
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    files = render()
    if args.check:
        current = {p.name: p.read_bytes() for p in OUT.glob("*")} if OUT.is_dir() else {}
        if current != files:
            print("labelled-v1 differs from tools/build_labelled_corpus.py output", file=sys.stderr)
            return 1
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    for stale in OUT.glob("*"):
        if stale.name not in files:
            stale.unlink()
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
