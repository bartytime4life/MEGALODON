"""Rebuild the bundled synthetic slow-attack corpus (megalodon/reference/labelled-slow-v1).

Labelled cases for the threat detector's slow-attack and beacon rules (issue #1418): paced scans and
sweeps, uploads under the window rule, beacons with and without jitter, and slow and fast DNS tunnels,
beside ordinary look-alikes. Each case is labelled for the behaviour it contains, from its written
description, before any rule runs. Several sit past a rule's known limit (a scan whose target never
answers, an upload under the allowance, a jittered or hourly beacon), so the receipt shows misses
instead of a perfect score. Case files are bzip2-compressed JSONL to keep the wheel small. Output is
deterministic; a test checks the checked-in bytes.

    python tools/build_slow_corpus.py            # rewrite the corpus
    python tools/build_slow_corpus.py --check    # exit 1 if it differs
"""

from __future__ import annotations

import argparse
import base64
import bz2
from datetime import datetime, timedelta, timezone
import hashlib
import itertools
import json
from pathlib import Path
import sys

OUT = Path(__file__).resolve().parents[1] / "megalodon" / "reference" / "labelled-slow-v1"
BASE = datetime(2020, 1, 1, tzinfo=timezone.utc)
IFACE = "synthetic-labelled-slow-v1"
MIB = 1024 * 1024

# Internal addresses are RFC 1918. The rules under test only look at internal-to-public traffic, and
# documentation ranges (RFC 5737) are not public, so addresses in public resolver space (8.8.x.x, 9.9.9.9)
# stand in for "somewhere on the internet", as in tests/test_slow_attacks.py. No traffic was sent to them.
HOST, TARGET, RESOLVER = "192.168.1.50", "192.168.1.10", "192.168.1.1"
ADMIN, NAS = "192.168.1.5", "192.168.1.11"
NAMED_A, NAMED_B, UNNAMED = "8.8.100.7", "8.8.101.7", "8.8.200.7"
REMOTE_A, REMOTE_B = "8.8.4.4", "9.9.9.9"
SCAN = ("SEQUENTIAL_SCAN", "SLOW_SCAN", "PORT_SCAN")
EXFIL = ("DATA_EXFILTRATION", "SLOW_EXFILTRATION")
DNS = ("DNS_TUNNEL_CHURN", "DNS_TUNNEL_VOLUME", "DNS_TUNNELING")


def ts(seconds: float) -> str:
    return (BASE + timedelta(microseconds=round(seconds * 1_000_000))).isoformat(timespec="microseconds").replace("+00:00", "Z")


def tcp(t, src, dst, sport, dport, flags, size=60):
    return {"byte_count": size, "dst_ip": dst, "dst_port": dport, "interface": IFACE, "metadata": {},
            "observed_at": ts(t), "protocol": "TCP", "src_ip": src, "src_port": sport, "tcp_flags": sorted(flags)}


def lookup(t, src, name, sport=53000):
    return {"byte_count": 60 + len(name), "dns_query_length": len(name), "dns_query_name": name,
            "dst_ip": RESOLVER, "dst_port": 53, "interface": IFACE, "metadata": {}, "observed_at": ts(t),
            "protocol": "DNS", "src_ip": src, "src_port": sport, "tcp_flags": []}


def dns_answer(t, client, addresses, sport=53000):
    return {"byte_count": 120, "dns_answers": list(addresses), "dst_ip": client, "dst_port": sport,
            "interface": IFACE, "metadata": {}, "observed_at": ts(t), "protocol": "DNS", "src_ip": RESOLVER,
            "src_port": 53, "tcp_flags": []}


def browsing(minutes, *, extra=()):
    """A host that looks up two names every five minutes and connects to the addresses they name."""
    rows = []
    for n, t in enumerate(range(0, 60 * minutes, 300)):
        for k, (name, address) in enumerate((("www.example.com", NAMED_A), ("api.example.net", NAMED_B))):
            rows += [lookup(t + k, HOST, name, 53000 + n % 1000), dns_answer(t + k + 0.02, HOST, [address]),
                     tcp(t + k + 0.05, HOST, address, 51000 + n % 1000, 443, {"SYN"})]
    return rows + list(extra)


def contact(t, src, dst, port, answer):
    """One first contact and the target's answer: "open", "closed" (reset) or None (dropped)."""
    sport = 40000 + port % 20000
    rows = [tcp(t, src, dst, sport, port, {"SYN"})]
    if answer == "open":
        rows.append(tcp(t + 0.01, dst, src, port, sport, {"SYN", "ACK"}))
    elif answer == "closed":
        rows.append(tcp(t + 0.01, dst, src, port, sport, {"RST", "ACK"}))
    return rows


def upload(seconds, bytes_per_second, step, *, src=HOST, dst=REMOTE_A, start=0):
    return [tcp(start + t, src, dst, 50000, 443, {"ACK"}, bytes_per_second * step) for t in range(0, seconds, step)]


def spread(n: int, salt: str) -> float:
    """A fixed pseudo-random number in [-1, 1) from a counter, so the corpus never changes between builds."""
    digest = hashlib.sha256(f"{salt}:{n}".encode()).digest()
    return int.from_bytes(digest[:4], "big") / 2**31 - 1


def encoded(n: int, length: int, salt: str) -> str:
    """A base32 label of `length` characters, standing in for data a tunnel encodes into names."""
    raw = hashlib.sha256(f"{salt}:{n}".encode()).digest() + hashlib.sha256(f"{salt}:{n}:2".encode()).digest()
    return base64.b32encode(raw).decode().lower().rstrip("=")[:length]


def label(rules, value, **others):
    return {**{rule: value for rule in rules}, **others}


def cases():
    c = {}
    # Scans and sweeps (first contacts and their answers).
    c["scan-paced-refused-ports"] = (
        "One internal host tries 12 ports on another, one a minute; 11 are refused and one answers.",
        label(SCAN, "positive"),
        [r for n in range(12) for r in contact(60 * n, HOST, TARGET, 1000 + n, "open" if n == 2 else "closed")])
    c["sweep-slow-one-port"] = (
        "One internal host tries port 445 on ten neighbours, one every two minutes; every one refuses.",
        {"SEQUENTIAL_SCAN": "positive", "SLOW_SCAN": "negative", "PORT_SCAN": "negative"},
        [r for n in range(10) for r in contact(120 * n, HOST, f"192.168.1.{100 + n}", 445, "closed")])
    c["scan-target-never-answers"] = (
        "One internal host tries 20 ports on a neighbour, one every 30 seconds; a firewall drops every probe "
        "and the neighbour is never seen sending.",
        label(SCAN, "positive"),
        [r for n in range(20) for r in contact(30 * n, HOST, TARGET, 2000 + n, None)])
    c["scan-slow-many-ports"] = (
        "One internal host tries 45 ports on a neighbour over 22 minutes; every one is refused.",
        label(SCAN, "positive"),
        [r for n in range(45) for r in contact(30 * n, HOST, TARGET, 3000 + n, "closed")])
    c["client-mostly-answered"] = (
        "An internal client makes 30 first contacts to services on a neighbour over five minutes; "
        "every fifth is refused and the rest answer.",
        label(SCAN, "negative"),
        [r for n in range(30) for r in contact(10 * n, HOST, TARGET, 5000 + n,
                                               "closed" if n % 5 == 0 else "open")])
    c["outbound-peers-refused"] = (
        "An internal file-sharing client contacts 20 public peers on port 6881; every one refuses.",
        label(SCAN, "negative"),
        [r for n in range(20) for r in contact(15 * n, HOST, f"8.8.{n}.7", 6881, "closed")])
    # Uploads from an internal host to a public address.
    c["upload-steady-1gib-hour"] = (
        "An internal host uploads 1 GiB to one public address over an hour at a steady rate, below the "
        "window rule's 100 MiB in five minutes.",
        label(EXFIL, "positive"),
        upload(3600, 1024 * MIB // 3600, 10))
    c["upload-burst-200mib"] = (
        "An internal host uploads 200 MiB to one public address in 100 seconds.",
        {"DATA_EXFILTRATION": "positive", "SLOW_EXFILTRATION": "negative"},
        upload(100, 2 * MIB, 1))
    c["upload-under-allowance-3h"] = (
        "An internal host uploads about 1 GiB to one public address over three hours at 96 KiB/s, below the "
        "slow rule's 128 KiB/s allowance.",
        label(EXFIL, "positive"),
        upload(10800, 96 * 1024, 60))
    c["video-call-upload"] = (
        "An internal host sends 64 KiB/s to one public address for 30 minutes, as a video call does.",
        label(EXFIL, "negative"),
        upload(1800, 64 * 1024, 10, dst=REMOTE_B))
    c["download-large-inbound"] = (
        "A public server sends 2 GiB to an internal host in ten minutes; the host only acknowledges.",
        label(EXFIL, "negative"),
        [r for t in range(0, 600, 5) for r in (tcp(t, REMOTE_A, HOST, 443, 50001, {"ACK"}, 2048 * MIB // 120),
                                               tcp(t + 0.01, HOST, REMOTE_A, 50001, 443, {"ACK"}, 60))])
    # Connection starts to one public service.
    c["beacon-steady-60s"] = (
        "An internal host opens a connection to one public address and port every 60 seconds, 15 times.",
        {"BEACONING": "positive", "BEACON_COMB": "positive"},
        [tcp(60 * n, HOST, REMOTE_B, 51000 + n, 443, {"SYN"}) for n in range(15)])
    c["beacon-jitter-25pct"] = (
        "An internal host opens a connection to one public address and port about every 60 seconds, each "
        "gap varied by up to 25%, 15 times.",
        {"BEACONING": "positive", "BEACON_COMB": "positive"},
        [tcp(60 * n + 7.5 * spread(n, "jitter"), HOST, REMOTE_B, 52000 + n, 8443, {"SYN"}) for n in range(15)])
    c["beacon-two-hour-sleep"] = (
        "An internal host opens a connection to one public address and port every two hours, 12 times.",
        {"BEACONING": "positive", "BEACON_COMB": "positive"},
        [tcp(7200 * n, HOST, REMOTE_B, 53000 + n, 443, {"SYN"}) for n in range(12)])
    c["beacon-jitter-60pct"] = (
        "An internal host opens a connection to one public address and port 24 times, each time after sleeping "
        "60 seconds shortened by up to 60%, as an implant with heavy sleep jitter does.",
        {"BEACONING": "positive", "BEACON_COMB": "positive"},
        [tcp(t, HOST, REMOTE_B, 55000 + n, 443, {"SYN"})
         for n, t in enumerate(itertools.accumulate((60 * (1 - 0.6 * (spread(k, "heavy") + 1) / 2)
                                                    for k in range(23)), initial=0))])
    c["browsing-irregular"] = (
        "An internal host opens 20 connections to one public web server at irregular gaps of 5 to 600 seconds.",
        {"BEACONING": "negative", "BEACON_COMB": "negative"},
        [tcp(sum(5 + 300 * (1 + spread(k, "browse")) for k in range(n)), HOST, REMOTE_A, 54000 + n, 443, {"SYN"})
         for n in range(20)])
    # Remote-administration connections between internal hosts. The corpus learns for one hour, not 24.
    learned = [r for n in range(8) for r in contact(600 * n, ADMIN, TARGET, 22, "open")]
    c["lateral-new-smb-after-learning"] = (
        "An admin host opens SSH to a server every ten minutes for 70 minutes; then another internal host, "
        "which never opened an admin connection, opens SMB to a third host.",
        {"LATERAL_NEW_EDGE": "positive"},
        learned + contact(4400, HOST, NAS, 445, "open"))
    c["lateral-jump-box-new-rdp"] = (
        "An admin host opens SSH to a server every ten minutes for 70 minutes, then opens RDP to a host it "
        "never reached before.",
        {"LATERAL_NEW_EDGE": "positive"},
        learned + contact(4400, ADMIN, NAS, 3389, "open"))
    c["lateral-known-pair-repeats"] = (
        "An admin host opens SSH to the same server every ten minutes for three hours.",
        {"LATERAL_NEW_EDGE": "negative"},
        [r for n in range(18) for r in contact(600 * n, ADMIN, TARGET, 22, "open")])
    c["lateral-new-web-connection"] = (
        "An admin host opens SSH to a server every ten minutes for 70 minutes; then another internal host "
        "opens HTTPS to a third host for the first time.",
        {"LATERAL_NEW_EDGE": "negative"},
        learned + contact(4400, HOST, NAS, 443, "open"))
    # Connections to addresses that visible DNS answers named, or did not.
    c["direct-ip-hardcoded-callback"] = (
        "An internal host looks up two names every five minutes for 75 minutes and connects to the addresses "
        "they name; then it opens a connection to a public address no answer named.",
        {"DIRECT_IP_CONNECT": "positive"},
        browsing(75, extra=[tcp(4510, HOST, UNNAMED, 52000, 8443, {"SYN"})]))
    c["direct-ip-named-only"] = (
        "An internal host looks up two names every five minutes for two hours and connects only to the "
        "addresses they name.",
        {"DIRECT_IP_CONNECT": "negative"},
        browsing(120))
    # DNS lookups through the local resolver.
    c["dns-tunnel-slow-volume"] = (
        "An internal host looks up 800 new 52-character encoded names under one domain, one every 10 seconds.",
        label(DNS, "positive"),
        [lookup(10 * n, HOST, f"{encoded(n, 52, 'slow')}.example.com") for n in range(800)])
    c["dns-tunnel-fast-churn"] = (
        "An internal host looks up 40 new 20-character encoded names under one domain within 30 seconds.",
        label(DNS, "positive"),
        [lookup(0.75 * n, HOST, f"{encoded(n, 20, 'fast')}.example.net") for n in range(40)])
    c["dns-routine-repeats"] = (
        "An internal host looks up 40 ordinary service names under one domain, again and again, 600 times "
        "over ten hours.",
        label(DNS, "negative"),
        [lookup(60 * n, HOST, f"{('www', 'img', 'api', 'cdn', 'mail')[n % 5]}{n % 8}.example.org")
         for n in range(600)])
    c["dns-page-load-burst"] = (
        "An internal host looks up 35 distinct short service names under one domain within 20 seconds, "
        "as one busy page load does.",
        label(DNS, "negative"),
        [lookup(20 * n / 35, HOST, f"static{n}.example.org") for n in range(35)])
    return c


def render() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    entries = []
    for case_id, (note, labels, rows) in cases().items():
        ordered = sorted(rows, key=lambda row: (row["observed_at"], row["src_ip"], row.get("src_port") or 0))
        data = ("\n".join(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in ordered) + "\n").encode()
        name = f"{case_id}.jsonl.bz2"
        files[name] = bz2.compress(data, 9)
        entries.append({"id": case_id, "file": name, "sha256": hashlib.sha256(data).hexdigest(),
                        "records": len(ordered), "labels": dict(sorted(labels.items())), "note": note})
    manifest = {
        "schema": "megalodon-labelled-corpus-v1",
        "corpus_id": "synthetic-labelled-slow-v1",
        "origin": "synthetic",
        "population": f"{len(entries)} synthetic cases written to probe the slow-attack and beacon rules at their "
                      "known edges: paced scans, uploads under the window rule, jittered and long-period beacons, "
                      "slow and fast DNS tunnels, first admin connections between internal hosts, connections to unnamed addresses, and ordinary look-alikes.",
        "labelling_rules": [
            "A label states the behaviour a case contains, decided from its written description before any rule runs.",
            "positive: the case contains the behaviour the rule is named for (a scan of closed or silent ports, "
            "a sustained upload, a fixed-rhythm callback, data carried in DNS names), whatever its speed or pace.",
            "SLOW_SCAN and PORT_SCAN are named for many ports on one host, so a one-port sweep is negative for them.",
            "SLOW_EXFILTRATION is named for uploads that add up over time, so a short fast burst is negative for it.",
            "DIRECT_IP_CONNECT is named for a connection to a public address no visible DNS answer named.",
            "BEACONING and BEACON_COMB are named for a timed callback, so a timer is positive however much its "
            "sleep is jittered, and browsing at irregular gaps is negative.",
            "LATERAL_NEW_EDGE is named for a first remote-administration connection between internal hosts after "
            "learning, so a first HTTPS connection is negative for it.",
            "negative: the case does not contain that behaviour.",
            "A rule with no label for a case was not reviewed for that case and is counted as unlabelled.",
        ],
        "labeller": "tools/build_slow_corpus.py (synthetic, written with the case descriptions)",
        "limitations": [
            "Synthetic cases chosen to exercise edges; their mix is not the mix of any real network.",
            "Rates here describe these cases only and are not population error rates.",
            "Internal addresses are RFC 1918 and names are under RFC 2606 example domains. Addresses in public "
            "resolver space (8.8.x.x, 9.9.9.9) stand in for remote hosts; no traffic was sent to them.",
            "Threat rules run with shipped defaults, except that DNS name review is turned on and "
            "LATERAL_NEW_EDGE learns for one hour instead of 24.",
            "BEACON_COMB is the scheduled rhythm check, fitted once over each case's contact starts with its "
            "default settings and no expected-rhythm list; it is not a per-event rule.",
        ],
        "detector_profile": {"alert_cooldown_seconds": 30, "dns_query_length": 50, "max_events_per_source_window": 4096,
                             "max_tracked_sources": 4096, "port_scan_distinct_ports": 20, "port_scan_window_seconds": 5,
                             "syn_flood_threshold": 100, "syn_flood_window_seconds": 10},
        "threat_profile": {"dns_names": True, "lateral_learning_hours": 1},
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
            print("labelled-slow-v1 differs from tools/build_slow_corpus.py output", file=sys.stderr)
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
    sys.exit(main())
