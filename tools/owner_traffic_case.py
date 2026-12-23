"""Turn a short recording of the owner's own network into an ``owner_authorized_real`` accuracy corpus.

The owner starts ``tcpdump`` and pipes it here. Each packet is reduced to the event metadata MEGALODON's detectors
read as it arrives, so no packet bytes are written to disk and no digest of them is kept:

    sudo tcpdump -i IFACE -s 320 -U -w - "$(python tools/owner_traffic_case.py filter)" 2>RUN/ordinary-use.txt \\
        | python tools/owner_traffic_case.py record ordinary-use RUN
    python tools/owner_traffic_case.py build RUN CORPUS_DIR --owner-authorized
    megalodon-evaluate accuracy-receipt --corpus CORPUS_DIR ...

The three cases and their labels are fixed below, before anything is recorded: ordinary use, a fast port scan and a
slow port scan that the owner runs against their own device. ``build`` refuses a scan case whose recording does not
show the scan, and takes the capture loss from tcpdump's own closing counts, never from a typed number.

It opens no socket, starts no capture, sends nothing and changes no host. The recordings hold private addresses:
keep them out of the repository. A receipt holds only counts. docs/owner-traffic-receipt.md has the whole procedure.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import lab_capture_case  # noqa: E402
import lab_scenarios  # noqa: E402
import public_pcap_case  # noqa: E402

from megalodon.accuracy_receipt import CORPUS_SCHEMA, MAX_CASE_BYTES, MAX_CASE_ROWS, parse_manifest  # noqa: E402

# Every packet a core rule can examine: TCP without ACK or RST (SYN_FLOOD, PORT_SCAN) and DNS over UDP
# (DNS_TUNNELING). It leaves out established TCP, so almost nothing but DNS questions reaches the 320-byte cut.
FILTER = "ip and ((tcp and tcp[13] & 0x14 = 0) or udp port 53)"
SCAN_PORTS = range(8000, 8040)
MIN_SCAN_PORTS = 36  # a few of the 40 may be lost; fewer means the scan did not run as described
MAX_TCPDUMP_TEXT = 64 * 1024
INTERFACE = "owner-net"
QUIET = {"SYN_FLOOD": "negative", "PORT_SCAN": "negative", "DNS_TUNNELING": "negative"}
SCAN = {**QUIET, "PORT_SCAN": "positive"}
CASES = {
    "ordinary-use": (QUIET, "Ordinary use of the owner's computer, with no scan or flood started by the owner."),
    "fast-scan": (SCAN, "The owner tried 40 TCP ports on their own device, about 20 a second."),
    "slow-scan": (SCAN, "The owner tried the same 40 TCP ports, about one a second."),
}
_COUNTS = {name: re.compile(rf"^(\d+) packets? {text}\s*$", re.MULTILINE)
           for name, text in (("captured", "captured"), ("kernel", "dropped by kernel"),
                              ("interface", "dropped by interface"))}


class OwnerCaseError(ValueError):
    """A fixed refusal code; no corpus was written."""


def _fail(code: str):
    raise OwnerCaseError(code)


def record(case_id: str, run_dir: Path, stream) -> dict:
    """Reduce a classic pcap stream to event rows; the packets themselves are dropped as they are read."""
    counts, last = {"packets": 0, "skipped": 0, "clamped": 0}, None
    target = run_dir / f"{case_id}.jsonl"
    size = 0
    try:
        handle = target.open("xb")
    except FileExistsError:
        _fail("ALREADY_RECORDED")
    try:
        with handle:
            target.chmod(0o600)
            for at, linktype, frame, wire in public_pcap_case._records(stream, _NoDigest()):
                counts["packets"] += 1
                packet = lab_capture_case._ipv4_payload(linktype, frame)
                row = lab_capture_case._event(at, packet, wire, INTERFACE) if packet is not None else None
                if row is None:
                    counts["skipped"] += 1
                    continue
                if last is not None and at < last:
                    counts["clamped"] += 1  # as the live adapter does: time never runs backwards
                    row["observed_at"] = lab_capture_case._ts(last)
                else:
                    last = at
                line = json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                size += len(line)
                if counts["packets"] - counts["skipped"] > MAX_CASE_ROWS or size > MAX_CASE_BYTES:
                    _fail("RECORDING_TOO_LARGE")  # record for a shorter time
                handle.write(line)
        if size == 0:
            _fail("NOTHING_RECORDED")  # wrong interface, or tcpdump did not start: see its text file
        # Written last: it ties this recording to tcpdump's closing counts and says the recording finished.
        (run_dir / f"{case_id}.count").write_text(f"{counts['packets']}\n", encoding="ascii")
    except BaseException:
        target.unlink(missing_ok=True)  # created above by this call; a partial recording must not be scored
        raise
    return counts


class _NoDigest:
    """Stands in for the public tool's capture digest: a hash of the owner's packets is never made."""

    def update(self, _data) -> None:
        pass


def _dropped(run_dir: Path, case_id: str) -> tuple[int, int]:
    """(packets captured, packets dropped) from tcpdump's closing lines."""
    with (run_dir / f"{case_id}.txt").open("rb") as handle:
        text = handle.read(MAX_TCPDUMP_TEXT).decode("utf-8", "replace")
    found = {name: pattern.findall(text) for name, pattern in _COUNTS.items()}
    if len(found["captured"]) != 1 or len(found["kernel"]) != 1 or len(found["interface"]) > 1:
        _fail(f"NO_TCPDUMP_COUNTS:{case_id}")  # tcpdump did not close normally, so the loss is unknown
    return int(found["captured"][0]), int(found["kernel"][0]) + sum(map(int, found["interface"]))


def _scan_seconds(case_id: str, rows: list[dict]) -> float:
    """Seconds the owner's scan took; refuses a recording that does not show one."""
    pairs: dict[tuple, dict[int, datetime]] = {}
    for row in rows:
        if row["protocol"] == "TCP" and row["dst_port"] in SCAN_PORTS and "SYN" in row["tcp_flags"] \
                and not {"ACK", "RST"} & set(row["tcp_flags"]):  # ECN adds ECE and CWR to a first SYN
            pairs.setdefault((row["src_ip"], row["dst_ip"]), {}).setdefault(
                row["dst_port"], datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00")))
    ports = max(pairs.values(), key=len, default={})
    if len(ports) < MIN_SCAN_PORTS:
        _fail(f"SCAN_NOT_SEEN:{case_id}")  # the label would describe something that did not happen
    return (max(ports.values()) - min(ports.values())).total_seconds()


def build(run_dir: Path) -> tuple[dict, dict[str, bytes]]:
    files, entries, dropped, ends = {}, [], 0, []
    for case_id, (labels, note) in CASES.items():
        with (run_dir / f"{case_id}.jsonl").open("rb") as handle:
            body = handle.read(MAX_CASE_BYTES + 1)
        rows = [json.loads(line) for line in body.splitlines()]
        captured, lost = _dropped(run_dir, case_id)
        if captured != int((run_dir / f"{case_id}.count").read_text(encoding="ascii")):
            _fail(f"COUNTS_DISAGREE:{case_id}")  # the text file belongs to another recording
        dropped += lost
        first, last = (datetime.fromisoformat(rows[i]["observed_at"].replace("Z", "+00:00")) for i in (0, -1))
        ends.append(last)
        took = (f"The scan took {_scan_seconds(case_id, rows):.1f} seconds." if labels is SCAN else
                f"The recording spans {(last - first).total_seconds() / 60:.1f} minutes.")
        files[f"{case_id}.jsonl"] = body
        entries.append({"id": case_id, "file": f"{case_id}.jsonl", "sha256": hashlib.sha256(body).hexdigest(),
                        "records": len(rows), "labels": dict(labels),
                        "note": f"{note} {took} tcpdump captured {captured} and dropped {lost}."})
    manifest = {
        "schema": CORPUS_SCHEMA, "corpus_id": "owner-traffic", "origin": "owner_authorized_real",
        "population": "One computer on the owner's own network: one stretch of ordinary use and two port scans the "
                      "owner ran against their own device.",
        "labelling_rules": [
            "Labels are fixed in tools/owner_traffic_case.py before anything is recorded, by what the owner does.",
            "Ordinary use is negative because the owner started no scan or flood; nobody inspected it packet by packet.",
            "Both scans are positive for PORT_SCAN whatever their speed."],
        "labeller": "The owner, by carrying out the described activity",
        "limitations": [
            "One computer, one session and three cases: not representative traffic and not an error rate.",
            "Only packets the three core rules can examine were recorded: IPv4 TCP without ACK or RST, and DNS over "
            "UDP port 53. IPv6 and encrypted DNS are not covered.",
            "No case is positive for SYN_FLOOD or DNS_TUNNELING, so their misses are not measured."],
        "detector_profile": lab_scenarios.DETECTOR_PROFILE,
        "detector_clock": lab_capture_case._ts(max(ends) + timedelta(days=1)),
        "capture_loss": {"status": "declared", "dropped_packets": dropped,
                         "basis": "Sum of tcpdump's closing 'dropped by kernel' and 'dropped by interface' counts."},
        "cases": entries,
    }
    text = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    parse_manifest(text)  # refuse here anything the receipt would refuse
    return manifest, {"manifest.json": text, **files}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("filter", help="Print the tcpdump filter.")
    recording = actions.add_parser("record", help="Read tcpdump's output from standard input.")
    recording.add_argument("case", choices=tuple(CASES))
    recording.add_argument("run_dir", type=Path)
    building = actions.add_parser("build", help="Make the corpus from three recordings.")
    building.add_argument("run_dir", type=Path)
    building.add_argument("corpus_dir", type=Path)
    building.add_argument("--owner-authorized", action="store_true", required=True,
                          help="You own the network and the scanned device, or have permission to test them.")
    args = parser.parse_args(argv)
    try:
        if args.action == "filter":
            print(FILTER)
            return 0
        if args.action == "record":
            result = {"status": "recorded", "case": args.case, **record(args.case, args.run_dir, sys.stdin.buffer)}
        else:
            manifest, files = build(args.run_dir)
            public_pcap_case.write_corpus(args.corpus_dir, files)
            result = {"status": "written", "cases": {c["id"]: c["records"] for c in manifest["cases"]},
                      "dropped_packets": manifest["capture_loss"]["dropped_packets"]}
    except OSError:
        print(json.dumps({"status": "refused", "code": "FILE_UNREADABLE"}), file=sys.stderr)
        return 2
    except (OwnerCaseError, public_pcap_case.PublicCaseError) as error:
        print(json.dumps({"status": "refused", "code": str(error)}), file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, IndexError):
        print(json.dumps({"status": "refused", "code": "RECORDING_DAMAGED"}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
