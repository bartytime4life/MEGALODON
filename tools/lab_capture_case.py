"""Turn one executed lab run and the lab sensor's packet capture into a labelled real case.

After ``tools/lab_runner.py execute`` has run on every source host of a run,
copy each host's ``sent-ADDR.jsonl`` into the run directory and take the
sensor's capture of the lab segment (``tcpdump -i IFACE -w run.pcap``). This
tool cuts the capture to the run's time window and to packets between lab
addresses, converts each packet to the same event metadata MEGALODON's
detectors read, and adds it as one case to a corpus whose origin is
``owner_authorized_real``. Labels come from the run's frozen ``labels.json``,
checked against the digest ``plan`` printed. Then:

    megalodon-evaluate accuracy-receipt --corpus CORPUS_DIR ...

    python tools/lab_capture_case.py RUN_DIR run.pcap LAB.json CORPUS_DIR --labels-sha256 DIGEST \\
        [--dropped N --drop-basis "tcpdump: 0 packets dropped by kernel"]

It reads files only. It opens no socket, starts no capture and changes no host.
Only classic pcap (not pcapng) with Ethernet or Linux cooked framing and IPv4
is read; anything else in the capture is skipped and counted.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_runner  # noqa: E402
import lab_scenarios  # noqa: E402

from megalodon.accuracy_receipt import MAX_CASE_BYTES, MAX_CASE_ROWS, MAX_CASES, MAX_MANIFEST_BYTES  # noqa: E402

LEAD = timedelta(seconds=2)
TAIL = timedelta(seconds=15)  # longer than every detector window in the profile
MAX_CAPTURE_BYTES = 512 * 1024 * 1024
FLAG_BITS = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"),
             (0x40, "ECE"), (0x80, "CWR"))
LINK_ETHERNET, LINK_SLL, LINK_SLL2 = 1, 113, 276


class CaseError(ValueError):
    """A fixed refusal code; nothing was written."""


def _fail(code: str):
    raise CaseError(code)


def _ts(at: datetime) -> str:
    return at.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _packets(data: bytes):
    """Yield (time, linktype, frame bytes, wire length) from a classic pcap file."""
    if len(data) < 24:
        _fail("CAPTURE_NOT_PCAP")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        _fail("PCAPNG_NOT_SUPPORTED")
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
               b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}
    if magic not in formats:
        _fail("CAPTURE_NOT_PCAP")
    endian, per_second = formats[magic]
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    offset = 24
    while offset + 16 <= len(data):
        seconds, fraction, captured, wire = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + captured > len(data):
            _fail("CAPTURE_TRUNCATED")
        at = datetime.fromtimestamp(seconds, timezone.utc) + timedelta(microseconds=fraction * 1_000_000 // per_second)
        yield at, linktype, data[offset:offset + captured], wire
        offset += captured
    if offset != len(data):
        _fail("CAPTURE_TRUNCATED")


def _ipv4_payload(linktype: int, frame: bytes) -> bytes | None:
    if linktype == LINK_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype, start = struct.unpack("!H", frame[12:14])[0], 14
        while ethertype in (0x8100, 0x88A8) and len(frame) >= start + 4:
            ethertype, start = struct.unpack("!H", frame[start + 2:start + 4])[0], start + 4
    elif linktype == LINK_SLL:
        if len(frame) < 16:
            return None
        ethertype, start = struct.unpack("!H", frame[14:16])[0], 16
    elif linktype == LINK_SLL2:
        if len(frame) < 20:
            return None
        ethertype, start = struct.unpack("!H", frame[0:2])[0], 20
    else:
        return None
    return frame[start:] if ethertype == 0x0800 else None


def _dns_query_length(payload: bytes) -> tuple[bool, int | None]:
    """(is a DNS message, question name length without the root dot for a query)."""
    if len(payload) < 12:
        return False, None
    flags, questions = struct.unpack("!HH", payload[2:6])
    if questions < 1:
        return True, None
    if flags & 0x8000:
        return True, None  # a response echoes the client's question; do not attribute it to the resolver
    labels, offset = [], 12
    while offset < len(payload):
        size = payload[offset]
        if size == 0:
            return True, len(".".join(labels))
        if size & 0xC0 or offset + 1 + size > len(payload):
            return True, None
        labels.append(payload[offset + 1:offset + 1 + size].decode("latin-1"))
        offset += 1 + size
    return True, None


def _event(at: datetime, packet: bytes, wire: int, interface: str) -> dict | None:
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    header = (packet[0] & 0x0F) * 4
    fragment = struct.unpack("!H", packet[6:8])[0]
    if fragment & 0x1FFF or len(packet) < header:
        return None  # not the first fragment: no transport header to read
    proto = packet[9]
    src, dst = str(ipaddress.IPv4Address(packet[12:16])), str(ipaddress.IPv4Address(packet[16:20]))
    body = packet[header:]
    row = {"byte_count": wire, "dst_ip": dst, "interface": interface, "metadata": {}, "observed_at": _ts(at),
           "protocol": "IP", "src_ip": src, "tcp_flags": []}
    if proto == 6 and len(body) >= 14:
        sport, dport = struct.unpack("!HH", body[:4])
        row.update(protocol="TCP", src_port=sport, dst_port=dport,
                   tcp_flags=sorted(name for bit, name in FLAG_BITS if body[13] & bit))
    elif proto == 1:
        row["protocol"] = "ICMP"          # the detector's sweep and tunnel rules read ICMP, not a bare IP row
    elif proto == 17 and len(body) >= 8:
        sport, dport = struct.unpack("!HH", body[:4])
        row.update(protocol="UDP", src_port=sport, dst_port=dport)
        if 53 in (sport, dport):
            is_dns, length = _dns_query_length(body[8:])
            if is_dns:
                row["protocol"] = "DNS"
                if length is not None:
                    row["dns_query_length"] = length
    return row


def _window(run_dir: Path, labels: dict) -> tuple[datetime, datetime]:
    """The send window, only for a run whose every source sent its whole share of the frozen plan."""
    try:
        plan_bytes = (run_dir / "plan.jsonl").read_bytes()
    except OSError:
        _fail("RUN_DIR_INCOMPLETE")
    if lab_runner._sha256(plan_bytes) != labels.get("plan_sha256"):
        _fail("PLAN_DIGEST_MISMATCH")
    planned: dict[str, int] = {}
    for line in plan_bytes.splitlines():
        source = json.loads(line)["src"]
        planned[source] = planned.get(source, 0) + 1
    times = []
    for source, count in planned.items():
        path = run_dir / f"sent-{source}.jsonl"
        try:
            entries = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            times += [datetime.fromisoformat(entry["at"]) for entry in entries]
        except (OSError, ValueError, KeyError, TypeError):
            _fail("SENT_LOG_MISSING")  # every source host's log must be copied in before a case is built
        if len(entries) != count:
            _fail("RUN_INCOMPLETE")  # an interrupted source did not generate the labelled behaviour
        # A connection that never completed is not the handshake the scenario's labels describe.
        if any(entry.get("outcome") not in ("sent", "connected", "refused") for entry in entries):
            _fail("RUN_HAD_FAILED_SENDS")  # "refused" is the behaviour sweep/guessing cases describe; a timeout is not
    return min(times) - LEAD, max(times) + TAIL


def build_case(run_dir: Path, capture: bytes, config_bytes: bytes, labels_sha256: str) -> dict:
    try:
        labels_bytes = (run_dir / "labels.json").read_bytes()
        labels = json.loads(labels_bytes)
    except (OSError, ValueError):
        _fail("RUN_DIR_INCOMPLETE")
    if lab_runner._sha256(labels_bytes) != labels_sha256:
        _fail("LABELS_DIGEST_MISMATCH")
    if labels.get("lab_config_sha256") != lab_runner._sha256(config_bytes):
        _fail("LAB_CONFIG_CHANGED")
    config = lab_runner.load_config(config_bytes, require_authorization=True)
    # The outside stand-in is a lab subnet too: its packets are part of the run, not traffic to drop.
    lab_nets = list(config["nets"])
    if config["outside_subnet"] is not None:
        lab_nets.append(ipaddress.ip_network(config["outside_subnet"]))
    start, end = _window(run_dir, labels)
    interface = config["lab_id"][:64]
    rows, skipped = [], {"outside_window": 0, "outside_lab": 0, "not_ipv4": 0}
    clamped, last = 0, None
    for at, linktype, frame, wire in _packets(capture):
        if not start <= at <= end:
            skipped["outside_window"] += 1
            continue
        payload = _ipv4_payload(linktype, frame)
        row = _event(at, payload, wire, interface) if payload is not None else None
        if row is None:
            skipped["not_ipv4"] += 1
            continue
        if not all(any(ipaddress.ip_address(row[k]) in net for net in lab_nets) for k in ("src_ip", "dst_ip")):
            skipped["outside_lab"] += 1
            continue
        if last is not None and at < last:
            # As the live adapter does: never let time run backwards, or the detector refuses the row.
            clamped += 1
            row["observed_at"] = _ts(last)
        else:
            last = at
        rows.append(row)
        if len(rows) > MAX_CASE_ROWS:
            _fail("CASE_TOO_LARGE")  # stop before holding an oversized case in memory
    if not rows:
        _fail("NO_LAB_PACKETS_IN_WINDOW")
    if len(rows) > MAX_CASE_ROWS:
        _fail("CASE_TOO_LARGE")
    body = ("\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in rows) + "\n").encode()
    if len(body) > MAX_CASE_BYTES:
        _fail("CASE_TOO_LARGE")  # accuracy-receipt could not read it
    case_id = f"{labels['case_id']}-{labels_sha256[:12]}"[:96]
    note = (f"{labels['note']} Sent by tools/lab_runner.py on {config['lab_id']}; labels sha256 {labels_sha256}; "
            f"capture sha256 {hashlib.sha256(capture).hexdigest()}; window {_ts(start)} to {_ts(end)}; "
            f"skipped {skipped['outside_window']} outside window, {skipped['outside_lab']} outside lab, "
            f"{skipped['not_ipv4']} not IPv4; {clamped} timestamps clamped forward.")
    view = labels.get("lab_view")
    return {"id": case_id, "file": f"{case_id}.jsonl", "body": body, "labels": labels["labels"], "note": note[:2000],
            "lab_id": config["lab_id"], "window_end": end, "rows": len(rows), "skipped": skipped,
            "clamped": clamped,
            **({"lab_view": {"inside": view["inside"], "outside": view["outside"], "lab_id": config["lab_id"],
                             "lab_config_sha256": lab_runner._sha256(config_bytes)}} if view else {})}


def add_to_corpus(corpus_dir: Path, case: dict, capture_loss: dict) -> dict:
    manifest_path = corpus_dir / "manifest.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
        if manifest.get("origin") != "owner_authorized_real" or manifest.get("corpus_id") != _corpus_id(case):
            _fail("CORPUS_MISMATCH")
        if manifest.get("lab_view") != case.get("lab_view"):
            _fail("LAB_VIEW_MIXED")  # every case in one corpus must read its addresses the same way
        if any(existing["id"] == case["id"] for existing in manifest["cases"]):
            _fail("CASE_ALREADY_IN_CORPUS")
        if manifest["capture_loss"]["status"] != capture_loss["status"]:
            _fail("CAPTURE_LOSS_MIXED")
        if capture_loss["status"] == "declared":
            capture_loss = {"status": "declared",
                            "dropped_packets": manifest["capture_loss"]["dropped_packets"] + capture_loss["dropped_packets"],
                            "basis": f"{manifest['capture_loss']['basis']} | {capture_loss['basis']}"[:2000]}
    else:
        manifest = {
            "schema": lab_scenarios.CORPUS_SCHEMA, "corpus_id": _corpus_id(case), "origin": "owner_authorized_real",
            "population": f"Scenario cases sent by tools/lab_runner.py on the owner's isolated lab {case['lab_id']} "
                          "and captured by its sensor; each case's note names its labels, capture and time window.",
            "labelling_rules": lab_scenarios.LABELLING_RULES,
            "labeller": "tools/lab_runner.py (labels frozen from the scenario file before any packet was sent)",
            "limitations": ["Lab traffic between the owner's own virtual machines; no household background.",
                            "Rates describe these runs only and are not population error rates."],
            "detector_profile": lab_scenarios.DETECTOR_PROFILE, "detector_clock": "", "capture_loss": {}, "cases": [],
            **({"lab_view": case["lab_view"]} if "lab_view" in case else {}),
        }
    clock = max(filter(None, [manifest["detector_clock"], _ts(case["window_end"] + timedelta(days=1))]))
    manifest["detector_clock"] = clock
    manifest["capture_loss"] = capture_loss
    manifest["cases"].append({"id": case["id"], "file": case["file"], "sha256": hashlib.sha256(case["body"]).hexdigest(),
                              "records": case["rows"], "labels": case["labels"], "note": case["note"]})
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if len(manifest["cases"]) > MAX_CASES or len(text.encode()) > MAX_MANIFEST_BYTES:
        _fail("CORPUS_FULL")  # start a new corpus directory; this one must stay scoreable
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / case["file"]).write_bytes(case["body"])
    manifest_path.write_text(text)
    return manifest


def _corpus_id(case: dict) -> str:
    lab = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in case["lab_id"].lower()).strip("-._") or "lab"
    return f"lab-{lab}"[:64]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir")
    parser.add_argument("capture")
    parser.add_argument("lab_config")
    parser.add_argument("corpus_dir")
    parser.add_argument("--labels-sha256", required=True)
    parser.add_argument("--dropped", type=int)
    parser.add_argument("--drop-basis")
    args = parser.parse_args(argv)
    if (args.dropped is None) != (args.drop_basis is None) or (args.dropped is not None and args.dropped < 0):
        parser.error("--dropped and --drop-basis go together, with a count of 0 or more")
    capture_loss = ({"status": "not_recorded"} if args.dropped is None
                    else {"status": "declared", "dropped_packets": args.dropped, "basis": args.drop_basis})
    try:
        path = Path(args.capture)
        if path.stat().st_size > MAX_CAPTURE_BYTES:
            _fail("CAPTURE_TOO_LARGE")
        case = build_case(Path(args.run_dir), path.read_bytes(), Path(args.lab_config).read_bytes(),
                          args.labels_sha256)
        manifest = add_to_corpus(Path(args.corpus_dir), case, capture_loss)
    except (CaseError, lab_runner.LabRunError) as error:
        print(json.dumps({"status": "refused", "code": str(error)}), file=sys.stderr)
        return 2
    except OSError:
        print(json.dumps({"status": "refused", "code": "FILE_UNREADABLE"}), file=sys.stderr)
        return 2
    print(json.dumps({"status": "added", "case": case["id"], "rows": case["rows"], "skipped": case["skipped"],
                      "corpus_cases": len(manifest["cases"])}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
