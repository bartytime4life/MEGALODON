"""Cut a public labelled dataset's packet capture into a ``public_labelled`` accuracy corpus.

Public intrusion datasets (for example CIC-Bell-DNS-EXF-2021 or CIC-IDS2017)
publish packet captures and say, by time window and host, which traffic is an
attack. This tool turns one such capture into cases that
``megalodon-evaluate accuracy-receipt`` can score:

    python tools/public_pcap_case.py LABEL_PLAN.json CAPTURE.pcap CORPUS_DIR

The label plan is written by hand from the dataset's own documentation before
the capture is replayed, so labels never follow from what the detector found.
It names the dataset (URL, licence, citation, where its labels come from) and
lists windows: a start and end time, optional host networks, and a label per
rule. Each window becomes one case holding the packets inside it, converted to
the same event metadata MEGALODON's detectors read. The SHA-256 of the capture
that was read is recorded in the corpus, so a receipt names the exact bytes.

It reads files only and writes a new corpus directory; it never adds to or
replaces an existing one. It opens no socket and fetches nothing: download the
dataset yourself, under its own terms, and keep it out of this repository.
Only classic pcap (not pcapng: convert with ``editcap -F pcap``) with Ethernet
or Linux cooked framing and IPv4 is read; anything else is skipped and counted.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_capture_case  # noqa: E402
import lab_scenarios  # noqa: E402

from megalodon.accuracy_receipt import (  # noqa: E402
    CORPUS_SCHEMA, LABELLED_RULES, LABELS, MAX_CASE_BYTES, MAX_CASE_ROWS, MAX_CASES, MAX_MANIFEST_BYTES,
    NETWORK_RULES,
    parse_manifest,
)

PLAN_SCHEMA = "megalodon-public-label-plan-v1"
MAX_PLAN_BYTES = 256 * 1024
MAX_HOST_NETS = 64
CHUNK = 1024 * 1024
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_FLOW_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
MAX_FLOW_LABELS = 16
MAX_ADDRESS_MAP = 64
# Rules a cut capture can feed: its rows carry addresses, ports, flags, sizes and DNS query lengths, but no DNS
# names or answers, so the DNS-name rules (which also need threat_profile dns_names) cannot be labelled here. Of the
# name, TLS and local-network rules, only paced sign-in guessing needs no more than that.
PACKET_RULES = tuple(rule for rule in LABELLED_RULES
                     if rule not in {"DNS_TUNNEL_CHURN", "DNS_TUNNEL_VOLUME", "DIRECT_IP_CONNECT",
                                     *NETWORK_RULES} or rule == "SLOW_BRUTE_FORCE")
FORMATS = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
           b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}


class PublicCaseError(ValueError):
    """A fixed refusal code; nothing was written."""


def _fail(code: str):
    raise PublicCaseError(code)


def _time(value) -> datetime:
    if type(value) is not str:
        _fail("INVALID_WINDOW_TIME")
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        _fail("INVALID_WINDOW_TIME")
    if at.tzinfo is None:
        _fail("WINDOW_TIME_NEEDS_ZONE")  # dataset schedules are often local time; say which
    return at.astimezone(timezone.utc)


def _no_duplicates(pairs):
    """Refuse a key given twice: plain JSON keeps the last one, which could flip a label unseen."""
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("DUPLICATE_FIELD")
        result[key] = value
    return result


def load_plan(data: bytes, rules: tuple[str, ...] = PACKET_RULES) -> dict:
    """Validate a label plan; refused plans name the first problem found.

    `rules` are the rules a window may label: those a cut capture's rows can feed, fewer for flow logs."""
    if len(data) > MAX_PLAN_BYTES:
        _fail("PLAN_TOO_LARGE")
    try:
        raw = json.loads(data, object_pairs_hook=_no_duplicates)
    except PublicCaseError:
        raise
    except ValueError:
        _fail("INVALID_PLAN")
    keys = {"schema", "corpus_id", "source", "population", "labelling_rules", "labeller", "windows"}
    if type(raw) is not dict or not keys <= raw.keys() or not raw.keys() <= keys | {"limitations", "detector_profile", "threat_profile", "address_map"}:
        _fail("INVALID_PLAN")
    if raw["schema"] != PLAN_SCHEMA:
        _fail("UNSUPPORTED_PLAN_SCHEMA")
    if type(raw["corpus_id"]) is not str or not _ID.fullmatch(raw["corpus_id"]):
        _fail("INVALID_CORPUS_ID")
    if type(raw["source"]) is not dict or "archive_sha256" in raw["source"]:
        _fail("INVALID_SOURCE")  # the digest is computed from the capture, never declared
    windows = raw["windows"]
    if type(windows) is not list or not 1 <= len(windows) <= MAX_CASES:
        _fail("INVALID_WINDOWS")
    seen, parsed = set(), []
    for item in windows:
        if type(item) is not dict or not {"id", "start", "end", "labels"} <= item.keys() \
                or not item.keys() <= {"id", "start", "end", "labels", "hosts", "note", "flow_labels"}:
            _fail("INVALID_WINDOW")
        if type(item["id"]) is not str or not _ID.fullmatch(item["id"]) or item["id"] in seen:
            _fail("INVALID_WINDOW_ID")
        seen.add(item["id"])
        start, end = _time(item["start"]), _time(item["end"])
        if not start < end:
            _fail("INVALID_WINDOW_RANGE")
        labels = item["labels"]
        if type(labels) is not dict or not labels or not labels.keys() <= set(rules) \
                or any(v not in LABELS for v in labels.values()):
            _fail("INVALID_LABELS")
        hosts = item.get("hosts", [])
        if type(hosts) is not list or len(hosts) > MAX_HOST_NETS:
            _fail("INVALID_HOSTS")
        try:
            nets = [ipaddress.ip_network(h, strict=False) for h in hosts]
        except (TypeError, ValueError):
            _fail("INVALID_HOSTS")
        note = item.get("note", "")
        if type(note) is not str or len(note) > 1000:
            _fail("INVALID_WINDOW")
        flow_labels = item.get("flow_labels")
        if flow_labels is not None and (type(flow_labels) is not list or not 1 <= len(flow_labels) <= MAX_FLOW_LABELS
                                        or any(type(x) is not str or not _FLOW_LABEL.fullmatch(x) for x in flow_labels)):
            _fail("INVALID_FLOW_LABELS")
        parsed.append({"id": item["id"], "start": start, "end": end, "labels": dict(labels), "nets": nets,
                       "hosts": list(hosts), "note": note,
                       **({"flow_labels": frozenset(flow_labels)} if flow_labels is not None else {})})
    return {**raw, "windows": parsed, "address_map": _address_map(raw.get("address_map", {}))}


def _address_map(value) -> list[tuple]:
    """Declared address stand-ins, such as a lab's private C2 server shown as a public address.

    The beacon, lateral and upload rules judge traffic by whether each end is internal (RFC 1918 and similar) or
    public, and testbeds often number their hosts otherwise: a C2 server on a private address, or victims on a
    range such as 172.40.0.0/24 that is not private space. A plan may name stand-ins, one address for another or a
    network for another of the same size (each host keeps its offset); every one is written into the corpus
    limitations."""
    if type(value) is not dict or len(value) > MAX_ADDRESS_MAP:
        _fail("INVALID_ADDRESS_MAP")
    result = []
    for old, new in value.items():
        try:
            old_net, new_net = ipaddress.ip_network(old, strict=True), ipaddress.ip_network(new, strict=True)
        except (TypeError, ValueError):
            _fail("INVALID_ADDRESS_MAP")
        if old_net == new_net or old_net.version != new_net.version or old_net.prefixlen != new_net.prefixlen:
            _fail("INVALID_ADDRESS_MAP")
        result.append((old_net, new_net))
    nets = [net for pair in result for net in pair]
    if any(a.overlaps(b) for i, a in enumerate(nets) for b in nets[i + 1:]):
        _fail("INVALID_ADDRESS_MAP")  # one address, one name: no overlapping sources, targets or chains
    return result


def _mapped(address: str, address_map: list[tuple]) -> str:
    ip = ipaddress.ip_address(address)
    for old, new in address_map:
        if ip.version == old.version and ip in old:
            return str(new.network_address + (int(ip) - int(old.network_address)))
    return address


def remap(row: dict, address_map: list[tuple]) -> dict:
    if address_map:
        row["src_ip"] = _mapped(row["src_ip"], address_map)
        row["dst_ip"] = _mapped(row["dst_ip"], address_map)
    return row


def _records(handle, digest):
    """Yield (time, linktype, frame, wire length) from a classic pcap stream, hashing every byte read."""
    def read(size):
        data = handle.read(size)
        digest.update(data)
        return data

    header = read(24)
    if header[:4] == b"\x0a\x0d\x0d\x0a":
        _fail("PCAPNG_NOT_SUPPORTED")
    if len(header) < 24 or header[:4] not in FORMATS:
        _fail("CAPTURE_NOT_PCAP")
    endian, per_second = FORMATS[header[:4]]
    linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
    while True:
        record = read(16)
        if not record:
            return
        if len(record) < 16:
            _fail("CAPTURE_TRUNCATED")
        seconds, fraction, captured, wire = struct.unpack(endian + "IIII", record)
        if captured > 262_144:
            _fail("CAPTURE_CORRUPT")
        frame = read(captured)
        if len(frame) != captured:
            _fail("CAPTURE_TRUNCATED")
        at = datetime.fromtimestamp(seconds, timezone.utc) + timedelta(microseconds=fraction * 1_000_000 // per_second)
        yield at, linktype, frame, wire


def _in(nets, address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in nets)


def cut(plan: dict, handle) -> tuple[dict, list[dict]]:
    """Read the capture once; return its digest and counts, and one case per window."""
    if any("flow_labels" in w for w in plan["windows"]):
        _fail("FLOW_LABELS_UNSUPPORTED")  # a packet has no flow id to look a label up by
    digest = hashlib.sha256()
    interface = plan["corpus_id"][:64]
    cases = [{"window": w, "rows": [], "last": None, "clamped": 0} for w in plan["windows"]]
    counts = {"packets": 0, "not_ipv4": 0, "in_no_window": 0}
    for at, linktype, frame, wire in _records(handle, digest):
        counts["packets"] += 1
        payload = lab_capture_case._ipv4_payload(linktype, frame)
        row = lab_capture_case._event(at, payload, wire, interface) if payload is not None else None
        if row is None:
            counts["not_ipv4"] += 1
            continue
        placed = False
        for case in cases:
            w = case["window"]
            if not w["start"] <= at <= w["end"]:
                continue
            if w["nets"] and not (_in(w["nets"], row["src_ip"]) or _in(w["nets"], row["dst_ip"])):
                continue
            placed = True
            copy = remap(dict(row), plan["address_map"])  # hosts above match the addresses as captured
            if case["last"] is not None and at < case["last"]:
                case["clamped"] += 1  # the detector refuses time running backwards; the live adapter clamps too
                copy["observed_at"] = lab_capture_case._ts(case["last"])
            else:
                case["last"] = at
            case["rows"].append(copy)
            if len(case["rows"]) > MAX_CASE_ROWS:
                _fail(f"WINDOW_TOO_LARGE:{w['id']}")  # narrow the window or its hosts
        if not placed:
            counts["in_no_window"] += 1
    return {"sha256": digest.hexdigest(), **counts}, cases


def build_corpus(plan: dict, capture: dict, cases: list[dict], plan_sha256: str,
                 unit: str = "packets") -> tuple[dict, dict[str, bytes]]:
    files, entries = {}, []
    for case in cases:
        w = case["window"]
        if not case["rows"]:
            _fail(f"WINDOW_EMPTY:{w['id']}")  # wrong time zone, wrong capture, or a host filter that matches nothing
        body = ("\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in case["rows"]) + "\n").encode()
        if len(body) > MAX_CASE_BYTES:
            _fail(f"WINDOW_TOO_LARGE:{w['id']}")
        name = f"{w['id']}.jsonl"
        files[name] = body
        hosts = f" hosts {', '.join(w['hosts'])};" if w["hosts"] else ""
        note = (f"{w['note']} Window {lab_capture_case._ts(w['start'])} to {lab_capture_case._ts(w['end'])};{hosts} "
                f"{len(case['rows'])} {unit}; "
                + (f"{case['clamped']} timestamps clamped forward." if unit == "packets" else "sorted by ts.")).strip()
        entries.append({"id": w["id"], "file": name, "sha256": hashlib.sha256(body).hexdigest(),
                        "records": len(case["rows"]), "labels": w["labels"], "note": note[:2000]})
    last_end = max(w["end"] for w in plan["windows"])
    source_line = (
        f"Cut from one capture (sha256 {capture['sha256']}) by label plan sha256 {plan_sha256}; "
        f"{capture['not_ipv4']} of {capture['packets']} packets were not IPv4 and were skipped."
        if unit == "packets" else
        f"Cut from one Zeek conn.log (sha256 {capture['sha256']}) by label plan sha256 {plan_sha256}.")
    mapped = plan.get("address_map") or []
    limitations = list(plan.get("limitations", [])) + [
        source_line,
        *([("Addresses replaced by declared stand-ins (hosts and windows match the original addresses): "
            + ", ".join(f"{old} -> {new}" for old, new in mapped))[:2000]] if mapped else []),
        "Labels are the dataset authors', applied by time window and host; they inherit that dataset's errors.",
    ]
    manifest = {
        "schema": CORPUS_SCHEMA, "corpus_id": plan["corpus_id"], "origin": "public_labelled",
        "source": {**plan["source"], "archive_sha256": capture["sha256"]},
        "population": plan["population"], "labelling_rules": plan["labelling_rules"], "labeller": plan["labeller"],
        "limitations": limitations,
        "detector_profile": plan.get("detector_profile", lab_scenarios.DETECTOR_PROFILE),
        # Threat-rule settings (numbers and switches only); checked by parse_manifest below.
        **({"threat_profile": plan["threat_profile"]} if "threat_profile" in plan else {}),
        "detector_clock": lab_capture_case._ts(last_end + timedelta(days=1)),
        "capture_loss": {"status": "not_recorded"},
        "cases": entries,
    }
    text = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    if len(text) > MAX_MANIFEST_BYTES:
        _fail("CORPUS_FULL")
    try:
        parse_manifest(text)  # refuse here, not at scoring time, anything the receipt would refuse
    except ValueError as error:
        _fail(f"MANIFEST_REFUSED:{error}")
    return manifest, {"manifest.json": text, **files}


def write_corpus(directory: Path, files: dict[str, bytes]) -> None:
    try:
        directory.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        _fail("CORPUS_DIR_EXISTS")  # a corpus is cut once; choose a new directory
    for name, data in files.items():
        (directory / name).write_bytes(data)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("label_plan")
    parser.add_argument("capture")
    parser.add_argument("corpus_dir")
    args = parser.parse_args(argv)
    try:
        plan_bytes = Path(args.label_plan).read_bytes()
        plan = load_plan(plan_bytes)
        with open(args.capture, "rb", buffering=CHUNK) as handle:
            capture, cases = cut(plan, handle)
        manifest, files = build_corpus(plan, capture, cases, hashlib.sha256(plan_bytes).hexdigest())
        write_corpus(Path(args.corpus_dir), files)
    except PublicCaseError as error:
        print(json.dumps({"status": "refused", "code": str(error)}), file=sys.stderr)
        return 2
    except OSError:
        print(json.dumps({"status": "refused", "code": "FILE_UNREADABLE"}), file=sys.stderr)
        return 2
    print(json.dumps({"status": "written", "corpus_id": manifest["corpus_id"], "capture_sha256": capture["sha256"],
                      "packets": capture["packets"], "in_no_window": capture["in_no_window"],
                      "cases": {c["id"]: c["records"] for c in manifest["cases"]}}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
