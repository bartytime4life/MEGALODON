"""Cut a public labelled dataset's Zeek conn.log into a ``public_labelled`` accuracy corpus.

Several public command-and-control datasets (for example TQH-C2, CC BY 4.0, which runs
beacons at 30, 300, 1,800 and 3,600 second sleeps with 0, 30 and 70 percent jitter)
publish Zeek connection logs beside, or instead of, their packet captures. A full capture
is often tens of gigabytes; its conn.log is small. This tool turns one conn.log into cases
that ``megalodon-evaluate accuracy-receipt`` can score:

    python tools/public_zeek_case.py LABEL_PLAN.json conn.log CORPUS_DIR

It takes the same label plan as ``tools/public_pcap_case.py``, written by hand from the
dataset's own documentation before anything is replayed. A Zeek record is one whole
connection, not a packet, so each record becomes one connection-start row at its ``ts``:
TCP with no flags (the flow-record form the detectors already treat as a contact start) or
UDP, with no byte count. Only rules that judge connection starts alone can be labelled:
BEACONING, BEACON_COMB and LATERAL_NEW_EDGE. Packet-counting and upload rules are refused
as labels, because a flow record cannot show them what they count.

Zeek writes a record when a connection ends, so a log is not in ``ts`` order; each case is
sorted by ``ts`` before it is written. TSV (with its ``#fields`` header) and JSON-lines logs
are read, plain or gzip-compressed. ICMP and other protocols without ports are skipped and
counted. The SHA-256 of the file as read is recorded in the corpus.

It reads files only and writes a new corpus directory; it never adds to or replaces an
existing one. It opens no socket and fetches nothing: download the dataset yourself, under
its own terms, and keep it out of this repository.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_capture_case  # noqa: E402
import public_pcap_case  # noqa: E402
from public_pcap_case import PublicCaseError, _fail, _in, build_corpus, load_plan, remap, write_corpus  # noqa: E402

from megalodon.accuracy_receipt import MAX_CASE_ROWS  # noqa: E402

# Rules that look only at who opened a connection to whom, and when.
FLOW_RULES = ("BEACONING", "BEACON_COMB", "LATERAL_NEW_EDGE")
MAX_LINE_BYTES = 64 * 1024
MAX_LOG_LINES = 50_000_000
MAX_FLOW_LABEL_ROWS = 5_000_000
PROTOCOLS = {"tcp": "TCP", "udp": "UDP"}
_FLOW_NOTE = ("Each Zeek connection record is one connection-start row at its ts (TCP without flags, or UDP), "
              "with no byte count; only connection-start rules are labelled.")


class _Hashing(io.RawIOBase):
    """A raw reader that hashes every byte it hands out (the file as stored, before any gunzip)."""

    def __init__(self, handle, digest):
        super().__init__()
        self.handle, self.digest = handle, digest

    def readinto(self, buffer):
        data = self.handle.read(len(buffer))
        self.digest.update(data)
        buffer[:len(data)] = data
        return len(data)

    def readable(self):
        return True


def _lines(handle, digest):
    """Yield decoded log lines; gzip is recognised by its magic bytes, not the file name."""
    raw = io.BufferedReader(_Hashing(handle, digest), 1024 * 1024)
    stream = gzip.GzipFile(fileobj=raw, mode="rb") if raw.peek(2)[:2] == b"\x1f\x8b" else raw
    count = 0
    try:
        while True:
            line = stream.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            count += 1
            if count > MAX_LOG_LINES:
                _fail("LOG_TOO_LARGE")
            if len(line) > MAX_LINE_BYTES:
                _fail("LOG_LINE_TOO_LONG")
            yield line.decode("utf-8", "replace").rstrip("\r\n")
    except (OSError, EOFError, zlib.error):  # a damaged or truncated gzip member
        _fail("LOG_UNREADABLE")
    # Hash any bytes the reader never asked for (gzip trailing data), so the digest names the whole file.
    while raw.read(1024 * 1024):
        pass


def _records(lines):
    """Yield (record or None) per data line: a dict of the fields MEGALODON needs, or None when malformed."""
    fields = None
    for line in lines:
        if not line.strip():
            continue
        if line.startswith("#"):
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            continue
        try:
            if fields is not None:
                values = line.split("\t")
                if len(values) != len(fields):
                    yield None
                    continue
                item = {k: v for k, v in zip(fields, values, strict=True) if v not in ("-", "(empty)")}
            else:
                item = json.loads(line, object_pairs_hook=public_pcap_case._no_duplicates,
                                  parse_constant=lambda _v: _fail("LOG_NONFINITE_NUMBER"))
                if type(item) is not dict:
                    yield None
                    continue
            yield {
                "uid": item.get("uid"), "ts": item["ts"], "proto": item.get("proto", ""),
                "src": item["id.orig_h"], "sport": item["id.orig_p"],
                "dst": item["id.resp_h"], "dport": item["id.resp_p"],
            }
        except (KeyError, ValueError, PublicCaseError):
            yield None


def read_flow_labels(handle) -> tuple[dict[str, str], str]:
    """The dataset's own per-flow labels: JSON lines with `uid` and `label` (other fields are ignored)."""
    digest = hashlib.sha256()
    labels: dict[str, str] = {}
    for line in _lines(handle, digest):
        if not line.strip():
            continue
        try:
            item = json.loads(line, parse_constant=lambda _v: _fail("FLOW_LABELS_INVALID"))
        except ValueError:
            _fail("FLOW_LABELS_INVALID")
        if type(item) is not dict or type(item.get("uid")) is not str or type(item.get("label")) is not str:
            _fail("FLOW_LABELS_INVALID")
        if labels.setdefault(item["uid"], item["label"]) != item["label"]:
            _fail("FLOW_LABEL_CONFLICT")  # one flow, two labels: refuse rather than pick one
        if len(labels) > MAX_FLOW_LABEL_ROWS:
            _fail("FLOW_LABELS_TOO_LARGE")
    return labels, digest.hexdigest()


def _time(value) -> datetime:
    if type(value) is str:
        try:
            if "T" in value:  # Zeek JSON with ISO8601 timestamps
                at = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if at.tzinfo is None:
                    raise ValueError("no zone")
                return at.astimezone(timezone.utc)
            value = float(value)
        except ValueError:
            raise ValueError("bad ts") from None
    if type(value) not in (int, float) or not 0 <= value < 253402300800:
        raise ValueError("bad ts")
    return datetime.fromtimestamp(value, timezone.utc)


def _port(value) -> int:
    number = int(value) if type(value) in (int, str) else -1
    if not 0 <= number <= 65535:
        raise ValueError("bad port")
    return number


def _row(record: dict, interface: str):
    """One connection-start event row, or None when the record has no ports (ICMP and others)."""
    protocol = PROTOCOLS.get(str(record["proto"]).lower())
    if protocol is None:
        return None, None
    at = _time(record["ts"])
    src, dst = str(ipaddress.ip_address(record["src"])), str(ipaddress.ip_address(record["dst"]))
    return at, {
        "byte_count": 0, "dst_ip": dst, "dst_port": _port(record["dport"]), "interface": interface,
        "metadata": {}, "observed_at": lab_capture_case._ts(at), "protocol": protocol,
        "src_ip": src, "src_port": _port(record["sport"]), "tcp_flags": [],
    }


def cut(plan: dict, handle, flow_labels: dict[str, str] | None = None) -> tuple[dict, list[dict]]:
    """Read the log once; return its digest and counts, and one case per window, each in time order.

    A window with `flow_labels` keeps only records whose `uid` the dataset's label file gives one of those labels."""
    if flow_labels is None and any("flow_labels" in w for w in plan["windows"]):
        _fail("FLOW_LABELS_REQUIRED")
    digest = hashlib.sha256()
    interface = plan["corpus_id"][:64]
    cases = [{"window": w, "rows": [], "clamped": 0} for w in plan["windows"]]
    counts = {"records": 0, "malformed": 0, "no_ports": 0, "in_no_window": 0, "unlabelled": 0}
    for record in _records(_lines(handle, digest)):
        counts["records"] += 1
        try:
            if record is None:
                raise ValueError("malformed")
            at, row = _row(record, interface)
        except (ValueError, TypeError, OverflowError):
            counts["malformed"] += 1
            continue
        if row is None:
            counts["no_ports"] += 1
            continue
        flow_label = None if flow_labels is None else flow_labels.get(str(record["uid"]))
        if flow_labels is not None and flow_label is None:
            counts["unlabelled"] += 1
        placed = False
        for case in cases:
            w = case["window"]
            if not w["start"] <= at <= w["end"]:
                continue
            if w["nets"] and not (_in(w["nets"], row["src_ip"]) or _in(w["nets"], row["dst_ip"])):
                continue
            if "flow_labels" in w and flow_label not in w["flow_labels"]:
                continue
            placed = True
            case["rows"].append((at, len(case["rows"]), remap(dict(row), plan["address_map"])))
            if len(case["rows"]) > MAX_CASE_ROWS:
                _fail(f"WINDOW_TOO_LARGE:{w['id']}")  # narrow the window or its hosts
        if not placed:
            counts["in_no_window"] += 1
    for case in cases:
        case["rows"] = [row for _at, _n, row in sorted(case["rows"], key=lambda item: (item[0], item[1]))]
    return {"sha256": digest.hexdigest(), **counts}, cases


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("label_plan")
    parser.add_argument("conn_log")
    parser.add_argument("corpus_dir")
    parser.add_argument("--flow-labels", metavar="LABELS_JSONL",
                        help="the dataset's per-flow labels (uid, label), for windows that select by flow label")
    args = parser.parse_args(argv)
    try:
        plan_bytes = Path(args.label_plan).read_bytes()
        plan = load_plan(plan_bytes, FLOW_RULES)
        flow_labels, labels_sha256 = None, None
        if args.flow_labels:
            with open(args.flow_labels, "rb") as handle:
                flow_labels, labels_sha256 = read_flow_labels(handle)
        with open(args.conn_log, "rb") as handle:
            log, cases = cut(plan, handle, flow_labels)
        extra = [_FLOW_NOTE, f"{log['malformed']} of {log['records']} log records were malformed and "
                             f"{log['no_ports']} had no ports (ICMP and others); both were skipped."]
        if labels_sha256:
            extra.append(f"Windows with flow labels kept records by the dataset's per-flow label file "
                         f"(sha256 {labels_sha256}); {log['unlabelled']} records had no label there.")
        plan = {**plan, "limitations": [*plan.get("limitations", []), *extra]}
        capture = {"sha256": log["sha256"], "packets": log["records"], "not_ipv4": log["malformed"] + log["no_ports"]}
        manifest, files = build_corpus(plan, capture, cases, hashlib.sha256(plan_bytes).hexdigest(), unit="records")
        write_corpus(Path(args.corpus_dir), files)
    except PublicCaseError as error:
        print(json.dumps({"status": "refused", "code": str(error)}), file=sys.stderr)
        return 2
    except OSError:
        print(json.dumps({"status": "refused", "code": "FILE_UNREADABLE"}), file=sys.stderr)
        return 2
    print(json.dumps({"status": "written", "corpus_id": manifest["corpus_id"], "log_sha256": log["sha256"],
                      "records": log["records"], "malformed": log["malformed"], "no_ports": log["no_ports"],
                      "in_no_window": log["in_no_window"], "unlabelled": log["unlabelled"],
                      "cases": {c["id"]: c["records"] for c in manifest["cases"]}}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
