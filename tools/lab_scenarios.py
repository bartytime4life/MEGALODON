"""Compile a written lab scenario file into a labelled synthetic corpus.

A scenario file says, in plain data, what traffic each case contains and what
each core rule's label is. This tool turns it into a corpus directory that
``megalodon-evaluate accuracy-receipt --corpus DIR`` can score. It is the
offline half of the lab plan: a model or a person may draft the scenario file,
but labels come only from that file, written before anything is generated, and
this tool never imports or runs a detector.

It opens no socket, sends no packet and reads nothing but the scenario file.
Every address must be an RFC 5737 documentation address, so a compiled corpus
cannot name a real host.

    python tools/lab_scenarios.py compile SCENARIO.json OUT_DIR
    python tools/lab_scenarios.py check SCENARIO.json OUT_DIR   # exit 1 if OUT_DIR differs
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys

SCHEMA = "megalodon-lab-scenarios-v1"
CORPUS_SCHEMA = "megalodon-labelled-corpus-v1"
RULES = ("SYN_FLOOD", "PORT_SCAN", "DNS_TUNNELING")
LABELS = ("positive", "negative", "indeterminate")
KINDS = ("syn", "handshake", "dns")
BASE = datetime(2020, 1, 1, tzinfo=timezone.utc)
DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
RESOLVER = "198.51.100.53"
MAX_ROWS_PER_CASE = 20_000
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}")
_CORPUS_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")  # becomes every row's interface, which admission caps at 64

LABELLING_RULES = [
    "A label states the behaviour a case contains, decided from its written scenario before any rule runs.",
    "positive: the case contains the behaviour the rule is named for (a SYN flood, a port scan, a DNS tunnel), "
    "whatever its speed, spread or authorization.",
    "negative: the case does not contain that behaviour.",
    "indeterminate: the visible metadata cannot decide it either way.",
    "A rule with no label for a case was not reviewed for that case and is counted as unlabelled.",
]
DETECTOR_PROFILE = {"alert_cooldown_seconds": 30, "dns_query_length": 50, "max_events_per_source_window": 4096,
                    "max_tracked_sources": 4096, "port_scan_distinct_ports": 20, "port_scan_window_seconds": 5,
                    "syn_flood_threshold": 100, "syn_flood_window_seconds": 10}


class ScenarioError(ValueError):
    """A fixed refusal code; nothing was written."""


def _fail(code: str):
    raise ScenarioError(code)


def _keys(value, required: set[str], optional: set[str], code: str) -> dict:
    if type(value) is not dict or not required <= value.keys() or not value.keys() <= required | optional:
        _fail(code)
    return value


def _int(value, code: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        _fail(code)
    return value


def _text(value, code: str, maximum: int = 2_000) -> str:
    if type(value) is not str or not value.strip() or len(value) > maximum:
        _fail(code)
    return value


def _addresses(value) -> list[str]:
    items = value if type(value) is list else [value]
    if not 1 <= len(items) <= 256:
        _fail("INVALID_ADDRESS")
    out = []
    for item in items:
        try:
            address = ipaddress.ip_address(item) if type(item) is str else None
        except ValueError:
            address = None
        if address is None or not any(address in net for net in DOC_NETS):
            _fail("ADDRESS_NOT_DOCUMENTATION_RANGE")
        out.append(str(address))
    return out


def _ts(ms: int) -> str:
    return (BASE + timedelta(milliseconds=ms)).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _tcp(ms, iface, src, dst, sport, dport, flags):
    return {"byte_count": 60, "dst_ip": dst, "dst_port": dport, "interface": iface, "metadata": {},
            "observed_at": _ts(ms), "protocol": "TCP", "src_ip": src, "src_port": sport, "tcp_flags": sorted(flags)}


def _pattern_rows(pattern, iface: str, index: int, budget: int = MAX_ROWS_PER_CASE) -> list[dict]:
    p = _keys(pattern, {"kind", "src", "count", "interval_ms"},
              {"dst", "dst_port", "port_step", "start_ms", "stagger_ms", "length", "length_step", "length_cycle"},
              "INVALID_PATTERN")
    kind = p["kind"]
    if kind not in KINDS:
        _fail("INVALID_PATTERN_KIND")
    sources = _addresses(p["src"])
    count = _int(p["count"], "INVALID_PATTERN", 1, MAX_ROWS_PER_CASE)
    interval = _int(p["interval_ms"], "INVALID_PATTERN", 0, 86_400_000)
    start = _int(p.get("start_ms", 0), "INVALID_PATTERN", 0, 86_400_000)
    stagger = _int(p.get("stagger_ms", 0), "INVALID_PATTERN", 0, 86_400_000)
    if len(sources) * count * (3 if kind == "handshake" else 1) > budget:
        _fail("CASE_TOO_LARGE")  # checked before any row is built
    rows: list[dict] = []
    base_sport = 30000 + (index % 20) * 1000
    if kind == "dns":
        if "dst" in p or "dst_port" in p or "port_step" in p:
            _fail("INVALID_PATTERN")
        length = _int(p.get("length"), "INVALID_PATTERN", 1, 253)
        step = _int(p.get("length_step", 0), "INVALID_PATTERN", 0, 253)
        cycle = _int(p.get("length_cycle", 1), "INVALID_PATTERN", 1, 253)
        for s, src in enumerate(sources):
            for i in range(count):
                q = min(253, length + step * (i % cycle))
                rows.append({"byte_count": 60 + q, "dns_query_length": q, "dst_ip": RESOLVER, "dst_port": 53,
                             "interface": iface, "metadata": {}, "observed_at": _ts(start + s * stagger + i * interval),
                             "protocol": "DNS", "src_ip": src, "src_port": base_sport + i % 900, "tcp_flags": []})
        return rows
    if any(k in p for k in ("length", "length_step", "length_cycle")):
        _fail("INVALID_PATTERN")
    targets = _addresses(_keys({"dst": p.get("dst")}, {"dst"}, set(), "INVALID_PATTERN")["dst"])
    port = _int(p.get("dst_port"), "INVALID_PATTERN", 1, 65535)
    port_step = _int(p.get("port_step", 0), "INVALID_PATTERN", 0, 1000)
    for s, src in enumerate(sources):
        for i in range(count):
            ms = start + s * stagger + i * interval
            dst = targets[i % len(targets)]
            dport = port + port_step * i
            if dport > 65535:
                _fail("INVALID_PATTERN")
            sport = base_sport + i % 900 if port_step == 0 else base_sport
            if kind == "syn":
                rows.append(_tcp(ms, iface, src, dst, sport, dport, {"SYN"}))
            else:
                rows += [_tcp(ms, iface, src, dst, sport, dport, {"SYN"}),
                         _tcp(ms + 10, iface, dst, src, dport, sport, {"SYN", "ACK"}),
                         _tcp(ms + 20, iface, src, dst, sport, dport, {"ACK"})]
    return rows


def case_rows(scenario: dict, iface: str) -> list[dict]:
    """Every row one validated scenario case describes, in time order."""
    rows = []
    for index, pattern in enumerate(scenario["patterns"]):
        rows += _pattern_rows(pattern, iface, index)
    if len(rows) > MAX_ROWS_PER_CASE:
        _fail("CASE_TOO_LARGE")
    rows.sort(key=lambda row: (row["observed_at"], row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"]))
    return rows


def load(data: bytes) -> dict:
    try:
        raw = json.loads(data.decode("utf-8"), parse_float=lambda _v: _fail("INVALID_NUMBER"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("INVALID_SCENARIO_FILE")
    _keys(raw, {"schema", "corpus_id", "population", "scenarios"}, {"limitations"}, "INVALID_SCENARIO_FILE")
    if raw["schema"] != SCHEMA:
        _fail("UNSUPPORTED_SCENARIO_SCHEMA")
    if type(raw["corpus_id"]) is not str or not _CORPUS_ID.fullmatch(raw["corpus_id"]):
        _fail("INVALID_CORPUS_ID")
    _text(raw["population"], "INVALID_POPULATION")
    limitations = raw.get("limitations", [])
    if type(limitations) is not list:
        _fail("INVALID_SCENARIO_FILE")
    for item in limitations:
        _text(item, "INVALID_SCENARIO_FILE")
    scenarios = raw["scenarios"]
    if type(scenarios) is not list or not 1 <= len(scenarios) <= 1000:
        _fail("INVALID_SCENARIOS")
    seen: set[str] = set()
    for scenario in scenarios:
        _keys(scenario, {"id", "note", "labels", "patterns"}, set(), "INVALID_SCENARIO")
        if type(scenario["id"]) is not str or not _ID.fullmatch(scenario["id"]) or scenario["id"] in seen:
            _fail("INVALID_SCENARIO_ID")
        seen.add(scenario["id"])
        _text(scenario["note"], "INVALID_SCENARIO")
        labels = scenario["labels"]
        if type(labels) is not dict or not labels.keys() <= set(RULES) or any(v not in LABELS for v in labels.values()):
            _fail("INVALID_LABELS")
        if type(scenario["patterns"]) is not list or not 1 <= len(scenario["patterns"]) <= 32:
            _fail("INVALID_SCENARIO")
    return raw


def render(data: bytes, scenario_name: str) -> dict[str, bytes]:
    """Return {file name: bytes}. Labels are copied from the scenario file before any row exists."""
    raw = load(data)
    iface = raw["corpus_id"]
    frozen = [(s["id"], s["note"], {r: s["labels"][r] for r in RULES if r in s["labels"]}) for s in raw["scenarios"]]
    files: dict[str, bytes] = {}
    entries = []
    for (case_id, note, labels), scenario in zip(frozen, raw["scenarios"], strict=True):
        rows = case_rows(scenario, iface)
        body = ("\n".join(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows) + "\n").encode()
        name = f"{case_id}.jsonl"
        files[name] = body
        entries.append({"id": case_id, "file": name, "sha256": hashlib.sha256(body).hexdigest(),
                        "records": len(rows), "labels": labels, "note": note})
    manifest = {
        "schema": CORPUS_SCHEMA,
        "corpus_id": raw["corpus_id"],
        "origin": "synthetic",
        "population": raw["population"],
        "labelling_rules": LABELLING_RULES,
        "labeller": f"{scenario_name} sha256:{hashlib.sha256(data).hexdigest()[:16]} via tools/lab_scenarios.py",
        "limitations": list(raw.get("limitations", [])) + [
            "Documentation addresses only (RFC 5737); no real telemetry is present."],
        "detector_profile": DETECTOR_PROFILE,
        "detector_clock": "2030-01-01T00:00:00.000000Z",
        "capture_loss": {"status": "not_recorded"},
        "cases": entries,
    }
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("compile", "check"))
    parser.add_argument("scenario")
    parser.add_argument("out")
    args = parser.parse_args(argv)
    scenario = Path(args.scenario)
    out = Path(args.out)
    try:
        files = render(scenario.read_bytes(), scenario.name)
    except ScenarioError as error:
        print(json.dumps({"status": "refused", "code": str(error)}), file=sys.stderr)
        return 2
    except OSError:
        print(json.dumps({"status": "refused", "code": "SCENARIO_UNREADABLE"}), file=sys.stderr)
        return 2
    if args.action == "check":
        current = {p.name: p.read_bytes() for p in out.glob("*")} if out.is_dir() else {}
        if current != files:
            print(json.dumps({"status": "differs", "corpus": out.name}), file=sys.stderr)
            return 1
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.jsonl"):
        if stale.name not in files:
            stale.unlink()
    for name, body in files.items():
        (out / name).write_bytes(body)
    print(json.dumps({"status": "written", "cases": len(files) - 1, "corpus": out.name}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
