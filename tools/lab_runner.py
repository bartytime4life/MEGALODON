"""Plan, and only on explicit request send, one lab scenario case on an isolated lab network.

This is the live half of tools/lab_scenarios.py. It reads the same scenario
file, maps each RFC 5737 documentation address to an address on the owner's
isolated lab subnet, and writes the case's labels to disk before any packet
can be sent. MEGALODON's own capture then records what happened, and the
accuracy receipt, not this tool or any model, decides what was detected.

    # No network: freeze labels and write the send plan.
    python tools/lab_runner.py plan SCENARIO.json LAB.json CASE_ID RUN_DIR

    # Sends packets. Only on the owner's own isolated lab, from one lab host.
    python tools/lab_runner.py execute RUN_DIR LAB.json --source 10.77.0.10 --i-own-this-lab \
        --labels-sha256 SHA256_PRINTED_BY_PLAN --start-at 2026-12-20T18:00:00Z

``plan`` opens no socket. ``execute`` refuses unless the lab file records the
owner's authorization, every address is on a private lab subnet, this host
routes to every destination from an address on that subnet, the run directory
has not been executed before, and the frozen labels and plan still match
their recorded digests. It never spoofs a source address: each lab host runs
only the actions whose source is its own address.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_scenarios  # noqa: E402

CONFIG_SCHEMA = "megalodon-lab-config-v1"
RUN_SCHEMA = "megalodon-lab-run-v1"
MAX_PREFIX = 16
MAX_DURATION_MS = 2 * 60 * 60 * 1000
MIN_DNS_LENGTH = len("a.lab.test")
MAX_START_DELAY_S = 24 * 60 * 60
MAX_RATE = 1_000  # actions per second, averaged over any one second of the plan
MAX_FILLER = 4 * 1024 * 1024


class LabRunError(ValueError):
    """A fixed refusal code; no packet was sent."""


def _fail(code: str):
    raise LabRunError(code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _private_net(text) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(text, strict=True)
    except (TypeError, ValueError):
        _fail("INVALID_LAB_SUBNET")
    if (net.version != 4 or net.prefixlen < MAX_PREFIX or not net.is_private or net.is_loopback
            or net.is_link_local or net.is_multicast or any(net.overlaps(d) for d in lab_scenarios.DOC_NETS)):
        _fail("LAB_SUBNET_NOT_PRIVATE")
    return net


def load_config(data: bytes, require_authorization: bool) -> dict:
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("INVALID_LAB_CONFIG")
    allowed = {"schema", "lab_id", "lab_subnets", "address_map", "resolver", "owner_authorization", "outside_subnet"}
    if type(raw) is not dict or not {"schema", "lab_id", "lab_subnets", "address_map", "resolver"} <= raw.keys() \
            or not raw.keys() <= allowed:
        _fail("INVALID_LAB_CONFIG")
    if raw["schema"] != CONFIG_SCHEMA:
        _fail("UNSUPPORTED_LAB_CONFIG")
    if type(raw["lab_subnets"]) is not list or not 1 <= len(raw["lab_subnets"]) <= 8:
        _fail("INVALID_LAB_SUBNET")
    nets = [_private_net(n) for n in raw["lab_subnets"]]
    # A lab-only stand-in for the internet. Several rules only watch traffic between the inside and the internet, which
    # an isolated lab never reaches; this names one private lab subnet to play the outside. It is only ever in a lab
    # file the owner wrote and authorized: no command option, settings key or environment variable can set it on a
    # running MEGALODON, so a live sensor can never be told that a private network is public. It is shown in the run
    # labels and in every receipt built from the run.
    outside = None
    if "outside_subnet" in raw:
        outside = _private_net(raw["outside_subnet"])
        if any(outside.overlaps(net) for net in nets):
            _fail("OUTSIDE_SUBNET_OVERLAPS_LAB")

    def lab_address(text):
        try:
            address = ipaddress.ip_address(text)
        except (TypeError, ValueError):
            _fail("INVALID_LAB_ADDRESS")
        pool = nets if outside is None else [*nets, outside]
        if not any(address in net for net in pool) or address in {n.network_address for n in pool} \
                or address in {n.broadcast_address for n in pool}:
            _fail("LAB_ADDRESS_OUTSIDE_SUBNET")
        return str(address)

    if type(raw["address_map"]) is not dict or not raw["address_map"]:
        _fail("INVALID_ADDRESS_MAP")
    mapping = {}
    for doc, lab in raw["address_map"].items():
        lab_scenarios._addresses(doc)
        mapping[doc] = lab_address(lab)
    mapping[lab_scenarios.RESOLVER] = lab_address(raw["resolver"])
    auth = raw.get("owner_authorization")
    if require_authorization:
        if type(auth) is not dict or set(auth) != {"by", "date", "statement"} \
                or not all(type(v) is str and v.strip() for v in auth.values()):
            _fail("OWNER_AUTHORIZATION_NOT_RECORDED")
    out_map = {doc: lab for doc, lab in mapping.items()
               if outside is not None and ipaddress.ip_address(lab) in outside}
    return {"lab_id": raw["lab_id"], "nets": nets, "map": mapping, "authorization": auth,
            "outside_subnet": str(outside) if outside is not None else None, "outside_map": out_map}


def _actions(rows: list[dict], mapping: dict) -> list[dict]:
    """Only what a source host itself sends. Older cases carry no ``_send``: a SYN-only probe, a handshake it opens, or
    a DNS query. Rehearsal cases mark the one sent row of each step with ``_send`` (a refused attempt, an upload, a
    datagram or a ping); the rows that follow from it carry ``_send``: None and are the lab's own replies."""
    actions = []
    start = None

    def offset(row):
        nonlocal start
        at = datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00"))
        start = start or at
        return round((at - start).total_seconds() * 1000)

    for row in rows:
        if "_send" in row:
            send = row["_send"]
            if send is None:
                continue
            if row["src_ip"] not in mapping or row["dst_ip"] not in mapping:
                _fail("ADDRESS_NOT_MAPPED")
            if send["kind"] == "upload" and not 1 <= send["bytes"] <= MAX_FILLER:
                _fail("UPLOAD_TOO_LARGE")
            actions.append({"at_ms": offset(row), "kind": send["kind"], "src": mapping[row["src_ip"]],
                            "dst": mapping[row["dst_ip"]], "dst_port": row.get("dst_port"),
                            "src_port": send["src_port"], "bytes": send["bytes"]})
            continue
        flags = row["tcp_flags"]
        if row["protocol"] == "DNS":
            kind = "dns"
        elif flags == ["SYN"]:
            kind = "syn"
        elif flags == ["ACK"] or flags == ["ACK", "SYN"]:
            continue  # completes a handshake the connect action already makes, or is the target's reply
        else:
            _fail("UNSUPPORTED_ROW")
        if row["src_ip"] not in mapping or row["dst_ip"] not in mapping:
            _fail("ADDRESS_NOT_MAPPED")
        actions.append({"at_ms": offset(row), "kind": kind, "src": mapping[row["src_ip"]],
                        "dst": mapping[row["dst_ip"]], "dst_port": row["dst_port"],
                        "src_port": row["src_port"], "length": row.get("dns_query_length")})
    return actions


def _mark_connects(actions: list[dict], rows: list[dict], mapping: dict) -> None:
    replies = {(mapping[r["src_ip"]], r["src_port"], mapping[r["dst_ip"]], r["dst_port"])
               for r in rows if r["tcp_flags"] == ["ACK", "SYN"]}
    for action in actions:
        if action["kind"] == "syn" and (action["dst"], action["dst_port"], action["src"], action["src_port"]) in replies:
            action["kind"] = "connect"


def plan(scenario_bytes: bytes, scenario_name: str, config_bytes: bytes, case_id: str, run_dir: Path) -> dict:
    raw = lab_scenarios.load(scenario_bytes)
    config = load_config(config_bytes, require_authorization=False)
    matches = [s for s in raw["scenarios"] if s["id"] == case_id]
    if len(matches) != 1:
        _fail("CASE_NOT_FOUND")
    scenario = matches[0]
    if run_dir.exists():
        _fail("RUN_DIR_EXISTS")
    rows = lab_scenarios.case_rows(scenario, raw["corpus_id"])
    used = {row[key] for row in rows for key in ("src_ip", "dst_ip")}
    if any(address not in config["map"] for address in used):
        _fail("ADDRESS_NOT_MAPPED")
    if len({config["map"][address] for address in used}) != len(used):
        _fail("ADDRESS_COLLISION_IN_CASE")  # two hosts of this case would become one, changing what the detector sees
    if any(row["protocol"] == "DNS" and row["dns_query_length"] < MIN_DNS_LENGTH for row in rows):
        _fail("DNS_LENGTH_TOO_SHORT")
    actions = _actions(rows, config["map"])
    _mark_connects(actions, rows, config["map"])
    if not actions or actions[-1]["at_ms"] > MAX_DURATION_MS:
        _fail("PLAN_TOO_LONG")
    for i in range(len(actions)):
        j = i
        while j < len(actions) and actions[j]["at_ms"] - actions[i]["at_ms"] < 1000:
            j += 1
        if j - i > MAX_RATE:
            _fail("PLAN_RATE_TOO_HIGH")
    plan_bytes = b"".join(_canonical(a) for a in actions)
    labels = {
        "schema": RUN_SCHEMA, "lab_id": config["lab_id"], "corpus_id": raw["corpus_id"], "case_id": case_id,
        "note": scenario["note"], "labels": {r: scenario["labels"][r] for r in lab_scenarios.RULES if r in scenario["labels"]},
        "scenario": {"file": scenario_name, "sha256": _sha256(scenario_bytes)},
        "lab_config_sha256": _sha256(config_bytes),
        "plan_sha256": _sha256(plan_bytes),
        "actions": len(actions), "sources": sorted({a["src"] for a in actions}),
        **({"lab_view": {"inside": [str(n) for n in config["nets"]], "outside": config["outside_subnet"]}}
           if config["outside_subnet"] is not None else {}),
        "labelled_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    run_dir.mkdir(parents=True)
    # Labels first: they exist on disk before a plan, and long before any packet.
    (run_dir / "labels.json").write_bytes(_canonical(labels))
    (run_dir / "plan.jsonl").write_bytes(plan_bytes)
    return labels


def _route_source(dst: str) -> str:
    """The local address the kernel would use toward dst. A UDP connect sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((dst, 9))
        return probe.getsockname()[0]


def _dns_query(name_length: int, ident: int) -> bytes:
    labels, left = [], name_length - len(".lab.test")
    while left > 0:
        size = min(63, left)
        if left - size == 1:  # a lone dot cannot carry the last character; shorten this label by one
            size -= 1
        labels.append("a" * size)
        left -= size + 1
    name = ".".join(labels) + ".lab.test"
    wire = b"".join(len(part).to_bytes(1, "big") + part.encode() for part in name.split(".")) + b"\0"
    return ident.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + wire + b"\x00\x01\x00\x01"


def _icmp_echo(ident: int, filler: int) -> bytes:
    header = b"\x08\x00\x00\x00" + (ident % 65536).to_bytes(2, "big") + b"\x00\x01"
    payload = b"\0" * max(0, filler)
    packet = header + payload
    checksum = _ones_complement(packet)
    return packet[:2] + checksum.to_bytes(2, "big") + packet[4:]


def _ones_complement(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _send(action: dict, ident: int) -> str:
    if action["kind"] == "connect":
        try:
            with socket.create_connection((action["dst"], action["dst_port"]), timeout=1):
                return "connected"
        except OSError:
            return "no_connection"
    if action["kind"] == "attempt":
        # A refused connection is the behaviour the sweep and guessing cases describe, so a refusal is a success here.
        try:
            with socket.create_connection((action["dst"], action["dst_port"]), timeout=1):
                return "connected"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "no_connection"
    if action["kind"] == "upload":
        # Generated filler, never a file from the machine. The connection must be accepted for the bytes to be sent.
        try:
            with socket.create_connection((action["dst"], action["dst_port"]), timeout=1) as conn:
                sent, chunk = 0, b"\0" * 65536
                while sent < action["bytes"]:
                    sent += conn.send(chunk[:action["bytes"] - sent])
            return "connected"
        except OSError:
            return "no_connection"
    if action["kind"] == "udp":
        # Bind to this host's own lab address, not every interface, to keep the scenario's source port.
        local = _route_source(action["dst"])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((local, action["src_port"]))
            udp.sendto(b"\0" * action["bytes"], (action["dst"], action["dst_port"]))
        return "sent"
    if action["kind"] == "ping":
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as raw:
                raw.sendto(_icmp_echo(ident, action["bytes"]), (action["dst"], 0))
            return "sent"
        except OSError:
            return "no_connection"
    if action["kind"] == "dns":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(_dns_query(action["length"] or 1, ident % 65536), (action["dst"], 53))
        return "sent"
    result = subprocess.run(["hping3", "-q", "-S", "-c", "1", "-p", str(action["dst_port"]),
                             "-s", str(action["src_port"]), "-k", action["dst"]],
                            capture_output=True, timeout=5, check=False)
    return "sent" if result.returncode in (0, 1) else "tool_failed"


def _start_time(text: str, now: float) -> float:
    try:
        start = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        _fail("INVALID_START_AT")
    if start.tzinfo is None:
        _fail("INVALID_START_AT")
    at = start.timestamp()
    if not now <= at <= now + MAX_START_DELAY_S:
        _fail("START_AT_NOT_IN_NEXT_DAY")
    return at


def execute(run_dir: Path, config_bytes: bytes, source: str, i_own_this_lab: bool, labels_sha256: str, start_at: str,
            *, route_source=_route_source, send=_send, sleep=time.sleep, clock=time.time) -> dict:
    """Send this source's share of the plan, timed from a start instant every lab host is given."""
    if not i_own_this_lab:
        _fail("OWNERSHIP_NOT_CONFIRMED")
    start = _start_time(start_at, clock())
    load_config(config_bytes, require_authorization=True)
    labels_path, plan_path, log_path = run_dir / "labels.json", run_dir / "plan.jsonl", run_dir / f"sent-{source}.jsonl"
    try:
        labels_bytes = labels_path.read_bytes()
        labels = json.loads(labels_bytes)
        plan_bytes = plan_path.read_bytes()
    except (OSError, json.JSONDecodeError):
        _fail("RUN_DIR_INCOMPLETE")
    # The digest printed by `plan` and kept outside the run directory: an edited label cannot pass.
    if _sha256(labels_bytes) != labels_sha256:
        _fail("LABELS_DIGEST_MISMATCH")
    if labels.get("schema") != RUN_SCHEMA or labels.get("plan_sha256") != _sha256(plan_bytes):
        _fail("PLAN_DIGEST_MISMATCH")
    if labels.get("lab_config_sha256") != _sha256(config_bytes):
        _fail("LAB_CONFIG_CHANGED")
    if log_path.exists():
        _fail("ALREADY_EXECUTED")
    actions = [json.loads(line) for line in plan_bytes.splitlines()]
    mine = [a for a in actions if a["src"] == source]
    if not mine:
        _fail("NO_ACTIONS_FOR_SOURCE")
    if any(a["kind"] == "syn" for a in mine) and shutil.which("hping3") is None:
        _fail("SYN_TOOL_MISSING")
    for dst in sorted({a["dst"] for a in mine}):
        if route_source(dst) != source:
            _fail("ROUTE_NOT_FROM_LAB_SOURCE")
    with open(log_path, "x", encoding="utf-8") as log:
        for ident, action in enumerate(mine):
            wait = start + action["at_ms"] / 1000 - clock()
            if wait > 0:
                sleep(wait)
            outcome = send(action, ident)
            log.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                                  "kind": action["kind"], "dst": action["dst"], "dst_port": action["dst_port"],
                                  "outcome": outcome}, sort_keys=True) + "\n")
        log.flush()
        os.fsync(log.fileno())
    return {"status": "executed", "case_id": labels["case_id"], "source": source, "actions": len(mine)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("plan")
    p.add_argument("scenario")
    p.add_argument("lab_config")
    p.add_argument("case_id")
    p.add_argument("run_dir")
    e = sub.add_parser("execute")
    e.add_argument("run_dir")
    e.add_argument("lab_config")
    e.add_argument("--source", required=True)
    e.add_argument("--i-own-this-lab", action="store_true")
    e.add_argument("--labels-sha256", required=True, help="The labels_sha256 that plan printed.")
    e.add_argument("--start-at", required=True, help="Shared UTC start, e.g. 2026-12-20T18:00:00Z, for every lab host.")
    args = parser.parse_args(argv)
    try:
        if args.action == "plan":
            scenario = Path(args.scenario)
            result = plan(scenario.read_bytes(), scenario.name, Path(args.lab_config).read_bytes(), args.case_id,
                          Path(args.run_dir))
            labels_sha256 = _sha256((Path(args.run_dir) / "labels.json").read_bytes())
            result = {"status": "planned", "case_id": result["case_id"], "actions": result["actions"],
                      "labels_sha256": labels_sha256,
                      "sources": result["sources"]}
        else:
            result = execute(Path(args.run_dir), Path(args.lab_config).read_bytes(), args.source, args.i_own_this_lab,
                             args.labels_sha256, args.start_at)
    except (LabRunError, lab_scenarios.ScenarioError) as error:
        print(json.dumps({"status": "refused", "code": str(error)}), file=sys.stderr)
        return 2
    except OSError:
        print(json.dumps({"status": "refused", "code": "FILE_UNREADABLE"}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
