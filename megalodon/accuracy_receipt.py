"""Labelled offline accuracy receipts per detector rule (issue #1418).

The three fixed core rules are always scored. A corpus may also label the
slow-attack and beacon rules of the threat detector (THREAT_RULES), the rules a
lab rehearsal exercises (LAB_RULES), the rules over looked-up names, TLS and the
local network (NETWORK_RULES), and the
scheduled rhythm check's BEACON_COMB (CHECK_RULES, fitted once per case over its
contact starts); those are scored only when at least one case labels them, so a
corpus written for the core rules gives the same receipt as before.

A receipt counts, for each rule, how its findings line up with labels written
before the run: true and false positives, false and true negatives, with every
ratio given as an explicit numerator and denominator. Cases labelled
indeterminate and cases left unlabelled are counted beside the matrix, never
inside it. Rows that admission or the detector refused, and any capture loss
the corpus declares, are reported next to the counts and never folded into them.
A case none of whose rows could be replayed is "degraded": it is counted beside
the matrix for every rule, never as a miss or a quiet result. Every defined
ratio carries a 95% Wilson score interval, because these corpora are small.
Beside the false-positive rate, a second rate counts only negatives that hold
at least one row the rule examines; the others could never have fired.

The unit of evaluation is a *case*: one file of event metadata replayed through
a fresh detector. A rule "fired" on a case when it returned at least one
finding there. Labels describe the behaviour a case contains, not whether it
was authorized or malicious; an authorized inventory scan is still a scan.

Nothing here opens a socket, starts capture, writes a database or takes a host
action. A receipt is written only when the caller names an output directory,
under a new name that cannot replace an earlier receipt. No figure extends past
the corpus's own stated population.
"""

from __future__ import annotations

import bz2
from collections import Counter
from dataclasses import asdict, fields, replace
from datetime import datetime, timezone
import hashlib
import ipaddress
import math
from importlib import resources
import json
import os
from pathlib import Path
import re
import secrets

from . import rhythm_check
from .capture import _jsonl_event
from .config import DetectionSettings
from .detector import EMITTING_RULES, Detector
from .detector_registry import registry_sha256
from .threat_detector import (
    _SWEEP_EXEMPT_UDP_PORTS, AMPLIFIERS, AUTH_SERVICES, GUESSED_SERVICES, LabNetworks, ThreatDetectionSettings,
    ThreatDetector, _DNS_BYPASS_PORTS, _connection_start, _is_dhcp_reply, _port_probe, is_internal, is_public,
)
from .validation import ValidationError, parse_timestamp

SCHEMA = "detector-accuracy-receipt-v1"
CORPUS_SCHEMA = "megalodon-labelled-corpus-v1"
BUNDLED_CORPUS = "labelled-v1"
# Bundled synthetic corpora: the core-rule corpus, slow attacks and beacons for the threat rules, and names, sign-in
# guessing and local-network records; labelled-network-v2 holds the cases written for three rule changes.
BUNDLED_CORPORA = (BUNDLED_CORPUS, "labelled-slow-v1", "labelled-network-v1", "labelled-network-v2")
ORIGINS = ("synthetic", "owner_authorized_real", "public_labelled")
SOURCE_ORIGIN = "public_labelled"  # the only origin that names a third-party source
LABELS = ("positive", "negative", "indeterminate")
RULES = tuple(EMITTING_RULES)
# Threat-detector rules a corpus may label. Each has a row test in _EXAMINES. IOC_MATCH and DECOY_TOUCH are refused
# as labels: they report any match with a list the owner wrote, so a score would measure that list, not the rule.
THREAT_RULES = (
    "SEQUENTIAL_SCAN", "SLOW_SCAN", "DATA_EXFILTRATION", "SLOW_EXFILTRATION", "BEACONING",
    "DNS_TUNNEL_CHURN", "DNS_TUNNEL_VOLUME", "LATERAL_NEW_EDGE", "DIRECT_IP_CONNECT",
)
# Scheduled checks that read stored contacts rather than one event at a time: fitted once per case.
CHECK_RULES = ("BEACON_COMB",)
# Threat rules the lab rehearsals label (tools/lab_scenarios.py): sweeps, guessing, and attacks shared between senders.
LAB_RULES = (
    "HOST_SWEEP", "BRUTE_FORCE", "DISTRIBUTED_SYN_FLOOD", "UDP_REFLECTION", "UDP_FLOOD", "SHARED_PORT_SCAN",
    "DISTRIBUTED_BRUTE_FORCE", "ICMP_TUNNEL",
)
# Threat rules over looked-up and TLS names, resolver use, paced sign-in guessing and local-network records.
NETWORK_RULES = (
    "SLOW_BRUTE_FORCE", "DGA_DOMAIN", "OAST_CALLBACK", "LOOKALIKE_DOMAIN", "TLS_WITHOUT_SNI", "DNS_BYPASS",
    "ARP_SPOOFING", "NDP_SPOOFING", "ROGUE_DHCP", "ROGUE_IPV6_ROUTER",
)
DETECTOR_RULES = THREAT_RULES + LAB_RULES + NETWORK_RULES
LABELLED_RULES = RULES + DETECTOR_RULES + CHECK_RULES
# The only list settings a corpus may give. Without them these rules have nothing to compare with. Every other list
# (watchlist, decoys, ports, networks) is refused.
LIST_SETTINGS = ("dns_resolvers", "dhcp_servers", "ipv6_routers", "lookalike_domains")

MAX_MANIFEST_BYTES = 262_144
MAX_CASES = 1_000
MAX_CASE_BYTES = 8 * 1024 * 1024
MAX_CASE_ROWS = 100_000
MAX_LINE_BYTES = 2_048
MAX_TEXT = 2_000
MAX_RULE_LINES = 64
MAX_LISTED_REFUSALS = 20

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}")
_FILE = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}\.jsonl(?:\.bz2)?")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX40 = re.compile(r"[0-9a-f]{40}")
_DOCUMENTATION = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))
_PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_HTTPS = re.compile(r"https://[!-~]{1,2040}")


class AccuracyReceiptError(ValueError):
    """A fixed error code; the corpus or request was refused before counting."""


def _fail(code: str):
    raise AccuracyReceiptError(code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("DUPLICATE_FIELD")
        result[key] = value
    return result


def _reject_constant(_value):
    _fail("INVALID_NUMBER")


def _text(value, code: str, maximum: int = MAX_TEXT) -> str:
    if type(value) is not str or not value.strip() or len(value) > maximum or not value.isprintable():
        _fail(code)
    return value


def _count(value, code: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        _fail(code)
    return value


def _exact_keys(value, required: set[str], optional: set[str], code: str) -> dict:
    if type(value) is not dict or not required <= value.keys() or not value.keys() <= required | optional:
        _fail(code)
    return value


def _profile(value) -> DetectionSettings:
    names = {item.name for item in fields(DetectionSettings)}
    _exact_keys(value, names, set(), "INVALID_DETECTOR_PROFILE")
    for name in names:
        _count(value[name], "INVALID_DETECTOR_PROFILE", 10_000_000)
    return DetectionSettings(**value)


def _threat_profile(value) -> ThreatDetectionSettings:
    """Overrides of the threat detector's numeric and on/off settings and of LIST_SETTINGS; every other field keeps
    its default. The detector's own settings check each list's size, addresses and names."""
    allowed = {item.name: type(item.default) for item in fields(ThreatDetectionSettings)
               if type(item.default) in (bool, int) or item.name in LIST_SETTINGS}
    if type(value) is not dict or not value.keys() <= allowed.keys():
        _fail("INVALID_THREAT_PROFILE")
    settings = dict(value)
    for name, item in value.items():
        if name in LIST_SETTINGS:
            if type(item) is not list or not all(type(entry) is str for entry in item):
                _fail("INVALID_THREAT_PROFILE")
            settings[name] = tuple(item)
        elif allowed[name] is bool:
            if type(item) is not bool:
                _fail("INVALID_THREAT_PROFILE")
        else:
            _count(item, "INVALID_THREAT_PROFILE", 10_000_000)
    try:
        return ThreatDetectionSettings(**settings)
    except ValueError:
        _fail("INVALID_THREAT_PROFILE")


def _lab_network(text, origin: str) -> ipaddress.IPv4Network:
    """A documentation network in a written corpus, or a private one no wider than /16 in the owner's lab corpus."""
    try:
        network = ipaddress.ip_network(text, strict=True) if type(text) is str else None
    except ValueError:
        network = None
    if network is None or network.version != 4:
        _fail("INVALID_LAB_VIEW")
    if origin == "synthetic":
        if network not in _DOCUMENTATION:
            _fail("INVALID_LAB_VIEW")
    elif network.prefixlen < 16 or not any(network.subnet_of(private) for private in _PRIVATE):
        _fail("INVALID_LAB_VIEW")
    return network


def _lab_view(value, origin: str) -> dict[str, object]:
    """The networks a lab corpus counts as inside, and the one that stands in for the outside.

    Never for third-party data, whose addresses are what they are. A real lab names the lab file it was sent from."""
    if origin not in ("synthetic", "owner_authorized_real"):
        _fail("LAB_VIEW_NOT_ALLOWED")
    lab = {"lab_id", "lab_config_sha256"} if origin == "owner_authorized_real" else set()
    _exact_keys(value, {"inside", "outside"} | lab, set(), "INVALID_LAB_VIEW")
    if type(value["inside"]) is not list or not 1 <= len(value["inside"]) <= 8:
        _fail("INVALID_LAB_VIEW")
    inside = [_lab_network(item, origin) for item in value["inside"]]
    outside = _lab_network(value["outside"], origin)
    if any(outside.overlaps(network) for network in inside) or len(set(inside)) != len(inside):
        _fail("INVALID_LAB_VIEW")
    if lab:
        _text(value["lab_id"], "INVALID_LAB_VIEW", 200)
        if type(value["lab_config_sha256"]) is not str or not _HEX64.fullmatch(value["lab_config_sha256"]):
            _fail("INVALID_LAB_VIEW")
    return {**value, "inside": [str(network) for network in inside], "outside": str(outside)}


def _capture_loss(value) -> dict[str, object]:
    if type(value) is not dict or value.get("status") not in ("not_recorded", "declared"):
        _fail("INVALID_CAPTURE_LOSS")
    if value["status"] == "not_recorded":
        _exact_keys(value, {"status"}, set(), "INVALID_CAPTURE_LOSS")
        return {"status": "not_recorded"}
    _exact_keys(value, {"status", "dropped_packets", "basis"}, set(), "INVALID_CAPTURE_LOSS")
    return {
        "status": "declared",
        "dropped_packets": _count(value["dropped_packets"], "INVALID_CAPTURE_LOSS", 10**15),
        "basis": _text(value["basis"], "INVALID_CAPTURE_LOSS"),
    }


def _source(value) -> dict[str, object]:
    """A public dataset's identity: where it came from, under what terms, and which bytes."""
    _exact_keys(value, {"name", "url", "license", "citation", "archive_sha256", "labels_basis"},
                {"retrieved_at"}, "INVALID_SOURCE")
    if type(value["url"]) is not str or not _HTTPS.fullmatch(value["url"]):
        _fail("INVALID_SOURCE")
    if type(value["archive_sha256"]) is not str or not _HEX64.fullmatch(value["archive_sha256"]):
        _fail("INVALID_SOURCE")
    source = {
        "name": _text(value["name"], "INVALID_SOURCE", 200),
        "url": value["url"],
        "license": _text(value["license"], "INVALID_SOURCE", 500),
        "citation": _text(value["citation"], "INVALID_SOURCE"),
        "archive_sha256": value["archive_sha256"],
        "labels_basis": _text(value["labels_basis"], "INVALID_SOURCE"),
    }
    if "retrieved_at" in value:
        try:
            parse_timestamp(value["retrieved_at"])
        except ValidationError:
            _fail("INVALID_SOURCE")
        source["retrieved_at"] = value["retrieved_at"]
    return source


def _case(value, seen_ids: set[str], seen_files: set[str], seen_digests: set[str]) -> dict[str, object]:
    _exact_keys(value, {"id", "file", "sha256", "records", "labels"}, {"note"}, "INVALID_CASE")
    case_id, name = value["id"], value["file"]
    if type(case_id) is not str or not _ID.fullmatch(case_id) or case_id in seen_ids:
        _fail("INVALID_CASE_ID")
    if type(name) is not str or not _FILE.fullmatch(name) or name in seen_files:
        _fail("INVALID_CASE_FILE")
    if type(value["sha256"]) is not str or not _HEX64.fullmatch(value["sha256"]):
        _fail("INVALID_CASE_DIGEST")
    if value["sha256"] in seen_digests:
        # The same bytes under a second ID would be one observation counted twice.
        _fail("DUPLICATE_CASE_CONTENT")
    labels = value["labels"]
    if type(labels) is not dict or not labels.keys() <= set(LABELLED_RULES):
        _fail("INVALID_LABELS")
    if any(label not in LABELS for label in labels.values()):
        _fail("INVALID_LABELS")
    seen_ids.add(case_id)
    seen_files.add(name)
    seen_digests.add(value["sha256"])
    case = {
        "id": case_id,
        "file": name,
        "sha256": value["sha256"],
        "records": _count(value["records"], "INVALID_CASE", MAX_CASE_ROWS),
        "labels": dict(labels),
    }
    if "note" in value:
        case["note"] = _text(value["note"], "INVALID_CASE")
    return case


def parse_manifest(data: bytes) -> dict[str, object]:
    """Validate a corpus manifest before any case file is read."""
    if len(data) > MAX_MANIFEST_BYTES:
        _fail("MANIFEST_TOO_LARGE")
    try:
        raw = json.loads(
            data.decode("utf-8"), object_pairs_hook=_no_duplicates,
            parse_float=lambda _v: _fail("INVALID_NUMBER"), parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("INVALID_MANIFEST")
    _exact_keys(raw, {
        "schema", "corpus_id", "origin", "population", "labelling_rules", "labeller",
        "detector_profile", "detector_clock", "capture_loss", "cases",
    }, {"limitations", "source", "threat_profile", "lab_view"}, "INVALID_MANIFEST")
    if raw["schema"] != CORPUS_SCHEMA:
        _fail("UNSUPPORTED_CORPUS_SCHEMA")
    if type(raw["corpus_id"]) is not str or not _ID.fullmatch(raw["corpus_id"]):
        _fail("INVALID_CORPUS_ID")
    if raw["origin"] not in ORIGINS:
        _fail("INVALID_ORIGIN")
    # Third-party labels must say whose they are; the owner's own data must not borrow a source.
    if ("source" in raw) != (raw["origin"] == SOURCE_ORIGIN):
        _fail("SOURCE_REQUIRED" if raw["origin"] == SOURCE_ORIGIN else "SOURCE_NOT_ALLOWED")
    source = _source(raw["source"]) if "source" in raw else None
    rules = raw["labelling_rules"]
    if type(rules) is not list or not 1 <= len(rules) <= MAX_RULE_LINES:
        _fail("INVALID_LABELLING_RULES")
    limitations = raw.get("limitations", [])
    if type(limitations) is not list or len(limitations) > MAX_RULE_LINES:
        _fail("INVALID_MANIFEST")
    try:
        clock = parse_timestamp(raw["detector_clock"])
    except ValidationError:
        _fail("INVALID_DETECTOR_CLOCK")
    cases = raw["cases"]
    if type(cases) is not list or not 1 <= len(cases) <= MAX_CASES:
        _fail("INVALID_CASES")
    seen_ids: set[str] = set()
    seen_files: set[str] = set()
    seen_digests: set[str] = set()
    return {
        "corpus_id": raw["corpus_id"],
        "origin": raw["origin"],
        "population": _text(raw["population"], "INVALID_POPULATION"),
        "labelling_rules": [_text(item, "INVALID_LABELLING_RULES") for item in rules],
        "labeller": _text(raw["labeller"], "INVALID_LABELLER", 200),
        "limitations": [_text(item, "INVALID_MANIFEST") for item in limitations],
        "detector_profile": _profile(raw["detector_profile"]),
        "detector_clock": clock,
        "capture_loss": _capture_loss(raw["capture_loss"]),
        "cases": [_case(item, seen_ids, seen_files, seen_digests) for item in cases],
        **({"source": source} if source else {}),
        **({"threat_profile": _threat_profile(raw["threat_profile"])} if "threat_profile" in raw else {}),
        **({"lab_view": _lab_view(raw["lab_view"], raw["origin"])} if "lab_view" in raw else {}),
    }


def _read_limited(path, maximum: int, code: str) -> bytes:
    try:
        with path.open("rb") as handle:
            data = handle.read(maximum + 1)
    except OSError:
        _fail(code)
    if len(data) > maximum:
        _fail(code)
    return data


def _read_case(root, name: str) -> bytes:
    """A case's JSONL bytes; a .jsonl.bz2 file is decompressed under the same size bound."""
    if not name.endswith(".bz2"):
        return _read_limited(root.joinpath(name), MAX_CASE_BYTES, "CASE_UNREADABLE")
    packed = _read_limited(root.joinpath(name), MAX_CASE_BYTES, "CASE_UNREADABLE")
    decompressor = bz2.BZ2Decompressor()
    try:
        data = decompressor.decompress(packed, max_length=MAX_CASE_BYTES + 1)
    except (OSError, ValueError, EOFError):
        _fail("CASE_UNREADABLE")
    if len(data) > MAX_CASE_BYTES or not decompressor.eof or decompressor.unused_data:
        _fail("CASE_UNREADABLE")
    return data


def _corpus_root(directory: str | os.PathLike | None, bundled: str | None = None):
    if directory is not None and bundled is not None:
        _fail("CORPUS_CONFLICT")
    if directory is None:
        name = BUNDLED_CORPUS if bundled is None else bundled
        if name not in BUNDLED_CORPORA:
            _fail("CORPUS_NOT_FOUND")
        return resources.files("megalodon.reference").joinpath(name), "bundled"
    path = Path(directory)
    if not path.is_dir():
        _fail("CORPUS_NOT_FOUND")
    return path, "operator_supplied"


# Which admitted rows each core rule can examine, mirroring the input checks in
# Detector.analyze. A negative case with none of these rows cannot produce a
# false alarm, so it is also reported apart from the overall false-positive rate.
_EXAMINES = {
    "SYN_FLOOD": lambda event, nets=(): event.protocol == "TCP" and "SYN" in event.tcp_flags
    and "ACK" not in event.tcp_flags,
    "PORT_SCAN": lambda event, nets=(): event.protocol == "TCP" and event.dst_port is not None
    and not event.tcp_flags.intersection({"ACK", "RST"}),
    "DNS_TUNNELING": lambda event, nets=(): event.protocol in {"DNS", "UDP"}
    and event.dns_query_length is not None,
    # Threat rules, mirroring each rule's own input check in ThreatDetector.
    "SEQUENTIAL_SCAN": lambda event, nets=(): event.protocol == "TCP" and bool(event.tcp_flags),
    "SLOW_SCAN": lambda event, nets=(): event.src_ip != event.dst_ip and _port_probe(event),
    "DATA_EXFILTRATION": lambda event, nets=(): _upload(event, nets),
    "SLOW_EXFILTRATION": lambda event, nets=(): _upload(event, nets),
    "BEACONING": lambda event, nets=(): event.dst_port is not None and _connection_start(event)
    and is_internal(str(event.src_ip), nets) and is_public(str(event.dst_ip), nets),
    "DNS_TUNNEL_CHURN": lambda event, nets=(): bool(event.dns_query_name),
    "DNS_TUNNEL_VOLUME": lambda event, nets=(): bool(event.dns_query_name),
    # A corpus cannot override the port list (a threat_profile holds numbers and switches only).
    "LATERAL_NEW_EDGE": lambda event, nets=(): event.dst_port in _LATERAL_PORTS and _connection_start(event)
    and event.src_ip != event.dst_ip and is_internal(str(event.src_ip), nets) and is_internal(str(event.dst_ip), nets),
    "DIRECT_IP_CONNECT": lambda event, nets=(): event.dst_port is not None and bool(event.tcp_flags)
    and _connection_start(event) and is_internal(str(event.src_ip), nets) and is_public(str(event.dst_ip), nets),
    # The rhythm check groups contact starts from internal sources only, and reports a rhythm only to a public address.
    "BEACON_COMB": lambda event, nets=(): event.dst_port is not None and is_internal(str(event.src_ip), nets)
    and is_public(str(event.dst_ip), nets)
    and rhythm_check.is_contact_start(event.protocol, event.tcp_flags),
    # Rules a lab rehearsal labels.
    # Mirror ThreatDetector._host_sweep exactly: UDP counts unless its port is exempt (DNS/DHCP/NTP/mDNS...),
    # ICMP and ICMPV6 always count, and any other protocol counts only on a connection start.
    "HOST_SWEEP": lambda event, nets=(): event.src_ip != event.dst_ip and is_internal(str(event.dst_ip), nets)
    and (event.dst_port not in _SWEEP_EXEMPT_UDP_PORTS if event.protocol == "UDP"
         else event.protocol in {"ICMP", "ICMPV6"} or _connection_start(event)),
    "BRUTE_FORCE": lambda event, nets=(): event.dst_port in AUTH_SERVICES and _connection_start(event),
    "DISTRIBUTED_SYN_FLOOD": lambda event, nets=(): _request(event) and _from_a_stranger(event, nets),
    "SHARED_PORT_SCAN": lambda event, nets=(): _request(event) and _from_a_stranger(event, nets),
    "DISTRIBUTED_BRUTE_FORCE": lambda event, nets=(): event.dst_port in GUESSED_SERVICES and _request(event)
    and not is_internal(str(event.src_ip), nets),
    "UDP_FLOOD": lambda event, nets=(): event.protocol in {"UDP", "DNS"} and event.dst_port is not None
    and not is_internal(str(event.src_ip), nets),
    "UDP_REFLECTION": lambda event, nets=(): event.protocol in {"UDP", "DNS"} and event.src_port in AMPLIFIERS
    and not is_internal(str(event.src_ip), nets),
    "ICMP_TUNNEL": lambda event, nets=(): event.protocol == "ICMP" and (
        (is_internal(str(event.src_ip), nets) and is_public(str(event.dst_ip), nets))
        or (is_public(str(event.src_ip), nets) and is_internal(str(event.dst_ip), nets))),
    # Rules over names, TLS and the local network. _switched_on says which of these a replay's settings run at all.
    "SLOW_BRUTE_FORCE": lambda event, nets=(): event.dst_port in AUTH_SERVICES and _connection_start(event),
    "TLS_WITHOUT_SNI": lambda event, nets=(): event.is_client_hello and is_internal(str(event.src_ip), nets)
    and is_public(str(event.dst_ip), nets),
    # Port 443 counts: the rule looks up every HTTPS destination among the known public resolvers.
    "DNS_BYPASS": lambda event, nets=(): event.protocol in {"TCP", "UDP", "DNS"}
    and event.dst_port in _DNS_BYPASS_PORTS and is_internal(str(event.src_ip), nets)
    and not ipaddress.ip_address(event.dst_ip).is_multicast,
    "ARP_SPOOFING": lambda event, nets=(): event.arp_opcode is not None and _claimable(event.src_ip, 4),
    "NDP_SPOOFING": lambda event, nets=(): event.nd_mac is not None
    and _claimable(event.nd_target if event.nd_type == 136 else event.src_ip, 6),
    "ROGUE_DHCP": lambda event, nets=(): _is_dhcp_reply(event),
    "ROGUE_IPV6_ROUTER": lambda event, nets=(): event.nd_type == 134,
}
# These read a name from a lookup, from a TLS ClientHello, or both, as the settings allow.
_NAMED_RULES = frozenset({"DGA_DOMAIN", "OAST_CALLBACK", "LOOKALIKE_DOMAIN"})
_LAN_RULES = frozenset({"ARP_SPOOFING", "NDP_SPOOFING", "ROGUE_DHCP", "ROGUE_IPV6_ROUTER"})


def _claimable(address: str, version: int) -> bool:
    """An address a binding can be about; probes sent from 0.0.0.0 or :: claim nothing."""
    parsed = ipaddress.ip_address(address)
    return parsed.version == version and not parsed.is_unspecified and not parsed.is_multicast \
        and str(parsed) != "255.255.255.255"


def _switched_on(rule: str, threat: ThreatDetectionSettings | None) -> bool:
    """Whether a replay with these threat settings runs the rule at all."""
    if rule in RULES or rule in CHECK_RULES:
        return True
    if threat is None or not threat.enabled:
        return False
    if rule in _NAMED_RULES:
        return (threat.dns_names or threat.tls_fingerprints) and (
            rule != "LOOKALIKE_DOMAIN" or bool(threat.lookalike_domains))
    if rule in _LAN_RULES:
        return threat.lan_integrity
    return {"TLS_WITHOUT_SNI": threat.tls_fingerprints, "DNS_BYPASS": threat.dns_bypass}.get(
        rule, rule not in _DNS_NAME_RULES or threat.dns_names)


def _row_test(rule: str, threat: ThreatDetectionSettings | None):
    if rule not in _NAMED_RULES:
        return _EXAMINES[rule]
    return lambda event, nets=(): (threat.dns_names and bool(event.dns_query_name)) or (
        threat.tls_fingerprints and event.is_client_hello and event.tls_sni is not None)


def _request(event) -> bool:
    return event.protocol == "TCP" and "SYN" in event.tcp_flags and "ACK" not in event.tcp_flags


def _from_a_stranger(event, nets) -> bool:
    """What leaves for the outside is not counted against the host it goes to."""
    return not (is_internal(str(event.src_ip), nets) and is_public(str(event.dst_ip), nets))


_LATERAL_PORTS = frozenset(ThreatDetectionSettings().lateral_ports)
_DNS_NAME_RULES = frozenset({"DNS_TUNNEL_CHURN", "DNS_TUNNEL_VOLUME", "DIRECT_IP_CONNECT"})   # run only with dns_names


def _upload(event, nets) -> bool:
    return event.byte_count > 0 and is_internal(str(event.src_ip), nets) and is_public(str(event.dst_ip), nets)


def _replay(case: dict[str, object], data: bytes, profile: DetectionSettings, clock: datetime,
            scored: tuple[str, ...] = RULES, threat: ThreatDetectionSettings | None = None,
            lab: LabNetworks | None = None):
    if _sha256(data) != case["sha256"]:
        _fail("CASE_DIGEST_MISMATCH")
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if len(lines) != case["records"]:
        _fail("CASE_RECORD_COUNT_MISMATCH")
    detector = Detector(profile, clock=lambda: clock)
    # A fresh threat detector per case too; it reads time from each row, not from the clock.
    # The core scan window and threshold, as the service passes them: SLOW_SCAN leaves what PORT_SCAN reports.
    threats = (ThreatDetector(threat, fast_scan=(profile.port_scan_window_seconds, profile.port_scan_distinct_ports),
                              lab_networks=lab)
               if threat is not None else None)
    nets = () if lab is None else lab
    # A rule the threat settings switch off examines nothing, so its negatives cannot count as relevant traffic.
    live = {rule: _row_test(rule, threat) for rule in scored if _switched_on(rule, threat)}
    fired: Counter[str] = Counter()
    examined: Counter[str] = Counter()
    refused: list[dict[str, object]] = []
    refusal_counts: Counter[str] = Counter()
    admitted = 0
    starts: list[tuple] = []
    for number, line in enumerate(lines, start=1):
        stage = "admission"
        try:
            if len(line) > MAX_LINE_BYTES:
                raise ValidationError("line too long")
            event = _jsonl_event(line.decode("utf-8"))
            stage = "detector"
            results = detector.analyze(event)
            if threats is not None:
                results = [*results, *threats.analyze(event)]
        except (KeyError, TypeError, OverflowError, ValidationError, UnicodeDecodeError, ValueError):
            refusal_counts[stage] += 1
            if len(refused) < MAX_LISTED_REFUSALS:
                refused.append({"line": number, "stage": stage})
            continue
        admitted += 1
        examined.update(rule for rule, examines in live.items() if examines(event, nets))
        for result in results:
            if result.rule_id in scored and result.suppressed_reason is None:
                fired[result.rule_id] += 1
        if "BEACON_COMB" in scored and event.dst_port is not None:
            try:
                start = rhythm_check.record(event.observed_at.timestamp(), event.src_ip, event.dst_ip, event.dst_port,
                                            event.protocol, event.tcp_flags)
            except rhythm_check.RhythmError:
                start = None
            if start is not None:
                starts.append(start)
    if "BEACON_COMB" in scored and starts:
        # As the scheduled check reads the store: in time order, judged at the newest start, no expected list.
        starts.sort()
        found = rhythm_check.check(starts)["findings"]
        fired["BEACON_COMB"] += sum(1 for finding in found if finding["rule_id"] == "BEACON_COMB")
    return {
        "rows_read": len(lines),
        "rows_replayed": admitted,
        "rows_refused_by_admission": refusal_counts["admission"],
        "rows_refused_by_detector": refusal_counts["detector"],
        "first_refusals": refused,
        "findings": {rule: fired[rule] for rule in scored},
        "rows_examined": {rule: examined[rule] for rule in scored},
    }


def _wilson95(numerator: int, denominator: int) -> list[float]:
    """95% Wilson score interval for a binomial proportion, rounded to 6 places."""
    z = 1.959964
    p = numerator / denominator
    scale = 1 + z * z / denominator
    centre = (p + z * z / (2 * denominator)) / scale
    half = z * math.sqrt(p * (1 - p) / denominator + z * z / (4 * denominator * denominator)) / scale
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def _ratio(numerator: int, denominator: int) -> dict[str, object]:
    if denominator == 0:
        return {"numerator": numerator, "denominator": 0, "value": "undefined", "wilson95": None}
    return {"numerator": numerator, "denominator": denominator,
            "value": round(numerator / denominator, 6),
            "wilson95": _wilson95(numerator, denominator)}


def _matrix(rule: str, cases: list[dict[str, object]]) -> dict[str, object]:
    counts = Counter()
    for case in cases:
        label = case["labels"].get(rule, "unlabelled")
        fired = case["findings"][rule] > 0
        if case["rows_replayed"] == 0:
            # Nothing reached the detector, so silence here is not evidence.
            counts["degraded"] += 1
            continue
        key = {
            ("positive", True): "true_positive", ("positive", False): "false_negative",
            ("negative", True): "false_positive", ("negative", False): "true_negative",
        }.get((label, fired), f"{label}_{'fired' if fired else 'quiet'}")
        counts[key] += 1
    tp, fp = counts["true_positive"], counts["false_positive"]
    fn, tn = counts["false_negative"], counts["true_negative"]
    # Negatives with no row this rule examines could never have fired.
    tn_examined = sum(
        1 for case in cases
        if case["rows_replayed"] and case["labels"].get(rule) == "negative"
        and not case["findings"][rule] and case["rows_examined"][rule]
    )
    return {
        "matrix": {"true_positive": tp, "false_positive": fp, "false_negative": fn, "true_negative": tn},
        "outside_matrix": {
            "indeterminate_fired": counts["indeterminate_fired"],
            "indeterminate_quiet": counts["indeterminate_quiet"],
            "unlabelled_fired": counts["unlabelled_fired"],
            "unlabelled_quiet": counts["unlabelled_quiet"],
            "degraded": counts["degraded"],
        },
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_positive_rate_examined": _ratio(fp, fp + tn_examined),
        "negatives_not_examined": tn - tn_examined,
        "cases_misclassified": sorted(
            case["id"] for case in cases
            if (case["labels"].get(rule) == "positive") != (case["findings"][rule] > 0)
            and case["labels"].get(rule) in ("positive", "negative")
            and case["rows_replayed"] > 0
        ),
    }


def _fisher_greater(tp: int, fp: int, fn: int, tn: int) -> float:
    """One-sided Fisher exact p-value that firing and a positive label go together at least this strongly by
    chance: the hypergeometric tail P(X >= tp) with the table's margins fixed."""
    positives, fired, total = tp + fn, tp + fp, tp + fp + fn + tn
    ways = math.comb(total, fired)
    tail = sum(math.comb(positives, k) * math.comb(total - positives, fired - k)
               for k in range(tp, min(positives, fired) + 1))
    return round(min(1.0, tail / ways), 6)


def _baseline(rule: str, scored: dict[str, object]) -> dict[str, object]:
    """How a rule compares with detectors that use no evidence, on the same labelled cases. Always alerting has
    precision equal to the share of positives and recall 1; never alerting has recall 0; alerting at random as
    often as the rule did expects that same precision, and recall equal to its false-positive rate. A rule that
    adds nothing over these has precision near the share of positives and recall - FPR (Youden's J) near 0."""
    m = scored["matrix"]
    tp, fp, fn, tn = m["true_positive"], m["false_positive"], m["false_negative"], m["true_negative"]
    positives, total = tp + fn, tp + fp + fn + tn
    if not positives or positives == total:
        return {"verdict": "undefined: the cases need both positive and negative labels for this comparison",
                "labelled_cases": total, "positives": positives}
    share = positives / total
    precision, recall = scored["precision"], scored["recall"]
    fpr = scored["false_positive_rate"]
    youden = round(recall["value"] - fpr["value"], 6)
    p_value = _fisher_greater(tp, fp, fn, tn)
    # The smallest p-value these margins allow: a rule that separated every case perfectly.
    best = round(1 / math.comb(total, positives), 6)
    lower = precision["wilson95"][0] if precision["wilson95"] else None
    if p_value < 0.05 and youden > 0:
        verdict = "better than chance on this corpus (one-sided Fisher exact p < 0.05)"
    elif best >= 0.05:
        verdict = "cannot be shown on this corpus: even a perfect rule would not reach p < 0.05 with these cases"
    elif tp + fp == 0:
        verdict = "not shown: the rule never fired, the same as never alerting"
    elif tp + fp == total:
        verdict = "not shown: the rule fired on every case, the same as always alerting"
    else:
        verdict = "not shown on this corpus: too few cases, or no better than alerting at random"
    return {
        "labelled_cases": total, "positives": positives,
        "always_alert": {"precision": round(share, 6), "recall": 1.0, "false_positive_rate": 1.0},
        "never_alert": {"precision": "undefined", "recall": 0.0, "false_positive_rate": 0.0},
        "random_at_rule_rate": {"alert_rate": round((tp + fp) / total, 6), "precision": round(share, 6),
                                "recall": round((tp + fp) / total, 6),
                                "false_positive_rate": round((tp + fp) / total, 6)},
        "rule": {"precision": precision["value"], "recall": recall["value"],
                 "false_positive_rate": fpr["value"], "youden_j": youden},
        "precision_lower_bound_above_share": None if lower is None else lower > share,
        "fisher_one_sided_p": p_value,
        "best_possible_p": best,
        "verdict": verdict,
    }


def baselines(receipt: dict[str, object]) -> dict[str, object]:
    """Each scored rule against detectors that use no evidence. Derived from the receipt's counts only, so it adds
    no evidence and is kept outside `results` (and its digest)."""
    rules = receipt["results"]["rules"]
    return {
        "basis": "Derived from each rule's matrix on the labelled cases (indeterminate, unlabelled and degraded "
                 "cases stay outside). It says whether the rule beats evidence-free detectors on this corpus "
                 "only; a small corpus can fail to show a real difference.",
        "rules": {rule: _baseline(rule, scored) for rule, scored in rules.items()},
    }


def _source_identity(source_commit: str, source_tree: str) -> dict[str, object]:
    for value in (source_commit, source_tree):
        if type(value) is not str or not _HEX40.fullmatch(value):
            _fail("INVALID_SOURCE_IDENTITY")
    return {
        "commit": source_commit,
        "tree": source_tree,
        "status": "caller_declared_unverified",
        "registry_sha256": registry_sha256(),
    }


def _override(profile: DetectionSettings, threat: ThreatDetectionSettings | None, overrides: dict[str, int]):
    """The two profiles with named whole-number settings replaced; a name neither profile has is refused."""
    core = {item.name for item in fields(DetectionSettings)}
    numeric = {item.name for item in fields(ThreatDetectionSettings) if type(item.default) is int}
    changes_core, changes_threat = {}, {}
    for name, value in overrides.items():
        if type(value) is not int or value < 0:
            _fail("INVALID_SETTINGS_OVERRIDE")
        if name in core:
            changes_core[name] = value
        elif name in numeric:
            changes_threat[name] = value
        else:
            _fail("INVALID_SETTINGS_OVERRIDE")
    try:
        if changes_core:
            profile = replace(profile, **changes_core)
        if changes_threat:
            threat = replace(threat or ThreatDetectionSettings(), **changes_threat)
    except ValueError:
        _fail("INVALID_SETTINGS_OVERRIDE")
    return profile, threat


def build_receipt(
    *, source_commit: str, source_tree: str, corpus: str | os.PathLike | None = None,
    now: datetime | None = None, bundled: str | None = None, settings_overrides: dict[str, int] | None = None,
) -> dict[str, object]:
    """Replay a labelled corpus and return a receipt; nothing is written.

    `settings_overrides` replaces named numeric settings of the corpus's detector or threat profile for this replay
    only (a proposed threshold checked on a held-out corpus); the receipt names them.
    """
    identity = _source_identity(source_commit, source_tree)
    root, corpus_kind = _corpus_root(corpus, bundled)
    manifest_bytes = _read_limited(root.joinpath("manifest.json"), MAX_MANIFEST_BYTES, "MANIFEST_UNREADABLE")
    manifest = parse_manifest(manifest_bytes)
    labelled = {rule for case in manifest["cases"] for rule in case["labels"]}
    scored = RULES + tuple(rule for rule in DETECTOR_RULES + CHECK_RULES if rule in labelled)
    threat = manifest.get("threat_profile")
    if threat is None and any(rule in DETECTOR_RULES for rule in scored):
        threat = ThreatDetectionSettings()
    view, lab = manifest.get("lab_view"), None
    if view is not None:
        if any(rule in CHECK_RULES for rule in scored):
            _fail("LAB_VIEW_NOT_SUPPORTED")     # the scheduled checks read addresses as they are
        lab = LabNetworks(map(ipaddress.ip_network, view["inside"]), ipaddress.ip_network(view["outside"]))
    if settings_overrides:
        manifest["detector_profile"], threat = _override(manifest["detector_profile"], threat, settings_overrides)
    replayed = []
    for case in manifest["cases"]:
        data = _read_case(root, case["file"])
        outcome = _replay(case, data, manifest["detector_profile"], manifest["detector_clock"], scored, threat, lab)
        replayed.append({**case, **outcome})
    rules = {rule: _matrix(rule, replayed) for rule in scored}
    loss = {
        "rows_read": sum(case["rows_read"] for case in replayed),
        "rows_replayed": sum(case["rows_replayed"] for case in replayed),
        "rows_refused_by_admission": sum(case["rows_refused_by_admission"] for case in replayed),
        "rows_refused_by_detector": sum(case["rows_refused_by_detector"] for case in replayed),
        "cases_with_refused_rows": sorted(
            case["id"] for case in replayed
            if case["rows_refused_by_admission"] or case["rows_refused_by_detector"]
        ),
        "declared_capture_loss": manifest["capture_loss"],
        "cases_degraded": sorted(case["id"] for case in replayed if case["rows_replayed"] == 0),
        "basis": "Refused rows and declared capture loss are reported beside the counts. "
                 "Cases are scored on the rows that were replayed; no refused row is "
                 "counted as a miss or a quiet result. A case with no replayed row is "
                 "degraded and counted outside the matrix for every rule.",
    }
    results = {"rules": rules, "loss": loss, "cases": [
        {
            "id": case["id"], "labels": case["labels"], "findings": case["findings"],
            "rows_examined": case["rows_examined"],
            "rows_read": case["rows_read"], "rows_replayed": case["rows_replayed"],
            "first_refusals": case["first_refusals"],
            **({"note": case["note"]} if "note" in case else {}),
        }
        for case in replayed
    ]}
    results_sha256 = _sha256(json.dumps(results, sort_keys=True, separators=(",", ":")).encode())
    created = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return {
        "schema": SCHEMA,
        "created_at": created.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "source_identity": identity,
        "corpus": {
            "corpus_id": manifest["corpus_id"],
            "kind": corpus_kind,
            "origin": manifest["origin"],
            "manifest_sha256": _sha256(manifest_bytes),
            "population": manifest["population"],
            "labelling_rules": manifest["labelling_rules"],
            "labeller": manifest["labeller"],
            "limitations": manifest["limitations"],
            "cases": len(replayed),
            **({"source": manifest["source"]} if "source" in manifest else {}),
        },
        "unit": "case: one file replayed through a fresh detector; a rule fired when it returned "
                "at least one unsuppressed finding there",
        "effective_settings": asdict(manifest["detector_profile"]),
        **({"effective_threat_settings": asdict(threat)} if threat is not None else {}),
        **({"settings_overrides": dict(sorted(settings_overrides.items()))} if settings_overrides else {}),
        **({"lab_view": {**view, "meaning": "In this replay only, the outside network stood in for the internet. No "
                         "setting of a running MEGALODON does this."}} if view is not None else {}),
        "detector_clock": manifest["detector_clock"].isoformat().replace("+00:00", "Z"),
        "results": results,
        "results_sha256": results_sha256,
        "baselines": baselines({"results": results}),
        "scope": f"Counts describe only this corpus: {manifest['population']} "
                 "They are not a population error rate, a prevalence, or evidence about other traffic."
                 + (" Labels come from the named public dataset, not from the owner's network, and "
                    "carry that dataset's own labelling errors." if "source" in manifest else ""),
        "network_access_performed": False,
        "persistence_status": "not_attempted",
        "action_status": "not_attempted",
    }


def write_receipt(receipt: dict[str, object], directory: str | os.PathLike) -> Path:
    """Write under a new, unique name; an existing receipt is never replaced."""
    folder = Path(directory)
    if not folder.is_dir():
        _fail("OUTPUT_DIRECTORY_NOT_FOUND")
    stamp = receipt["created_at"].replace("-", "").replace(":", "")
    name = f"accuracy-{receipt['corpus']['corpus_id']}-{stamp}-{secrets.token_hex(4)}.json"
    target = folder / name
    data = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode("utf-8")
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        _fail("RECEIPT_EXISTS")
    except OSError:
        _fail("OUTPUT_UNWRITABLE")
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    return target
