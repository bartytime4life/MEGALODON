#!/usr/bin/env python3
"""Check declared M06 paper-review metadata; never admit or execute a lab.

Only the selected JSON file is read. Component paths/URLs are labels, never
opened. Consistency does not verify artifacts, enforce limits, authenticate a
decision, or establish native isolation. Every successful result remains HOLD.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


MAX_BYTES = 65_536
MAX_NODES = 4_096
MAX_DEPTH = 16
MAX_TEXT = 1_024
DEFAULT_PLAN = Path(__file__).resolve().parents[1] / "docs/plans/m06-isolated-vm-20261220.json"
FORMAT = "megalodon.m06-vm-review-check/v1"
AUTHORITY = """vm_create vm_start image_download package_install sensor_execute
capture replay guest_forwarding guest_prevention host_network_change
host_firewall_change host_mutation owner_runtime_update models release deployment""".split()
DECISIONS = """independent_review synthetic_owner_disposition predecessor_dispositions
complete_plan_owner_authorization passive_alert_only_acceptance bounded_prevention_authorization""".split()
LIMITS = """guests_max total_guest_vcpus total_guest_ram_mib total_overlay_virtual_gib
host_cpu_core_equivalents_max host_charged_memory_mib_max process_and_thread_count_max
workspace_physical_gib_max logs_mib_per_guest_max wall_seconds_total boot_seconds_total
isolation_review_seconds passive_seconds alert_only_seconds cleanup_seconds packets_total_max""".split()
ZERO_LIMITS = "host_network_mutations_max host_firewall_mutations_max model_calls_max guest_prevention_actions_max".split()
PHASES = "boot_seconds_total isolation_review_seconds passive_seconds alert_only_seconds cleanup_seconds".split()
EXCLUDED = """dns_forwarders host_tap_devices host_bridges host_nat_or_user_network_backends
physical_uplinks port_forwards shared_folders usb_or_pci_passthrough
owner_settings_evidence_models_or_credentials""".split()


class PlanError(ValueError):
    """A fixed code and schema-controlled location, never rejected input text."""

    def __init__(self, code: str, field: str = "$"):
        super().__init__(code)
        self.code = code
        self.field = field


def _require(condition, code, field):
    if not condition:
        raise PlanError(code, field)


def _literal(expected):
    def check(value, field):
        _require(type(value) is type(expected) and value == expected, "VALUE", field)
    return check


def _text(value, field):
    _require(type(value) is str and bool(value), "TYPE", field)


def _integer(value, field):
    _require(type(value) is int and 0 <= value <= (1 << 63) - 1, "INTEGER", field)


def _positive(value, field):
    _integer(value, field)
    _require(value > 0, "POSITIVE", field)


def _hex(size, *, fingerprint=False):
    def check(value, field):
        pattern = (r"[0-9A-Fa-f]{%d}" if fingerprint else r"[0-9a-f]{%d}") % size
        _require(type(value) is str and re.fullmatch(pattern, value) is not None,
                 "DIGEST", field)
    return check


def _utc(value, field):
    _text(value, field)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise PlanError("TIMESTAMP", field) from None
    _require(parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0,
             "TIMESTAMP", field)


def _record(value, schema, field, optional=None):
    optional = optional or {}
    _require(type(value) is dict, "OBJECT", field)
    _require(set(schema) <= set(value) <= set(schema) | set(optional), "FIELDS", field)
    for name, check in {**schema, **optional}.items():
        if name in value:
            check(value[name], field + "." + name)


def _rows(check, minimum=0, maximum=32):
    def validate(value, field):
        _require(type(value) is list and minimum <= len(value) <= maximum, "ARRAY", field)
        for index, row in enumerate(value):
            check(row, f"{field}[{index}]")
    return validate


def _schema(schema):
    return lambda value, field: _record(value, schema, field)


NULL = _literal(None)
FALSE = _literal(False)
SHA = _hex(64)
COMMIT = _hex(40)
ARTIFACT = _schema({"basename": _text, "bytes": _positive, "sha256": SHA,
                    "stable_read": _literal(True), "observed_at_utc": _utc})
SUPPORT = _schema({"state": _literal("unknown"), "date": NULL, "reference": NULL})


def _component(value, field):
    _require(type(value) is dict, "OBJECT", field)
    common = {"id": _text, "version": _text, "origin": _text,
              "maintenance_support": SUPPORT, "fallback": _text}
    shapes = {
        "application": {"artifact": ARTIFACT, "source_build_commit": COMMIT, "source_tree": COMMIT,
                        "local_component_tests_passed": _integer,
                        "guest_installation": _literal("NOT_RUN"), "guest_compatibility": _literal("NOT_RUN"),
                        "guest_configuration_sha256": NULL},
        "hypervisor": {"artifact": ARTIFACT, "installed_package": _text, "machine_candidate": _text,
                       "machine_availability": _text, "accelerator_candidate": _text,
                       "loaded_identity": _literal("NOT_OBSERVED"), "configuration_sha256": NULL},
        "firmware": {"artifact": ARTIFACT, "installed_package": _text, "selection": _text,
                     "loaded_identity": _literal("NOT_OBSERVED"), "guest_boot_compatibility": _literal("NOT_RUN")},
        "guest-image": {"artifact": ARTIFACT, "origin_is_mutable": _literal(True),
                        "historical_publisher_verification": _schema({
                            "recorded_date": _text, "status": _text, "checksum_manifest_sha256": SHA,
                            "signature_sha256": SHA, "signer_fingerprint": _hex(40, fingerprint=True)}),
                        "format_evidence": _text, "mounted_or_booted": FALSE,
                        "package_inventory": ARTIFACT, "publisher_inventory_rows": _positive,
                        "rights_review": _literal("HOLD"), "freshness_and_vulnerability_review": _literal("HOLD")},
        "sensor": {"source_archive_sha256": SHA, "provenance": _literal("HOLD_LEGACY_SHA1"),
                   "source_archive_freshly_rechecked": FALSE, "profile_candidate": _text,
                   "guest_binary_sha256": NULL, "guest_dependency_bundle_sha256": NULL,
                   "configuration_sha256": NULL, "archive_to_binary_provenance": _literal("HOLD"),
                   "qualification_issue": _literal(445)},
        "traffic-corpus": {"manifest": ARTIFACT, "files": _rows(_text, 5, 5),
                           "uniquely_constructed_packets": _positive,
                           "complete_records_across_five_views": _positive,
                           "partial_records_across_five_views": _integer,
                           "derived_views_are_independent_trials": FALSE, "rights": _text,
                           "native_traffic_or_replay_adapter": NULL, "native_labels_and_thresholds": NULL,
                           "malformed_file_scope": _text},
    }
    _require(type(value.get("id")) is str and value["id"] in shapes, "COMPONENT_ID", field + ".id")
    _record(value, {**common, **shapes[value["id"]]}, field)
    _require(value["fallback"].startswith(("defer", "retain")), "FALLBACK", field + ".fallback")


def _predecessor(value, field):
    issue = _schema({"issue": _positive, "state_observed": _text, "issue_updated_at": _utc,
                     "decision": _literal("UNRECORDED"), "reference": _text})
    _record(value, {"milestone": _positive, "required": _rows(issue), "gap": _text}, field,
            {"applicability_unresolved": _rows(issue)})
    rows = value["required"] + value.get("applicability_unresolved", [])
    for row in rows:
        _require(row["state_observed"] in {"open", "closed"}, "ISSUE_STATE", field)
        _require(row["reference"] == f"https://github.com/bartytime4life/MEGALODON/issues/{row['issue']}",
                 "ISSUE_REFERENCE", field)
    _require(len({row["issue"] for row in rows}) == len(rows), "DUPLICATE_ISSUE", field)


def _bounded_tree(value):
    pending = [(value, 0)]
    nodes = 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        _require(nodes <= MAX_NODES and depth <= MAX_DEPTH, "STRUCTURE_BOUND", "$")
        if type(item) is dict:
            _require(len(item) <= 64, "STRUCTURE_BOUND", "$")
            for key, child in item.items():
                _require(re.fullmatch(r"[a-z][a-z0-9_]*", key) is not None and len(key) <= 80,
                         "KEY_BOUND", "$")
                pending.append((child, depth + 1))
        elif type(item) is list:
            _require(len(item) <= 64, "STRUCTURE_BOUND", "$")
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            _require(len(item) <= MAX_TEXT and all(ord(c) >= 32 and ord(c) != 127 for c in item),
                     "TEXT_BOUND", "$")
        else:
            _require(item is None or type(item) is bool or
                     (type(item) is int and -(1 << 63) <= item <= (1 << 63) - 1), "SCALAR", "$")


def _object_pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "DUPLICATE_KEY", "$")
        result[key] = value
    return result


def _not_integer(_value):
    raise PlanError("NON_INTEGER_NUMBER")


def check(raw: bytes) -> dict:
    """Return a metadata-only HOLD report, or refuse with no native effects."""
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "BYTE_BOUND", "$")
    try:
        plan = json.loads(raw.decode("utf-8"), object_pairs_hook=_object_pairs,
                          parse_float=_not_integer, parse_constant=_not_integer)
    except PlanError:
        raise
    except (ValueError, RecursionError):
        raise PlanError("JSON") from None
    _bounded_tree(plan)
    segment = _schema({"id": _text, "endpoints": _rows(_text, 2, 2), "socket_binding": _text})
    nic = _schema({"segment": _text, "ipv4": _text, "mac": _text})
    guest = _schema({"id": _text, "vcpus": _positive, "ram_mib": _positive,
                     "overlay_virtual_gib": _positive, "nics": _rows(nic, 1, 2)})
    topology = {"backend_candidate": _text, "native_isolation_evidence": _literal("NOT_RUN"),
                "segments": _rows(segment, 2, 2), "guests": _rows(guest, 3, 3),
                "guest_routing_configuration_sha256": NULL, "guest_forwarding": _text,
                "ipv6": _text, "management": _text, "clipboard": FALSE, "guest_agent": FALSE,
                "host_ip_stack_in_proposed_data_path": FALSE, "hypervisor_switches_are_os_containment": FALSE,
                **{key: _literal([]) for key in EXCLUDED}}
    limits = {**{key: _positive for key in LIMITS}, **{key: _literal(0) for key in ZERO_LIMITS},
              "enforcement": _literal("NOT_IMPLEMENTED_OR_ACCEPTED"), "native_supervisor_identity": NULL,
              "independent_stop_path_identity": NULL, "resource_control_configuration_sha256": NULL}
    _record(plan, {
        "format": _literal("megalodon.m06-vm-review-plan/v1"), "proposal_id": _text,
        "status": _literal("PROPOSED_HOLD"), "requested_action": _literal("paper_review_only"),
        "possible_later_scope": _literal("passive_and_alert_only_after_new_exact_plan_authorization"),
        "collector": _literal("self_asserted"), "prepared_date_ct": _text,
        "source_basis": _schema({"commit": COMMIT, "tree": COMMIT}),
        "prior_plan": _schema({"proposal_id": _text, "sha256": SHA, "unchanged_byte_recheck": _utc,
                               "approval_carried_forward": FALSE, "reference": _text}),
        "local_observation_limit": _text, "components": _rows(_component, 6, 6),
        "observed_changes_since_prior_plan": _rows(_schema({"component": _text, "field": _text,
            "before": _text, "after": _text, "disposition": _literal("REVIEW_REQUIRED")}), 1, 16),
        "predecessor_decisions": _rows(_predecessor, 5, 5), "topology_proposal": _schema(topology),
        "proposed_limits": _schema(limits), "missing_before_owner_execution_decision": _rows(_text, 8, 8),
        "future_native_receipts_required": _rows(_text, 4, 4),
        "recovery_proposal": _schema({"clean_snapshot_identity": NULL, "overlays": _text,
            "preflight": _text, "emergency": _text, "teardown": _text, "isolation_or_cleanup_failure": _text,
            "restore": _text, "implemented": FALSE}),
        "decisions": _schema({key: NULL for key in DECISIONS}),
        "authority": _schema({key: FALSE for key in AUTHORITY}),
    }, "$")
    _require(re.fullmatch(r"m06-vm-[0-9]{8}-[a-z]", plan["proposal_id"]) is not None, "PROPOSAL_ID", "$.proposal_id")
    try:
        prepared = date.fromisoformat(plan["prepared_date_ct"])
    except ValueError:
        raise PlanError("DATE", "$.prepared_date_ct") from None
    _require(prepared.isoformat() == plan["prepared_date_ct"] and
             prepared.strftime("%Y%m%d") == plan["proposal_id"][7:15], "DATE", "$.prepared_date_ct")
    components = {row["id"]: row for row in plan["components"]}
    _require(len(components) == 6, "DUPLICATE_COMPONENT", "$.components")
    _require(components["application"]["source_tree"] == plan["source_basis"]["tree"], "SOURCE_TREE", "$.source_basis")
    _require({row["milestone"] for row in plan["predecessor_decisions"]} == {2, 3, 4, 5, 6},
             "PREDECESSOR_GROUPS", "$.predecessor_decisions")
    predecessor_scope = {2: ({445}, {1418}), 3: ({1253}, set()),
                         4: ({750}, {732, 1419}), 5: (set(), {1254}), 6: ({973, 974}, set())}
    for row in plan["predecessor_decisions"]:
        required, unresolved = predecessor_scope[row["milestone"]]
        _require({r["issue"] for r in row["required"]} == required and
                 {r["issue"] for r in row.get("applicability_unresolved", [])} == unresolved,
                 "PREDECESSOR_SCOPE", "$.predecessor_decisions")
    changes = plan["observed_changes_since_prior_plan"]
    _require(len({(row["component"], row["field"]) for row in changes}) == len(changes),
             "DUPLICATE_CHANGE", "$.observed_changes_since_prior_plan")
    for row in changes:
        _require(row["component"] in components and row["before"] != row["after"], "CHANGE", "$.observed_changes_since_prior_plan")
        component = components[row["component"]]
        if row["field"] == "artifact_sha256" and "artifact" in component:
            SHA(row["before"], "$.observed_changes_since_prior_plan")
            current = component["artifact"]["sha256"]
        elif row["field"] == "installed_package" and "installed_package" in component:
            current = component["installed_package"]
        else:
            raise PlanError("CHANGE_FIELD", "$.observed_changes_since_prior_plan")
        _require(row["after"] == current, "CHANGE_BINDING", "$.observed_changes_since_prior_plan")
    topo, budget = plan["topology_proposal"], plan["proposed_limits"]
    guests = {row["id"]: row for row in topo["guests"]}
    _require(set(guests) == {"source", "gateway", "destination"}, "GUEST_IDS", "$.topology_proposal.guests")
    segments = {row["id"]: row for row in topo["segments"]}
    _require(set(segments) == {"left", "right"}, "SEGMENT_IDS", "$.topology_proposal.segments")
    expected = {"left": {"source", "gateway"}, "right": {"gateway", "destination"}}
    addresses, macs = set(), set()
    for segment_id, peers in expected.items():
        row = segments[segment_id]
        _require(set(row["endpoints"]) == peers, "PEERS", "$.topology_proposal.segments")
        bindings = {"left": "relative left.sock inside a new private run root",
                    "right": "relative right.sock inside the same run root"}
        _require(row["socket_binding"] == bindings[segment_id], "SOCKET_BINDING", "$.topology_proposal.segments")
        attached = [g["id"] for g in guests.values() for n in g["nics"] if n["segment"] == segment_id]
        _require(len(attached) == 2 and set(attached) == peers, "NIC_PEERS", "$.topology_proposal.guests")
    networks = {"left": ipaddress.IPv4Network("192.0.2.0/24"), "right": ipaddress.IPv4Network("198.51.100.0/24")}
    for g in guests.values():
        for n in g["nics"]:
            _require(n["segment"] in networks, "NIC_SEGMENT", "$.topology_proposal.guests")
            try:
                addr = ipaddress.IPv4Interface(n["ipv4"])
            except ValueError:
                raise PlanError("IPV4", "$.topology_proposal.guests") from None
            net = networks[n["segment"]]
            _require(str(addr) == n["ipv4"] and addr.network == net and
                     addr.ip not in {net.network_address, net.broadcast_address} and addr.ip not in addresses,
                     "IPV4", "$.topology_proposal.guests")
            addresses.add(addr.ip)
            _require(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", n["mac"]) is not None, "MAC", "$.topology_proposal.guests")
            _require(int(n["mac"][:2], 16) & 3 == 2 and n["mac"] not in macs, "MAC", "$.topology_proposal.guests")
            macs.add(n["mac"])
    _require(len(macs) == 4, "NIC_COUNT", "$.topology_proposal.guests")
    _require(budget["guests_max"] == len(guests), "GUEST_TOTAL", "$.proposed_limits")
    for field, total in [("vcpus", "total_guest_vcpus"), ("ram_mib", "total_guest_ram_mib"),
                         ("overlay_virtual_gib", "total_overlay_virtual_gib")]:
        _require(sum(g[field] for g in guests.values()) == budget[total], "GUEST_TOTAL", "$.proposed_limits." + total)
    seconds = sum(budget[key] for key in PHASES)
    _require(seconds <= budget["wall_seconds_total"], "PHASE_BUDGET", "$.proposed_limits")
    _require(budget["host_charged_memory_mib_max"] >= budget["total_guest_ram_mib"] and
             budget["workspace_physical_gib_max"] >= budget["total_overlay_virtual_gib"], "OUTER_BUDGET", "$.proposed_limits")
    traffic = components["traffic-corpus"]
    _require(len(set(traffic["files"])) == 5 and all(re.fullmatch(r"[a-z0-9-]+\.pcap", x) for x in traffic["files"]),
             "CORPUS_FILES", "$.components")
    _require(traffic["uniquely_constructed_packets"] <= traffic["complete_records_across_five_views"] and
             traffic["uniquely_constructed_packets"] <= budget["packets_total_max"], "CORPUS_COUNTS", "$.components")
    _require(len(set(plan["missing_before_owner_execution_decision"])) == 8, "GAP_GROUPS", "$.missing_before_owner_execution_decision")
    return {"format": FORMAT, "result": "CONSISTENT_PAPER_REVIEW_HOLD", "plan_sha256": hashlib.sha256(raw).hexdigest(),
            "validation_scope": "declared_metadata_only", "components": 6, "guests": 3, "interfaces": 4,
            "phase_seconds": seconds, "proposed_wall_seconds": budget["wall_seconds_total"], "missing_evidence_groups": 8,
            "artifact_verification": "not_performed", "native_isolation": "not_tested", "budget_enforcement": "not_implemented",
            "independent_review": "not_supplied", "owner_authorization": "not_supplied",
            "execution_ready": False, "authority_granted": False, "external_actions": 0}


def _read(path):
    # NONBLOCK avoids opening a FIFO as a blocking input on supporting systems.
    # This is a bounded regular-file read, not a hostile-filesystem sandbox.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_BYTES, "INPUT_FILE", "$")
        raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        def identity(s):
            return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns

        _require(identity(before) == identity(after) and len(raw) == before.st_size, "INPUT_CHANGED", "$")
    return raw


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise PlanError("ARGUMENTS")


def main(argv=None):
    parser = _Parser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=DEFAULT_PLAN, help="UTF-8 paper-review JSON (at most 64 KiB)")
    try:
        args = parser.parse_args(argv)
        report = check(_read(args.plan))
    except (PlanError, OSError) as error:
        report = {"format": FORMAT, "result": "REFUSED", "reason": error.code if isinstance(error, PlanError) else "INPUT_FILE",
                  "field": error.field if isinstance(error, PlanError) else "$", "execution_ready": False, "authority_granted": False}
        print(json.dumps(report, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
