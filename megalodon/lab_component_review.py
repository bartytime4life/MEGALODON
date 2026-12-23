"""Bounded M06 component-withdrawal paper exercise; no production consumer.

Component hashes and support statements are supplied scenario metadata, not
verified artifacts or authenticated reviews. References are never followed.
Every result retains HOLD and grants no action or prior-record reuse authority.
"""
from __future__ import annotations

from datetime import date
import hashlib
import json
import re
import sys

SCHEMA = "megalodon-lab-component-exercise-v1"
RECEIPT_SCHEMA = "megalodon-lab-component-review-v1"
MAX_INPUT_BYTES = 65536
MAX_COMPONENTS = 16
MAX_RECORDS = 32
COMPONENT_FIELDS = (
    "component_id", "version", "artifact_name", "artifact_sha256",
    "configuration_sha256", "origin_reference", "support_state",
    "support_observed_on", "support_reference", "fallback",
)
AUTHORITY = (
    "vm_create", "vm_start", "sensor_execute", "capture", "replay",
    "prevention", "host_mutation", "model", "installation", "release", "deployment",
)
_ID = re.compile(r"[a-z][a-z0-9-]{0,47}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class ReviewError(ValueError):
    """A fixed, path-free refusal with no partial review."""


def _require(condition, code="LAB_COMPONENT_REVIEW_INVALID"):
    if not condition:
        raise ReviewError(code)


def _shape(value, fields):
    _require(type(value) is dict and set(value) == set(fields))


def _text(value, maximum):
    _require(type(value) is str and 1 <= len(value) <= maximum and value.strip() and
             all(32 <= ord(char) <= 126 for char in value))


def _id(value):
    _require(type(value) is str and _ID.fullmatch(value) is not None)


def _hex(value, width):
    _require(type(value) is str and re.fullmatch(r"[0-9a-f]{" + str(width) + "}", value))


def _component(value):
    _shape(value, COMPONENT_FIELDS)
    _id(value["component_id"])
    _require(type(value["artifact_name"]) is str and
             _NAME.fullmatch(value["artifact_name"]) is not None)
    for field, maximum in (("version", 64), ("origin_reference", 256),
                           ("support_reference", 256)):
        if value[field] is not None:
            _text(value[field], maximum)
    for field in ("artifact_sha256", "configuration_sha256"):
        if value[field] is not None:
            _hex(value[field], 64)
    _require(value["support_state"] in ("documented", "unknown", "withdrawn"))
    _require(value["fallback"] in ("defer", "review_alternative"))
    observed = value["support_observed_on"]
    if observed is not None:
        _require(type(observed) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", observed))
        try:
            date.fromisoformat(observed)
        except ValueError:
            raise ReviewError("LAB_COMPONENT_REVIEW_INVALID") from None


def _plan(value):
    _shape(value, ("plan_id", "source_commit", "source_tree", "components"))
    _id(value["plan_id"])
    for field in ("source_commit", "source_tree"):
        if value[field] is not None:
            _hex(value[field], 40)
    rows = value["components"]
    if rows is None:
        return
    _require(type(rows) is list and len(rows) <= MAX_COMPONENTS)
    seen = set()
    for row in rows:
        _component(row)
        name = row["component_id"]
        _require(name not in seen)
        seen.add(name)


def _fingerprint(domain, value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(("megalodon.lab-" + domain + "/v1\n").encode("ascii") + data).hexdigest()


def _plan_fingerprint(value):
    rows = value["components"]
    canonical = dict(value, components=None if rows is None else
                     sorted(rows, key=lambda row: row["component_id"]))
    return _fingerprint("component-plan", canonical)


def _gaps(component):
    if component is None:
        return ["COMPONENT_MISSING"]
    gaps = []
    for field, code in (("version", "VERSION_UNKNOWN"),
                        ("artifact_sha256", "ARTIFACT_IDENTITY_UNKNOWN"),
                        ("configuration_sha256", "CONFIGURATION_UNKNOWN"),
                        ("origin_reference", "ORIGIN_UNKNOWN")):
        if component[field] is None:
            gaps.append(code)
    state = component["support_state"]
    if state != "documented":
        gaps.append("SUPPORT_" + state.upper())
    if state == "documented" and (component["support_observed_on"] is None or
                                  component["support_reference"] is None):
        gaps.append("SUPPORT_EVIDENCE_MISSING")
    return gaps


def review(document):
    """Compare validated, finite metadata in memory; never authenticate it."""
    _shape(document, ("schema", "evidence", "before", "after", "mock_records"))
    _require(document["schema"] == SCHEMA and document["evidence"] == "synthetic_only")
    before, after = document["before"], document["after"]
    _plan(before)
    _plan(after)
    records = document["mock_records"]
    _require(type(records) is list and len(records) <= MAX_RECORDS)
    seen = set()
    for record in records:
        _shape(record, ("record_id", "component_id", "component_fingerprint"))
        _id(record["record_id"])
        _id(record["component_id"])
        _hex(record["component_fingerprint"], 64)
        _require(record["record_id"] not in seen)
        seen.add(record["record_id"])

    # All validation finishes before any result exists. Missing inventory is
    # unavailable, never an empty inventory or evidence of matching components.
    global_gaps = []
    for label, plan in (("BEFORE", before), ("AFTER", after)):
        if plan["components"] is None:
            global_gaps.append(label + "_INVENTORY_UNAVAILABLE")
        if plan["source_commit"] is None or plan["source_tree"] is None:
            global_gaps.append(label + "_SOURCE_IDENTITY_UNKNOWN")
    available = before["components"] is not None and after["components"] is not None
    previous = {row["component_id"]: row for row in before["components"] or []}
    current = {row["component_id"]: row for row in after["components"] or []}
    before_pin, after_pin = _plan_fingerprint(before), _plan_fingerprint(after)
    changed = before_pin != after_pin
    rows = []
    if available:
        for name in sorted(previous.keys() | current.keys()):
            old, new = previous.get(name), current.get(name)
            state = "added" if old is None else "removed" if new is None else (
                "unchanged" if old == new else "changed")
            fields = sorted(field for field in COMPONENT_FIELDS if field != "component_id" and
                            (old is None or new is None or old[field] != new[field]))
            gaps = _gaps(new)
            rows.append(dict(component_id=name, change=state, changed_fields=fields,
                before_fingerprint=None if old is None else _fingerprint("component", old),
                after_fingerprint=None if new is None else _fingerprint("component", new),
                gaps=gaps, review_required=state != "unchanged" or bool(gaps)))
    record_rows = []
    for record in sorted(records, key=lambda row: row["record_id"]):
        component = current.get(record["component_id"])
        matches = component is not None and record["component_fingerprint"] == _fingerprint("component", component)
        record_rows.append(dict(record_id=record["record_id"], component_id=record["component_id"],
            binding_matches_current_metadata=matches,
            gaps=_gaps(component),
            review_required=changed or bool(global_gaps) or not matches or bool(_gaps(component)),
            reuse_authorized=False))
    return dict(schema=RECEIPT_SCHEMA, evidence="synthetic_only", milestone_status="HOLD",
        scope="paper_exercise", collector="self_asserted", authentication="not_performed",
        artifact_verification="not_performed", before_plan_sha256=before_pin,
        after_plan_sha256=after_pin, plan_changed=changed,
        comparison="compared" if available else "unavailable",
        before_component_count=None if before["components"] is None else len(previous),
        after_component_count=None if after["components"] is None else len(current),
        gaps=global_gaps, components=rows, mock_records=record_rows,
        plan_review_required=changed or bool(global_gaps) or
            any(row["review_required"] for row in rows + record_rows),
        review_roles=["maintainer", "release_reviewer", "operator"],
        external_actions=0, authority={key: False for key in AUTHORITY})


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "LAB_COMPONENT_REVIEW_JSON_INVALID")
        result[key] = value
    return result


def _constant(_value):
    raise ReviewError("LAB_COMPONENT_REVIEW_JSON_INVALID")


def run(data):
    """Read at most 64 KiB of UTF-8 JSON; duplicate/nonfinite values refuse."""
    _require(type(data) is bytes)
    _require(len(data) <= MAX_INPUT_BYTES, "LAB_COMPONENT_REVIEW_TOO_LARGE")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise ReviewError("LAB_COMPONENT_REVIEW_JSON_INVALID") from None
    return review(document)


def main(argv=None):
    try:
        _require(not (sys.argv[1:] if argv is None else argv))
        try:
            data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        except (OSError, ValueError):
            raise ReviewError("LAB_COMPONENT_REVIEW_INPUT_UNAVAILABLE") from None
        result = run(data)
    except ReviewError as error:
        print(json.dumps({"error": str(error)}))
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
