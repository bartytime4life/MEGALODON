"""Compare supplied documentation-help record identities, without collecting evidence.

This is an offline structural check only. Digests and completeness do not
authenticate a record, establish answer quality or authorize an operation.
"""
from __future__ import annotations

import hashlib
import json
import re

SPEC_SCHEMA = "megalodon-doc-help-handoff-spec-v1"
RESULT_SCHEMA = "megalodon-doc-help-handoff-result-v1"
CASE_IDS = frozenset((round_id, f"T{case:02d}")
                     for round_id in range(1, 4) for case in range(1, 33))


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("HELP_HANDOFF_INVALID")


def _fields(value: object, names: str) -> bool:
    return type(value) is dict and set(value) == set(names.split())


def _digest(value: object) -> bool:
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _validate_spec(spec: dict) -> None:
    _require(_fields(spec, "schema source_sha256 questions_sha256 key_sha256 session_id"))
    _require(spec["schema"] == SPEC_SCHEMA)
    for name in ("source_sha256", "questions_sha256", "key_sha256"):
        _require(_digest(spec[name]))
    session = spec["session_id"]
    _require(type(session) is str and re.fullmatch(r"[a-f0-9]{32}", session) is not None)


def spec_digest(spec: dict) -> str:
    """Hash a closed supplied specification; no signature is checked."""
    _validate_spec(spec)
    encoded = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def compare(spec: dict, result: dict, *, expected_spec_sha256: str) -> dict:
    """Compare supplied metadata with a separately retained commitment.

    Each planned slot must be accounted for, including absent records.
    A recorded digest is a reference only; the underlying bytes are not
    opened and the claims of the supplier are not authenticated.
    """
    _require(_digest(expected_spec_sha256))
    _require(spec_digest(spec) == expected_spec_sha256)
    _require(_fields(result, "schema spec_sha256 session_id attempts review_sha256"))
    _require(result["schema"] == RESULT_SCHEMA)
    _require(result["spec_sha256"] == expected_spec_sha256)
    _require(result["session_id"] == spec["session_id"])
    review_digest = result["review_sha256"]
    _require(review_digest is None or _digest(review_digest))
    attempts = result["attempts"]
    _require(type(attempts) is list and len(attempts) == len(CASE_IDS))
    seen = set()
    recorded = 0
    for attempt in attempts:
        _require(_fields(attempt, "round case_id record_sha256"))
        round_id, case_id = attempt["round"], attempt["case_id"]
        _require(type(round_id) is int and type(case_id) is str)
        slot = (round_id, case_id)
        _require(slot in CASE_IDS and slot not in seen)
        seen.add(slot)
        reference = attempt["record_sha256"]
        _require(reference is None or _digest(reference))
        recorded += reference is not None
    return {
        "state": "SUPPLIED_METADATA_COMPARED",
        "planned_slots": len(CASE_IDS),
        "referenced_slots": recorded,
        "missing_slots": len(CASE_IDS) - recorded,
        "review_reference_present": review_digest is not None,
        "all_references_present": recorded == len(CASE_IDS) and review_digest is not None,
        "binding_status": "UNBOUND",
        "release_status": "HOLD",
        "referenced_bytes_verified": False,
        "independent_review_authenticated": False,
        "qualification_complete": False,
        "operational_ai_authorized": False,
    }
