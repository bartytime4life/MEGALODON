"""Fictional M06 withdrawal review: metadata bindings, gaps and no effects."""
from copy import deepcopy
import builtins
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import threading
import urllib.request

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from megalodon import lab_component_review as lab

CONTRACT = Path(__file__).resolve().parents[1] / "contracts/lab-component-review/v1"


def fixture():
    return json.loads((CONTRACT / "fictional-withdrawal.json").read_text())


def fingerprint(row):
    # Independent construction oracle from the documented domain and encoding.
    data = json.dumps(row, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(b"megalodon.lab-component/v1\n" + data).hexdigest()


def unchanged():
    document = fixture()
    document["before"]["components"] = document["before"]["components"][:2]
    document["after"] = deepcopy(document["before"])
    document["mock_records"] = document["mock_records"][:2]
    return document


def validators():
    return tuple(Draft202012Validator(json.loads((CONTRACT / name).read_text()),
                                     format_checker=FormatChecker())
                 for name in ("schema.json", "receipt-schema.json"))


def test_original_fictional_exercise_has_explicit_independent_expected_outcomes():
    document = fixture()
    source, receipt = validators()
    source.validate(document)
    result = lab.run(json.dumps(document).encode())
    receipt.validate(result)
    rows = {row["component_id"]: row for row in result["components"]}
    assert rows["demo-sensor"]["changed_fields"] == ["fallback", "support_observed_on", "support_state"]
    assert rows["demo-sensor"]["gaps"] == ["SUPPORT_WITHDRAWN"]
    assert rows["demo-decoder"]["changed_fields"] == ["artifact_sha256"]
    assert rows["demo-observer"]["change"] == "unchanged"
    assert rows["demo-observer"]["gaps"] == ["SUPPORT_UNKNOWN"]
    assert [row["binding_matches_current_metadata"] for row in result["mock_records"]] == [False, True, False]
    assert all(row["review_required"] and not row["reuse_authorized"] for row in result["mock_records"])
    assert result["plan_changed"] and result["plan_review_required"]
    assert result["milestone_status"] == "HOLD" and result["external_actions"] == 0
    assert result["artifact_verification"] == result["authentication"] == "not_performed"
    assert result["authority"] and not any(result["authority"].values())
    for component, record in zip(document["before"]["components"], document["mock_records"], strict=True):
        assert record["component_fingerprint"] == fingerprint(component)


def test_unchanged_known_metadata_is_deterministic_but_never_authorizes_reuse():
    document = unchanged()
    original = deepcopy(document)
    result = lab.review(document)
    assert result == lab.review(deepcopy(document))
    assert document == original
    assert not result["plan_changed"] and not result["plan_review_required"]
    assert result["before_plan_sha256"] == result["after_plan_sha256"]
    assert all(row["binding_matches_current_metadata"] and not row["review_required"]
               and not row["reuse_authorized"] for row in result["mock_records"])
    assert result["milestone_status"] == "HOLD" and not any(result["authority"].values())


@pytest.mark.parametrize("field,value", [
    ("version", "2.0.0"), ("artifact_name", "replacement.bin"),
    ("artifact_sha256", "f" * 64), ("configuration_sha256", "f" * 64),
    ("origin_reference", "https://another.example.invalid/component"),
    ("support_state", "withdrawn"), ("support_observed_on", "2026-01-02"),
    ("support_reference", "https://another.example.invalid/support"),
    ("fallback", "review_alternative"),
])
def test_each_decision_affecting_change_invalidates_the_prior_binding(field, value):
    document = unchanged()
    document["after"]["components"][0][field] = value
    result = lab.review(document)
    row = next(row for row in result["components"] if row["component_id"] == "demo-sensor")
    record = next(row for row in result["mock_records"] if row["component_id"] == "demo-sensor")
    assert row["changed_fields"] == [field] and row["change"] == "changed"
    assert not record["binding_matches_current_metadata"] and record["review_required"]
    assert result["plan_review_required"]


@pytest.mark.parametrize("field,value", [("plan_id", "different-plan"),
    ("source_commit", "3" * 40), ("source_tree", "4" * 40)])
def test_changed_plan_context_requires_review_even_with_matching_component_metadata(field, value):
    document = unchanged()
    document["after"][field] = value
    result = lab.review(document)
    assert result["plan_changed"] and result["plan_review_required"]
    assert all(row["binding_matches_current_metadata"] and row["review_required"]
               for row in result["mock_records"])


def test_component_and_record_order_does_not_change_the_review():
    document = unchanged()
    expected = lab.review(document)
    document["after"]["components"].reverse()
    document["mock_records"].reverse()
    assert lab.review(document) == expected


def test_returning_to_original_metadata_does_not_restore_prior_reuse_authority():
    document = fixture()
    original = deepcopy(document["before"])
    document["before"] = document["after"]  # Preserve the intervening withdrawal.
    document["after"] = original
    result = lab.review(document)
    assert result["plan_changed"] and result["plan_review_required"]
    assert all(row["binding_matches_current_metadata"] and row["review_required"]
               and not row["reuse_authorized"] for row in result["mock_records"])


def test_removed_component_keeps_its_prior_mock_record_visible():
    document = unchanged()
    document["after"]["components"].pop(0)
    result = lab.review(document)
    row = next(row for row in result["components"] if row["change"] == "removed")
    assert row["gaps"] == ["COMPONENT_MISSING"]
    record = next(item for item in result["mock_records"] if item["component_id"] == row["component_id"])
    assert not record["binding_matches_current_metadata"] and record["review_required"]


def test_added_component_requires_review_without_inventing_a_prior_record():
    document = unchanged()
    document["before"]["components"].pop(0)
    document["mock_records"] = []
    result = lab.review(document)
    assert any(row["change"] == "added" and row["review_required"] for row in result["components"])
    assert result["mock_records"] == [] and result["plan_review_required"]


def test_orphan_mock_record_is_preserved_with_a_missing_component_gap():
    document = unchanged()
    document["mock_records"][0]["component_id"] = "unknown-component"
    result = lab.review(document)
    orphan = next(row for row in result["mock_records"] if row["component_id"] == "unknown-component")
    assert orphan["gaps"] == ["COMPONENT_MISSING"]
    assert not orphan["binding_matches_current_metadata"] and orphan["review_required"]
    assert not orphan["reuse_authorized"] and result["plan_review_required"]


def test_unknown_inventory_is_distinct_from_declared_empty_and_never_claims_equality():
    document = unchanged()
    document["mock_records"] = []
    for plan in ("before", "after"):
        document[plan]["components"] = []
    empty = lab.review(document)
    assert empty["comparison"] == "compared" and empty["after_component_count"] == 0
    for plan in ("before", "after"):
        document[plan]["components"] = None
    unknown = lab.review(document)
    assert unknown["comparison"] == "unavailable" and unknown["after_component_count"] is None
    assert unknown["gaps"] == ["BEFORE_INVENTORY_UNAVAILABLE", "AFTER_INVENTORY_UNAVAILABLE"]
    assert not unknown["plan_changed"] and unknown["plan_review_required"]
    assert unknown["components"] == [] and unknown["milestone_status"] == "HOLD"


@pytest.mark.parametrize("field,code", [
    ("version", "VERSION_UNKNOWN"), ("artifact_sha256", "ARTIFACT_IDENTITY_UNKNOWN"),
    ("configuration_sha256", "CONFIGURATION_UNKNOWN"), ("origin_reference", "ORIGIN_UNKNOWN"),
    ("support_observed_on", "SUPPORT_EVIDENCE_MISSING"),
    ("support_reference", "SUPPORT_EVIDENCE_MISSING"),
])
def test_missing_evidence_is_a_gap_even_when_the_metadata_binding_matches(field, code):
    document = unchanged()
    document["before"]["components"][0][field] = None
    document["after"] = deepcopy(document["before"])
    document["mock_records"][0]["component_fingerprint"] = fingerprint(document["before"]["components"][0])
    source, receipt = validators()
    source.validate(document)
    result = lab.review(document)
    receipt.validate(result)
    assert not result["plan_changed"] and result["plan_review_required"]
    row = next(row for row in result["components"] if row["component_id"] == "demo-sensor")
    assert code in row["gaps"]
    record = next(row for row in result["mock_records"] if row["component_id"] == "demo-sensor")
    assert record["binding_matches_current_metadata"] and record["review_required"]


def test_missing_source_identity_is_not_hidden_by_equal_plan_hashes():
    document = unchanged()
    document["before"]["source_commit"] = None
    document["after"] = deepcopy(document["before"])
    result = lab.review(document)
    assert result["gaps"] == ["BEFORE_SOURCE_IDENTITY_UNKNOWN", "AFTER_SOURCE_IDENTITY_UNKNOWN"]
    assert result["plan_review_required"] and all(row["review_required"] for row in result["mock_records"])


@pytest.mark.parametrize("field,value", [
    ("version", True), ("version", "bad\n"), ("version", "bad\u00e9"), ("version", "   "),
    ("artifact_name", "../private.bin"), ("artifact_sha256", "A" * 64),
    ("origin_reference", "x" * 257), ("support_state", "accepted"),
    ("support_observed_on", "2026-02-30"), ("support_observed_on", "2026-01-01\n"),
    ("support_reference", "credential\u0000hidden"), ("fallback", "automatic_restore"),
])
def test_invalid_component_values_refuse_in_schema_and_runtime(field, value):
    document = unchanged()
    document["after"]["components"][0][field] = value
    source, _receipt = validators()
    assert not source.is_valid(document)
    with pytest.raises(lab.ReviewError, match=r"^LAB_COMPONENT_REVIEW_INVALID$"):
        lab.review(document)


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(authority={"vm_start": True}),
    lambda d: d["after"]["components"][0].update(command="never-run"),
    lambda d: d["after"]["components"].append(deepcopy(d["after"]["components"][0])),
    lambda d: d["mock_records"].append(deepcopy(d["mock_records"][0])),
    lambda d: d["after"].update(components=[dict(d["after"]["components"][0], component_id=f"item-{i}") for i in range(17)]),
    lambda d: d.update(mock_records=[dict(d["mock_records"][0], record_id=f"record-{i}") for i in range(33)]),
])
def test_closed_fields_duplicate_ids_and_cardinality_refuse_atomically(mutation):
    document = unchanged()
    mutation(document)
    with pytest.raises(lab.ReviewError, match=r"^LAB_COMPONENT_REVIEW_INVALID$"):
        lab.review(document)


@pytest.mark.parametrize("data", [b'{"schema":1,"schema":2}', b'{"before":{"a":1,"a":2}}',
    b'{"x":NaN}', b'{"x":Infinity}', b'\xff', b'[' * 2000])
def test_invalid_or_ambiguous_json_never_yields_a_partial_receipt(data):
    with pytest.raises(lab.ReviewError, match=r"^LAB_COMPONENT_REVIEW_JSON_INVALID$"):
        lab.run(data)


def test_input_byte_bound_includes_whitespace():
    data = json.dumps(unchanged()).encode()
    padded = data + b' ' * (65536 - len(data))
    assert lab.run(padded)["milestone_status"] == "HOLD"
    with pytest.raises(lab.ReviewError, match=r"^LAB_COMPONENT_REVIEW_TOO_LARGE$"):
        lab.run(padded + b' ')


def test_receipt_schema_rejects_forged_authority_or_reuse():
    _source, receipt = validators()
    result = lab.review(unchanged())
    for mutate in (lambda r: r["authority"].update(vm_start=True),
                   lambda r: r["mock_records"][0].update(reuse_authorized=True),
                   lambda r: r.update(milestone_status="ACCEPTED")):
        forged = deepcopy(result)
        mutate(forged)
        assert not receipt.is_valid(forged)


def test_external_reference_and_stale_provider_note_are_inert_with_effect_tripwires(monkeypatch):
    document = fixture()
    document["after"]["components"][2]["support_reference"] = "https://untrusted.example.invalid/stale-provider"
    data = json.dumps(document).encode()
    trips = []

    def denied(*_args, **_kwargs):
        trips.append("effect")
        raise AssertionError("unexpected effect")

    with monkeypatch.context() as patch:
        for owner, names in ((builtins, ["open"]), (io, ["open"]),
            (Path, ["open", "write_text", "write_bytes", "mkdir", "unlink", "rename", "chmod"]),
            (os, ["open", "mkdir", "unlink", "rename", "chmod", "system", "fork", "posix_spawn"]),
            (socket, ["socket", "create_connection", "getaddrinfo", "gethostbyname"]),
            (subprocess, ["Popen", "run", "call"]), (threading, ["Thread", "Timer"]),
            (sqlite3, ["connect"]), (urllib.request, ["urlopen", "build_opener"])):
            for name in names:
                if hasattr(owner, name):
                    patch.setattr(owner, name, denied)
        result = lab.run(data)
        assert trips == []
        with pytest.raises(AssertionError, match="unexpected effect"):
            socket.getaddrinfo("unused.example.invalid", 0)
    assert trips == ["effect"]  # The negative-control guard itself is live.
    assert "untrusted.example.invalid" not in json.dumps(result)
    assert next(row for row in result["components"] if row["component_id"] == "demo-observer")["gaps"] == ["SUPPORT_UNKNOWN"]
    assert result["external_actions"] == 0


def test_stdin_stdout_entry_point_has_no_target_or_output_path_arguments(monkeypatch, capsys):
    monkeypatch.setattr(lab.sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(unchanged()).encode())))
    assert lab.main([]) == 0
    assert json.loads(capsys.readouterr().out)["milestone_status"] == "HOLD"
    assert lab.main(["--output", "private-marker"]) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "LAB_COMPONENT_REVIEW_INVALID"}


def test_unavailable_stdin_does_not_echo_private_io_diagnostics(monkeypatch, capsys):
    class Unavailable:
        @property
        def buffer(self):
            raise OSError("private-marker")

    monkeypatch.setattr(lab.sys, "stdin", Unavailable())
    assert lab.main([]) == 2
    assert json.loads(capsys.readouterr().out) == {"error": "LAB_COMPONENT_REVIEW_INPUT_UNAVAILABLE"}
