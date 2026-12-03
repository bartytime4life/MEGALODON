"""Preparation evidence stays inert even when supplied claims look complete."""

from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import threading

from jsonschema import Draft202012Validator, ValidationError
import pytest

from megalodon import local_model_runtime
from megalodon.local_model_readiness import assess_readiness
from megalodon.model_acceptance import (
    ARTIFACT_AUTHORITY,
    ARTIFACT_HOLDS,
    ModelAcceptanceError,
    canonical_json,
    prepare_acceptance,
    signature_verification_status,
    validate_artifact_observation,
    validate_execution_spec,
)
from tools.local_model_binding import validate as validate_binding


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts/local-model-execution-spec/v1"


def spec_document():
    return json.loads((CONTRACT / "fixtures/synthetic-manual-endpoint.json").read_text())


def unbound():
    return validate_binding(json.loads((ROOT / "config/model-bindings/qwen.unbound.json").read_text()))


def observation():
    return {
        "schema": "megalodon-local-model-artifact-observation-v1",
        "state": "ARTIFACT_BYTES_VERIFIED", "binding_status": "UNBOUND",
        "observed_at": "2026-12-03T00:00:00Z", "model": "qwen2.5:7b-instruct-fp16",
        "manifest_sha256": "b" * 64,
        "provider": {"executable_sha256": "a" * 64, "size_bytes": 200,
                     "version": None, "provenance_verified": False},
        "components": [
            {"role": "config", "sha256": "f" * 64, "size_bytes": 100},
            {"role": "weights", "sha256": "c" * 64, "size_bytes": 1000},
            {"role": "template", "sha256": "d" * 64, "size_bytes": 50},
        ],
        "total_bytes_read": 1650,
        "verification_limits": {"profile": "standard", "max_total_bytes": 32 * 1024**3,
                                "max_seconds": 120, "chunk_bytes": 1024**2},
        "pin_comparisons": {"manifest": "matched", "provider": "matched"},
        "authority": dict.fromkeys(ARTIFACT_AUTHORITY, False),
        "remaining_holds": list(ARTIFACT_HOLDS),
        "limitations": ["Synthetic supplied observation only; no model files were read."],
    }


def bound_document():
    value = json.loads((ROOT / "tests/fixtures/local_model_binding/bound.example.json").read_text())
    spec = spec_document()
    value["provider"]["version"] = spec["provider"]["version"]
    value["host_profile"].update(profile_id=spec["host"]["profile_id"], backend=spec["host"]["backend"],
                                 effective_config_sha256="sha256:" + spec["request"]["effective_config_sha256"])
    value["artifact"]["components"] = [
        {"component_id": "synthetic-" + str(index), "role": "configuration" if row["role"] == "config" else row["role"],
         "sha256": "sha256:" + row["sha256"], "size_bytes": row["size_bytes"]}
        for index, row in enumerate(observation()["components"])
    ]
    return validate_binding(value)


def plan(binding=None, spec=None, artifact=None):
    binding = unbound() if binding is None else binding
    return prepare_acceptance(binding=binding, readiness=assess_readiness(binding),
                              execution_spec=spec, artifact=artifact)


def test_execution_spec_schema_and_immutable_snapshot():
    document = spec_document()
    Draft202012Validator(json.loads((CONTRACT / "schema.json").read_text())).validate(document)
    validated = validate_execution_spec(document)
    expected = sha256(canonical_json(document).encode("ascii")).hexdigest()
    assert validated.canonical_sha256 == expected
    document["model"]["tag"] = "changed:tag"
    owned = validated.value
    owned["request"]["keep_alive"] = 300
    assert validated.value == spec_document()
    with pytest.raises(FrozenInstanceError):
        validated.canonical_sha256 = "a" * 64


@pytest.mark.parametrize("section,key", [
    ("source", "commit_sha"), ("source", "tree_sha"), ("source", "distribution_sha256"),
    ("model", "tag"), ("model", "manifest_sha256"), ("provider", "version"),
    ("host", "profile_id"), ("request", "builder_sha256"), ("corpus", "fixtures_sha256"),
])
def test_schema_and_code_both_reject_trailing_newline_in_identity(section, key):
    document = spec_document()
    document[section][key] += "\n"
    schema = Draft202012Validator(json.loads((CONTRACT / "schema.json").read_text()))
    with pytest.raises(ValidationError):
        schema.validate(document)
    with pytest.raises(ModelAcceptanceError):
        validate_execution_spec(document)


def test_schema_integer_semantics_do_not_replace_strict_python_number_check():
    document = spec_document()
    document["request"]["context_tokens"] = 4096.0
    Draft202012Validator(json.loads((CONTRACT / "schema.json").read_text())).validate(document)
    with pytest.raises(ModelAcceptanceError, match=r"^MANUAL_REQUEST_PROFILE$"):
        validate_execution_spec(document)


@pytest.mark.parametrize("key", ["evaluation", "execution_receipt_sha256", "observed_latency_ms", "signature",
                                 "approval", "runtime_permission", "corpus_manifest_sha256"])
def test_results_or_approval_cannot_enter_prerun_spec(key):
    document = spec_document()
    document[key] = {"externally_verified": True}
    with pytest.raises(ModelAcceptanceError, match=r"^EXECUTION_SPEC_SHAPE$"):
        validate_execution_spec(document)


@pytest.mark.parametrize("change,code", [
    (lambda x: x.update(workflow="anomaly_advisory"), "EXECUTION_SPEC_SCOPE"),
    (lambda x: x.update(purpose="ACCEPTED"), "EXECUTION_SPEC_SCOPE"),
    (lambda x: x.update(evidence_class="operator_observed"), "EXECUTION_SPEC_EVIDENCE_CLASS"),
    (lambda x: x["request"].update(raw=True), "MANUAL_REQUEST_PROFILE"),
    (lambda x: x["request"].update(output_tokens=512), "MANUAL_REQUEST_PROFILE"),
    (lambda x: x["request"].update(keep_alive=300), "MANUAL_REQUEST_PROFILE"),
    (lambda x: x["request"].update(temperature=0.0), "MANUAL_REQUEST_PROFILE"),
    (lambda x: x["request"].update(seed=0), "REQUEST_SHAPE"),
    (lambda x: x["request"].update(context_tokens=True), "MANUAL_REQUEST_PROFILE"),
    (lambda x: x["provider"].update(endpoint="http://example.invalid:11434"), "PROVIDER_SCOPE"),
    (lambda x: x["provider"].update(version=["0.0.0"]), "PROVIDER_VERSION"),
    (lambda x: x["host"].update(compute_mode="cpu"), "HOST_BACKEND_PROFILE"),
    (lambda x: x["corpus"].update(total_cases=0), "CORPUS_COUNT"),
    (lambda x: x["limits"].update(session_seconds=1201), "SESSION_LIMIT"),
    (lambda x: x["limits"].update(max_generation_attempts=65), "ATTEMPT_LIMIT"),
    (lambda x: x["limits"].update(inference_queue=1), "INFERENCE_QUEUE_FORBIDDEN"),
    (lambda x: x["limits"].update(gpu_headroom_mib=1024), "GPU_HEADROOM_PROFILE"),
])
def test_manual_profile_and_bounds_are_closed(change, code):
    value = spec_document()
    change(value)
    with pytest.raises(ModelAcceptanceError, match="^" + code + "$"):
        validate_execution_spec(value)


@pytest.mark.parametrize("tag", ["qwen:latest", "qwen:LATEST", "qwen:Latest", "qwen", "a/b/c/d:tag",
                                 "https://example.invalid/model:tag", "../qwen:tag", "qwen:../tag"])
def test_exact_local_tag_grammar(tag):
    document = spec_document()
    document["model"]["tag"] = tag
    with pytest.raises(ModelAcceptanceError, match=r"^EXACT_LOCAL_MODEL_TAG_REQUIRED$"):
        validate_execution_spec(document)


def test_generic_tag_is_preparation_only_and_does_not_expand_v1_binding():
    document = spec_document()
    document["model"]["tag"] = "hf.co/acme/model:Q4_K_M"
    output = plan(spec=validate_execution_spec(document))
    assert output["binding_status"] == "UNBOUND"
    assert output["execution_spec"]["execution_authorized"] is False
    assert "MANUAL_WORKFLOW_RUNTIME_WIRING" in output["remaining_holds"]


def test_artifact_checks_claim_structure_without_reading_bytes():
    document = observation()
    validated = validate_artifact_observation(document)
    output = plan(artifact=validated, spec=validate_execution_spec(spec_document()))
    assert output["artifact_observation"]["reported_state"] == "ARTIFACT_BYTES_VERIFIED"
    assert output["artifact_observation"]["bytes_reverified"] is False
    assert output["identity_relationships"][0]["state"] == "IDENTITY_MATCHED_ONLY"
    assert output["artifact_observation"]["authenticated"] is False
    assert output["artifact_observation"]["reported_pin_comparisons"] == {"manifest": "matched", "provider": "matched"}
    document["components"][1]["sha256"] = "0" * 64
    assert validated.value["components"][1]["sha256"] == "c" * 64


@pytest.mark.parametrize("change,code", [
    (lambda x: x.update(binding_status="BOUND"), "ARTIFACT_OBSERVATION_SCOPE"),
    (lambda x: x.update(observed_at="2026-02-30T00:00:00Z"), "ARTIFACT_TIMESTAMP"),
    (lambda x: x["provider"].update(provenance_verified=True), "ARTIFACT_PROVIDER_CLAIM"),
    (lambda x: x["provider"].update(version="0.24.0"), "ARTIFACT_PROVIDER_CLAIM"),
    (lambda x: x["provider"].update(size_bytes=True), "ARTIFACT_PROVIDER_SIZE"),
    (lambda x: x["components"][1].update(role="adapter"), "ARTIFACT_COMPONENT_ROLE"),
    (lambda x: x["components"][2].update(role="weights"), "ARTIFACT_WEIGHT_CLOSURE"),
    (lambda x: x["components"][2].update(sha256="c" * 64), "ARTIFACT_COMPONENT_CLOSURE"),
    (lambda x: x["components"][1].update(role="config"), "ARTIFACT_COMPONENT_CLOSURE"),
    (lambda x: x.update(total_bytes_read=1), "ARTIFACT_BYTE_ACCOUNTING"),
    (lambda x: x["verification_limits"].update(max_total_bytes=96 * 1024**3), "ARTIFACT_PROFILE_LIMITS"),
    (lambda x: x["verification_limits"].update(profile="arbitrary"), "ARTIFACT_PROFILE"),
    (lambda x: x["authority"].update(accepts_model=True), "ARTIFACT_AUTHORITY_FORBIDDEN"),
    (lambda x: x.update(remaining_holds=[]), "ARTIFACT_HOLDS_REQUIRED"),
    (lambda x: x["pin_comparisons"].update(provider="verified"), "ARTIFACT_PIN_CLAIM"),
    (lambda x: x.update(externally_verified=True), "ARTIFACT_OBSERVATION_SHAPE"),
])
def test_impossible_or_authoritative_artifact_claims_refuse(change, code):
    value = observation()
    change(value)
    with pytest.raises(ModelAcceptanceError, match="^" + code + "$"):
        validate_artifact_observation(value)


def test_large_local_profile_keeps_exact_existing_limits():
    document = observation()
    document["verification_limits"].update(profile="large-local", max_total_bytes=96 * 1024**3, max_seconds=300)
    assert validate_artifact_observation(document).value["verification_limits"]["profile"] == "large-local"


def test_whole_closure_comparison_ignores_legacy_labels_and_preserves_manifest_identity():
    binding = bound_document()
    binding["artifact"]["components"].reverse()
    binding["artifact"]["components"][0]["component_id"] = "another-local-label"
    output = plan(binding, validate_execution_spec(spec_document()), validate_artifact_observation(observation()))
    assert all(row["state"] == "IDENTITY_MATCHED_ONLY" for row in output["identity_relationships"])
    assert all("component_closure" in row["compared_fields"] for row in output["identity_relationships"])
    assert all(row["workflow_qualified"] is False for row in output["identity_relationships"])


@pytest.mark.parametrize("index", [0, 2])
@pytest.mark.parametrize("field,value", [("sha256", "sha256:" + "0" * 64), ("size_bytes", 17)])
def test_changed_nonweight_component_cannot_hide_behind_weight_manifest_match(index, field, value):
    binding = bound_document()
    binding["artifact"]["components"][index][field] = value
    output = plan(binding, validate_execution_spec(spec_document()), validate_artifact_observation(observation()))
    assert "SPEC_BINDING_MISMATCH" in output["preparation_failures"]
    assert "ARTIFACT_BINDING_MISMATCH" in output["preparation_failures"]
    relations = {row["id"]: row for row in output["identity_relationships"]}
    assert relations["ARTIFACT_BINDING"]["mismatched_fields"] == ["component_closure"]


def test_unknown_legacy_component_role_is_not_guessed():
    binding = bound_document()
    binding["artifact"]["components"][2]["role"] = "other"
    output = plan(binding, validate_execution_spec(spec_document()), validate_artifact_observation(observation()))
    assert "SPEC_BINDING_NOT_COMPARABLE" in output["preparation_failures"]
    assert "ARTIFACT_BINDING_NOT_COMPARABLE" in output["preparation_failures"]
    assert output["identity_relationships"][-1]["not_comparable_fields"] == ["component_closure"]


def test_license_only_change_is_part_of_full_closure():
    document = observation()
    document["components"].append({"role": "license", "sha256": "e" * 64, "size_bytes": 45})
    document["total_bytes_read"] += 45
    observed = validate_artifact_observation(document)
    binding = bound_document()
    binding["artifact"]["components"].append({"component_id": "synthetic-license", "role": "license",
                                               "sha256": "sha256:" + "e" * 64, "size_bytes": 45})
    assert plan(binding, artifact=observed)["identity_relationships"][0]["state"] == "IDENTITY_MATCHED_ONLY"
    binding["artifact"]["components"][-1]["sha256"] = "sha256:" + "0" * 64
    output = plan(binding, artifact=observed)
    assert output["identity_relationships"][0]["mismatched_fields"] == ["component_closure"]


@pytest.mark.parametrize("field,value", [("profile_id", "other-host"), ("backend", "cpu"),
                                        ("effective_config_sha256", "sha256:" + "0" * 64)])
def test_host_or_effective_settings_mismatch_is_visible(field, value):
    binding = bound_document()
    binding["host_profile"][field] = value
    output = plan(binding, validate_execution_spec(spec_document()))
    assert "SPEC_BINDING_MISMATCH" in output["preparation_failures"]


def test_existing_partial_v1_closure_is_not_silently_completed():
    binding = json.loads((ROOT / "tests/fixtures/local_model_binding/bound.example.json").read_text())
    validate_binding(binding)
    output = plan(binding, artifact=validate_artifact_observation(observation()))
    assert "ARTIFACT_BINDING_MISMATCH" in output["preparation_failures"]
    assert output["identity_relationships"][-1]["mismatched_fields"] == ["component_closure"]


def test_complete_looking_legacy_packet_does_not_authenticate_or_accept_manual_scope():
    # Existing pure-assessor fixtures deliberately demonstrate the limits of
    # internally consistent self-reports, including caller-claimed approvals.
    from test_local_model_readiness import full_set, assess
    supplied = full_set()
    complete = bound_document()
    for key, value in supplied["binding"].items():
        if type(value) is dict:
            complete[key].update(value)
        else:
            complete[key] = value
    complete["artifact"]["components"][1]["sha256"] = "sha256:" + "3" * 64
    supplied["binding"] = validate_binding(complete)
    readiness = assess(supplied)
    assert readiness["state"] == "CANDIDATE_PACKET_CONSISTENT"
    output = prepare_acceptance(binding=supplied["binding"], readiness=readiness)
    assert output["supplied_binding"]["status"] == "BOUND"
    assert output["binding_status"] == "UNBOUND"
    assert output["release_status"] == "HOLD"
    assert output["legacy_readiness"]["manual_workflow_qualified"] is False
    assert output["signature_verification"] == signature_verification_status()
    assert all(row["acceptance_state"] == "HOLD" and row["satisfied"] is False for row in output["gates"])
    assert not any(output["authority"].values())
    assert local_model_runtime.binding_failure() == "OWNER_MODEL_BINDING_NOT_RECORDED"


def test_changed_readiness_digest_or_binding_does_not_pass_as_checked():
    binding = unbound()
    readiness = assess_readiness(binding)
    readiness["identifiers"]["profile_id"] = "changed"
    with pytest.raises(ModelAcceptanceError, match=r"^READINESS_PACKET_DIGEST_MISMATCH$"):
        prepare_acceptance(binding=binding, readiness=readiness)
    readiness = assess_readiness(binding)
    binding["generated_at"] = "2026-12-01T00:00:00Z"
    with pytest.raises(ModelAcceptanceError, match=r"^READINESS_BINDING_DIGEST_MISMATCH$"):
        prepare_acceptance(binding=binding, readiness=readiness)


def test_constructed_validated_object_is_rechecked():
    spec = validate_execution_spec(spec_document())
    with pytest.raises(ModelAcceptanceError, match=r"^EXECUTION_SPEC_DIGEST_MISMATCH$"):
        plan(spec=replace(spec, canonical_sha256="0" * 64))
    artifact = validate_artifact_observation(observation())
    with pytest.raises(ModelAcceptanceError, match=r"^ARTIFACT_OBSERVATION_DIGEST_MISMATCH$"):
        plan(artifact=replace(artifact, component_closure_sha256="0" * 64))


@pytest.mark.parametrize("raw", [None, "not bytes", b"{", b"x" * (128 * 1024 + 1),
                                  b'{"a":1,"a":2}', b'{"x":NaN}'])
def test_forged_snapshot_is_bounded_and_refuses_with_fixed_code(raw):
    spec = validate_execution_spec(spec_document())
    with pytest.raises(ModelAcceptanceError, match=r"^EXECUTION_SPEC_SNAPSHOT_INVALID$"):
        plan(spec=replace(spec, _canonical_value=raw))
    artifact = validate_artifact_observation(observation())
    with pytest.raises(ModelAcceptanceError, match=r"^ARTIFACT_SNAPSHOT_INVALID$"):
        plan(artifact=replace(artifact, _canonical_value=raw))


def test_collector_component_budget_reserve_cannot_be_forged():
    document = observation()
    maximum = document["verification_limits"]["max_total_bytes"]
    document["components"][1]["size_bytes"] = maximum - 1000
    document["total_bytes_read"] = maximum - 500
    with pytest.raises(ModelAcceptanceError, match=r"^ARTIFACT_TOTAL_BYTES$"):
        validate_artifact_observation(document)


def test_preparation_is_deterministic_and_cannot_touch_effectful_boundaries(monkeypatch):
    binding = unbound()
    readiness = assess_readiness(binding)
    spec = validate_execution_spec(spec_document())
    artifact = validate_artifact_observation(observation())
    before = deepcopy((binding, readiness, spec.value, artifact.value))

    def forbidden(*args, **kwargs):
        pytest.fail("effect attempted by pure preparation")

    with monkeypatch.context() as guard:
        guard.setattr("builtins.open", forbidden)
        guard.setattr(os, "open", forbidden)
        guard.setattr(Path, "read_bytes", forbidden)
        guard.setattr(Path, "read_text", forbidden)
        guard.setattr(socket, "socket", forbidden)
        guard.setattr(socket, "getaddrinfo", forbidden)
        guard.setattr(subprocess, "Popen", forbidden)
        guard.setattr(threading.Thread, "start", forbidden)
        guard.setattr(sqlite3, "connect", forbidden)
        first = prepare_acceptance(binding=binding, readiness=readiness, execution_spec=spec, artifact=artifact)
        assert prepare_acceptance(binding=binding, readiness=readiness, execution_spec=spec, artifact=artifact) == first
        assert signature_verification_status()["cryptographic_verification_performed"] is False
    assert before == (binding, readiness, spec.value, artifact.value)
    assert not any(first["authority"].values())
    assert first["state"] == "PREPARATION_ONLY"


def test_canonical_bounds_reject_unbounded_or_executable_objects():
    with pytest.raises(ModelAcceptanceError, match=r"^DOCUMENT_BOUNDS$"):
        canonical_json({"oversize": "x" * 4097})
    with pytest.raises(ModelAcceptanceError, match=r"^CANONICALIZATION$"):
        canonical_json({"object": object()})
    assert canonical_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'
