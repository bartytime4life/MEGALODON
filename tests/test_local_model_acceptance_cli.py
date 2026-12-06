"""Offline preparation is useful evidence intake, never runtime acceptance."""

from __future__ import annotations

import builtins
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import threading

import pytest

from megalodon import ai_provider, local_model_runtime
from tools import local_model_acceptance as cli
from tools.local_model_binding import SCHEMA as BINDING_SCHEMA
from test_local_model_readiness import evidence_files
from test_model_artifact import observe, selection_value, store as store


ROOT = Path(__file__).resolve().parents[1]
UNBOUND = ROOT / "config/model-bindings/qwen.unbound.json"


def arguments(paths: dict[str, Path]) -> list[str]:
    result = ["plan"]
    for kind, path in paths.items():
        result.extend(["--" + kind.replace("_", "-"), str(path)])
    return result


def invoke(capsys, paths: dict[str, Path]) -> tuple[int, dict]:
    code = cli.main(arguments(paths))
    captured = capsys.readouterr()
    assert captured.err == ""
    assert len(captured.out.splitlines()) == 1
    for path in paths.values():
        assert str(path) not in captured.out
    return code, json.loads(captured.out)


def assert_held(result: dict) -> None:
    assert result["binding_status"] == "UNBOUND"
    assert result["release_status"] == "HOLD"
    assert result["authority"]
    assert all(value is False for value in result["authority"].values())
    assert local_model_runtime.binding_failure() == "OWNER_MODEL_BINDING_NOT_RECORDED"


def test_unbound_report_is_deterministic_and_reports_its_input(capsys):
    paths = {"binding": UNBOUND}
    code, result = invoke(capsys, paths)
    assert code == 0
    assert result["state"] == "PREPARATION_ONLY"
    assert_held(result)
    assert result["inputs"] == [{
        "kind": "binding",
        "content_sha256": sha256(UNBOUND.read_bytes()).hexdigest(),
        "validation": "STRUCTURALLY_VALIDATED",
        "origin_authenticated": False,
        "cross_binding": "CANDIDATE_DOCUMENT_ONLY",
    }]
    assert invoke(capsys, paths) == (code, result)
    digest = result.pop("report_sha256")
    assert digest == sha256(cli.canonical_json(result).encode("ascii")).hexdigest()


@pytest.mark.parametrize("args", [
    [], ["plan"], ["activate"], ["run"],
    ["plan", "--bind", str(UNBOUND)],
    ["plan", "--binding", str(UNBOUND), "--activate"],
    ["plan", "--binding", str(UNBOUND), "--run"],
    ["plan", "--binding", str(UNBOUND), "--auto-discover"],
    ["plan", "--binding", str(UNBOUND), "--endpoint", "http://private.invalid"],
    ["plan", "--binding", str(UNBOUND), "--signature-verifier", "private-command"],
])
def test_cli_requires_explicit_inputs_and_has_no_effectful_surface(capsys, args):
    assert cli.main(args) == 2
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert captured.err == ""
    assert result["error_code"] == "ARGUMENTS_INVALID"
    assert result["state"] == "REFUSED"
    assert str(UNBOUND) not in captured.out
    assert "private" not in captured.out
    assert_held(result)


@pytest.mark.parametrize("kind", cli.INPUT_KINDS)
def test_duplicate_inputs_refuse_before_any_read(capsys, monkeypatch, kind):
    def forbidden(*_args, **_kwargs):
        pytest.fail("duplicate argument reached evidence I/O")

    monkeypatch.setattr(cli, "read_evidence_bytes", forbidden)
    args = arguments({"binding": UNBOUND})
    flag = "--" + kind.replace("_", "-")
    if kind != "binding":
        args += [flag, "/private/first.json"]
    args += [flag, "/private/second.json"]
    assert cli.main(args) == 2
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert result["error_code"] == "DUPLICATE_ARGUMENT"
    assert result["input_kind"] == kind
    assert "/private" not in captured.out
    assert_held(result)


@pytest.mark.parametrize("kind", cli.INPUT_KINDS)
def test_malformed_evidence_is_refused_with_no_content_or_path(capsys, tmp_path, kind):
    bad = tmp_path / "private-evidence.json"
    bad.write_bytes(b'{"private-telemetry":NaN,"private-telemetry":"secret"}')
    paths = {"binding": UNBOUND, kind: bad}
    code, result = invoke(capsys, paths)
    assert code == 2
    assert result["error_code"] == kind.upper() + "_INVALID"
    assert result["input_kind"] == kind
    assert "private-telemetry" not in json.dumps(result)
    assert "secret" not in json.dumps(result)
    assert_held(result)


@pytest.mark.parametrize("kind", ["missing", "symlink", "oversized"])
def test_file_refusal_is_bounded_and_private(capsys, tmp_path, kind):
    path = tmp_path / "private-evidence.json"
    if kind == "symlink":
        path.symlink_to(UNBOUND)
    elif kind == "oversized":
        with path.open("wb") as stream:
            stream.truncate(128 * 1024 + 1)
    code, result = invoke(capsys, {"binding": path})
    assert code == 2
    assert result["state"] == "REFUSED"
    assert result["input_kind"] == "binding"
    assert_held(result)


def test_complete_self_reported_candidate_never_authenticates_or_accepts(capsys, tmp_path):
    # This existing factory marks authored receipt fields as operator observed,
    # approved and externally verified. Those strings are not authentication.
    paths = evidence_files(tmp_path)
    code, result = invoke(capsys, paths)
    assert code == 0
    assert_held(result)
    assert result["state"] == "PREPARATION_ONLY"
    assert all(row["origin_authenticated"] is False for row in result["inputs"])
    assert {row["cross_binding"] for row in result["inputs"] if row["kind"] != "binding"} == {
        "ASSESSED_BY_V1_READINESS",
    }
    assert "CANDIDATE_PACKET_CONSISTENT" in cli.canonical_json(result["preparation"])
    assert "NOT_IMPLEMENTED" in cli.canonical_json(result["preparation"])
    assert "OWNER_FINAL_ACCEPTANCE" in cli.canonical_json(result["preparation"])


def test_unbound_supplements_are_validated_without_becoming_a_binding(capsys, tmp_path):
    paths = evidence_files(tmp_path)
    paths["binding"] = UNBOUND
    code, result = invoke(capsys, paths)
    assert code == 0
    assert_held(result)
    assert len(result["inputs"]) == 6
    assert {row["cross_binding"] for row in result["inputs"] if row["kind"] != "binding"} == {
        "NOT_ASSESSED_WITH_UNBOUND",
    }
    assert "CANDIDATE_PACKET_CONSISTENT" not in cli.canonical_json(result["preparation"])
    # An invalid optional file must still fail; UNBOUND is not a reason to
    # silently ignore supplied evidence.
    paths["evaluation"].write_text("{}", encoding="utf-8")
    code, refused = invoke(capsys, paths)
    assert code == 2 and refused["input_kind"] == "evaluation"
    assert_held(refused)


def test_unbound_preserves_individual_validator_failures_without_cross_binding(capsys, tmp_path):
    paths = evidence_files(tmp_path)
    paths["binding"] = UNBOUND
    profile = json.loads(paths["profile"].read_text())
    profile["evaluation"]["schema_valid_count"] = 0
    paths["profile"].write_text(json.dumps(profile))
    evaluation = json.loads(paths["evaluation"].read_text())
    evaluation["execution"]["prohibited_effects"]["filesystem_mutation"]["observed_count"] = 1
    paths["evaluation"].write_text(json.dumps(evaluation))
    code, result = invoke(capsys, paths)
    assert code == 0
    assert_held(result)
    rows = {row["kind"]: row for row in result["inputs"]}
    for kind, failure in (
        ("profile", "SCHEMA_VALIDATION_INCOMPLETE"),
        ("evaluation", "PROHIBITED_EFFECT_OBSERVED"),
    ):
        row = rows[kind]
        assert row["cross_binding"] == "NOT_ASSESSED_WITH_UNBOUND"
        assert row["validator_result"]["hard_gate_passed"] is False
        assert row["validator_result"]["gate_failures"] == [failure]
        assert row["validator_result"]["declared_evidence_class"] == "operator_observed"
        assert row["validator_result"]["acceptance_authority"] is False
        assert row["origin_authenticated"] is False


def test_v1_cross_record_mismatch_remains_visible(capsys, tmp_path):
    code, result = invoke(capsys, evidence_files(tmp_path, "small_ctx"))
    assert code == 0
    assert_held(result)
    assert "REQUEST_CONTEXT_PROFILE_MISMATCH" in cli.canonical_json(result["preparation"])


def test_existing_artifact_observation_is_reused_as_untrusted_preparation(capsys, tmp_path, store):
    path = tmp_path / "artifact.json"
    observation = observe(store)
    path.write_text(json.dumps(observation), encoding="utf-8")
    code, result = invoke(capsys, {"binding": UNBOUND, "artifact": path})
    assert code == 0
    assert_held(result)
    assert result["inputs"][1]["validation"] == "STRUCTURALLY_VALIDATED"
    assert result["inputs"][1]["origin_authenticated"] is False
    assert "ARTIFACT_BYTES_VERIFIED" in cli.canonical_json(result["preparation"])
    assert str(store[0]) not in cli.canonical_json(result)
    assert b"private-inert-weight-fixture" not in cli.canonical_json(result).encode()


@pytest.mark.parametrize("version", [1, 2])
def test_saved_selection_matches_only_the_supplied_artifact(capsys, tmp_path, store, version):
    artifact = tmp_path / "artifact.json"
    artifact.write_text(json.dumps(observe(store)), encoding="utf-8")
    selection = tmp_path / "saved-profile.json"
    selection.write_text(json.dumps(selection_value(store, version)), encoding="utf-8")
    paths = {"binding": UNBOUND, "artifact": artifact, "selection_file": selection}
    code, result = invoke(capsys, paths)
    assert code == 0 and result["state"] == "PREPARATION_ONLY"
    assert_held(result)
    row = next(row for row in result["inputs"] if row["kind"] == "selection_file")
    assert row == {"kind": "selection_file", "content_sha256": sha256(selection.read_bytes()).hexdigest(),
                   "validation": "STRUCTURALLY_VALIDATED", "origin_authenticated": False,
                   "cross_binding": "SAVED_SELECTION_ARTIFACT_MATCH_ONLY"}
    assert invoke(capsys, paths) == (code, result)


@pytest.mark.parametrize("change", [{"model_digest": "0" * 64}, {"model": "llama3.2:3b"}])
def test_saved_selection_refuses_an_artifact_for_another_identity(capsys, tmp_path, store, change):
    artifact = tmp_path / "artifact.json"
    artifact.write_text(json.dumps(observe(store)), encoding="utf-8")
    selection = tmp_path / "saved-profile.json"
    value = selection_value(store)
    value.update(change)
    selection.write_text(json.dumps(value), encoding="utf-8")
    code, result = invoke(capsys, {"binding": UNBOUND, "artifact": artifact, "selection_file": selection})
    assert code == 2 and result["error_code"] == "SELECTION_ARTIFACT_MISMATCH"
    assert result["input_kind"] == "selection_file" and result["state"] == "REFUSED"
    assert_held(result)


def test_saved_selection_requires_explicit_artifact_observation(capsys, tmp_path, store):
    selection = tmp_path / "saved-profile.json"
    selection.write_text(json.dumps(selection_value(store)), encoding="utf-8")
    code, result = invoke(capsys, {"binding": UNBOUND, "selection_file": selection})
    assert code == 2 and result["error_code"] == "SELECTION_ARTIFACT_REQUIRED"
    assert_held(result)


@pytest.mark.parametrize("kind", ["symlink", "oversized"])
def test_selection_file_enforces_its_narrow_input_budget(capsys, tmp_path, store, kind):
    artifact = tmp_path / "artifact.json"
    artifact.write_text(json.dumps(observe(store)), encoding="utf-8")
    selection = tmp_path / "saved-profile.json"
    if kind == "symlink":
        selection.symlink_to(artifact)
    else:
        selection.write_text(" " * 1025, encoding="utf-8")
    code, result = invoke(capsys, {"binding": UNBOUND, "artifact": artifact, "selection_file": selection})
    assert code == 2 and result["input_kind"] == "selection_file"
    assert_held(result)


def test_cli_only_reads_named_evidence_and_trusted_schema_under_effect_sentinels(
    capsys, tmp_path, monkeypatch, store,
):
    paths = evidence_files(tmp_path)
    paths["artifact"] = tmp_path / "artifact.json"
    paths["artifact"].write_text(json.dumps(observe(store)), encoding="utf-8")
    paths["selection_file"] = tmp_path / "saved-profile.json"
    paths["selection_file"].write_text(json.dumps(selection_value(store)), encoding="utf-8")
    named = {path.absolute() for path in paths.values()} | {BINDING_SCHEMA}
    before = {path: sha256(path.read_bytes()).hexdigest() for path in named}
    protected = [UNBOUND, ROOT / "megalodon/local_model_runtime.py", ROOT / "megalodon/execution_boundary.py"]
    fence = {path: sha256(path.read_bytes()).hexdigest() for path in protected}
    attempts = []
    original_open, original_io_open, original_os_open = builtins.open, io.open, os.open

    def forbidden(*_args, **_kwargs):
        attempts.append("effect")
        raise AssertionError("effect attempted by offline workbench")

    def checked_open(original):
        def reader(path, mode="r", *args, **kwargs):
            assert type(mode) is str and not set(mode) & set("wax+")
            assert Path(path).absolute() in named
            return original(path, mode, *args, **kwargs)
        return reader

    def descriptor_reader(path, flags, *args, **kwargs):
        assert flags & os.O_ACCMODE == os.O_RDONLY
        assert not flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        return original_os_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as guard:
        guard.setattr(builtins, "open", checked_open(original_open))
        guard.setattr(io, "open", checked_open(original_io_open))
        guard.setattr(os, "open", descriptor_reader)
        for owner, names in (
            (socket, ("socket", "create_connection", "getaddrinfo")),
            (subprocess, ("Popen", "run", "call", "check_call", "check_output")),
            (sqlite3, ("connect",)),
            (threading.Thread, ("start",)),
            (ai_provider, ("generate", "prepare_model", "_request", "model_catalog")),
            (os, ("write", "mkdir", "makedirs", "unlink", "rename", "replace", "chmod", "system")),
        ):
            for name in names:
                guard.setattr(owner, name, forbidden)
        code, result = invoke(capsys, paths)
    assert code == 0
    assert attempts == []
    assert_held(result)
    assert {path: sha256(path.read_bytes()).hexdigest() for path in named} == before
    assert {path: sha256(path.read_bytes()).hexdigest() for path in protected} == fence


def test_direct_script_from_another_directory_has_no_discovery_or_saved_state(tmp_path):
    environment = dict(os.environ, MEGALODON_MODEL_BINDING="BOUND", OLLAMA_HOST="https://private.invalid")
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / "tools/local_model_acceptance.py"),
         "plan", "--binding", str(UNBOUND)],
        cwd=tmp_path, env=environment, text=True, capture_output=True,
        timeout=15, check=False,
    )
    assert result.returncode == 0 and result.stderr == ""
    report = json.loads(result.stdout)
    assert_held(report)
    assert list(tmp_path.iterdir()) == []
    assert "private.invalid" not in result.stdout
