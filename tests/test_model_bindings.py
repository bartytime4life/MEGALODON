"""Per-role model bindings: the record, its pins, and the check made on every call. None is recorded."""
import copy
import json
from pathlib import Path

import pytest

from megalodon import local_model_runtime, model_bindings, model_roles, role_uses
from tools import role_binding

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "config" / "model-bindings"
FENCE = "OWNER_MODEL_BINDING_NOT_RECORDED"
BOUND = dict(
    schema=model_bindings.SCHEMA, role="explain", status="BOUND", adapter="ollama", model="qwen2.5:7b",
    model_digest="a" * 64, prompt_version=role_uses.PROMPT_VERSION, use_schema=role_uses.SCHEMA,
    evidence=[dict(kind=kind, sha256="b" * 64) for kind in model_bindings.EVIDENCE_KINDS])
CALL = dict(adapter="ollama", model="qwen2.5:7b", model_digest="a" * 64,
            prompt_version=role_uses.PROMPT_VERSION, use_schema=role_uses.SCHEMA)


def test_the_recorded_state_is_that_no_role_is_bound():
    assert model_bindings.BOUND == ()
    assert sorted(path.name for path in FOLDER.iterdir()) == ["qwen.unbound.json", "roles.unbound.json"]
    recorded = json.loads((FOLDER / "roles.unbound.json").read_text(encoding="utf-8"))
    assert model_bindings.digest(recorded) == model_bindings.UNBOUND_SHA256
    rows = model_bindings.validate_set(recorded)
    assert [row["role"] for row in rows] == [name for name, _ in model_roles.ROLES]
    assert all(row["status"] == "UNBOUND" and row["evidence"] == [] and row["model"] is None for row in rows)


def test_every_bound_record_in_code_is_a_reviewed_file_and_the_reverse():
    files = sorted(path for path in FOLDER.glob("*.bound.json"))
    assert len(files) == len(model_bindings.BOUND)
    for record in model_bindings.BOUND:
        on_disk = json.loads((FOLDER / f"{record['role']}.bound.json").read_text(encoding="utf-8"))
        assert model_bindings.validate(record) == model_bindings.validate(on_disk)


def test_a_bound_record_names_one_role_adapter_model_versions_and_all_five_evidence_records():
    assert model_bindings.validate(copy.deepcopy(BOUND)) == BOUND
    assert model_bindings.EVIDENCE_KINDS == (
        "provenance", "loaded_bytes", "adversarial_corpus", "independent_review", "owner_acceptance")
    assert model_bindings.BOUNDABLE_ADAPTERS == ("ollama",)
    changes = (
        dict(schema="x"), dict(role="other"), dict(status="ACTIVE"), dict(adapter="openai-local"),
        dict(adapter="llama-cpp"), dict(model="bad name!"), dict(model=None), dict(model_digest="A" * 64),
        dict(model_digest="a" * 63), dict(prompt_version=""), dict(prompt_version=7), dict(use_schema=None),
        dict(evidence=BOUND["evidence"][:4]), dict(evidence=list(reversed(BOUND["evidence"]))),
        dict(evidence=[dict(row, sha256="z" * 64) for row in BOUND["evidence"]]),
        dict(evidence=[dict(row, extra=1) for row in BOUND["evidence"]]), dict(evidence="none"),
        dict(extra=1),
    )
    for change in changes:
        with pytest.raises(model_bindings.BindingError):
            model_bindings.validate({**copy.deepcopy(BOUND), **change})
    with pytest.raises(model_bindings.BindingError):
        model_bindings.validate({key: value for key, value in BOUND.items() if key != "evidence"})
    for value in (None, [], "BOUND"):
        with pytest.raises(model_bindings.BindingError):
            model_bindings.validate(value)


def test_an_unbound_record_carries_nothing():
    unbound = dict(BOUND, status="UNBOUND", adapter=None, model=None, model_digest=None, prompt_version=None,
                   use_schema=None, evidence=[])
    assert model_bindings.validate(unbound) == unbound
    for key, value in (("adapter", "ollama"), ("model", "qwen2.5:7b"), ("evidence", BOUND["evidence"])):
        with pytest.raises(model_bindings.BindingError):
            model_bindings.validate(dict(unbound, **{key: value}))


def test_a_set_names_every_role_once_in_order():
    recorded = json.loads((FOLDER / "roles.unbound.json").read_text(encoding="utf-8"))
    for change in (lambda v: v["roles"].pop(), lambda v: v["roles"].reverse(), lambda v: v.update(schema="x"),
                   lambda v: v["roles"].append(v["roles"][0]), lambda v: v.update(extra=1)):
        value = copy.deepcopy(recorded)
        change(value)
        with pytest.raises(model_bindings.BindingError):
            model_bindings.validate_set(value)


def test_while_the_fence_holds_admission_gives_its_reason_even_with_a_bound_record(monkeypatch):
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))
    assert model_bindings.admit("explain", **CALL) == FENCE
    with pytest.raises(ValueError):
        model_bindings.admit("other", **CALL)


def test_with_the_fence_patched_out_nothing_is_admitted_because_nothing_is_bound(monkeypatch):
    monkeypatch.setattr(local_model_runtime, "binding_failure", lambda: None)
    for role, _ in model_roles.ROLES:
        assert model_bindings.admit(role, **CALL) == "ROLE_BINDING_NOT_RECORDED"


def test_every_call_must_match_its_binding(monkeypatch):
    monkeypatch.setattr(local_model_runtime, "binding_failure", lambda: None)
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND,))
    assert model_bindings.admit("explain", **CALL) is None
    assert model_bindings.admit("search", **CALL) == "ROLE_BINDING_NOT_RECORDED"
    for change, reason in (
            (dict(adapter="llama-cpp"), "BINDING_ADAPTER_MISMATCH"),
            (dict(model="qwen2.5:14b"), "BINDING_MODEL_MISMATCH"),
            (dict(model_digest="c" * 64), "BINDING_DIGEST_MISMATCH"),
            (dict(prompt_version="MEGALODON_ROLE_USE_V2"), "BINDING_VERSION_MISMATCH"),
            (dict(use_schema="megalodon-role-use-v2"), "BINDING_VERSION_MISMATCH"),
            (dict(model=None), "BINDING_MODEL_MISMATCH")):
        assert model_bindings.admit("explain", **{**CALL, **change}) == reason


def test_a_damaged_or_doubled_record_in_code_admits_nothing(monkeypatch):
    monkeypatch.setattr(local_model_runtime, "binding_failure", lambda: None)
    monkeypatch.setattr(model_bindings, "BOUND", (dict(BOUND, adapter="openai-local"),))
    assert model_bindings.admit("explain", **dict(CALL, adapter="openai-local")) == "ROLE_BINDING_INVALID"
    monkeypatch.setattr(model_bindings, "BOUND", (BOUND, dict(BOUND)))
    assert model_bindings.admit("explain", **CALL) == "ROLE_BINDING_INVALID"


def test_module_reads_no_file_and_reaches_no_provider():
    source = (ROOT / "megalodon" / "model_bindings.py").read_text(encoding="utf-8")
    for word in ("open(", "read_text", "import os", "getenv", "ai_provider", "urllib", "socket", "subprocess", "Path"):
        assert word not in source


def test_tool_checks_a_candidate_file_and_grants_nothing(tmp_path, capsys):
    path = tmp_path / "explain.bound.json"
    path.write_text(json.dumps(BOUND), encoding="utf-8")
    assert role_binding.main(["validate", str(path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == dict(schema=role_binding.SCHEMA, state="VALID", kind="record", roles=["explain"],
                          statuses=["BOUND"], sha256=model_bindings.digest(BOUND), recorded_in_code=False,
                          grants_authority=False)
    assert role_binding.main(["validate", str(FOLDER / "roles.unbound.json")]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["kind"] == "set" and result["statuses"] == ["UNBOUND"] * 3
    assert result["recorded_in_code"] is True and result["grants_authority"] is False
    path.write_text(json.dumps(dict(BOUND, adapter="DO_NOT_ECHO")), encoding="utf-8")
    assert role_binding.main(["validate", str(path)]) == 2
    out = capsys.readouterr().out
    assert "DO_NOT_ECHO" not in out and json.loads(out)["error_code"] == "ROLE_BINDING_INVALID"
    assert role_binding.main(["other"]) == 2
    assert json.loads(capsys.readouterr().out)["error_code"] == "ROLE_BINDING_ARGUMENTS_INVALID"
