"""M06 mock lifecycle checks; no native gateway or enforcement acceptance."""
from copy import deepcopy
import builtins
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
from jsonschema import Draft202012Validator, FormatChecker

from megalodon import lab_response as lab

CONTRACT = Path(__file__).resolve().parents[1] / "contracts/lab-response/v1"


def scenario(*steps, intents=None, foreign=None):
    return dict(schema=lab.SCENARIO_SCHEMA,
        intents=intents if intents is not None else [dict(intent_id="operator-one", origin="operator",
            action="mock_block_address", target="192.0.2.10", created_at=0, expires_at=60,
            reason="Operator-selected synthetic fixture")],
        steps=list(steps), initial_foreign_targets=foreign or [])


def step(operation, at, **extra):
    if operation in {"submit", "withdraw", "remove_rule", "replace_rule"}:
        extra.setdefault("intent_id", "operator-one")
    return dict(operation=operation, at=at, **extra)


def calls(receipt):
    return [row["operation"] for row in receipt["mock_backend_calls"]]


def test_declarations_never_create_rules_and_all_results_hold():
    result = lab.simulate(scenario(step("reconcile", 0)))
    assert result["intent_states"] == {"operator-one": "not_submitted"}
    assert result["rules"] == result["journal"] == result["mock_backend_calls"] == []
    assert result["milestone_status"] == "HOLD" and result["evidence"] == "synthetic_only"
    assert result["authority"] and not any(result["authority"].values())
    assert result["remaining_gates"] == list(lab.REMAINING_GATES)


def test_repeat_submit_does_not_extend_expiry_or_apply_twice():
    result = lab.simulate(scenario(step("submit", 0), step("submit", 30), step("reconcile", 60),
                                   step("submit", 61), step("restart", 62)))
    assert result["rules"] == [] and result["intent_states"] == {"operator-one": "expired"}
    assert calls(result) == ["mock_add", "mock_timeout"]
    assert "already_active" in [row["code"] for row in result["events"]]
    assert "replay_refused" in [row["code"] for row in result["events"]]


def test_operator_withdrawal_is_exactly_once_and_restart_does_not_restore():
    result = lab.simulate(scenario(step("submit", 0), step("withdraw", 10), step("withdraw", 11),
                                   step("restart", 12), step("submit", 13)))
    assert result["intent_states"] == {"operator-one": "withdrawn"} and result["rules"] == []
    assert calls(result) == ["mock_add", "mock_remove"]


@pytest.mark.parametrize("fault,expected,codes", [
    ("before_apply", "not_applied", []),
    ("after_apply", "active", ["mock_add"]),
])
def test_restart_replays_journal_and_observes_without_reapplying(fault, expected, codes):
    result = lab.simulate(scenario(step("submit", 0, fault=fault), step("submit", 1),
                                   step("restart", 2), step("restart", 3), step("submit", 4)))
    assert result["intent_states"] == {"operator-one": expected}
    assert calls(result) == codes
    assert result["journal"][0]["state"] == "pending"
    assert result["journal"][1]["state"] == expected
    assert "mock_process_stopped" in [row["code"] for row in result["events"]]


def test_backend_timeout_works_while_mock_process_is_stopped():
    result = lab.simulate(scenario(step("submit", 0, fault="after_apply"), step("reconcile", 60)))
    assert result["process_running"] is False and result["rules"] == []
    assert result["intent_states"]["operator-one"] == "pending"  # not falsely reconciled
    assert calls(result) == ["mock_add", "mock_timeout"]
    recovered = lab.simulate(scenario(step("submit", 0, fault="after_apply"), step("restart", 60)))
    assert recovered["intent_states"]["operator-one"] == "expired" and recovered["rules"] == []


def test_missing_rule_is_not_recreated_after_reconciliation_or_restart():
    result = lab.simulate(scenario(step("submit", 0), step("remove_rule", 10), step("reconcile", 11),
                                   step("restart", 12), step("submit", 13)))
    assert result["intent_states"]["operator-one"] == "missing" and result["rules"] == []
    assert calls(result) == ["mock_add"]


def test_replaced_rule_is_preserved_and_stays_unresolved_after_expiry():
    result = lab.simulate(scenario(step("submit", 0), step("replace_rule", 10), step("withdraw", 11),
                                   step("restart", 60), step("submit", 61)))
    assert result["intent_states"]["operator-one"] == "needs_review"
    assert result["rules"] == [dict(target="192.0.2.10", owner="foreign", intent_id=None,
                                    intent_sha256=None, expires_at=None)]
    assert calls(result) == ["mock_add"]


def test_preexisting_foreign_rule_refuses_submit_without_removing_it():
    result = lab.simulate(scenario(step("submit", 0), step("withdraw", 10), step("restart", 60),
                                   foreign=["192.0.2.10"]))
    assert result["intent_states"]["operator-one"] == "refused" and calls(result) == []
    assert len(result["rules"]) == 1 and result["rules"][0]["owner"] == "foreign"


def test_two_intents_for_one_target_cannot_replace_or_extend_each_other():
    first = scenario(step("reconcile", 0))["intents"][0]
    second = dict(first, intent_id="operator-two", expires_at=120)
    result = lab.simulate(scenario(step("submit", 0), step("submit", 30, intent_id="operator-two"),
                                   step("reconcile", 60), step("submit", 61, intent_id="operator-two"),
                                   intents=[first, second]))
    assert result["intent_states"] == {"operator-one": "expired", "operator-two": "refused"}
    assert calls(result) == ["mock_add", "mock_timeout"] and result["rules"] == []


def test_not_yet_valid_and_expired_intents_do_not_apply():
    value = scenario(step("submit", 0), step("submit", 70))
    value["intents"][0].update(created_at=10, expires_at=70)
    result = lab.simulate(value)
    assert calls(result) == [] and result["intent_states"]["operator-one"] == "expired"
    assert result["events"][0]["code"] == "not_yet_valid"


@pytest.mark.parametrize("field,value,code", [
    ("origin", "detector", "LAB_OPERATOR_SCENARIO_REQUIRED"),
    ("origin", "model", "LAB_OPERATOR_SCENARIO_REQUIRED"),
    ("origin", "hud", "LAB_OPERATOR_SCENARIO_REQUIRED"),
    ("origin", "automation", "LAB_OPERATOR_SCENARIO_REQUIRED"),
    ("action", "block_address", "LAB_MOCK_ACTION_REQUIRED"),
    ("action", "nft add rule", "LAB_MOCK_ACTION_REQUIRED"),
    ("target", "8.8.8.8", "LAB_DOCUMENTATION_TARGET_REQUIRED"),
    ("target", "127.0.0.1", "LAB_DOCUMENTATION_TARGET_REQUIRED"),
    ("target", "10.0.0.1", "LAB_DOCUMENTATION_TARGET_REQUIRED"),
    ("target", "192.0.2.0/24", "LAB_DOCUMENTATION_TARGET_REQUIRED"),
    ("target", "::ffff:192.0.2.10", "LAB_DOCUMENTATION_TARGET_REQUIRED"),
    ("target", "192.000.2.10", "LAB_DOCUMENTATION_TARGET_REQUIRED"),
    ("expires_at", 0, "LAB_EXPIRY_INVALID"),
    ("expires_at", 901, "LAB_EXPIRY_INVALID"),
    ("expires_at", True, "LAB_INVALID_SCENARIO"),
    ("created_at", 0.0, "LAB_INVALID_SCENARIO"),
    ("reason", "first\nsecond", "LAB_INVALID_SCENARIO"),
])
def test_untrusted_intent_cannot_widen_mock_scope(field, value, code):
    request = scenario(step("submit", 0))
    request["intents"][0][field] = value
    result = lab.run(json.dumps(request).encode())
    assert result["refusal"] == code and not any(result["authority"].values())
    assert "mock_backend_calls" not in result  # no partial simulation


@pytest.mark.parametrize("change", [
    lambda s: s.update(backend="nftables"),
    lambda s: s["intents"][0].update(authorized=True),
    lambda s: s["steps"][0].update(command=["nft", "list", "ruleset"]),
    lambda s: s["steps"][0].update(operation="apply"),
    lambda s: s["steps"][0].update(intent_id="unknown"),
    lambda s: s["steps"][0].update(fault="arbitrary_callback"),
    lambda s: s["intents"].append(deepcopy(s["intents"][0])),
    lambda s: s.update(initial_foreign_targets=["192.0.2.1", "192.0.2.1"]),
    lambda s: s.update(intents=None),
    lambda s: s.update(steps=[]),
    lambda s: s.update(steps=[step("reconcile", 0)] * (lab.MAX_STEPS + 1)),
])
def test_closed_shapes_and_resource_limits_refuse_before_processing(change):
    request = scenario(step("submit", 0))
    change(request)
    result = lab.run(json.dumps(request).encode())
    assert result["refusal"] == "LAB_INVALID_SCENARIO" and "journal" not in result


def test_clock_rollback_refuses_whole_scenario_before_first_apply():
    result = lab.run(json.dumps(scenario(step("submit", 10), step("reconcile", 9))).encode())
    assert result["refusal"] == "LAB_CLOCK_ROLLBACK" and "journal" not in result


@pytest.mark.parametrize("raw", [b"", b"{}", b"[]", b"null", b"\xff", b"{", b'{"schema":NaN}',
                                  b'{"schema":1,"schema":2}', b"[" * 2000 + b"]" * 2000])
def test_malformed_or_ambiguous_json_has_bounded_data_free_refusal(raw):
    assert lab.run(raw) == dict(schema=lab.RECEIPT_SCHEMA, evidence="synthetic_only", milestone_status="HOLD",
                               authority={key: False for key in lab.AUTHORITY}, refusal="LAB_INVALID_SCENARIO")


def test_oversized_bytes_refuse_and_input_is_never_mutated():
    assert lab.run(b" " * (lab.MAX_INPUT_BYTES + 1))["refusal"] == "LAB_INPUT_LIMIT"
    request = scenario(step("submit", 0), step("reconcile", 60))
    before = deepcopy(request)
    assert lab.simulate(request) == lab.simulate(request)
    assert request == before


def test_all_documentation_networks_are_usable_with_maximum_ttl():
    request = scenario(step("submit", 0), step("reconcile", 900))
    for target in ("192.0.2.1", "198.51.100.254", "203.0.113.10"):
        request["intents"][0].update(target=target, expires_at=900)
        result = lab.simulate(request)
        assert result["intent_states"]["operator-one"] == "expired" and result["rules"] == []


def test_only_observed_journal_and_backend_events_are_reported():
    result = lab.simulate(scenario(step("submit", 0, fault="before_apply"), step("restart", 10)))
    assert calls(result) == [] and result["journal"][-1]["state"] == "not_applied"
    assert all(row["intent_sha256"] == result["journal"][0]["intent_sha256"] for row in result["journal"])
    assert [row["sequence"] for row in result["journal"]] == list(range(1, len(result["journal"]) + 1))
    assert [row["sequence"] for row in result["events"]] == list(range(1, len(result["events"]) + 1))


def test_simulation_and_stdin_entry_have_no_effectful_dependencies(monkeypatch):
    raw = json.dumps(scenario(step("submit", 0), step("withdraw", 10), step("restart", 20))).encode()
    attempted = []
    def refuse(*args, **kwargs):
        attempted.append(True)
        raise AssertionError("mock attempted an external effect")
    stdin, stdout = type("Input", (), {"buffer": io.BytesIO(raw)})(), io.StringIO()
    with monkeypatch.context() as patch:
        for module, names in (
            (builtins, ("open",)),
            (os, ("open", "system", "mkdir", "unlink", "rename", "replace", "chmod")),
            (Path, ("open", "read_bytes", "read_text", "write_bytes", "write_text", "mkdir", "unlink", "rename", "chmod")),
            (socket, ("socket", "create_connection", "getaddrinfo")),
            (subprocess, ("Popen", "run", "call", "check_call", "check_output")),
            (sqlite3, ("connect",)),
            (threading.Thread, ("start",)),
        ):
            for name in names:
                patch.setattr(module, name, refuse)
        patch.setattr(sys, "stdin", stdin)
        patch.setattr(sys, "stdout", stdout)
        assert lab.main() == 0
    assert attempted == []
    assert json.loads(stdout.getvalue())["intent_states"] == {"operator-one": "withdrawn"}


def test_checked_in_schema_and_expected_fixture_receipts():
    validator = Draft202012Validator(json.loads((CONTRACT / "schema.json").read_text()),
                                     format_checker=FormatChecker())
    receipt_validator = Draft202012Validator(json.loads((CONTRACT / "receipt-schema.json").read_text()))
    cases = json.loads((CONTRACT / "cases.json").read_text())
    for case in cases:
        raw = (CONTRACT / "fixtures" / case["file"]).read_bytes()
        request = json.loads(raw)
        if "refusal" not in case:
            validator.validate(request)
        result = lab.run(raw)
        receipt_validator.validate(result)
        if "refusal" in case:
            assert result["refusal"] == case["refusal"], case["file"]
        else:
            assert result["intent_states"] == case["intent_states"], case["file"]
            assert calls(result) == case["calls"], case["file"]
            assert len(result["rules"]) == case["remaining_rules"], case["file"]


@pytest.mark.parametrize("field", ["intent_id", "reason"])
def test_schema_and_runtime_both_refuse_terminal_newlines(field):
    request = scenario(step("submit", 0))
    request["intents"][0][field] += "\n"
    if field == "intent_id":
        request["steps"][0]["intent_id"] += "\n"
    validator = Draft202012Validator(json.loads((CONTRACT / "schema.json").read_text()),
                                     format_checker=FormatChecker())
    assert list(validator.iter_errors(request))
    assert lab.run(json.dumps(request).encode())["refusal"] == "LAB_INVALID_SCENARIO"


def test_no_production_module_consumes_mock_intent_or_receipts():
    root = Path(lab.__file__).parent
    consumers = []
    for path in root.rglob("*.py"):
        if path.name != "lab_response.py" and "lab_response" in path.read_text():
            consumers.append(str(path.relative_to(root)))
    assert consumers == []
