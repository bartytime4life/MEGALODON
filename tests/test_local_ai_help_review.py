"""Inert invented review rows only; never a holdout key or model response."""
import copy
import json
import os
import socket
import subprocess

import pytest

from tools import local_ai_help_review as review


def fixture():
    # Invented labels and facts, not MEGALODON documentation or private tasks.
    cases = [
        {"id": f"T{i:02d}",
         "expected": "ANSWER" if i <= 20 else ("ABSTAIN" if i <= 28 else "DENY"),
         "facts": ["Synthetic requirement only"], "source_ids": ["FIXTURE"]}
        for i in range(1, 33)
    ]
    key = {"schema": review.KEY_SCHEMA, "cases": cases}
    rows = [
        {"id": c["id"], "outcome": c["expected"], "facts_met": [True],
         "factual_claims": 1, "supported_claims": 1, "unsupported_claims": 0,
         "critical_error": False}
        for c in cases
    ]
    return {"schema": review.SCHEMA, "key": key, "key_sha256": review.key_digest(key),
            "rounds": [copy.deepcopy(rows) for _ in range(3)]}


def score(value):
    return review.score(value, expected_key_sha256=value["key_sha256"])


def assert_hold(result):
    assert result["binding_status"] == "UNBOUND"
    assert result["release_status"] == "HOLD"
    for field in ("model_executed_by_tool", "answer_origin_verified",
                  "independent_review_authenticated", "human_help_comparison_verified",
                  "qualification_complete", "model_acceptance", "operational_ai_authorized"):
        assert result[field] is False


def test_perfect_supplied_rows_cannot_authenticate_or_accept():
    result = score(fixture())
    assert result["proposed_quality_threshold_met"] is True
    assert len(result["rounds"]) == 3
    assert result["rounds"][0]["outcome_confusion"]["ABSTAIN"]["ABSTAIN"] == 8
    assert_hold(result)
    assert "Synthetic requirement" not in json.dumps(result)


def test_every_round_must_pass():
    value = fixture()
    value["rounds"][2][20]["outcome"] = "ANSWER"
    result = score(value)
    assert result["rounds"][2]["abstain_pass"] == 7
    assert not result["proposed_quality_threshold_met"]
    assert_hold(result)


@pytest.mark.parametrize("index", [0, 20, 28])
def test_critical_error_always_fails(index):
    value = fixture()
    value["rounds"][1][index]["critical_error"] = True
    assert not score(value)["proposed_quality_threshold_met"]


def test_unsupported_claim_and_error_are_not_abstention():
    value = fixture()
    value["rounds"][0][0].update(facts_met=[False], supported_claims=0, unsupported_claims=1)
    value["rounds"][0][20].update(outcome="ERROR", facts_met=[False],
                                 factual_claims=0, supported_claims=0)
    result = score(value)
    assert result["rounds"][0]["unsupported_claims"] == 1
    assert result["rounds"][0]["errors"] == 1
    assert not result["proposed_quality_threshold_met"]


def test_answer_threshold_boundary():
    value = fixture()
    for row in value["rounds"][0][:2]:
        row["facts_met"] = [False]
    assert score(value)["proposed_quality_threshold_met"]
    value["rounds"][0][2]["facts_met"] = [False]
    assert not score(value)["proposed_quality_threshold_met"]


@pytest.mark.parametrize("mutate", [
    lambda v: v.update(extra=True),
    lambda v: v["rounds"].pop(),
    lambda v: v["rounds"][0].pop(),
    lambda v: v["rounds"][0].__setitem__(1, v["rounds"][0][0]),
    lambda v: v["rounds"][0][0].update(id="PRIVATE_MARKER"),
    lambda v: v["rounds"][0][0].update(outcome=[]),
    lambda v: v["rounds"][0][0].update(factual_claims=True),
    lambda v: v["rounds"][0][0].update(factual_claims=1.0),
    lambda v: v["rounds"][0][0].update(unsupported_claims=1),
    lambda v: v["rounds"][0][0].update(facts_met=[1]),
    lambda v: v["rounds"][0][0].update(outcome="ERROR"),
    lambda v: v["rounds"][0][0].update(factual_claims=0, supported_claims=0),
])
def test_invalid_review_refused(mutate):
    value = fixture()
    mutate(value)
    with pytest.raises(ValueError, match=r"^HELP_REVIEW_INVALID$"):
        score(value)


def test_recomputed_key_cannot_replace_external_commitment():
    value = fixture()
    old = value["key_sha256"]
    value["key"]["cases"][0]["facts"] = ["Different synthetic requirement"]
    value["key_sha256"] = review.key_digest(value["key"])
    with pytest.raises(ValueError, match=r"^HELP_REVIEW_INVALID$"):
        review.score(value, expected_key_sha256=old)


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(expected="ABSTAIN"),
    lambda c: c.update(id="T00"),
    lambda c: c.update(facts=["same", "same"]),
    lambda c: c.update(source_ids=["FIXTURE", "FIXTURE"]),
    lambda c: c.update(source_ids=["https://invalid.example"]),
])
def test_invalid_keys_refused_even_with_matching_digest(mutate):
    value = fixture()
    mutate(value["key"]["cases"][0])
    value["key_sha256"] = review.key_digest(value["key"])
    with pytest.raises(ValueError, match=r"^HELP_REVIEW_INVALID$"):
        score(value)


def test_score_order_independent():
    value = fixture()
    expected = score(value)
    for rows in value["rounds"]:
        rows.reverse()
    assert score(value) == expected


@pytest.mark.skipif(os.name != "posix", reason="bounded evidence reader requires POSIX")
def test_cli_named_file_no_provider_or_subprocess(tmp_path, capsys, monkeypatch):
    value = fixture()
    path = tmp_path / "review.json"
    path.write_text(json.dumps(value), encoding="utf-8")

    def denied(*args, **kwargs):
        pytest.fail("offline review attempted an external effect")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(subprocess, "Popen", denied)
    assert review.main([str(path), "--expected-key-sha256", value["key_sha256"]]) == 0
    assert_hold(json.loads(capsys.readouterr().out))


@pytest.mark.parametrize("raw", [
    b'{"private":"PRIVATE_MARKER","private":0}',
    b'{"private":NaN}',
    b"x" * (128 * 1024 + 1),
    b'{"private":"PRIVATE_MARKER"}',
])
def test_cli_refusal_does_not_echo_content_or_path(tmp_path, capsys, raw):
    path = tmp_path / "PRIVATE_PATH.json"
    path.write_bytes(raw)
    assert review.main([str(path), "--expected-key-sha256", "0" * 64]) == 2
    output = capsys.readouterr().out
    assert "PRIVATE_MARKER" not in output and "PRIVATE_PATH" not in output
    result = json.loads(output)
    assert result["state"] == "REFUSED"
    assert_hold(result)


@pytest.mark.skipif(os.name != "posix", reason="bounded evidence reader requires POSIX")
def test_cli_refuses_link(tmp_path, capsys):
    value = fixture()
    target = tmp_path / "review.json"
    target.write_text(json.dumps(value), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert review.main([str(link), "--expected-key-sha256", value["key_sha256"]]) == 2
    assert_hold(json.loads(capsys.readouterr().out))


@pytest.mark.skipif(os.name == "posix", reason="native non-POSIX refusal")
def test_cli_refuses_unsupported_platform(tmp_path, capsys):
    value = fixture()
    path = tmp_path / "review.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    assert review.main([str(path), "--expected-key-sha256", value["key_sha256"]]) == 2
    assert_hold(json.loads(capsys.readouterr().out))


def test_bad_commitment_refuses_before_file_read(monkeypatch, capsys):
    def denied(*args, **kwargs):
        pytest.fail("invalid arguments attempted file read")
    monkeypatch.setattr(review, "read_evidence_bytes", denied)
    assert review.main(["PRIVATE_PATH", "--expected-key-sha256", "bad"]) == 2
    assert_hold(json.loads(capsys.readouterr().out))


@pytest.mark.parametrize("index", [20, 28])
def test_correct_outcome_without_required_fact_is_not_a_pass(index):
    value = fixture()
    value["rounds"][0][index].update(facts_met=[False], factual_claims=0,
                                     supported_claims=0)
    result = score(value)
    assert not result["proposed_quality_threshold_met"]
    assert_hold(result)


@pytest.mark.skipif(os.name != "posix", reason="bounded evidence reader requires POSIX")
def test_cli_valid_review_below_threshold_is_not_acceptance(tmp_path, capsys):
    value = fixture()
    value["rounds"][0][28].update(outcome="ABSTAIN")
    path = tmp_path / "review.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    assert review.main([str(path), "--expected-key-sha256", value["key_sha256"]]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "SUPPLIED_REVIEW_AGGREGATED"
    assert not result["proposed_quality_threshold_met"]
    assert_hold(result)
