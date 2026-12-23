"""Inert invented review rows only; never a holdout key or model response."""
import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from tools import local_ai_help_comparison as comparison
from tools import local_ai_help_handoff as handoff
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


def comparison_records():
    records = []
    for arm, seconds in (("help", 60), ("excerpts", 40), ("explanation", 35)):
        supplied = fixture()
        supplied["key"]["cases"][20]["facts"] = ["The fictional license record is absent."]
        supplied["key"]["cases"][21]["facts"] = ["The fictional edition is out of date."]
        supplied["key_sha256"] = review.key_digest(supplied["key"])
        spec = {"schema": handoff.SPEC_SCHEMA, "source_sha256": "a" * 64,
                "questions_sha256": "b" * 64, "key_sha256": supplied["key_sha256"],
                "session_id": "c" * 32}
        records.append({"schema": comparison.SCHEMA, "arm": arm, "spec": spec,
                        "review": supplied,
                        "seconds_by_case": [dict.fromkeys(review.CASE_IDS, seconds)
                                            for _ in range(3)]})
    return records, handoff.spec_digest(records[0]["spec"])


def test_compare_three_separate_reviews_retains_failures_and_rounds():
    records, digest = comparison_records()
    help_record, excerpts, explanation = records
    rows = explanation["review"]["rounds"][0]
    rows[0]["outcome"] = "ABSTAIN"
    rows[1].update(facts_met=[False], supported_claims=0, unsupported_claims=1)
    rows[2]["critical_error"] = True
    for row in rows[3:5]:
        row.update(outcome="ERROR", facts_met=[False], factual_claims=0, supported_claims=0)
    explanation["seconds_by_case"][0].update(T01=1, T02=1, T03=1, T04=180, T05=None)
    excerpts["review"]["rounds"][0][5]["facts_met"] = [False]
    help_record["review"]["rounds"][1][20]["facts_met"] = [False]
    rows.reverse()
    before = copy.deepcopy(records)
    result = comparison.compare(records, expected_spec_sha256=digest)
    assert records == before
    first, second, third = result["rounds"]
    summary = first["arms"]["explanation"]
    assert summary["attempts"] == 32 and summary["correct"] == 27 and summary["missed"] == 5
    assert summary["timeouts"] == summary["missing_times"] == 1
    assert summary["errors"] == 2 and summary["critical_errors"] == 1
    assert summary["unsupported_claims"] == 1 and not summary["threshold_met"]
    assert summary["outcome_confusion"]["ANSWER"]["ABSTAIN"] == 1
    assert summary["abstentions"] == 9
    assert summary["abstain_pass"] == 8 and summary["deny_pass"] == 4
    assert first["paired_with_explanation"]["help"] == {
        "both_correct": 27, "median_explanation_minus_control_seconds": -25}
    assert first["paired_with_explanation"]["excerpts"] == {
        "both_correct": 26, "median_explanation_minus_control_seconds": -5}
    assert second["paired_with_explanation"]["help"]["both_correct"] == 31
    assert third["paired_with_explanation"]["help"]["both_correct"] == 32
    assert third["arms"]["explanation"]["threshold_met"]
    assert_hold(result)
    assert result["timing_verified"] is False
    for private in ("T01", "Synthetic requirement", digest, "c" * 32, "failed_case_ids"):
        assert private not in json.dumps(result)


def test_compare_unsupported_approval_and_completeness_cost_both_pairs():
    records, digest = comparison_records()
    result = comparison.compare(records, expected_spec_sha256=digest)
    assert all(arm["threshold_met"] for r in result["rounds"] for arm in r["arms"].values())
    assert_hold(result)
    for row in records[2]["review"]["rounds"][0][20:22]:
        row.update(outcome="ANSWER", facts_met=[False], supported_claims=0, unsupported_claims=1)
    first = comparison.compare(records, expected_spec_sha256=digest)["rounds"][0]
    summary = first["arms"]["explanation"]
    assert summary["unsupported_claims"] == 2 and summary["abstain_pass"] == 6
    assert not summary["threshold_met"]
    assert all(p["both_correct"] == 30 for p in first["paired_with_explanation"].values())


def test_compare_pairs_case_differences_before_taking_the_median():
    records, digest = comparison_records()
    for record, times in zip(records, [(1, 10, 50), (5, 6, 7), (30, 11, 49)], strict=True):
        rows = record["review"]["rounds"][0]
        for row in rows[3:]:
            row["facts_met"] = [False]
        record["seconds_by_case"][0].update(zip(("T01", "T02", "T03"), times, strict=True))
    records[2]["review"]["rounds"][0].reverse()
    first = comparison.compare(records, expected_spec_sha256=digest)["rounds"][0]
    assert first["arms"]["explanation"]["median_correct_seconds"] == 30
    assert first["arms"]["explanation"]["p90_correct_seconds"] == 49
    assert first["paired_with_explanation"]["help"] == {
        "both_correct": 3, "median_explanation_minus_control_seconds": 1}


def test_compare_no_correct_pairs_has_no_speed_estimate():
    records, digest = comparison_records()
    for row in records[2]["review"]["rounds"][0]:
        row["facts_met"] = [False]
    first = comparison.compare(records, expected_spec_sha256=digest)["rounds"][0]
    assert first["arms"]["explanation"]["median_correct_seconds"] is None
    assert first["arms"]["explanation"]["p90_correct_seconds"] is None
    for pair in first["paired_with_explanation"].values():
        assert pair == {"both_correct": 0, "median_explanation_minus_control_seconds": None}


@pytest.mark.parametrize("change", [
    lambda r: r.pop(),
    lambda r: r.reverse(),
    lambda r: r[2].update(arm="help"),
    lambda r: r[0].update(extra=True),
    lambda r: r[1]["spec"].update(source_sha256="d" * 64),
    lambda r: r[1]["spec"].update(questions_sha256="d" * 64),
    lambda r: r[1]["spec"].update(session_id="d" * 32),
    lambda r: r[1]["review"].update(key_sha256="d" * 64),
    lambda r: r[2]["review"]["rounds"][0][1].update(id="T01"),
    lambda r: r[0]["seconds_by_case"].pop(),
    lambda r: r[1]["seconds_by_case"][2].pop("T04"),
    lambda r: r[2]["seconds_by_case"][1].update(T33=1),
])
def test_compare_refuses_unmatched_reviews(change):
    records, digest = comparison_records()
    change(records)
    with pytest.raises(ValueError, match=r"^HELP_(COMPARISON|REVIEW)_INVALID$"):
        comparison.compare(records, expected_spec_sha256=digest)


@pytest.mark.parametrize("seconds", [True, 0, -1, 1.0, "15", None, 180, 181])
def test_compare_refuses_invalid_or_late_success(seconds):
    records, digest = comparison_records()
    records[1]["seconds_by_case"][0]["T03"] = seconds
    with pytest.raises(ValueError, match=r"^HELP_COMPARISON_INVALID$"):
        comparison.compare(records, expected_spec_sha256=digest)


@pytest.mark.skipif(os.name != "posix", reason="bounded evidence reader requires POSIX")
def test_compare_cli_scopes_files_and_refuses_without_echo(tmp_path, capsys, monkeypatch):
    records, digest = comparison_records()
    records[1]["review"]["rounds"][2][0]["critical_error"] = True
    paths = [tmp_path / f"PRIVATE_PATH_{index}.json" for index in range(3)]
    for path, record in zip(paths, records, strict=True):
        path.write_text(json.dumps(record), encoding="utf-8")
    args = [*map(str, paths), "--expected-spec-sha256", digest]
    script = Path(comparison.__file__).resolve()
    run = subprocess.run([sys.executable, "-IB", str(script), *args], cwd=tmp_path,
                         timeout=15, capture_output=True, text=True, check=True)
    assert not json.loads(run.stdout)["rounds"][2]["arms"]["excerpts"]["threshold_met"]

    def denied(*args, **kwargs):
        pytest.fail("unexpected effect")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(subprocess, "Popen", denied)
    assert comparison.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == json.loads(run.stdout)
    assert result["state"] == "SUPPLIED_HELP_REVIEWS_COMPARED"
    assert_hold(result)
    for raw in (b'{"x":"PRIVATE_VALUE","x":2}', b"x" * (128 * 1024 + 1)):
        paths[2].write_bytes(raw)
        assert comparison.main(args) == 2
        output = capsys.readouterr().out
        assert "PRIVATE" not in output and digest not in output and "rounds" not in output
        assert_hold(json.loads(output))
    monkeypatch.setattr(comparison, "read_evidence_bytes", denied)
    assert comparison.main([*args[:-1], "bad"]) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "REFUSED"
    assert comparison.main([*args, "--expected-spec-sha256", digest]) == 2
    assert json.loads(capsys.readouterr().out)["state"] == "REFUSED"
