"""Scenario-level scoring is separate from the event-level reference contract."""

import json
import sys

import pytest

from tools import detector_receipts as dr


@pytest.fixture(scope="module")
def replay():
    return dr.evaluate_corpus()


def test_complete_synthetic_replay(replay, monkeypatch):
    monkeypatch.setattr(dr, "evaluate_corpus", lambda: replay)
    results = dr.receipts()
    assert tuple(r["rule"] for r in results) == dr.RULES
    for row in results:
        dns = row["rule"] == "DNS_TUNNELING"
        assert row["counts"] == dict(tp=4, fp=1, fn=0, tn=1 if dns else 2,
                                     indeterminate=1, unlabelled=5 if dns else 4)
        assert row["denominators"] == dict(population=12, scored=6 if dns else 7,
                                           positive=4, negative=2 if dns else 3, flagged_scored=5)
        assert row["scenario_ids"]["fp"] == ["authorized-lookalikes-v1"]
        assert row["loss"] == dict(capture="not_applicable", imported=6492, missing_on_import=0)
        assert row["labelled_corpus_sha256"] == dr.task_digest()
        assert sorted(s for ids in row["scenario_ids"].values() for s in ids) == sorted(dr.TASKS)


def test_no_emissions_count_as_misses():
    observed = {name: {dr.RULES[0]: 0} for name in dr.TASKS}
    result = dr.score(dr.RULES[0], 0, observed)
    assert result["counts"]["fn"] == 4
    assert result["counts"]["tn"] == 2
    assert result["denominators"]["flagged_scored"] == 0


@pytest.mark.parametrize("change", ["manifest", "missing", "duplicate", "loss", "invalid", "labels"])
def test_drift_never_publishes_partial_scores(change, replay, monkeypatch, tmp_path):
    report = json.loads(json.dumps(replay))
    rows = report["scenarios"]
    if change == "manifest":
        report["manifest_sha256"] = "0" * 64
    elif change == "missing":
        rows.pop()
    elif change == "duplicate":
        rows[0] = rows[1]
    elif change == "loss":
        rows[0]["records"] -= 1
    elif change == "invalid":
        rows[0]["observed"][dr.RULES[0]] = False
    else:
        monkeypatch.setitem(dr.TASKS, "routine-dual-stack-v1", "+++")
    monkeypatch.setattr(dr, "evaluate_corpus", lambda: report)
    monkeypatch.setattr(sys, "argv", ["receipts", str(tmp_path)])
    with pytest.raises(ValueError, match=r"invalid observation|incomplete or changed"):
        dr.main()
    assert not list(tmp_path.iterdir())


def test_rerun_keeps_previous_receipt(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["receipts", str(tmp_path)])
    dr.main()
    first = tmp_path / capsys.readouterr().out.strip()
    original = first.read_bytes()
    dr.main()
    second = tmp_path / capsys.readouterr().out.strip()
    assert first != second
    assert first.read_bytes() == second.read_bytes() == original
    assert len(json.loads(original)) == 3
