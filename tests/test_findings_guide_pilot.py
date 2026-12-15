import json
import os

import pytest

from tools import findings_guide_pilot as pilot


def worksheet():
    answers = {"A": "NAAY", "B": "YABN", "C": "?B??", "D": "N???"}
    return {"schema": "findings-guide-pilot-v1", **{
        arm: {case: {"seconds": seconds, "answer": answer} for case, answer in answers.items()}
        for arm, seconds in (("plain", 50), ("guided", 30))
    }}


def test_faster_wrong_partial_and_late_answers_never_earn_speed_credit():
    trial = worksheet()
    trial["guided"]["A"]["answer"] = "YAAN"
    trial["guided"]["C"]["answer"] = "?BA-"
    trial["guided"]["D"]["seconds"] = 180
    result = pilot.score(trial)
    guided = result["guided"]
    assert guided["reviews"] == 4
    assert guided["correct"] == guided["timeouts"] == guided["incomplete"] == 1
    assert guided["missed"] == guided["unsupported_claims"] == 3
    assert guided["total_seconds"] == 270
    assert guided["median_correct_seconds"] == 30
    assert result["guided_minus_plain_seconds_when_both_correct"] == {"B": -20}
    assert guided["cases"]["D"]["correct_seconds"] is None
    assert result["plain"]["correct"] == 4


def test_unsupported_distinct_from_abstentions_and_missing_time():
    trial = worksheet()
    for row in trial["plain"].values():
        row["answer"] = "????"
    result = pilot.score(trial)
    assert result["plain"]["unsupported_claims"] == 0
    assert result["plain"]["median_correct_seconds"] is None
    assert result["both_correct_pairs"] == 0


@pytest.mark.parametrize("change", [
    lambda v: v.pop("guided"),
    lambda v: v["plain"].pop("B"),
    lambda v: v.update(model={}),
    lambda v: v.update(schema="other"),
    lambda v: v["guided"]["C"].update(note="private"),
    lambda v: v["plain"]["D"].update(answer="BAD!"),
    lambda v: v["plain"]["D"].update(answer=None),
    lambda v: v["plain"]["D"].update(seconds=True),
    lambda v: v["plain"]["D"].update(seconds=181),
    lambda v: v["plain"]["D"].update(seconds=0),
])
def test_invalid_worksheets_fail_closed(change):
    trial = worksheet()
    change(trial)
    with pytest.raises(ValueError, match="INVALID_WORKSHEET"):
        pilot.score(trial)


@pytest.mark.skipif(os.name != "posix", reason="bounded evidence reader requires POSIX")
def test_cli_bounded_and_no_answer_echo(tmp_path, capsys):
    path = tmp_path / "review.json"
    path.write_text(json.dumps(worksheet()), encoding="utf-8")
    assert pilot.main([str(path)]) == 0
    output = capsys.readouterr().out
    assert "NAAY" not in output
    assert json.loads(output)["both_correct_pairs"] == 4
    for raw in [b'{"private":1,"private":2}', b"x" * 4097]:
        path.write_bytes(raw)
        assert pilot.main([str(path)]) == 2
        assert json.loads(capsys.readouterr().out) == {"schema": pilot.SCHEMA, "state": "REFUSED"}
