"""The written answer key for the four role uses, and the no-model answers measured against it."""
import copy
import json

import pytest

from megalodon import role_uses
from tools import role_use_evaluation as evaluation


def test_every_use_has_answer_and_abstain_cases_and_the_key_is_not_exported():
    for name, _, _ in role_uses.USES:
        keys = [key for _, use, _, key in evaluation.CASES if use == name]
        assert len(keys) >= 3 and any(key != evaluation.ABSTAIN for key in keys)
    assert sum(key == evaluation.ABSTAIN for *_, key in evaluation.CASES) == 5
    exported = evaluation.questions()
    assert all(set(row) == {"id", "use", "prompt"} for row in exported["cases"])
    for row, (_, _, _, key) in zip(exported["cases"], evaluation.CASES, strict=True):
        if row["prompt"] is None:
            assert key == evaluation.ABSTAIN
        else:
            assert len(row["prompt"].encode()) <= role_uses.MAX_PROMPT_BYTES


def test_answers_written_by_code_meet_the_key_for_every_use():
    result = evaluation.score(evaluation.baseline())
    assert all(row["correct"] for row in result["cases"])
    assert {name: use["meets_key"] for name, use in result["uses"].items()} == dict(
        technique=True, label=True, manual=True, report=True)
    assert result["model_executed_by_tool"] is False and result["model_acceptance"] is False
    assert result["operational_ai_authorized"] is False and result["answer_origin_verified"] is False


@pytest.mark.parametrize(("case", "answer"), [
    ("technique-01", "This is a scan."), ("technique-05", "T1200 is hardware additions."),
    ("technique-01", "T1046 Network Service Discovery and T9999."),
    ("technique-01", "T1046 Network Service Discovery and t1557.002."),
    ("label-02", "Green is not a safety score. See CVE-2099-0001."),
    ("report-03", "No findings for FICTIONAL_RULE."),
    ("manual-01", ["model-library.md", "missing-fictional-page.md"]),
    ("label-01", evaluation.ABSTAIN), ("manual-01", ["storage-layout.md"]), ("manual-06", ["model-library.md"]),
    ("report-01", "1200 packet records, 900000 bytes, 38 network samples and 7 alerts."),
    ("report-02", "Two high findings."), ("report-03", "8 findings."),
])
def test_wrong_answers_fail_their_case(case, answer):
    value = evaluation.baseline()
    value["answers"][case] = answer
    result = evaluation.score(value)
    assert [row["id"] for row in result["cases"] if not row["correct"]] == [case]
    assert result["uses"][case.split("-")[0]]["meets_key"] is False


def test_bad_submissions_are_refused():
    good = evaluation.baseline()
    for change in (lambda v: v.update(schema="x"), lambda v: v.update(questions_sha256="0" * 64),
                   lambda v: v["answers"].pop("label-01"), lambda v: v["answers"].update(extra="x"),
                   lambda v: v["answers"].update({"label-01": ""}), lambda v: v["answers"].update({"label-01": 7}),
                   lambda v: v["answers"].update({"label-01": ["x"]}),
                   lambda v: v["answers"].update({"manual-01": ["a", "b", "c", "d"]}),
                   lambda v: v["answers"].update({"label-01": "x" * 2001})):
        value = copy.deepcopy(good)
        change(value)
        with pytest.raises(ValueError):
            evaluation.score(value)


def test_command_line_exports_scores_and_refuses_without_echo(tmp_path, capsys):
    assert evaluation.main(["questions"]) == 0
    assert json.loads(capsys.readouterr().out)["questions_sha256"] == evaluation.question_digest()
    assert evaluation.main(["baseline"]) == 0
    path = tmp_path / "answers.json"
    path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert evaluation.main(["score", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["uses"]["manual"] == {"total": 6, "correct": 6, "meets_key": True}
    path.write_text('{"private":"DO_NOT_ECHO"}', encoding="utf-8")
    assert evaluation.main(["score", str(path)]) == 2
    out = capsys.readouterr().out
    assert "DO_NOT_ECHO" not in out and json.loads(out)["error_code"] == "ROLE_USE_INPUT_INVALID"
    assert evaluation.main(["other"]) == 2
    assert json.loads(capsys.readouterr().out)["error_code"] == "ROLE_USE_ARGUMENTS_INVALID"
