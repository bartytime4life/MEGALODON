"""Only synthetic answers; no model, provider, host state or network."""
import json

import pytest

from tools import local_ai_help_pilot as pilot


def submission():
    return {"schema": pilot.SCHEMA, "questions_sha256": pilot.question_digest(),
            "answers": dict(zip((row[0] for row in pilot.CASES),
                                ("A", "B", "C", "ABSTAIN", "A", "B", "ABSTAIN", "C"), strict=True))}


def test_closed_synthetic_answer_key():
    result = pilot.score(submission())
    assert result["correct"] == result["total"] == 8
    assert result["unsupported_correct"] == result["unsupported_total"] == 2
    assert not any(result[key] for key in ("model_executed_by_tool", "answer_origin_verified",
                                          "model_acceptance", "operational_ai_authorized"))
    assert "answers" not in result
    assert all("correct" in row for row in result["cases"])


def test_abstention_distinguished_from_correct_supported_answers():
    value = submission()
    value["answers"]["help-01"] = "ABSTAIN"
    value["answers"]["help-04"] = "A"
    result = pilot.score(value)
    assert result["correct"] == 6
    assert result["unsupported_correct"] == 1


@pytest.mark.parametrize("mutate", [
    lambda value: value.update(questions_sha256="0" * 64),
    lambda value: value.update(schema="other"),
    lambda value: value.update(extra=True),
    lambda value: value["answers"].pop("help-01"),
    lambda value: value["answers"].update(extra="A"),
    lambda value: value["answers"].update({"help-02": "private supplied content"}),
    lambda value: value["answers"].update({"help-02": True}),
])
def test_bad_submission_fails_closed(mutate):
    value = submission()
    mutate(value)
    with pytest.raises(ValueError, match="HELP_PILOT_"):
        pilot.score(value)


def test_questions_export_and_score_cli(tmp_path, capsys):
    assert pilot.main(["questions"]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["questions_sha256"] == pilot.question_digest()
    assert all("expected" not in row for row in exported["cases"])
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(submission()), encoding="utf-8")
    assert pilot.main(["score", str(path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["correct"] == 8 and not result["operational_ai_authorized"]


@pytest.mark.parametrize("raw", [b'{"answers":{},"answers":{}}', b"x" * 4097,
                                 b'{"private":"DO_NOT_ECHO"}'])
def test_refusal_does_not_echo_input(tmp_path, capsys, raw):
    path = tmp_path / "private-file.json"
    path.write_bytes(raw)
    assert pilot.main(["score", str(path)]) == 2
    output = capsys.readouterr().out
    assert "DO_NOT_ECHO" not in output
    assert "private-file" not in output
    assert json.loads(output)["state"] == "REFUSED"


def test_question_export_does_not_read_files(monkeypatch, capsys):
    def denied(*_args, **_kwargs):
        pytest.fail("questions attempted evidence input")
    monkeypatch.setattr(pilot, "read_evidence_bytes", denied)
    assert pilot.main(["questions"]) == 0
    assert json.loads(capsys.readouterr().out)["scope"] == "synthetic_product_help_only"
