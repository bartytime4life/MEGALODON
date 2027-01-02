"""`megalodon-evaluate artex-rehearsal`: the made-up cases give the answers the guide promises."""
from __future__ import annotations

import json
import socket

from megalodon import artex_rehearsal
from megalodon.evaluation import main as evaluate


def test_every_case_gives_the_expected_answer_and_keeps_the_code_out(capsys, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "socket", None)
    assert evaluate(["artex-rehearsal"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["all_as_expected"] is True
    assert [case["found"] for case in report["cases"]] == [
        "no_giveaway", "looks_fake", "WEB_ATTACK_SENT MEDIUM", "OAST_CALLBACK HIGH", "nothing"]
    assert "0123456789abcdef" not in out and not list(tmp_path.iterdir())


def test_a_wrong_answer_is_said_and_fails(capsys, monkeypatch):
    monkeypatch.setattr(artex_rehearsal, "_incoming", lambda: [])
    assert evaluate(["artex-rehearsal"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["all_as_expected"] is False
    assert [case["found"] for case in report["cases"] if not case["as_expected"]] == ["nothing"]
