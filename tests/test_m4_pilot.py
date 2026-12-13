"""Replay only. No network, provider, model, or generated code execution."""

import runpy
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "docs/research/m4-pilot"
REPLAY = runpy.run_path(str(ROOT / "replay.py"))


def test_frozen_deck():
    deck = REPLAY["cases"]()
    assert deck == runpy.run_path(str(ROOT / "build_cases.py"))["build"]()
    assert [case["id"] for case in deck] == list(range(1, 101))
    assert len({case["question"] for case in deck}) == 100
    assert sorted(Counter(case["group"] for case in deck).values()) == [10] * 10


@pytest.mark.parametrize(
    ("answer", "finish", "expected"),
    [
        ('{"n":1}', "stop", "exact"),
        ('{"n":true}', "stop", "values"),
        ('{"n":1,"n":1}', "stop", "syntax"),
        ('{"n":NaN}', "stop", "syntax"),
        ('{"n":1,"extra":1}', "stop", "fields"),
        ('{"n":1}', "length", "incomplete"),
        ('```json\n{"n":1}\n```', "stop", "syntax"),
    ],
)
def test_strict_scoring(answer, finish, expected):
    assert REPLAY["score"](answer, {"n": 1}, finish) == expected


def test_first_pass():
    rows = REPLAY["read"]("first")
    assert len(rows) == 100
    assert [r["id"] for r in rows if r["result"] != "exact"] == [27, 37, 58]
    assert REPLAY["summary"](rows)["exact"] == 97


def test_endurance_replay():
    first = REPLAY["read"]("first")
    repeat = REPLAY["read"]("endurance")
    assert len(repeat) == 178
    assert repeat[-1]["start"] < 1800 <= repeat[-1]["start"] + repeat[-1]["seconds"]
    assert all(r["finish"] == "stop" for r in first + repeat)
    assert all(r["answer"] == first[r["id"] - 1]["answer"] for r in repeat)
    report = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    for label, rows in (("First attempts", first), ("Endurance", repeat)):
        stats = REPLAY["summary"](rows)
        assert (
            f"| {label} | {stats['exact']}/{len(rows)} | {stats['median_s']:.2f} s | "
            f"{stats['p95_s']:.3f} s | {stats['median_tps']:.2f} |"
        ) in report
