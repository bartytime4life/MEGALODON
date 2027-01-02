"""Offline checks for independent labels, visibility, and comparison."""
import builtins
import json
import socket
import subprocess
from pathlib import Path

import pytest

from megalodon import stream_lab as lab


def test_concurrent_and_repeatable():
    single = lab.run("test", seeds=3)
    assert single == lab.run("test", seeds=3, workers=4) == lab.run("test", seeds=3)
    assert single["metrics"]["all"]["outcomes"] == {
        "TP": 12, "TN": 12, "insufficient_evidence": 6, "invalid": 3, "unobservable": 3}
    assert single["metrics"][lab.LAN]["specificity"]["count"] == 9
    assert single["metrics"]["all"]["coverage"]["n"] == 36
    assert single["metrics"]["all"]["duplicates"]["count"] == 0


def test_permutations_expiration_and_history():
    for key, n in [("late", 1), ("boundary", 1), ("expired", 0),
                   ("separate", 0), ("repeat", 0)]:
        case = lab.fixture(key, 1, 70000)
        alerts = lab.replay(case, "stream")
        assert len(alerts) == n
        case["timeline"].reverse()
        assert lab.replay(case, "stream") == alerts
        assert not lab.replay(case, "isolated")


def test_wrong_source_and_evidence_are_not_hits():
    case = lab.fixture("overlap", 0, 70000)
    hit, = lab.replay(case, "stream")
    for bad in (dict(hit, source="192.168.1.3"), dict(hit, zone="B"),
                dict(hit, prior=[]), dict(hit, ref="parallel")):
        assert lab.score(case, [bad]) == "mismatch"
    assert lab.score(case, []) == "FN"
    assert lab.score(lab.fixture("ordinary", 0, 70000), [hit]) == "FP"
    assert lab.metrics([dict(case, status="TP", actual=[hit, hit])])["duplicates"]["value"] == .5


def test_visibility_and_bounds():
    assert lab.packet(dict(kind="lookup", stamp_ms=1, source=4),
                      {"dns_names": False}).dns_query_name is None
    empty = lab.run("test", window=0)["metrics"]["all"]
    assert empty["coverage"]["count"] == 0
    assert empty["recall"]["value"] is empty["precision"]["wilson95"] is empty["f1"] is None
    assert lab.rate(5, 10)["wilson95"] == pytest.approx([.23659, .76341], abs=.0001)
    for kwargs in (dict(seeds=33), dict(workers=9), dict(window=-1)):
        with pytest.raises(ValueError):
            lab.run("test", **kwargs)


def test_diff(tmp_path, capsys):
    a = lab.run("a", "isolated")
    b = lab.run("b")
    assert lab.compare(a, b)["totals"] == {"improved": 3, "unchanged": 5, "inconclusive": 4}
    paths = [tmp_path / name for name in ("new", "old")]
    for path, report in zip(paths, [b, a]):
        path.write_text(json.dumps(report))
    assert lab.main(["--markdown", "compare", *map(str, paths), "--fail-on-regression"]) == 1
    assert "regressed" in capsys.readouterr().out
    with pytest.raises(ValueError):
        lab.compare(a, lab.run("b", window=1))
    b["cases"].pop()
    assert lab.compare(a, b)["totals"]["missing"] == 1
    assert lab.compare(b, a)["totals"]["newly covered"] == 1
    b["cases"][0]["timeline"].clear()
    with pytest.raises(ValueError):
        lab.compare(a, b)


def test_inert(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected I/O")
    lab.public_suffix.load()
    monkeypatch.chdir(tmp_path)
    with monkeypatch.context() as m:
        for obj, name in [(socket, "socket"), (socket, "getaddrinfo"), (subprocess, "Popen"),
                          (builtins, "open"), (Path, "open")]:
            m.setattr(obj, name, forbidden)
        result = lab.run("test", workers=2)
    assert not list(tmp_path.iterdir())
    assert "0123456789abcdef" not in json.dumps(result)

