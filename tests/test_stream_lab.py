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
        "TP": 15, "TN": 12, "insufficient_evidence": 6, "invalid": 3, "unobservable": 3}
    assert single["metrics"][lab.LAN]["specificity"]["count"] == 9
    assert single["metrics"]["all"]["coverage"]["n"] == 39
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
    report = lab.run("test", window=0)
    empty = report["metrics"]["all"]
    assert "undefined (n=0)" in lab.markdown(report)
    assert empty["coverage"]["count"] == 0
    assert empty["recall"]["value"] is empty["precision"]["wilson95"] is empty["f1"] is None
    assert lab.rate(5, 10)["wilson95"] == pytest.approx([.23659, .76341], abs=.0001)
    for kwargs in (dict(seeds=33), dict(workers=9), dict(window=-1)):
        with pytest.raises(ValueError):
            lab.run("test", **kwargs)


def test_diff(tmp_path, capsys):
    a = lab.run("a", "isolated")
    b = lab.run("b")
    assert lab.compare(a, b)["totals"] == {"improved": 4, "unchanged": 5, "inconclusive": 4}
    paths = [tmp_path / name for name in ("new", "old")]
    for path, report in zip(paths, [b, a], strict=True):
        path.write_text(json.dumps(report))
    assert lab.main(["--markdown", "compare", *map(str, paths), "--fail-on-regression"]) == 1
    assert "regressed" in capsys.readouterr().out
    with pytest.raises(ValueError):
        lab.compare(a, lab.run("b", window=1))
    b["cases"].pop()
    b["metrics"] = lab.summarize(b["cases"])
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



def test_duplicate_outside_horizon_and_equal_time_order():
    case = lab.fixture("overlap", 0, 4100)
    assert case["expected"] is True
    hit, = lab.replay(case, "stream")
    assert hit["latency_ms"] == 250
    case["window_ms"] = 70000
    case["timeline"].reverse()
    assert lab.replay(case, "stream") == [hit]
    assert lab.fixture("overlap", 0, 4072)["expected"] == "insufficient_evidence"


def test_two_simultaneous_triggers_need_both_histories():
    case = lab.fixture("dual", 0, 70000)
    a, b = lab.replay(case, "stream")
    assert (a["zone"], a["source"], a["prior"]) == ("A", lab.address(2), [lab.address(1)])
    assert (b["zone"], b["source"], b["prior"]) == ("B", lab.address(5), [lab.address(3)])
    assert lab.score(case, [a, b]) == "TP"
    assert lab.score(case, [a, a]) == "FN"
    assert lab.score(case, [a, dict(b, prior=a["prior"])]) == "mismatch"
    assert lab.metrics([dict(case, actual=[a], status="FN")])["event_recall"]["value"] == .5
    for e in case["timeline"]:
        if e["ref"] == "prior":
            e["arrival_ms"] = 20000
    assert lab.replay(case, "stream")[1] == b
    assert lab.fixture("dual", 0, 0)["expected"] == "insufficient_evidence"


@pytest.mark.parametrize("field,value", [
    ("source_class", "replayed"), ("source_class", "real"), ("schema", "synthetic-stream/1"),
    ("mode", "invalid"), ("seeds", True), ("metrics", {}), ("revision", ""),
])
def test_incompatible_provenance(field, value):
    report = lab.run("a")
    with pytest.raises(ValueError):
        lab.compare(report, dict(report, **{field: value}))


def test_verify_evidence_even_if_digests_recomputed():
    report = lab.run("a")
    row = next(r for r in report["cases"] if r["id"] == "dual:0")
    for field, value in [("latency_ms", -1), ("ref", "missing"), ("zone", "C")]:
        hit = row["actual"][0]
        original = hit[field]
        hit[field] = value
        row["actual_digest"] = lab.digest(row["actual"])
        with pytest.raises(ValueError, match="observation evidence"):
            lab.index(report)
        hit[field] = original


def test_maximum_export_fits_reader():
    report = lab.run("bounded", seeds=32, workers=8, background=8)
    assert len(json.dumps(report, indent=2).encode()) < 4_000_000
    assert len(lab.index(report)) == 416
    assert "95% Wilson" in lab.markdown(report)


def test_background_must_match():
    quiet = lab.run("quiet", background=0)
    assert not any(e["kind"] == "normal" for r in quiet["cases"] for e in r["timeline"])
    with pytest.raises(ValueError):
        lab.compare(quiet, lab.run("busy"))
    with pytest.raises(ValueError):
        lab.run("bad", background=9)


def test_cold_run_has_no_network_process_or_write_actions():
    import sys

    probe = '''
import os, sys
def guard(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn")) or event in (
        "os.system", "os.mkdir", "os.remove", "os.rename", "os.chmod", "os.putenv"
    ):
        raise AssertionError(event)
    if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
        raise AssertionError(event)
sys.addaudithook(guard)
from megalodon.stream_lab import run
assert run("cold", workers=2)["cases"]
'''
    subprocess.run([sys.executable, "-B", "-c", probe], cwd=Path(__file__).resolve().parents[1],
                   check=True, timeout=30)


def test_duplicate_json_field_is_rejected():
    with pytest.raises(ValueError, match="duplicate JSON field"):
        json.loads('{"cases": [], "cases": []}', object_pairs_hook=lab.unique_object)
