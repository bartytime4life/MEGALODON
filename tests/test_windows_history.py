"""Synthetic projections only. Never create a Windows Update session in tests."""

import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from megalodon import maintenance_check as check
from megalodon import windows_history as history

OLD = "KB1234567"
NEW = "KB2345678"
BUILD = "12345.678"
GUID = "12345678-1234-1234-1234-123456789abc"


def row(kb=NEW, op=1, code=2, day=10, guid=GUID):
    return f"2026-01-{day:02d}T12:00:00|{guid}|1|{op}|{code}|{kb}"


def report(*rows):
    return ("\r\n".join([str(len(rows)), *rows]) + "\r\n").encode("ascii")


@pytest.fixture
def reader(monkeypatch):
    read = MagicMock(return_value=report(row()))
    monkeypatch.setattr(history, "_read", read)
    return read


def compare():
    return history.review(BUILD, OLD, NEW, BUILD)


def test_replacement_is_a_candidate_only(reader):
    evidence = compare()
    assert evidence["comparison"] == "BUILD_AND_INSTALL_HISTORY_MATCH"
    assert evidence["requested"]["finding"] == "NO_EXACT_LABEL_IN_WINDOW"
    assert evidence["replacement"]["update_id"] == GUID
    assert evidence["supersedence"] == "UNKNOWN"
    assert evidence["state"] == "REVIEW_REQUIRED"
    assert history.review("12345.679", OLD, NEW, BUILD)["comparison"] == "INCONCLUSIVE"
    assert reader.call_args.args == ()


@pytest.mark.parametrize("op, code", [(2, 2), (1, 0), (1, 1), (1, 3), (1, 4), (1, 5), (2, 4)])
def test_no_cherry_picking_an_older_success(reader, op, code):
    reader.return_value = report(row(op=op, code=code), row(day=9))
    evidence = compare()
    assert evidence["comparison"] == "INCONCLUSIVE"
    assert evidence["replacement"]["operation"] == ("UNINSTALL" if op == 2 else "INSTALL")


@pytest.mark.parametrize("rows", [
    [], [row(), row()], [row(), row(day=9, guid="a" + GUID[1:])],
    [row(), row("-", day=9)], [row(), row("?", day=9)],
    [row(OLD, guid="a" + GUID[1:]), row(day=9)],
])
def test_conflicts_do_not_confirm_replacement(reader, rows):
    reader.return_value = report(*rows)
    assert compare()["comparison"] == "INCONCLUSIVE"


@pytest.mark.parametrize("raw", [
    b"", b"1\n", b"1\nprivate text", b"0\n" + b"x" * 8192, b"\xff", report(row(day=32)),
    report(row(day=1), row(day=2)), report(row(code=9)), report(row(op=0)),
    report(row(guid="invalid")), report(row("KB123456789")),
])
def test_invalid_projection_is_withheld(reader, raw):
    reader.return_value = raw
    evidence = compare()
    assert evidence["state"] == "UNKNOWN"
    assert "private" not in str(evidence)


@pytest.mark.parametrize("args", [
    ("KB1234567 extra",), (OLD, OLD, BUILD), (OLD, NEW), (OLD, None, BUILD),
    (OLD, NEW, "12345x678"), ("x" * 100,), (OLD, NEW, "0.1"),
])
def test_reject_before_collector(reader, args):
    assert history.review(BUILD, *args)["state"] == "UNKNOWN"
    reader.assert_not_called()


def test_truncation_and_timeouts(reader):
    reader.return_value = report(*[row("-")] * 64).replace(b"64\r", b"66\r")
    evidence = compare()
    assert evidence["truncated"] and evidence["examined"] == evidence["unlabelled"] == 64
    reader.side_effect = subprocess.TimeoutExpired("private", 12)
    assert compare()["state"] == "UNKNOWN"


def test_static_reader_and_stage_zero(monkeypatch, tmp_path):
    run = MagicMock(return_value=SimpleNamespace(stdout=report()))
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 1, raising=False)
    monkeypatch.setattr(history, "_system_directory", lambda: tmp_path)
    guard = MagicMock(side_effect=history.execution_boundary.Stage0Denied())
    monkeypatch.setattr(history.execution_boundary, "require_effects_allowed", guard)
    with pytest.raises(history.execution_boundary.Stage0Denied):
        compare()
    run.assert_not_called()
    guard.side_effect = None
    compare()
    argv = run.call_args.args[0]
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    assert OLD not in argv[-1] and NEW not in argv[-1] and BUILD not in argv[-1]
    assert "QueryHistory(0, $count)" in argv[-1] and "$reader.Online = $false" in argv[-1]
    assert not any(token in argv[-1] for token in (".Search(", ".Download(", ".Install(", "Invoke-"))
    assert not run.call_args.kwargs.get("shell") and run.call_args.kwargs["timeout"] == 12


def test_cli_is_opt_in_and_does_not_promote_history(reader, monkeypatch, capsys):
    from contextlib import nullcontext

    registry = SimpleNamespace(HKEY_LOCAL_MACHINE=1, KEY_READ=2, KEY_WOW64_64KEY=4, REG_SZ=1, REG_DWORD=4,
                               OpenKey=lambda *args: nullcontext("key"),
                               QueryValueEx=lambda _, name: ("12345", 1) if name == "CurrentBuildNumber" else (678, 4))
    monkeypatch.setitem(sys.modules, "winreg", registry)
    monkeypatch.setattr(check.execution_boundary, "require_effects_allowed", lambda: None)
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="win32",
                        getwindowsversion=lambda: SimpleNamespace(build=12345)))
    assert check.main(["windows"]) == 0
    assert "requested" not in json.loads(capsys.readouterr().out)
    reader.assert_not_called()
    assert check.main(["windows", "--kb", OLD, "--replacement", NEW, "--expected-build", BUILD]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["remediation"] == result["restart"] == result["supersedence"] == "UNKNOWN"
    assert result["state"] == "REVIEW_REQUIRED"
