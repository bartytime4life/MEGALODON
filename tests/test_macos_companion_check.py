"""Private fake Homebrew layout. No actual companion runs in these checks."""
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from megalodon import execution_boundary
from tools import macos_companion_check as check


@pytest.fixture
def brew(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("requires POSIX mode bits and links")
    prefix = tmp_path / "brew"
    (prefix / "bin").mkdir(parents=True)
    for formula, name, flag in check.TOOLS.values():
        relative = Path("Cellar", formula, "1.2.3_1", "bin", name)
        binary = prefix / relative
        binary.parent.mkdir(parents=True)
        binary.write_bytes(struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2) if flag else b"#!/bin/sh")
        binary.chmod(0o555)
        (prefix / "bin" / name).symlink_to(Path("..") / relative)
    monkeypatch.setattr(check, "_profile", lambda: (prefix, 0x0100000C))
    monkeypatch.setattr(check.sys, "argv", ["macos_companion_check.py"])
    monkeypatch.setattr(check.subprocess, "run", Mock(return_value=subprocess.CompletedProcess([], 0)))
    return prefix


def test_mac_check_fixed_private_calls_and_results(brew, capsys, monkeypatch):
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "not inherited")
    assert check.main() == 0
    assert json.loads(capsys.readouterr().out) == {
        "tshark": "responded", "zeek": "responded", "suricata": "responded", "yara": "responded",
        "clamav": "setup_needed", "aide": "setup_needed", "lynis": "unverified",
    }
    calls = check.subprocess.run.call_args_list
    assert len(calls) == 6
    assert {(Path(c.args[0][0]).name, c.args[0][1]) for c in calls} == {
        ("tshark", "--version"), ("zeek", "--version"), ("suricata", "-V"),
        ("yara", "--version"), ("clamscan", "--version"), ("aide", "--version"),
    }
    for call in calls:
        path, _ = call.args[0]
        assert Path(path).is_relative_to(brew / "Cellar") and not Path(path).is_symlink()
        work = call.kwargs["cwd"]
        assert not Path(work).exists()
        assert call.kwargs == dict(
            cwd=work, timeout=4, check=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "TMPDIR": work, "HOME": work},
        )


def test_standard_files_and_failures(brew):
    for child in ["var/lib/clamav/main.cvd", "var/lib/clamav/daily.cld", "etc/aide.db", "etc/aide.conf"]:
        (brew / child).parent.mkdir(parents=True, exist_ok=True)
        (brew / child).write_bytes(b"fixture")
    assert check._check("clamav") == check._check("aide") == "responded"
    (brew / "bin/yara").unlink()
    assert check._check("yara") == "missing"
    check.subprocess.run.side_effect = [subprocess.TimeoutExpired([], 4), subprocess.CompletedProcess([], 1)]
    assert check._check("tshark") == check._check("zeek") == "unverified"


@pytest.mark.parametrize("case", ["outside", "dangling", "script", "writable", "setuid", "parent", "truncated"])
def test_unknown_binaries_never_run(brew, case, monkeypatch):
    link = brew / "bin/zeek"
    binary = link.resolve()
    if case == "outside":
        link.unlink()
        link.symlink_to("../Cellar/yara/1.2.3_1/bin/yara")
    elif case == "dangling":
        binary.unlink()
    elif case == "parent":
        binary.parent.chmod(0o777)
    elif case == "writable":
        binary.chmod(0o775)
    elif case == "setuid":
        # Sandboxed volumes can silently strip setuid. Model the bit on read.
        original = Path.lstat

        def elevated(path):
            info = original(path)
            return os.stat_result((info.st_mode | 0o4000, *info[1:])) if path == binary else info

        monkeypatch.setattr(Path, "lstat", elevated)
    else:
        binary.chmod(0o755)
        binary.write_bytes(b"#!/bin/sh\n" if case == "script" else b"")
    assert check._check("zeek") == "unverified"
    check.subprocess.run.assert_not_called()


@pytest.mark.parametrize("case", ["stage0", "root", "other", "argument"])
@pytest.mark.parametrize("args", [[], ["--session"]])
def test_blocked_before_dispatch(case, args, monkeypatch, capsys):
    monkeypatch.setattr(check, "ThreadPoolExecutor", Mock(side_effect=AssertionError("unexpected dispatch")))
    monkeypatch.setattr(check.sys, "argv", ["script", *args, *(["--probe"] if case == "argument" else [])])
    monkeypatch.setattr(check.sys, "platform", "linux" if case == "other" else "darwin")
    monkeypatch.setattr(check.os, "getuid", lambda: 0 if case == "root" else 1000, raising=False)
    monkeypatch.setattr(check.os, "geteuid", lambda: 1000, raising=False)
    if case == "stage0":
        monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    assert check.main() == 2
    assert not capsys.readouterr().out


@pytest.fixture
def session_children(brew, monkeypatch):
    children = {}

    def launch(command, **options):
        name = Path(command[0]).name
        pid = 100 + list(check.TOOLS).index("clamav" if name == "clamscan" else name)
        children[pid] = Mock(pid=pid, returncode=None)
        return children[pid]

    monkeypatch.setattr(check.sys, "argv", ["check", "--session"])
    monkeypatch.setattr(check.os, "getppid", lambda: 42)
    monkeypatch.setattr(check.subprocess, "Popen", Mock(side_effect=launch))
    monkeypatch.setattr(check.os, "wait4", Mock(side_effect=AssertionError("unexpected wait")))
    return children


def test_session_measures_only_its_children(session_children, brew, monkeypatch, capsys):
    (brew / "bin/yara").unlink()

    def wait(pid, flags):
        assert flags == os.WNOHANG and pid in session_children
        return pid, 256 if pid == 100 else 0, SimpleNamespace(ru_utime=.003, ru_stime=.002, ru_maxrss=pid * 100)

    monkeypatch.setattr(check.os, "wait4", wait)
    assert check.main() == 0
    output = capsys.readouterr().out
    assert output.endswith("\n") and len(output.encode()) <= 4096
    body = json.loads(output)
    assert set(body) == {"schema", "tools"} and body["schema"] == 1
    rows = body["tools"]
    assert set(rows) == set(check.TOOLS)
    assert rows["tshark"]["status"] == rows["lynis"]["status"] == "unverified"
    assert rows["clamav"]["status"] == rows["aide"]["status"] == "setup_needed"
    assert rows["suricata"]["status"] == rows["zeek"]["status"] == "responded"
    assert rows["yara"]["status"] == "missing"
    assert len(session_children) == 5
    for i, key in enumerate(check.TOOLS):
        row = rows[key]
        assert set(row) == {"status", "cpu_ms", "elapsed_ms", "peak_bytes"}
        if key in ("lynis", "yara"):
            assert row["cpu_ms"] is row["elapsed_ms"] is row["peak_bytes"] is None
        else:
            assert type(row["elapsed_ms"]) is int and row["elapsed_ms"] >= 0
            assert row["cpu_ms"] == 5 and row["peak_bytes"] == (100 + i) * 100
            child = session_children[100 + i]
            assert child.returncode == (1 if i == 0 else 0)
            child.kill.assert_not_called()
            child.wait.assert_not_called()
    for call in check.subprocess.Popen.call_args_list:
        assert call.kwargs["stdout"] == call.kwargs["stderr"] == call.kwargs["stdin"] == subprocess.DEVNULL
        assert not Path(call.kwargs["cwd"]).exists()
    check.subprocess.run.assert_not_called()


@pytest.mark.parametrize("reason", ["SIGTERM", "SIGINT", "parent"])
def test_session_cancellation_reaps_without_output(session_children, reason, monkeypatch, capsys):
    previous = signal.getsignal(signal.SIGTERM)

    def stop(pid, flags):
        if reason == "parent":
            monkeypatch.setattr(check.os, "getppid", lambda: 1)
        else:
            sig = getattr(signal, reason)
            signal.getsignal(sig)(sig, None)
        return 0, 0, None

    monkeypatch.setattr(check.os, "wait4", stop)
    assert check.main() != 0
    assert not capsys.readouterr().out
    assert signal.getsignal(signal.SIGTERM) == previous
    assert session_children
    for child in session_children.values():
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with()


def test_session_timeout_reaps_one_child(session_children, monkeypatch):
    session = check._Session()
    monkeypatch.setattr(check.time, "monotonic_ns", Mock(side_effect=[0, 4_000_000_000]))
    monkeypatch.setattr(check.os, "wait4", Mock(return_value=(0, 0, None)))
    assert check._check("zeek", session) == "unverified"
    child, = session_children.values()
    check.os.wait4.assert_called_once_with(child.pid, os.WNOHANG)
    child.kill.assert_called_once_with()
    child.wait.assert_called_once_with()
    assert session.rows["zeek"] == dict(cpu_ms=None, elapsed_ms=None, peak_bytes=None)


def test_session_never_signals_a_reaped_child(session_children, monkeypatch):
    monkeypatch.setattr(check.os, "wait4", Mock(side_effect=ChildProcessError))
    assert check._check("zeek", check._Session()) == "unverified"
    child, = session_children.values()
    child.kill.assert_not_called()
    child.wait.assert_called_once_with()
