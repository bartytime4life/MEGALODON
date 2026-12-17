"""Private fake Homebrew layout. No actual companion runs in these checks."""
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from megalodon import execution_boundary
from tools import macos_companion_check as check


@pytest.fixture
def brew(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("requires POSIX mode bits and links")
    prefix = tmp_path / "brew"
    (prefix / "bin").mkdir(parents=True)
    for formula, name, flag in (*check.TOOLS.values(), ("clamav", "sigtool", True),
                                ("clamav", "freshclam", True)):
        relative = Path("Cellar", formula, "1.2.3_1", "bin", name)
        binary = prefix / relative
        binary.parent.mkdir(parents=True, exist_ok=True)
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
@pytest.mark.parametrize("args", [[], ["--session"], ["--verify-private"], ["--prepare-private"]])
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
    monkeypatch.setattr(check, "__file__", str(brew.parent.resolve() / "tools/macos_companion_check.py"))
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
@pytest.mark.parametrize("mode", ["--session", "--verify-private", "--prepare-private"])
def test_session_cancellation_reaps_without_output(session_children, reason, monkeypatch, capsys, mode):
    check.sys.argv[1] = mode
    monkeypatch.setattr(check, "_verify_private", Mock(side_effect=AssertionError("cancelled")))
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


@pytest.fixture
def checkout(session_children, brew, monkeypatch):
    root = brew.parent.resolve()
    monkeypatch.setattr(check.time, "time", lambda: BUILT + 3600)
    for name in ("tools/macos_companion_check.py", "tools/macos_evaluation_open.py",
                 "megalodon/cli.py", "megalodon/dashboard_macos.py"):
        path = root / name
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.write_bytes(name.encode())
    monkeypatch.setattr(check.os, "wait4", lambda pid, flags: (
        pid, 0, SimpleNamespace(ru_utime=.003, ru_stime=.002, ru_maxrss=100)))
    monkeypatch.setattr(check, "_invoke", Mock(side_effect=AssertionError("unexpected private invocation")))
    return root


def report(mode, capsys):
    check.sys.argv[1] = mode
    assert check.main() == 0
    out, err = capsys.readouterr()
    assert not err and out.endswith("\n") and len(out.encode()) <= 4096
    assert "private-marker" not in out and str(Path(check.__file__).parent.parent) not in out
    rows = json.loads(out)["tools"]
    assert set(rows) == set(check.TOOLS)
    return {key: row["status"] for key, row in rows.items()}


CLEAN = b"private-marker\nKnown viruses: 42\nScanned files: 1\nInfected files: 0\n"
MATCH = b"private-marker\nNumber of entries: 4\n"
CHANGE = b"Changed entries: 1\n"
BUILT = 1797488940  # 17 Dec 2026 06:29 UTC
DAILY = b"Build time: 17 Dec 2026 06:29 +0000\nVerification OK.\n"
MAIN = b"Build time: 01 Dec 2026 06:29 +0000\nVerification OK.\n"


def test_prepare_then_offline_then_versions(checkout, brew, capsys):
    state = checkout / ".macos-support"
    db = state / "clamav"
    baseline = state / "baseline.db"
    actions = []
    copies = []

    def invoke(session, work, args, timeout):
        name = Path(args[0]).name
        assert Path(args[0]) == (brew / "bin" / name).resolve()
        assert work.parent == state and not work.stat().st_mode & 0o077
        actions.append(name if name != "aide" else args[-1])
        if name == "aide":
            assert args[1:-1] == ["-c", "aide.conf", "--no-color", "--no-progress", "--workers=1"]
            config = (work / "aide.conf").read_bytes()
            assert b"root_prefix = files\n" in config and b"/ f s+sha256\n" in config
            if args[-1] == "--init":
                (work / "baseline.db").write_bytes(b"private-marker")
            if args[-1] == "--check":
                files = work / "files"
                assert {p.name for p in files.iterdir()} == {
                    "macos_companion_check.py", "macos_evaluation_open.py", "cli.py", "dashboard_macos.py"}
                assert (work / "baseline.db").read_bytes() == b"private-marker"
                copies.append((files / "macos_companion_check.py").read_bytes())
                if copies[-1] != b"tools/macos_companion_check.py":
                    return 4, CHANGE
            return 0, MATCH
        if name == "freshclam":
            config = work / "freshclam.conf"
            assert args[1:] == ["--quiet", f"--config-file={config}", f"--datadir={db}"]
            assert b"DatabaseMirror database.clamav.net\n" in config.read_bytes()
            for file in ("main.cvd", "daily.cvd", "daily-123.cvd.sign", "freshclam.dat"):
                (db / file).write_bytes(b"fixture")
            return 0, b""
        if name == "sigtool":
            assert args[1:] == ["--info", str(db / ("main.cvd" if actions.count(name) == 1 else "daily.cvd"))]
            return 0, MAIN if actions.count(name) == 1 else DAILY
        assert name == "clamscan"
        assert args[1:] == [f"--database={db}", "--official-db-only=yes", "--bytecode=no",
                            "--fail-if-cvd-older-than=3", "--follow-dir-symlinks=0",
                            "--follow-file-symlinks=0", f"--tempdir={work}", "--", "ordinary.txt"]
        assert (work / "ordinary.txt").read_bytes() == b"MEGALODON ordinary readiness file.\n"
        return 0, CLEAN

    check._invoke.side_effect = invoke
    missing = report("--verify-private", capsys)
    assert missing["aide"] == missing["clamav"] == "setup_needed"
    assert not state.exists() and not actions
    for mode in ("--prepare-private", "--verify-private"):
        if mode == "--verify-private":
            (brew / "bin/freshclam").unlink()
        result = report(mode, capsys)
        assert result["aide"] == result["clamav"] == "private_verified"
        assert actions == (["--config-check"] + (["--init"] if mode == "--prepare-private" else [])
                           + ["--check"] * 3 + (["freshclam"] if mode == "--prepare-private" else [])
                           + ["sigtool", "sigtool", "clamscan"])
        original, changed, restored = copies
        assert original == restored == (checkout / "tools/macos_companion_check.py").read_bytes()
        assert sum(a != b for a, b in zip(original, changed, strict=True)) == 1
        assert baseline.read_bytes() == b"private-marker" and baseline.stat().st_nlink == 1
        assert set(state.iterdir()) == {baseline, db} and not state.stat().st_mode & 0o077
        actions.clear()
        copies.clear()
    present = report("--session", capsys)
    assert present["aide"] == present["clamav"] == "private_present" and not actions


@pytest.mark.parametrize("mode", ["--prepare-private", "--verify-private"])
def test_changed_baseline_never_replaced(checkout, brew, capsys, mode):
    (brew / "bin/clamscan").unlink()
    baseline = checkout / ".macos-support/baseline.db"
    baseline.parent.mkdir(mode=0o700)
    baseline.write_bytes(b"original")
    inode = baseline.stat().st_ino
    check._invoke.side_effect = [(0, b""), (4, CHANGE)]
    assert report(mode, capsys)["aide"] == "baseline_changed"
    assert [call.args[2][-1] for call in check._invoke.call_args_list] == ["--config-check", "--check"]
    assert baseline.read_bytes() == b"original" and baseline.stat().st_ino == inode


@pytest.mark.parametrize("reports", [
    [(0, b"Number of entries: 3\n")], [(0, MATCH), (0, MATCH)],
    [(0, MATCH), (4, b"Changed entries: 2\n")], [(0, MATCH), (4, CHANGE), (4, CHANGE)],
    [(0, MATCH + b"Number of entries: 0\n"), (4, CHANGE), (0, MATCH)],
    [(0, MATCH), (4, CHANGE + b"Changed entries: 0\n"), (0, MATCH)],
])
def test_failed_aide_controls_leave_no_baseline(checkout, brew, capsys, reports):
    (brew / "bin/clamscan").unlink()
    results = iter(reports)

    def invoke(session, work, args, timeout):
        if args[-1] == "--init":
            (work / "baseline.db").write_bytes(b"unverified")
        return next(results) if args[-1] == "--check" else (0, b"")

    check._invoke.side_effect = invoke
    assert report("--prepare-private", capsys)["aide"] == "verification_failed"
    assert not list((checkout / ".macos-support").iterdir())


@pytest.fixture
def database(checkout, brew):
    (brew / "bin/aide").unlink()
    state = checkout / ".macos-support"
    state.mkdir(mode=0o700)
    db = state / "clamav"
    db.mkdir(mode=0o700)
    for name in ("main.cvd", "daily.cvd"):
        (db / name).write_bytes(b"fixture")
    return db


@pytest.mark.parametrize("mode", ["--prepare-private", "--verify-private"])
@pytest.mark.parametrize("bad", ["foreign", "symlink", "hardlink", "writable"])
def test_refuse_untrusted_databases_before_invocation(database, capsys, mode, bad):
    if bad == "foreign":
        (database / "custom.ndb").write_bytes(b"unapproved")
    elif bad == "symlink":
        (database / "freshclam.dat").symlink_to(database / "daily.cvd")
    elif bad == "hardlink":
        os.link(database / "daily.cvd", database / "daily-1.cvd.sign")
    else:
        database.chmod(0o777)
    assert report(mode, capsys)["clamav"] in {"verification_failed", "setup_needed"}
    check._invoke.assert_not_called()


def test_recheck_database_after_updater_exits(database, capsys):
    def update(session, work, args, timeout):
        assert Path(args[0]).name == "freshclam"
        (database / "extra.ndb").write_bytes(b"unexpected")
        return 0, b""

    check._invoke.side_effect = update
    assert report("--prepare-private", capsys)["clamav"] == "verification_failed"
    check._invoke.assert_called_once()


@pytest.mark.parametrize("age, info, expected", [
    (0, DAILY, True), (3 * 86400, DAILY, True), (3 * 86400 + 1, DAILY, False), (-1, DAILY, False),
    (0, b"Verification OK.\n", False), (0, DAILY.replace(b"17 Dec", b"32 Dec"), False),
    (0, DAILY + DAILY, False),
])
def test_daily_signature_requires_one_current_build_time(monkeypatch, age, info, expected):
    monkeypatch.setattr(check.time, "time", lambda: BUILT + age)
    assert check._daily_current(info) is expected


@pytest.mark.parametrize("bad", [DAILY.replace(b"OK.", b"failed."), DAILY + b"Verification OK.\n", MAIN])
def test_offline_clamav_requires_verified_signatures(database, capsys, bad):
    check._invoke.side_effect = [(0, MAIN), (0, bad), (0, CLEAN)]
    assert report("--verify-private", capsys)["clamav"] == "verification_failed"
    assert [Path(call.args[2][0]).name for call in check._invoke.call_args_list] == ["sigtool"] * 2


@pytest.mark.parametrize("scan", [
    (2, CLEAN), (0, CLEAN.replace(b"42", b"0")), (0, CLEAN.replace(b": 1", b": 0")),
    (0, CLEAN.replace(b": 0", b": 1")), (0, CLEAN + b"Known viruses: 0\n"),
    (0, CLEAN + b"Scanned files: 0\n"), (0, CLEAN + b"Infected files: 1\n"),
    (0, CLEAN + b"Total errors: 1\n"),
])
def test_offline_clamav_requires_one_clean_scan(database, capsys, scan):
    check._invoke.side_effect = [(0, MAIN), (0, DAILY), scan]
    assert report("--verify-private", capsys)["clamav"] == "verification_failed"
    programs = [Path(call.args[2][0]).name for call in check._invoke.call_args_list]
    assert programs == ["sigtool", "sigtool", "clamscan"]


@pytest.mark.parametrize("mode", ["--session", "--verify-private", "--prepare-private"])
def test_private_files_never_override_failed_version_checks(database, brew, capsys, mode):
    (database.parent / "baseline.db").write_bytes(b"fixture")
    (brew / "bin/clamscan").unlink()
    (brew / "bin/clamscan").symlink_to("unexpected")
    results = report(mode, capsys)
    assert results["aide"] == "missing" and results["clamav"] == "unverified"
    check._invoke.assert_not_called()


@pytest.mark.parametrize("reason", ["cancel", "race"])
def test_do_not_publish_baseline_on_cancel_or_race(checkout, brew, capsys, reason):
    baseline = checkout / ".macos-support/baseline.db"
    checks = iter([(0, MATCH), (4, CHANGE), (0, MATCH)])

    def invoke(session, work, args, timeout):
        assert Path(args[0]).name == "aide"
        if args[-1] == "--init":
            (work / "baseline.db").write_bytes(b"proposed")
        if args[-1] != "--check":
            return 0, b""
        if check._invoke.call_count == 5:
            if reason == "cancel":
                session.cancel()
            else:
                baseline.write_bytes(b"existing")
        return next(checks)

    check.sys.argv[1] = "--prepare-private"
    check._invoke.side_effect = invoke
    if reason == "cancel":
        assert check.main() == 2
        assert not capsys.readouterr().out and not list(baseline.parent.iterdir())
    else:
        (brew / "bin/clamscan").unlink()
        assert report("--prepare-private", capsys)["aide"] == "verification_failed"
        assert baseline.read_bytes() == b"existing"


@pytest.mark.parametrize("reason", ["cancel", "timeout", "oversized", "stage0"])
def test_private_invocation_is_bounded_and_private(brew, reason, monkeypatch):
    work = brew.parent
    child = MagicMock()
    child.poll.return_value = None
    child.__enter__.return_value = child
    monkeypatch.setattr(check.subprocess, "Popen", Mock(return_value=child))
    monkeypatch.setattr(check.os, "getppid", lambda: 42)
    monkeypatch.setattr(check.os, "set_blocking", Mock())
    monkeypatch.setattr(check.time, "monotonic", Mock(side_effect=[0, 10 if reason == "timeout" else 0]))
    session = check._Session()

    def read(fd, limit):
        if reason == "cancel":
            session.cancel()
            return b"private-marker"
        assert reason == "oversized" and limit <= 16385
        return b"x" * limit

    monkeypatch.setattr(check.os, "read", read)
    if reason == "stage0":
        monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    args = [str((brew / "bin/sigtool").resolve()), "--info", "main.cvd"]
    with pytest.raises(ValueError):
        check._invoke(session, work, args, 5)
    if reason == "stage0":
        check.subprocess.Popen.assert_not_called()
    else:
        check.subprocess.Popen.assert_called_once_with(
            args, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"HOME": str(work), "TMPDIR": str(work), "PATH": "/usr/bin:/bin", "LANG": "C"})
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with()
