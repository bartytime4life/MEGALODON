"""Exercise the installed shortcut with synthetic receipts and no GUI, server or model."""
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from unittest.mock import Mock, call

import pytest

from megalodon import cli
from tools import macos_companion_check as companion, macos_evaluation_open as opener

SCRIPT = Path(__file__).resolve().parents[1] / "packaging/macos/MEGALODON.command"
TEXT = SCRIPT.read_text(encoding="utf-8")


def test_shortcut_syntax():
    if sys.platform == "win32" or not shutil.which("bash"):
        pytest.skip("POSIX shell required")
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=5)
    assert subprocess.run(["bash", str(SCRIPT), "--bad"], timeout=5).returncode == 2
    assert "Open Running" not in TEXT and "http://" not in TEXT
    assert "choose folder" in TEXT and "Start with Support" in TEXT
    assert "/usr/bin/env -i" in TEXT and "exec /usr/bin/env" in TEXT


@pytest.fixture
def shortcut():
    source = TEXT.split("python -IB -c '", 1)[1].rsplit("'", 1)[0]
    assert "'" not in source
    scope = {}
    compile(source, str(SCRIPT), "exec")
    exec(compile(source.split("\ntry:\n", 1)[0], str(SCRIPT), "exec"), scope)
    return scope


@pytest.fixture
def installed(tmp_path, monkeypatch, shortcut):
    if os.name != "posix":
        pytest.skip("POSIX ownership required")
    root = tmp_path.resolve() / "Mac installation"
    (root / "tools").mkdir(parents=True)
    for name in ("macos_evaluation_open.py", "macos_companion_check.py"):
        (root / "tools" / name).touch(mode=0o600)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    helper = dict(vars(opener), _require_environment=Mock(), available_port=Mock(return_value=8798))
    monkeypatch.setattr(shortcut["runpy"], "run_path", Mock(return_value=helper))
    return root, helper


def receipt(count=13):
    sample = {"source": "sample", "status": "completed", "termination_reason": "source_exhausted",
              "processed": count}
    return subprocess.CompletedProcess([], 0, json.dumps(sample).encode())


@pytest.mark.parametrize("mode", ["support", "dashboard"])
def test_authenticated_mac_dashboard_uses_own_launch_time_and_port(installed, shortcut, monkeypatch, mode):
    root, core = installed
    create, view = opener.commands(sys.executable, 8798)
    before = datetime.now(timezone.utc)
    sample = Mock(return_value=receipt())
    monkeypatch.setattr(subprocess, "run", sample)
    shortcut["check_tools"] = checks = Mock()
    shortcut["start_ollama"] = server = Mock()
    calls = []

    def dashboard(args, *, macos_sample_since):
        assert before <= macos_sample_since <= datetime.now(timezone.utc)
        assert Path.cwd().parent == root
        calls.append(args)
        raise SystemExit(0)

    monkeypatch.setattr(cli, "main", dashboard)
    assert shortcut["launch"](root, mode) == 0
    core["available_port"].assert_called_once_with(None)
    assert sample.call_args.args[0] == create
    assert calls == [view[4:] + ["--open-browser"]]
    assert "--require-sign-in" in view and "--no-auto-companions" in view
    assert checks.call_count == server.call_count == int(mode == "support")
    assert list(root.iterdir()) == [root / "tools"]


@pytest.mark.parametrize("failure", ["invalid", "no tty", "legacy", "busy", "receipt", "unsafe", "stage0"])
def test_fail_before_starting_support(installed, monkeypatch, shortcut, failure):
    root, core = installed
    run = Mock(return_value=receipt(0))
    monkeypatch.setattr(subprocess, "run", run)
    shortcut["check_tools"] = shortcut["start_ollama"] = unexpected = Mock(side_effect=AssertionError)
    if failure == "no tty":
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    if failure == "legacy":
        del core["available_port"]
    if failure == "busy":
        core["available_port"].side_effect = ValueError
    if failure == "unsafe":
        (root / "tools/macos_evaluation_open.py").chmod(0o666)
    if failure == "stage0":
        core["_require_environment"].side_effect = ValueError
    if failure in ("unsafe", "stage0"):
        with pytest.raises(ValueError):
            shortcut["launch"](root, "support")
    else:
        assert shortcut["launch"](root, "unexpected" if failure == "invalid" else "support") == 2
    assert run.call_count == int(failure == "receipt")
    unexpected.assert_not_called()
    assert list(root.iterdir()) == [root / "tools"]


@pytest.mark.parametrize("bad", [False, True])
def test_mac_worker_uses_closed_results_and_no_preparation(installed, shortcut, monkeypatch, capsys, bad):
    root, _ = installed
    tools = {key: {"status": "responded"} for key in companion.TOOLS}
    if bad:
        tools["tshark"]["status"] = "DO_NOT_PRINT"
    response = json.dumps({"schema": 1, "tools": tools}).encode()
    runner = Mock(return_value=subprocess.CompletedProcess([], 0, response))
    monkeypatch.setattr(subprocess, "run", runner)
    shortcut["check_tools"](root)
    assert runner.call_args.args[0] == [
        sys.executable, "-IB", str(root / "tools/macos_companion_check.py"), "--session"]
    assert runner.call_args.kwargs["timeout"] == 12
    output = capsys.readouterr().out
    assert ("unavailable" in output) == bad
    assert "DO_NOT_PRINT" not in output and "lynis" not in output.lower()
    assert output.count("version OK") == (0 if bad else 6)


@pytest.mark.parametrize("state", ["ready", "unknown", "busy", "exited", "unverified", "timeout"])
def test_ollama_scope_and_cleanup(installed, shortcut, monkeypatch, tmp_path, state):
    root, core = installed
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("OLLAMA_HOST", "ignored")
    models = tmp_path / ".ollama/models"
    models.mkdir(parents=True)
    binary = shortcut["ollama_binary"] = Mock(return_value=Path("/verified/ollama"))
    if state == "unverified":
        binary.side_effect = ValueError
    if state == "busy":
        core["available_port"].side_effect = ValueError
    child = Mock(pid=71)
    child.poll.return_value = 1 if state == "exited" else None
    if state == "timeout":
        child.wait.side_effect = [subprocess.TimeoutExpired("ollama", 4), 0]
    spawn = Mock(return_value=child)
    monkeypatch.setattr(subprocess, "Popen", spawn)
    data = b"p71\nf9\nn127.0.0.1:11434\n"
    if state == "unknown":
        data += b"f10\nn*:11434\n"
    run = Mock(return_value=subprocess.CompletedProcess([], 0, data))
    monkeypatch.setattr(subprocess, "run", run)
    with ExitStack() as session:
        shortcut["start_ollama"](root, tmp_path, core, session)
        core["available_port"].assert_called_once_with(11434)
        if state in ("busy", "unverified"):
            spawn.assert_not_called()
            assert binary.call_count == int(state != "busy")
            run.assert_not_called()
            return
        assert spawn.call_args.args[0] == ["/verified/ollama", "serve"]
        env = spawn.call_args.kwargs["env"]
        assert env["OLLAMA_HOST"] == "127.0.0.1:11434"
        assert env["HOME"] != str(tmp_path) and env["OLLAMA_MODELS"] == str(models)
        assert env["OLLAMA_NO_CLOUD"] == env["OLLAMA_NOPRUNE"] == "1"
        assert spawn.call_args.kwargs["stderr"] == subprocess.DEVNULL
        assert child.terminate.call_count == int(state == "unknown")
        if state != "exited":
            assert run.call_args.args[0][0:5] == ["/usr/sbin/lsof", "-nP", "-a", "-p", "71"]
    assert child.terminate.call_count == int(state != "exited")
    assert child.kill.call_count == int(state == "timeout")
    if state == "timeout":
        assert child.wait.call_args_list == [call(timeout=4), call()]


@pytest.mark.skipif(os.name != "posix", reason="Mac Homebrew symlink layout")
@pytest.mark.parametrize("layout", ["bin", "libexec", "foreign", "script"])
def test_ollama_homebrew_layout(shortcut, tmp_path, layout):
    prefix = tmp_path.resolve() / "brew"
    keg = prefix / "Cellar/ollama/1.2.3"
    for folder in (prefix, prefix / "bin", prefix / "Cellar", keg.parent, keg, keg / "bin", keg / "libexec"):
        folder.mkdir(mode=0o700)
    (prefix / "bin/ollama").symlink_to("../Cellar/ollama/1.2.3/bin/ollama")
    binary = keg / "bin/ollama"
    if layout != "bin":
        binary.symlink_to("../libexec/ollama" if layout != "foreign" else "../../other/ollama")
        binary = keg / "libexec/ollama"
    cpu = 0x0100000C
    binary.write_bytes(b"#!/bin/sh" if layout == "script" else struct.pack("<II4xI", 0xFEEDFACF, cpu, 2))
    binary.chmod(0o700)
    mac = dict(vars(companion), _profile=lambda: (prefix, cpu))
    if layout in ("foreign", "script"):
        with pytest.raises((ValueError, struct.error)):
            shortcut["brew_ollama"](mac)
    else:
        assert shortcut["brew_ollama"](mac) == binary


@pytest.mark.skipif(sys.platform != "darwin", reason="requires AppleScript compiler")
def test_compile_picker_without_displaying_it(tmp_path):
    script = TEXT.split("<<'APPLESCRIPT'\n", 1)[1].split("\nAPPLESCRIPT\n", 1)[0]
    subprocess.run(["/usr/bin/osacompile", "-o", str(tmp_path / "picker.scpt"), "-"],
                   check=True, text=True, input=script, timeout=15)


@pytest.mark.parametrize("signed", [True, False])
def test_ollama_bundle_requires_code_check_without_fallback(tmp_path, monkeypatch, shortcut, signed):
    app = tmp_path.resolve() / "Ollama.app"
    binary = app / "Contents/Resources/ollama"
    binary.parent.mkdir(parents=True)
    binary.touch(mode=0o700)
    shortcut["Path"] = Mock(return_value=app)
    run = Mock(side_effect=None if signed else subprocess.CalledProcessError(1, "codesign"))
    monkeypatch.setattr(subprocess, "run", run)
    if signed:
        assert shortcut["ollama_binary"](tmp_path) == binary
    else:
        with pytest.raises(subprocess.CalledProcessError):
            shortcut["ollama_binary"](tmp_path)
    shortcut["Path"].assert_called_once_with("/Applications/Ollama.app")
    assert run.call_args.args[0][:4] == ["/usr/bin/codesign", "--verify", "--strict", "--deep"]
    assert "anchor apple generic" in run.call_args.args[0][-2]
    assert run.call_args.kwargs["check"] is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX Finder script")
@pytest.mark.parametrize(("choice", "result"), [
    ("Start with Support", "support"), ("Dashboard Only", "dashboard"),
    ("Cancel", ""), ("Other", None), ("shared", None),
])
def test_finder_handoff_with_spaces_and_no_shell_evaluation(tmp_path, choice, result):
    if os.getuid() == 0 or not Path("/bin/bash").exists():
        pytest.skip("ordinary Bash session required")
    root = tmp_path.resolve() / "Mac $(exit 1) & files"
    for folder in (root, root / ".venv", root / ".venv/bin", root / "tools", root / "megalodon"):
        folder.mkdir(mode=0o700)
    (root / "tools/macos_evaluation_open.py").touch()
    (root / "megalodon/dashboard_macos_sample.py").touch()
    # Exercise the shell logic with a stand-in for the interpreter and GUI.
    interpreter = root / ".venv/bin/python"
    interpreter.write_text('#!/bin/bash\nprintf "%s" "$4"\n')
    interpreter.chmod(0o700)
    if choice == "shared":
        (root / "tools").chmod(0o777)
        choice = "Start with Support"
    script = tmp_path / "MEGALODON.command"
    text = TEXT.replace("$(/usr/bin/uname -s)", "Darwin").replace("[ -t 0 ] && [ -t 1 ]", "true")
    if sys.platform != "darwin":
        text = text.replace("/usr/bin/stat -f %Lp", "stat -c %a")
    text = text.replace("/usr/bin/osascript -", "pick_fixture -")
    text = text.replace("set -eu", 'set -eu\npick_fixture() { printf "%s" "$FIXTURE"; }')
    script.write_text(text)
    picked = "Cancel" if choice == "Cancel" else f"{choice}{root}/"
    run = subprocess.run(["/bin/bash", str(script)], cwd=tmp_path, capture_output=True,
                         env={"HOME": str(tmp_path), "FIXTURE": picked}, timeout=10, text=True)
    assert run.returncode == (2 if result is None else 0)
    assert run.stdout == (result or "")


def test_root_shortcut_in_source_distribution():
    root = SCRIPT.parents[2]
    assert "include MEGALODON.command" in (root / "MANIFEST.in").read_text().splitlines()
    entry = root / "MEGALODON.command"
    assert entry.is_file()
    if os.name == "posix":
        assert entry.stat().st_mode & 0o100


@pytest.mark.skipif(os.name != "posix", reason="Finder uses Bash")
@pytest.mark.parametrize("case", ["prepared", "support", "missing", "linked", "shared", "arguments", "cancel"])
def test_root_mac_shortcut(tmp_path, case):
    if os.getuid() == 0 or not Path("/bin/bash").exists():
        pytest.skip("ordinary Bash session required")
    source = Path(__file__).resolve().parents[1]
    root = tmp_path.resolve() / "Mac $(exit 1) & files"
    package = root / "packaging/macos"
    for folder in (root, package.parent, package, root / "tools", root / ".venv", root / ".venv/bin"):
        folder.mkdir(mode=0o700)
    (root / "tools/macos_evaluation_open.py").touch()
    (root / "megalodon").mkdir()
    (root / "megalodon/dashboard_macos_sample.py").touch()
    python = root / ".venv/bin/python"
    python.write_text('#!/bin/bash\nprintf "%s" "$4"\n')
    python.chmod(0o700)

    # Exercise both scripts. Stand in for Finder and reject any folder prompt.
    for target in (root / "MEGALODON.command", package / "MEGALODON.command"):
        script = (source / target.relative_to(root)).read_text()
        script = script.replace("$(/usr/bin/uname -s)", "Darwin").replace("[ -t 0 ] && [ -t 1 ]", "true")
        if sys.platform != "darwin":
            script = script.replace("/usr/bin/stat -f %Lp", "stat -c %a")
        script = script.replace("/usr/bin/osascript -", "dialog_fixture -")
        script = script.replace("set -eu", """set -eu
dialog_fixture() {
    [ "$2" = "$EXPECTED" ] || exit 9
    if [ "$CHOICE" = Cancel ]; then echo Cancel; else echo "$CHOICE$2"; fi
}""")
        target.write_text(script)
        target.chmod(0o700)
    if case == "missing":
        python.unlink()
    if case == "linked":
        package.rename(root / "other")
        package.symlink_to(root / "other")
    if case == "shared":
        package.chmod(0o777)
    choice = {"support": "Start with Support", "cancel": "Cancel"}.get(case, "Dashboard Only")
    args = ["--bad"] if case == "arguments" else []
    run = subprocess.run(["/bin/bash", str(root / "MEGALODON.command"), *args], cwd=tmp_path,
                         env={"HOME": str(tmp_path), "EXPECTED": str(root),
                              "CHOICE": choice},
                         capture_output=True, text=True, timeout=10)
    assert run.returncode == (0 if case in ("prepared", "support", "cancel") else 2)
    assert run.stdout == {"prepared": "dashboard", "support": "support"}.get(case, "")
    if case == "missing":
        assert "Start-MEGALODON-Evaluation.command" in run.stderr
