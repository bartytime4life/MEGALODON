"""Only synthetic CLI output, never invoke an installed tool or model."""

import os
import subprocess
from types import SimpleNamespace

import pytest

from megalodon import ubuntu_checks as checks


OLLAMA = "/usr/local/bin/ollama"
HEADER = "NAME  ID  SIZE  MODIFIED\n"
ROW = "  a7e33c9e82f6  7.5 GB  4 days ago\n"
LIST = HEADER + "qwen3:8b" + ROW + "qwen-local-fast:16k" + ROW + "unknown:other" + ROW


@pytest.fixture
def terminal(monkeypatch):
    calls = []
    monkeypatch.setattr(checks.local_install, "_require_supported_user", lambda: None)
    monkeypatch.setattr(checks.ubuntu_update, "is_ubuntu", lambda: True)
    tty = SimpleNamespace(isatty=lambda: True)
    monkeypatch.setattr(checks, "sys", SimpleNamespace(stdin=tty, stdout=tty))
    monkeypatch.setattr(os, "isatty", lambda fd: fd == 2)
    monkeypatch.setattr(os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(checks.shutil, "which", lambda name, path: OLLAMA if name == "ollama" else None)
    monkeypatch.setattr(checks.Path, "exists", lambda self: True)
    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("unexpected prompt"))

    def run(argv, **options):
        calls.append(argv)
        return LIST if argv == (OLLAMA, "list") else "example\033[31m"

    monkeypatch.setattr(checks, "_run", run)
    return calls


@pytest.mark.parametrize("answer", ["", "n", "yes", "qwen3:8b"])
def test_no_download_by_default(terminal, monkeypatch, capsys, answer):
    monkeypatch.setattr("builtins.input", lambda _: answer)
    assert checks.verify_and_offer_models()
    assert terminal == [checks._DISK, checks._GPU, (OLLAMA, "--version"), (OLLAMA, "list"), (OLLAMA, "ps")]
    output = capsys.readouterr().out
    assert "pending" in output and "\033" not in output and "Model refresh skipped" in output
    assert all(name in output for name in checks._TOOLS)


def test_refresh_exact_installed_only(terminal, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "Y")
    assert checks.verify_and_offer_models()
    assert terminal[-3:] == [(OLLAMA, "list"), (OLLAMA, "pull", "qwen3:8b"), (OLLAMA, "list")]


def test_exact_tags_only():
    tags = ("qwen3:8b", "qwen3.8:latest", "qwen3-embedding:0.6b")
    listing = LIST + "".join(tag + ROW for tag in tags)
    assert checks._installed(listing) == tags
    assert not checks._installed(HEADER + "qwen3:8b:other" + ROW + "xqwen3:8b" + ROW)
    assert not checks._installed(HEADER + "qwen3:8b bad bad")
    assert not checks._installed(LIST + "\033")


@pytest.mark.parametrize("failure", ["initial", "removed", "pull", "after"])
def test_failed_checks_stop_downloads(terminal, monkeypatch, failure):
    results = iter(["ok", "ok", "ok", None if failure == "initial" else LIST, "ok",
                    "" if failure == "removed" else LIST, None if failure == "pull" else "", None])

    def run(argv, **options):
        terminal.append(argv)
        return next(results)

    monkeypatch.setattr(checks, "_run", run)
    if failure != "initial":
        monkeypatch.setattr("builtins.input", lambda _: "y")
    assert checks.verify_and_offer_models() is (failure == "initial")
    assert sum("pull" in args for args in terminal) == int(failure in ("pull", "after"))


def test_stage0_and_no_tty_stop_before_probes(terminal, monkeypatch):
    monkeypatch.setattr(checks.sys.stdin, "isatty", lambda: False)
    with pytest.raises(checks.local_install.InstallError):
        checks.verify_and_offer_models()
    monkeypatch.setattr(checks.execution_boundary, "_stage0_selected", True)
    with pytest.raises(checks.execution_boundary.Stage0Denied):
        checks.verify_and_offer_models()
    assert not terminal


def test_ollama_loopback_environment_and_timeout(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "https://invalid.example")
    monkeypatch.setenv("HTTP_PROXY", "https://invalid.example")

    def fake(argv, **kwargs):
        assert kwargs["env"] == {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OLLAMA_HOST": "127.0.0.1:11434"}
        assert kwargs["stdin"] == kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["cwd"] == "/" and not kwargs.get("shell")
        raise subprocess.TimeoutExpired(argv, 15)

    monkeypatch.setattr(subprocess, "Popen", fake)
    assert checks._run((OLLAMA, "list")) is None


def test_no_arbitrary_arguments(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected command"))
    for argv in ((OLLAMA, "pull", "other"), (OLLAMA, "run", "qwen3:8b"), ("/tmp/ollama", "list"),
                 ("/usr/bin/docker", "ps"), ("/usr/bin/sudo", "anything")):
        with pytest.raises(checks.local_install.InstallError):
            checks._run(argv)


def test_bound_output_before_rendering(monkeypatch):
    class Ready:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def register(self, *args):
            pass

        def select(self, timeout):
            return True

    monkeypatch.setattr(checks.selectors, "DefaultSelector", Ready)
    monkeypatch.setattr(checks, "os", SimpleNamespace(read=lambda fd, size: b"x" * size))
    process = SimpleNamespace(stdout=SimpleNamespace(fileno=lambda: 1234))
    assert checks._read(process) is None
