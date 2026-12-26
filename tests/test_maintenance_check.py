"""No native package database, operating system registry or installer is used."""

from contextlib import nullcontext
from io import BytesIO
import json
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from megalodon import maintenance_check as check

TARGET = ("noble", "demo-bin", "amd64", "demo", "1:2.0-1")
RECORD = "demo-bin\tamd64\tinstall ok installed\tdemo\t1:2.0-1\t1:2.0-1+b1\n"


@pytest.fixture
def local(monkeypatch):
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(check.execution_boundary, "require_effects_allowed", lambda: None)
    monkeypatch.setattr(check, "open", lambda *args: BytesIO(b'ID=ubuntu\nVERSION_CODENAME="noble"\n'), raising=False)
    query = MagicMock(return_value=RECORD)
    monkeypatch.setattr(check, "_installed", query)
    return query


def test_exact_source_only(local, capsys):
    assert check.main(["ubuntu", *TARGET]) == 0
    row = json.loads(capsys.readouterr().out)
    local.assert_called_once_with("demo-bin", "amd64")
    assert row["state"] == "VERIFIED"
    assert row["binary_version"] != row["observed_source_version"]
    assert row["restart"] == row["remediation"] == "UNKNOWN"


@pytest.mark.parametrize("record", [
    None, RECORD * 2, RECORD.rstrip(), RECORD.replace("amd64", "arm64"),
    RECORD.replace("demo-bin", "different"), RECORD.replace("installed", "unpacked"),
    RECORD.replace("\tdemo\t", "\tother\t"), RECORD.replace("2.0", "bad/value"),
])
def test_no_partial_verification(local, record):
    local.return_value = record
    assert check.ubuntu(*TARGET)["state"] == "UNKNOWN"


def test_backport_and_newer_build_do_not_resolve_applicability(local):
    for version in ("0.9~backport", "3.0"):
        local.return_value = RECORD.replace("1:2.0-1", version)
        assert check.ubuntu(*TARGET)["state"] == "REVIEW_REQUIRED"


def test_invalid_input_release_or_fence_blocks_reader(local, monkeypatch, capsys):
    assert check.ubuntu("jammy", *TARGET[1:])["state"] == "UNKNOWN"
    for name in ("*", "--help", "a/b", "a\n", "a" * 97):
        assert check.ubuntu("noble", name, *TARGET[2:])["state"] == "UNKNOWN"
    monkeypatch.setattr(check.execution_boundary, "require_effects_allowed",
                        MagicMock(side_effect=check.execution_boundary.Stage0Denied()))
    for args in (["windows"], ["ubuntu", *TARGET]):
        assert check.main(args) == 1
        assert json.loads(capsys.readouterr().out)["state"] == "DENY"
    local.assert_not_called()


def test_only_fixed_read_command(monkeypatch):
    from megalodon import ubuntu_checks

    process = MagicMock()
    launch = MagicMock(return_value=nullcontext(process))
    monkeypatch.setattr(check.subprocess, "Popen", launch)
    monkeypatch.setattr(ubuntu_checks, "_read", lambda p: None)
    process.poll.return_value = None
    assert check._installed("demo-bin", "amd64") is None
    args, options = launch.call_args
    assert args[0][:2] == ["/usr/bin/dpkg-query", "--show"]
    assert args[0][-2:] == ["--", "demo-bin:amd64"]
    assert not options.get("shell") and options["cwd"] == "/"
    process.kill.assert_called_once()


def test_windows_build_only(local, monkeypatch):
    registry = SimpleNamespace(HKEY_LOCAL_MACHINE=1, KEY_READ=2, KEY_WOW64_64KEY=4, REG_SZ=1, REG_DWORD=4,
                               OpenKey=MagicMock(return_value=nullcontext("key")))
    values = {"CurrentBuildNumber": ("12345", 1), "UBR": (678, 4)}
    registry.QueryValueEx = lambda _, name: values[name]
    monkeypatch.setitem(sys.modules, "winreg", registry)
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="win32",
                        getwindowsversion=lambda: SimpleNamespace(build=12345)))
    assert check.windows()["build"] == "12345.678"
    assert registry.OpenKey.call_args.args[-1] == 6
    assert check.windows()["state"] == "REVIEW_REQUIRED"
    values["CurrentBuildNumber"] = ("99999", 1)
    assert check.windows()["state"] == "UNKNOWN"
    local.assert_not_called()


@pytest.mark.parametrize("record", [b"ID=debian\nVERSION_CODENAME=noble", b"ID=ubuntu\n" * 1024,
                                    b"ID=ubuntu\nVERSION_CODENAME=noble\nID=other"])
def test_invalid_os_metadata_stops_before_query(local, monkeypatch, record):
    monkeypatch.setattr(check, "open", lambda *args: BytesIO(record))
    assert check.ubuntu(*TARGET)["state"] == "UNKNOWN"
    local.assert_not_called()


def test_unavailable_sources_do_not_leak_errors(local, capsys):
    local.side_effect = OSError("private path")
    for args in (["ubuntu", *TARGET], ["windows"]):
        assert check.main(args) == 1
        output = capsys.readouterr().out
        assert "private path" not in output
        assert json.loads(output)["state"] == "UNKNOWN"
