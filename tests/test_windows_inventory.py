"""Fixed synthetic observations, including native PowerShell formatting on Windows."""

from contextlib import nullcontext
import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from megalodon import maintenance_check, windows_history, windows_inventory as inventory

FAMILY = "Example.Demo_123456789abcd"
BOARD = ("Demo Systems", "Model 100", "Rev 1.2")
STAMP = b"1.234.567.0|2025-01-01T12:00:00Z\r\n"


@pytest.fixture
def reader(monkeypatch):
    monkeypatch.setattr(inventory, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(inventory.execution_boundary, "require_effects_allowed", lambda: None)
    read = MagicMock(return_value=STAMP)
    monkeypatch.setattr(windows_history, "_read", read)
    return read


def invoke(capsys, *args):
    code = maintenance_check.main(["windows", *args])
    record = json.loads(capsys.readouterr().out)
    assert record["restart"] == record["remediation"] == "UNKNOWN"
    assert code == (0 if record["state"] == "REVIEW_REQUIRED" else 1)
    return record


def test_defender_age_is_not_protection_or_update_status(reader, capsys):
    record = invoke(capsys, "--defender")
    reader.assert_called_once_with("defender")
    assert record["intelligence_version"] == "1.234.567.0"
    assert record["age_hours"] > 0
    assert record["freshness"] == record["protection"] == record["update_available"] == "UNKNOWN"


@pytest.mark.parametrize("value", [b"", b"private", STAMP * 2, STAMP.replace(b"2025", b"2999"),
                                   STAMP.replace(b"2025", b"1601"), STAMP.replace(b"1.234.567.0", b"0.0.0.0")])
def test_defender_refuses_invalid_metadata(reader, capsys, value):
    reader.return_value = value
    assert invoke(capsys, "--defender")["state"] == "UNKNOWN"


def test_store_one_extra_record_signals_limit(reader, capsys):
    reader.return_value = ("129\n" + "".join(f"App{i}_123456789abcd|1.0.0.0\n" for i in range(129))).encode()
    record = invoke(capsys, "--store")
    reader.assert_called_once_with("store")
    assert record["truncated"] and len(record["packages"]) == 128
    assert set(record["packages"][0]) == {"family", "version"}
    assert record["update_available"] == "UNKNOWN"
    reader.return_value = b"0\r\n"
    assert invoke(capsys, "--store")["packages"] == []


@pytest.mark.parametrize("value", [b"1\n", b"-1", b"1\nprivate/path|1.0.0.0", b"1\n" + b"a" * 16384,
                                   f"1\n{FAMILY}|1.2.65536.4".encode(), b"0\nprivate\n"])
def test_store_bad_rows_are_withheld(reader, capsys, value):
    reader.return_value = value
    result = invoke(capsys, "--store")
    assert result["state"] == "UNKNOWN" and "private" not in str(result)


@pytest.fixture
def registry(monkeypatch, reader):
    values = dict(zip(("BaseBoardManufacturer", "BaseBoardProduct", "BaseBoardVersion"), BOARD, strict=True))
    registry = SimpleNamespace(HKEY_LOCAL_MACHINE=1, KEY_READ=2, KEY_WOW64_64KEY=4, REG_SZ=1,
                               OpenKey=MagicMock(return_value=nullcontext("key")),
                               QueryValueEx=lambda _, name: (values[name], 1))
    monkeypatch.setitem(sys.modules, "winreg", registry)
    return registry, values


def test_board_record_is_never_firmware_approval(registry, reader, capsys):
    reg, values = registry
    assert invoke(capsys, "--board")["comparison"] == "NOT_COMPARED"
    assert reg.OpenKey.call_args.args[2:] == (0, 6)
    result = invoke(capsys, "--compare-board", *BOARD, "Guide-1")
    assert result["comparison"] == "EXACT_TEXT_MATCH" and result["compatibility"] == "UNKNOWN"
    for index in range(3):
        altered = list(BOARD)
        altered[index] += "X"
        assert invoke(capsys, "--compare-board", *altered, "Guide-2")["comparison"] == "MISMATCH"
    values["BaseBoardVersion"] = "Rev 1.xx"
    assert invoke(capsys, "--compare-board", *BOARD[:2], "Rev 1.xx", "Guide-1")["comparison"] == "AMBIGUOUS"
    values["BaseBoardVersion"] = "To Be Filled By O.E.M."
    assert invoke(capsys, "--board")["state"] == "UNKNOWN"
    reader.assert_not_called()


def test_gate_timeout_and_flag_isolation(reader, monkeypatch, capsys):
    with pytest.raises(SystemExit):
        maintenance_check.main(["windows", "--defender", "--store"])
    with pytest.raises(SystemExit):
        maintenance_check.main(["windows", "--store", "--replacement", "KB1234567"])
    reader.assert_not_called()
    reader.side_effect = subprocess.TimeoutExpired("private", 12)
    result = invoke(capsys, "--store")
    assert result["state"] == "UNKNOWN" and "private" not in str(result)
    reader.reset_mock()
    monkeypatch.setattr(inventory.execution_boundary, "require_effects_allowed",
                        MagicMock(side_effect=inventory.execution_boundary.Stage0Denied()))
    for flag in ("--defender", "--store", "--board"):
        assert invoke(capsys, flag)["state"] == "DENY"
    reader.assert_not_called()


@pytest.mark.skipif(sys.platform != "win32", reason="Requires native Windows PowerShell")
def test_native_inventory_projection(monkeypatch, capsys):
    # Only the local data sources are replaced. Do not access real inventories.
    defender = inventory._DEFENDER.replace(r"Defender\Get-MpComputerStatus", """[pscustomobject]@{
        AntivirusSignatureLastUpdated=[datetime]::UtcNow.AddDays(-1)
        AntivirusSignatureVersion='1.234.567.0'
    }""")
    store = inventory._STORE.replace(r"Appx\Get-AppxPackage -PackageTypeFilter Main", """@(
        [pscustomobject]@{SignatureKind='Store';PackageFamilyName='Example.Demo_123456789abcd';Version='1.0.0.0'}
        [pscustomobject]@{SignatureKind='Developer';PackageFamilyName='private';Version='2.0.0.0'}
    )""")
    assert "Get-MpComputerStatus" not in defender and "Get-AppxPackage" not in store
    monkeypatch.setattr(inventory, "_DEFENDER", defender)
    monkeypatch.setattr(inventory, "_STORE", store)
    assert invoke(capsys, "--defender")["intelligence_version"] == "1.234.567.0"
    assert invoke(capsys, "--store")["packages"] == [{"family": FAMILY, "version": "1.0.0.0"}]
