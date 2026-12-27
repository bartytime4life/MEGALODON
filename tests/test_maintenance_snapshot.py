"""Deterministic Windows observations without reading a test host."""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from megalodon import maintenance_snapshot as snap


@pytest.fixture
def machine(monkeypatch):
    monkeypatch.setattr(snap.execution_boundary, "require_effects_allowed", lambda: None)
    version = SimpleNamespace(product_type=1, build=22631)
    monkeypatch.setattr(snap, "sys", SimpleNamespace(platform="win32", getwindowsversion=lambda: version))
    monkeypatch.setattr(snap, "_stamp", lambda: "2026-01-02T02:03:04Z")
    monkeypatch.setattr(snap.maintenance_check, "windows", lambda: {"build": "22631.1234"})
    monkeypatch.setattr(snap.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(snap.platform, "win32_edition", lambda: "Professional")
    monkeypatch.setattr(snap, "_registry", lambda path, names: ["Example CPU" if "Central" in path else "1.4"])
    monkeypatch.setattr(snap, "_restart", lambda: ["PRESENT"])
    monkeypatch.setattr(snap, "_display", lambda: [["Example GPU", "1.2.3.4"]])
    raw = b"1\r\n2026-01-01T01:02:03|12345678-1234-1234-1234-123456789abc|3|1|4|KB1234567\r\n"
    monkeypatch.setattr(snap.windows_history, "_read", MagicMock(return_value=raw))
    data = {
        "board": dict(manufacturer="Example", model="Sample", revision="Rev 1.xx", comparison="AMBIGUOUS"),
        "defender": dict(intelligence_version="1.2.3.4", last_updated_utc="2026-01-01T02:00:00Z"),
        "store": dict(packages=[dict(family="Example.Tools_123456789abcd", version="1.0.0.0")], truncated=False),
    }
    collect = MagicMock(side_effect=lambda name: dict(state="REVIEW_REQUIRED", **data[name]))
    monkeypatch.setattr(snap.windows_inventory, "collect", collect)
    return data


def test_minimal_one_shot(machine, capsys):
    assert snap.main(["--device", "Desk01"]) == 0
    raw = capsys.readouterr().out
    assert "12345678-" not in raw and "VERIFIED" not in raw and len(raw) < 32768
    rows = json.loads(raw)["checks"]
    assert len(rows) == 9 and all(r[0] == "PASS" for r in rows.values())
    assert rows["history"][1][1][0][-1] == "FAILED"
    assert rows["board"][1][-1] == "AMBIGUOUS"
    assert snap.windows_inventory.collect.call_count == 3
    snap.windows_history._read.assert_called_once_with()


def test_partial_report(machine, monkeypatch):
    machine["store"]["packages"] *= 2
    monkeypatch.setattr(snap, "_restart", MagicMock(side_effect=PermissionError("private")))
    monkeypatch.setattr(snap, "_history", MagicMock(side_effect=ValueError("private")))
    checks = snap.snapshot("Desk01")["checks"]
    assert checks["store"] == ["UNKNOWN", None]
    assert checks["history"] == ["FAIL", None]
    assert checks["restart"] == ["UNAVAILABLE", None]
    assert checks["defender"][0] == "PASS" and "private" not in str(checks)


def test_save_never_overwrites(machine, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    args = ["--device", "Lab", "--save"]
    assert snap.main(args) == 0
    output, = tmp_path.iterdir()
    data = output.read_bytes()
    assert json.loads(data)["device"] == "Lab"
    with pytest.raises(SystemExit):
        snap.main(args)
    assert output.read_bytes() == data


def test_refuse_before_read(machine, monkeypatch):
    with pytest.raises(ValueError):
        snap.snapshot("private/path")
    snap.sys.getwindowsversion().product_type = 3
    with pytest.raises(ValueError):
        snap.snapshot("Desk")
    monkeypatch.setattr(snap.execution_boundary, "require_effects_allowed",
                        MagicMock(side_effect=snap.execution_boundary.Stage0Denied()))
    with pytest.raises(snap.execution_boundary.Stage0Denied):
        snap.snapshot("Desk")
    snap.windows_inventory.collect.assert_not_called()
