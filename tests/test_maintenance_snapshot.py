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
    monkeypatch.setattr(snap.windows_components, "memory", lambda: [16777216])
    monkeypatch.setattr(snap.windows_components, "applications", lambda: [False, [["Example", "A & B", "1", "Machine", "64"]]])
    monkeypatch.setattr(snap.windows_components, "devices", lambda: [True, [["Net", "Demo", "?", "?", "?", "STARTED"]]])
    return data


def test_minimal_one_shot(machine, capsys):
    assert snap.main(["--device", "Desk01"]) == 0
    raw = capsys.readouterr().out
    assert "12345678-" not in raw and "VERIFIED" not in raw and len(raw) < 32768
    rows = json.loads(raw)["checks"]
    assert len(rows) == 12 and all(r[0] == "PASS" for r in rows.values())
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


def test_basic_skips_inventory(machine, monkeypatch):
    monkeypatch.setattr(snap.windows_components, "applications", lambda: pytest.fail("extended reader"))
    data = snap.snapshot("Lab", basic=True)
    assert data["schema"] == "megalodon-maintenance-1" and len(data["checks"]) == 9


def test_app_views_bounds_and_minimization(monkeypatch):
    import sys
    from contextlib import nullcontext

    w = snap.windows_components
    monkeypatch.setattr(w.execution_boundary, "require_effects_allowed", lambda: None)
    fake = SimpleNamespace(HKEY_LOCAL_MACHINE=0, HKEY_CURRENT_USER=1, KEY_READ=1,
                           KEY_WOW64_64KEY=2, KEY_WOW64_32KEY=4,
                           OpenKey=lambda root, name, reserved, flags: nullcontext(name),
                           QueryInfoKey=lambda parent: (5,), EnumKey=lambda parent, i: i)
    monkeypatch.setitem(sys.modules, "winreg", fake)

    def read(key, field):
        return {"DisplayName": ["Demo", "DEMO", "Demo", "a@b", r"C:\Users\name"][key],
                "Publisher": "Demo, Inc.", "DisplayVersion": "1" if key < 2 else "2"}[field]

    monkeypatch.setattr(w, "_reader", lambda: read)
    partial, rows = w.applications()
    assert partial and len(rows) == 6 and {r[-1] for r in rows} == {"32", "64", "Shared"}
    assert "Users" not in str(rows) and "@" not in str(rows)
    fake.QueryInfoKey = lambda parent: (2000,)
    monkeypatch.setattr(w, "_reader", lambda: lambda key, field: str(key))
    partial, rows = w.applications()
    assert partial and len(rows) == 512
    monkeypatch.setattr(w, "time", SimpleNamespace(monotonic=MagicMock(side_effect=[0, 3])))
    assert w.applications() == [True, []]


def test_devices_minimized_and_closed(monkeypatch):
    import sys

    w = snap.windows_components
    monkeypatch.setattr(w.execution_boundary, "require_effects_allowed", lambda: None)
    close, destroy = MagicMock(), MagicMock()
    monkeypatch.setitem(sys.modules, "winreg", SimpleNamespace(CloseKey=close))
    monkeypatch.setattr(w.ct, "get_last_error", lambda: 259, raising=False)
    monkeypatch.setattr(w, "_reader", lambda: lambda key, field: {
        "DriverVersion": "1.0", "ProviderName": "Demo", "DriverDate": "1/1/2020"}[field])

    def prop(handle, ref, index, kind, buf, size, needed):
        kind._obj.value = 1
        buf.value = {7: "Display", 0: "Sample GPU"}[index]
        return True

    def status(flags, problem, instance, reserved):
        flags._obj.value = 0x400
        problem._obj.value = 22
        return 0

    monkeypatch.setattr(w, "_bindings", lambda: (lambda *args: 42, destroy,
                        lambda handle, i, ref: i == 0, prop, lambda *args: 77, status))
    assert w.devices() == [False, [["Display", "Sample GPU", "Demo", "1.0", "1/1/2020", "DISABLED"]]]
    close.assert_called_once_with(77)
    destroy.assert_called_once_with(42)


def test_windows_empty_native_set(monkeypatch):
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows native ABI only")
    w = snap.windows_components
    monkeypatch.setattr(w.execution_boundary, "require_effects_allowed", lambda: None)
    empty = w._bind(w._library("setupapi.dll"), "SetupDiCreateDeviceInfoList", w._P, w._P, w._P)
    _, *bindings = w._bindings()
    monkeypatch.setattr(w, "_bindings", lambda: (lambda *args: empty(None, None), *bindings))
    assert w.devices() == [False, []]
    assert w.ct.sizeof(w._Info) == (32 if w.ct.sizeof(w._P) == 8 else 28)
