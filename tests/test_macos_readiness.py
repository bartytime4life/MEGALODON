"""Mac readiness catalog, closed metadata receipt and request admission."""
import base64
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import stat
import sys
from threading import Thread
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from megalodon import dashboard, execution_boundary, macos_readiness as mac
from megalodon.dashboard_macos import CATALOG, macos_setup, MACOS_JS


def test_only_mac_receives_catalog():
    assert macos_setup("linux") == macos_setup("win32") == macos_setup("<script>") == ""
    html = macos_setup("darwin")
    assert "Check Mac software" in html and "Not seen does not mean not installed" in html
    assert tuple(row[0] for row in CATALOG) == mac.TOOL_IDS
    assert all(f'macos-presence-{key}"' in html and url in html for key, _, _, url in CATALOG)
    assert html.count('rel="noopener noreferrer"') == len(CATALOG) + 2
    assert "innerHTML" not in MACOS_JS and "X-Megalodon-Check" in MACOS_JS


def test_presence_checks_both_fixed_prefixes_and_never_returns_paths(monkeypatch):
    calls = []

    def fake_stat(path):
        calls.append(path)
        if path == "/usr/local/bin/brew":
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o755)
        raise FileNotFoundError

    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", fake_stat)
        assert mac._presence("brew", (), ()) == "found"
    assert calls == ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]


def test_presence_unknown_on_unreadable_and_not_seen_on_absence(monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(side_effect=PermissionError))
        assert mac._presence("brew", (), ()) == "unknown"
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(side_effect=FileNotFoundError))
        assert mac._presence("brew", (), ()) == "not_seen"
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644)))
        assert mac._presence("brew", (), ()) == "not_seen"


def test_bundle_presence_is_directory_only(monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.os, "stat", Mock(return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)))
        assert mac._presence(None, (), ("/Applications/Wireshark.app",)) == "found"
        assert mac._presence("brew", (), ()) == "not_seen"


def test_mac_report_closed_and_cache(monkeypatch):
    probe = Mock(return_value="not_seen")
    monkeypatch.setattr(mac, "_presence", probe)
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.sys, "platform", "darwin")
        scoped.setattr(mac.platform, "mac_ver", lambda: ("26.6.2", (), "arm64"))
        scoped.setattr(mac.platform, "machine", lambda: "arm64")
        scoped.setattr(mac.platform, "python_version", lambda: "3.12.10")
        checks = mac.MacOSChecks()
        first = checks.snapshot()
        assert checks.snapshot() == first
    receipt = json.loads(first)
    assert set(receipt) == {"schema", "macos_version", "process_arch", "python_version", "sqlite_version", "tools"}
    assert receipt["process_arch"] == "arm64" and receipt["macos_version"] == "26.6.2"
    assert [x["id"] for x in receipt["tools"]] == list(mac.TOOL_IDS)
    assert all(x["presence"] == "not_seen" for x in receipt["tools"])
    assert probe.call_count == len(mac.TOOL_IDS) and len(first) <= mac.MAX_BYTES
    assert b"/Applications" not in first and b"/opt/homebrew" not in first


def test_non_mac_and_stage0_refuse_before_probes(monkeypatch):
    probe = Mock(side_effect=AssertionError("unexpected observation"))
    monkeypatch.setattr(mac, "_presence", probe)
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.sys, "platform", "linux")
        with pytest.raises(ValueError):
            mac.report()
    with monkeypatch.context() as scoped:
        scoped.setattr(mac.sys, "platform", "darwin")
        scoped.setattr(mac, "require_effects_allowed", Mock(side_effect=execution_boundary.Stage0Denied))
        with pytest.raises(execution_boundary.Stage0Denied):
            mac.MacOSChecks().snapshot()
    probe.assert_not_called()


def test_http_endpoint_requires_sign_in_header_fixed_route(monkeypatch):
    collector = SimpleNamespace(snapshot=Mock(return_value=b'{"fixture":true}'))
    handler = type("MacReadinessHandler", (dashboard.DashboardHandler,), {
        "macos_checks": collector, "http_read_password": "fixture-password",
    })
    with monkeypatch.context() as scoped:
        scoped.setattr(dashboard.sys, "platform", "darwin")
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(path="/api/macos-readiness", *, headers=None):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                conn.request("GET", path, headers=headers or {})
                response = conn.getresponse()
                body = response.read()
                return response.status, body
            finally:
                conn.close()

        auth = {"Authorization": "Basic " + base64.b64encode(b"megalodon:fixture-password").decode()}
        explicit = {**auth, "X-Megalodon-Check": "1"}
        try:
            assert request(headers={"X-Megalodon-Check": "1"})[0] == 401
            assert request(headers=auth)[0] == 403
            assert request("/api/macos-readiness?tool=brew", headers=explicit)[0] == 400
            collector.snapshot.assert_not_called()
            assert request(headers=explicit) == (200, b'{"fixture":true}')
            collector.snapshot.assert_called_once()
            handler.http_read_password = None
            assert request(headers={"X-Megalodon-Check": "1"})[0] == 403
            assert collector.snapshot.call_count == 1
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=4)


@pytest.mark.skipif(sys.platform != "darwin", reason="requires real macOS metadata")
def test_native_mac_fixed_location_metadata():
    report = json.loads(mac.MacOSChecks().snapshot())
    assert report["schema"] == mac.SCHEMA
    assert report["macos_version"] != "unknown"
    assert report["process_arch"] in {"arm64", "x86_64"}
    assert all(row["presence"] in mac.STATUSES for row in report["tools"])
    from megalodon.dashboard_assets import INDEX_HTML
    assert "Prepare your Mac" in INDEX_HTML
