"""Launcher-only presentation, receipt checks, and signed-in Mac HTTP boundary."""
import base64
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import sqlite3
from threading import Thread
from unittest.mock import Mock

import pytest

from megalodon import dashboard
from megalodon.dashboard_macos import MACOS_JS
from megalodon.dashboard_macos_sample import sample_html

SINCE = datetime(2025, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def store():
    source = Mock()
    source.summary.return_value = dict(events=13, detections=0, actions=0, high_or_critical=0)
    source.ingestion_runs.return_value = [dict(
        run_id=1, receipt_version=3, source="sample", status="completed",
        failure_code=None, termination_reason="source_exhausted", processed_count=13,
        detection_count=0, action_count=0, started_at="2025-01-01T01:00:00+00:00",
        finished_at="2025-01-01T01:00:01+00:00",
    )]
    return source


def test_mac_surface_keeps_update_review_in_finder_and_excludes_linux_tools(store):
    html = sample_html(store, SINCE)
    assert "Update MEGALODON</strong> in the Finder app" in html
    assert "Homebrew tools already installed on this Mac" in html
    assert "Live monitoring off" in html and "Check Mac software" in html
    rendered = (html + MACOS_JS).casefold()
    for name in ("linux", "nftables", "iptables", "systemd", "apt-get", "ubuntu-update", "pkexec"):
        assert name not in rendered


def test_counts_come_from_the_checked_store(store):
    store.ingestion_runs.return_value[0].update(detection_count=3, action_count=3)
    store.summary.return_value.update(detections=3, actions=3, high_or_critical=1)
    html = sample_html(store, SINCE)
    store.ingestion_runs.assert_called_once_with(limit=2)
    assert 'id="sample-detections">3<' in html and 'id="sample-actions">3<' in html
    assert 'id="sample-events">13<' in html and '2025-01-01 01:00:01 UTC' in html
    assert "Ingestion receipt" in html and "Live monitoring off" in html


@pytest.mark.parametrize("patch", [
    {"source": "jsonl"}, {"status": "running"}, {"status": "failed"}, {"failure_code": "INVALID"},
    {"receipt_version": 2}, {"run_id": True}, {"termination_reason": "event_limit"},
    {"started_at": "2024-12-31T23:59:59+00:00"}, {"finished_at": "2025-01-01T00:00:00+00:00"},
    {"started_at": "invalid-private-text"}, {"finished_at": "9999-01-01T00:00:00+00:00"},
    {"processed_count": 12}, {"action_count": False}, {"detection_count": 1},
])
def test_other_sources_partial_or_mismatched_receipts_never_report_success(store, patch):
    store.ingestion_runs.return_value[0].update(patch)
    html = sample_html(store, SINCE)
    assert "Sample totals unavailable" in html and "invalid-private-text" not in html
    assert 'id="sample-events"' not in html and 'id="sample-detections"' not in html
    assert 'id="macos-check"' in html


@pytest.mark.parametrize("fault", ["missing", "multiple", "unreadable", "schema", "bool", "missing-key",
                                   "invalid-severity", "other-count", "unpaired", "oversized"])
def test_unverified_totals_are_never_zero_filled(store, fault):
    runs = store.ingestion_runs.return_value
    if fault == "missing":
        runs.clear()
    elif fault == "multiple":
        runs.append(dict(runs[0], source="jsonl"))
    elif fault == "unreadable":
        store.summary.side_effect = sqlite3.Error("invalid-private-text")
    elif fault == "schema":
        store.ingestion_runs.side_effect = dashboard.StorageSchemaError("invalid-private-text")
    elif fault == "bool":
        store.summary.return_value["detections"] = False
    elif fault == "missing-key":
        del runs[0]["action_count"]
    elif fault == "invalid-severity":
        store.summary.return_value["high_or_critical"] = 1
    elif fault == "other-count":
        store.summary.return_value["events"] = runs[0]["processed_count"] = 12
    elif fault == "unpaired":
        store.summary.return_value.update(detections=3, actions=2)
        runs[0].update(detection_count=3, action_count=2)
    elif fault == "oversized":
        store.summary.return_value["actions"] = runs[0]["action_count"] = 10**50
        store.summary.return_value["detections"] = runs[0]["detection_count"] = 10**50
    html = sample_html(store, SINCE)
    assert "Sample totals unavailable" in html and "invalid-private-text" not in html
    assert 'id="sample-actions"' not in html and 'id="sample-detections"' not in html


@pytest.mark.parametrize("platform,opts", [
    ("linux", {}), ("darwin", {"require_sign_in": False}), ("darwin", {"inspect_tools": True}),
    ("darwin", {"companion_config": object()}), ("darwin", {"macos_sample_since": True}),
    ("darwin", {"macos_sample_since": SINCE.replace(tzinfo=None)}),
])
def test_invalid_launch_never_binds(monkeypatch, store, platform, opts):
    factory = Mock()
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard.sys, "platform", platform)
    with pytest.raises(ValueError, match="Mac sample"):
        dashboard.serve(store, "127.0.0.1", 8797, **{"require_sign_in": True, "macos_sample_since": SINCE, **opts})
    factory.assert_not_called()
    store.summary.assert_not_called()


def test_only_the_launcher_uses_the_compact_page_and_rejects_actions(monkeypatch, store):
    factory = Mock()
    monkeypatch.setattr(dashboard, "ThreadingHTTPServer", factory)
    monkeypatch.setattr(dashboard, "_show_http_read_password", lambda _: None)
    monkeypatch.setattr(dashboard.sys, "platform", "darwin")
    dashboard.serve(store, "127.0.0.1", 8797, require_sign_in=True)
    ordinary = factory.call_args.args[1]
    dashboard.serve(store, "127.0.0.1", 8798, require_sign_in=True, macos_sample_since=SINCE)
    sample = factory.call_args.args[1]
    assert ordinary.macos_sample_since is None and ordinary.javascript != sample.javascript
    assert ordinary.sign_in_page == dashboard.SIGNIN_HTML.encode()
    assert sample.javascript == MACOS_JS.encode() and b"/api/operations" not in sample.javascript
    assert b"Temporary password" in sample.sign_in_page and b"HUD password" not in sample.sign_in_page
    assert b"Show password" in sample.sign_in_page and b"Terminal" in sample.sign_in_page
    sample.http_read_password = "fixture-only"
    auth = {"Authorization": "Basic " + base64.b64encode(b"megalodon:fixture-only").decode()}
    with ThreadingHTTPServer(("127.0.0.1", 0), sample) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(path, headers=None, method="GET"):
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                conn.request(method, path, headers=headers or {})
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()

        try:
            assert request("/")[0] == 303
            assert request("/assets/dashboard.js")[0] == 401
            store.ingestion_runs.assert_not_called()
            status, page = request("/", auth)
            assert status == 200 and b'id="sample-events">13<' in page
            assert b'Prepare your Mac' in page and b'Ingestion receipt' in page
            assert request("/assets/dashboard.js", auth) == (200, MACOS_JS.encode())
            assert request("/api/macos-readiness", auth)[0] == 403
            assert request("/api/operations", auth)[0] == 403
            assert request("/api/storage/history", auth)[0] == 403
            status, body = request("/api/support-config", auth, "POST")
            assert status == 403 and json.loads(body) == {"error": "read-only Mac sample"}
        finally:
            server.shutdown()
            thread.join(timeout=4)
