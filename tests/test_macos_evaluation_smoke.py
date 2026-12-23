"""Exercise the hosted smoke's response checks without a terminal or listener."""
from unittest.mock import Mock, call

import pytest

from megalodon.dashboard_macos import MACOS_JS, macos_setup

SUMMARY = b'{"events":13,"detections":0,"actions":0,"high_or_critical":0}'
PAGE = b"""MEGALODON
<h1 id="mac-sample-title">Synthetic sample</h1>Live monitoring off
<b id="sample-events">13</b><b id="sample-detections">0</b><b id="sample-actions">0</b>
<script src="/assets/dashboard.js"></script>""" + macos_setup("darwin").encode()
SCRIPT = MACOS_JS.encode()


@pytest.mark.parametrize(("summary", "page", "script", "error"), [
    (SUMMARY, PAGE, SCRIPT, None),
    (b"invalid", PAGE, SCRIPT, "SUMMARY"),
    (SUMMARY.replace(b"13", b"12"), PAGE, SCRIPT, "SUMMARY"),
    (SUMMARY.replace(b":0", b":false"), PAGE, SCRIPT, "SUMMARY"),
    (SUMMARY, b"MEGALODON Prepare your Mac", SCRIPT, "HTML"),
    (SUMMARY, PAGE.replace(b">13<", b">130<"), SCRIPT, "SAMPLE_FIELD"),
    (SUMMARY, PAGE + b'<b id="sample-actions">0</b>', SCRIPT, "SAMPLE_FIELD"),
    (SUMMARY, PAGE, b"", "SAMPLE_SCRIPT"),
    (SUMMARY, PAGE, SCRIPT + b"/api/operations", "SAMPLE_SCRIPT"),
    (SUMMARY, PAGE, SCRIPT + b"/api/storage/history", "SAMPLE_SCRIPT"),
])
def test_sample_smoke(monkeypatch, summary, page, script, error):
    pytest.importorskip("pty")
    from tools import macos_evaluation_smoke as smoke

    request = Mock(side_effect=[(401, b""), (200, summary), (200, page), (200, script)])
    monkeypatch.setattr(smoke, "request", request)
    if error:
        with pytest.raises(RuntimeError) as failure:
            smoke.check_sample("fixture")
        assert str(failure.value) == "MACOS_LAUNCHER:" + error
    else:
        smoke.check_sample("fixture")
        assert request.call_args_list == [
            call("/api/summary"), call("/api/summary", "fixture"),
            call("/", "fixture"), call("/assets/dashboard.js", "fixture"),
        ]
