"""Host check results on the HUD Findings page: projected from `megalodon report`, read-only, strictly validated.

All results are synthetic: kept check records written into a temporary results folder.
"""
from __future__ import annotations

from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
from threading import Event, Thread

import pytest

from megalodon.dashboard_refresh import REVIEW_HELPERS_JS
from megalodon import clock_quality, host_checks_view, results, security_report
from megalodon.dashboard import DashboardHandler
from megalodon.dashboard_assets import DASHBOARD_CSS, DASHBOARD_JS, INDEX_HTML
from megalodon.dashboard_host_checks import HOST_CHECKS_JS

NOW = "2026-12-17T18:00:00Z"
BEACON = dict(rule_id="BEACON_COMB", severity="MEDIUM", technique="T1071", techniques=["T1071"],
              src="192.168.1.50", dst="203.0.113.9", port=443, location="192.168.1.50 -> 203.0.113.9:443",
              summary="20 contacts from 192.168.1.50 to 203.0.113.9:443 keep a ~1 min rhythm (95% of gaps on the comb)",
              interval_rule_sees=False, why_interval_rule_misses=["jitter about 25%"])


def _report(tmp_path, monkeypatch, kept):
    folder = tmp_path / "results"
    for check, (result, code) in kept.items():
        results.keep(check, result, code, folder=folder, now=NOW)
    monkeypatch.setattr(security_report, "_live_states", lambda system, runner=None: {})
    from datetime import datetime, timezone
    return security_report.build(folder=folder, system=False, now=datetime(2026, 12, 17, 18, 30, tzinfo=timezone.utc))


@pytest.fixture
def views(tmp_path, monkeypatch):
    monkeypatch.setattr(clock_quality, "read_intervals", lambda *args: None)     # never this machine's own clock log
    beacon = _report(tmp_path / "a", monkeypatch, {
        "rhythm": (dict(findings=[BEACON], gaps=[]), 1),
        "clock": (dict(findings=[], gaps=[]), 0),
        "tpm": (None, 2)})
    clean = _report(tmp_path / "b", monkeypatch, {"rhythm": (dict(findings=[], gaps=[]), 0)})
    rooted = dict(beacon, root_schedule=dict(jobs=["rhythm"], command="sudo megalodon report"),
                  verdict="elsewhere", headline="Root runs this machine's checks (1 jobs).")
    from datetime import datetime
    moment = datetime.fromisoformat(NOW).timestamp()
    monkeypatch.setattr(clock_quality, "read_intervals",
                        lambda *args: [{"from": moment - 60, "to": moment + 60, "quality": "stepped"}])
    uncertain = _report(tmp_path / "c", monkeypatch, {"rhythm": (dict(findings=[BEACON], gaps=[]), 1)})
    said = "The attacked service, /usr/sbin/nginx (listening on 0.0.0.0:443), has a security fix waiting: libssl3."
    attacked = dict(clean, incident_gap=None, incidents=[
        dict(incident="3f9c2a", severity="HIGH", rules=["BRUTE_FORCE", "bad rule"], last=NOW,
             weakness=dict(state="fix_waiting", text=said), choices=[dict(command="megalodon timeline show 3f9c2a")],
             stage=dict(furthest="running code", text=["Furthest sign: running code here.", "Incident 4a0d1b may be the same."])),
        dict(incident="4a0d1b", severity="HIGH", rules=["BRUTE_FORCE"], last=NOW, choices=[],
             weakness=dict(state="not_named", text=None))])
    fixes = dict(counts=dict(still_present=3, cannot_tell=0, fixed=1), more=0, waiting="Not installed yet: curl, vim.", items=[
        dict(outcome="still_present", name="openssl", cves="CVE-2026-0001", before="libssl3 1 (a)", after="libssl3 2 (b)",
             reason="the fix is installed, but /usr/sbin/nginx (pid 300) still runs the old code: restart it"),
        dict(outcome="fixed", name="wget", cves=None, reason="wget 2 installed", before="wget 1 (a)", after="wget 2 (b)"),
        dict(outcome="safe", name="x", reason="x", before="x", after="x")])
    repaired = dict(clean, checks=[dict(c, fixes=fixes) if c["check"] == "rhythm" else c for c in clean["checks"]])
    rank = dict(services=[
        dict(service="Jupyter", port=8888, severity="HIGH", sources=["doors", "vulns"], targeted_this_week=True,
             reasons=["lets a stranger in without a password", "attackers reached or tried this service recently"],
             close="Require a token, or bind it to localhost")],
        partial=True, missing=["vulns (run `megalodon vulns check`)"],
        note="Context only: this ranks what the doors and vulns checks already found. It blocks nothing.")
    return dict(repaired=host_checks_view.project(repaired), attacked=host_checks_view.project(attacked), uncertain=host_checks_view.project(uncertain), beacon=host_checks_view.project(beacon), clean=host_checks_view.project(clean),
                rooted=host_checks_view.project(rooted), exposed=host_checks_view.project(clean, exposure=rank))


def test_projection_lists_the_rhythm_finding_first_and_stays_bounded(views):
    view = views["beacon"]
    assert view["schema"] == "megalodon-host-checks-v1" and view["action_authority"] == "none"
    first = view["checks"][0]
    assert first["check"] == "rhythm" and first["status"] == "findings" and first["finding_count"] == 1
    finding = first["findings"][0]
    assert finding["rule_id"] == "BEACON_COMB" and finding["severity"] == "MEDIUM"
    assert finding["command"] and "megalodon rhythm check" in finding["command"]
    statuses = {c["check"]: c["status"] for c in view["checks"]}
    assert statuses["clock"] == "clean" and statuses["tpm"] == "error" and statuses["persistence"] == "never_run"
    assert view["verdict"] == "review" and view["counts"]["MEDIUM"] == 1
    assert all(len(c["findings"]) <= host_checks_view.MAX_FINDINGS for c in view["checks"])
    assert len(json.dumps(view)) < 262_144


def test_projection_carries_the_clock_labels_of_the_report(views):
    view = views["uncertain"]
    rhythm = view["checks"][0]
    assert rhythm["check"] == "rhythm" and rhythm["clock_quality"] == "stepped"
    assert rhythm["findings"][0]["clock_quality"] == "stepped" and rhythm["findings"][0]["recorded_at"] == NOW
    assert view["clock_quality"] == dict(stepped=1, unsynchronized=0, unknown=0, synchronized=0)
    assert next(c for c in view["checks"] if c["check"] == "persistence")["clock_quality"] is None     # never ran
    # A label changes nothing else, and without a clock log nothing is labelled.
    plain = views["beacon"]
    assert view["counts"] == plain["counts"] and view["verdict"] == plain["verdict"]
    assert plain["clock_quality"] is None and plain["checks"][0]["findings"][0]["clock_quality"] is None
    assert views["rooted"]["clock_quality"] is None


def test_an_unrecognised_clock_label_is_unknown_never_trusted():
    finding = dict(rule_id="X", severity="HIGH", clock_quality="perfect", recorded_at="yesterday")
    view = host_checks_view.project(dict(checks=[dict(check="rhythm", status="findings", findings=[finding],
                                                      clock_quality=["synchronized"])], clock_quality={"stepped": -1}))
    shown = view["checks"][0]
    assert shown["clock_quality"] == "unknown" and shown["findings"][0]["clock_quality"] == "unknown"
    assert shown["findings"][0]["recorded_at"] is None and set(view["clock_quality"].values()) == {0}


def test_projection_carries_incidents_in_the_reports_order_with_the_weakness(views):
    first, second = views["attacked"]["incidents"]
    assert first["incident"] == "3f9c2a" and first["rules"] == ["BRUTE_FORCE"]
    assert first["weakness"] == "fix_waiting" and "libssl3" in first["weakness_text"]
    assert (second["weakness"], second["weakness_text"], second["command"]) == ("not_named", None, None)
    assert (first["stage"], first["stage_text"]) == (
        "running code", "Furthest sign: running code here. Incident 4a0d1b may be the same.")
    assert (second["stage"], second["stage_text"]) == (None, None)
    for forged in (dict(furthest="won", text=["x"]), dict(furthest="taking"), dict(furthest="taking", text="x"), 7):
        [shown] = host_checks_view.project(dict(incidents=[dict(incident="3f9c2a", stage=forged)]))["incidents"]
        assert shown["stage"] is None
    # Context: the verdict and counts are the report's own.
    assert views["attacked"]["verdict"] == views["clean"]["verdict"]
    assert views["attacked"]["counts"] == views["clean"]["counts"]
    many = host_checks_view.project(dict(incidents=[dict(incident=f"{n:06x}") for n in range(9)] + [
        dict(incident="<b>"), None], incident_gap="x"))
    assert len(many["incidents"]) == host_checks_view.MAX_INCIDENTS and many["more_incidents"] == 4
    # A state without its words, or words without a known state, is not shown as knowledge.
    for forged in (dict(state="fix_waiting"), dict(state="safe", text="x"), dict(state="not_named", text="x"), 7):
        [shown] = host_checks_view.project(dict(incidents=[dict(incident="3f9c2a", weakness=forged)]))["incidents"]
        assert (shown["weakness"], shown["weakness_text"]) == ("not_named", None)
    rooted = host_checks_view.project(dict(incidents=[dict(incident="3f9c2a")], root_schedule=dict(command="x")))
    assert rooted["incidents"] == [] and rooted["more_incidents"] == 0


def test_a_root_schedule_hides_this_accounts_older_results(views):
    rooted = views["rooted"]
    assert rooted["verdict"] == "elsewhere" and rooted["checks"] == [] and rooted["root_report"] == "sudo megalodon report"
    assert "BEACON_COMB" not in json.dumps(rooted) and set(rooted["counts"].values()) == {0}
    assert views["beacon"]["root_report"] is None


def test_projection_refuses_inconsistent_or_hostile_report_values():
    report = dict(verdict="block-everything", headline="x\u2028y" * 500, counts={"HIGH": -3}, coverage={},
                  checks=[dict(check="../etc", status="findings"),
                          dict(check="rhythm", title="Rhythm", status="findings", findings=[]),
                          dict(check="clock", title="Clock", status="clean",
                               findings=[dict(rule_id="X", severity="HIGH")])])
    view = host_checks_view.project(report, generated_at=NOW)
    assert view["verdict"] == "gaps" and view["counts"]["HIGH"] == 0
    assert "\u2028" not in view["headline"] and len(view["headline"]) <= 300
    assert [c["check"] for c in view["checks"]] == ["clock", "rhythm"]
    assert all(c["status"] == "error" and c["findings"] == [] for c in view["checks"])


def test_snapshot_builds_in_the_background_once_per_ttl():
    calls, release = [], Event()

    def build():
        calls.append(1)
        release.wait(5)
        return dict(schema=host_checks_view.SCHEMA, state="ready")

    clock = [0.0]
    checks = host_checks_view.HostChecks(build, ttl=120, monotonic=lambda: clock[0])
    assert checks.snapshot() == dict(schema=host_checks_view.SCHEMA, state="pending", action_authority="none")
    assert checks.snapshot()["state"] == "pending" and len(calls) == 1     # one refresh at a time
    release.set()
    for _ in range(100):
        if checks._value is not None:
            break
        Event().wait(0.02)
    assert checks.snapshot()["state"] == "ready" and len(calls) == 1
    clock[0] = 121
    checks.snapshot()
    assert len(calls) == 2


def test_a_failing_build_reports_unavailable():
    def broken():
        raise OSError("no results")
    checks = host_checks_view.HostChecks(broken)
    checks._refresh()
    assert checks.snapshot()["state"] == "unavailable"


def test_http_requires_the_check_header_and_local_hud_mode():
    class Fixed:
        def snapshot(self):
            return dict(schema=host_checks_view.SCHEMA, state="pending", action_authority="none")

    results_ = {}
    for name, provider in (("local", Fixed()), ("served", None)):
        handler = type(f"TestHostChecks{name}", (DashboardHandler,), {"host_checks": provider})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def get(path, headers):
                connection = HTTPConnection(*server.server_address)
                connection.request("GET", path, headers=headers)
                response = connection.getresponse()
                out = response.status, response.read()
                connection.close()
                return out
            results_[name] = (get("/api/host-checks", {}), get("/api/host-checks?x=1", {"X-Megalodon-Check": "1"}),
                              get("/api/host-checks", {"X-Megalodon-Check": "1"}))
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    local, served = results_["local"], results_["served"]
    assert local[0][0] == 403 and local[1][0] == 400
    assert local[2][0] == 200 and json.loads(local[2][1])["state"] == "pending"
    assert served[2][0] == 403


def test_panel_is_in_the_findings_workbench_and_read_only():
    assert INDEX_HTML.count('id="fw-host-checks"') == 1
    workbench = INDEX_HTML.split('id="findings-workbench"', 1)[1]
    assert 'id="fw-host-checks-body"' in workbench
    assert "#fw-host-checks" in DASHBOARD_CSS and "renderHostChecks" in DASHBOARD_JS
    for forbidden in ("innerHTML", "setInterval", "method:'POST'", "localStorage"):
        assert forbidden not in HOST_CHECKS_JS
    assert HOST_CHECKS_JS.count("fetch(") == 1     # the one GET
    assert "'/api/host-checks'" in HOST_CHECKS_JS
    # Polls reconcile by key, so a card the operator closed stays closed and focus stays put.
    assert "stableReview(renderHostChecks)" in HOST_CHECKS_JS
    assert DASHBOARD_JS.index("function stableReview") < DASHBOARD_JS.index("function renderHostChecks")


def test_panel_renders_projected_reports_and_rejects_forged_payloads(views):
    if not shutil.which("node"):
        pytest.skip("Node unavailable")
    pending = dict(schema=host_checks_view.SCHEMA, state="pending", action_authority="none")
    completed = subprocess.run([shutil.which("node"), str(Path(__file__).with_name("host_checks_browser.cjs"))],
                               input=json.dumps(dict(code=REVIEW_HELPERS_JS + HOST_CHECKS_JS, pending=pending, **views)),
                               text=True, capture_output=True, timeout=20)
    assert completed.returncode == 0, completed.stderr + completed.stdout
