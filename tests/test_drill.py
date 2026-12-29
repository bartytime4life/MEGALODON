"""megalodon drill: every layer passes, broken layers are reported, alerts are exercised, nothing is left behind."""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from megalodon import drill, execution_boundary
from megalodon.alerts import AlertDestination, AlertSettings


def by_name(report):
    return {check["name"]: check for check in report["checks"]}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the ransomware check needs inotify")
def test_every_layer_passes_and_nothing_is_left_behind():
    before = set(Path(tempfile.gettempdir()).glob("megalodon-drill-*"))
    report = drill.run()
    checks = by_name(report)
    for name in ("network", "canary", "ransomware", "persistence", "binaries", "listeners", "ancestry"):
        assert checks[name]["status"] == "passed", checks[name]
    assert checks["network"]["observed"] == drill.NETWORK_RULES
    assert checks["alerts"]["status"] == "skipped"
    assert (report["passed"], report["failed"], report["skipped"]) == (7, 0, 1)
    assert set(Path(tempfile.gettempdir()).glob("megalodon-drill-*")) == before


def test_a_broken_layer_is_reported_and_the_rest_still_run(monkeypatch):
    def broken(work):
        raise RuntimeError("canary layer unavailable")
    monkeypatch.setattr(drill, "_canary", broken)
    monkeypatch.setattr(drill, "_ransomware", lambda work: (["RANSOMWARE_ENCRYPTION"], "partial"))
    checks = by_name(drill.run())
    assert checks["canary"]["status"] == "failed" and "canary layer unavailable" in checks["canary"]["detail"]
    assert checks["ransomware"]["status"] == "failed" and checks["ransomware"]["missing"] == ["RANSOM_NOTE"]
    assert checks["network"]["status"] == "passed" and checks["persistence"]["status"] == "passed"


def test_fixtures_only_runs_the_selected_checks_without_live_operations(monkeypatch):
    def refused(*_args, **_kwargs):
        pytest.fail("fixture profile reached a live operation")

    for name in ("_network", "_ransomware", "_listeners", "_ancestry", "_alerts"):
        monkeypatch.setattr(drill, name, refused)
    monkeypatch.setattr(drill.sqlite3, "connect", refused)
    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(socket, "getaddrinfo", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)
    before = set(Path(tempfile.gettempdir()).glob("megalodon-drill-*"))

    report = drill.run(fixtures_only=True)

    checks = by_name(report)
    assert report["profile"] == "fixtures_only"
    assert {name for name, result in checks.items() if result["status"] == "passed"} == {
        "network", "canary", "persistence", "binaries",
    }
    assert {name for name, result in checks.items() if result["status"] == "skipped"} == {
        "ransomware", "listeners", "ancestry", "alerts",
    }
    assert (report["passed"], report["failed"], report["skipped"]) == (4, 0, 4)
    assert checks["network"]["observed"] == drill.NETWORK_RULES
    assert "in memory" in checks["network"]["detail"]
    assert set(Path(tempfile.gettempdir()).glob("megalodon-drill-*")) == before


def test_drill_rejects_conflicting_or_invalid_profiles_before_setup(monkeypatch):
    def refused(*_args, **_kwargs):
        pytest.fail("invalid options reached fixture setup")

    monkeypatch.setattr(drill.tempfile, "TemporaryDirectory", refused)
    with pytest.raises(ValueError, match="invalid drill profile or alert settings"):
        drill.run(fixtures_only=True, alert_settings=AlertSettings())
    with pytest.raises(ValueError, match="invalid drill profile or alert settings"):
        drill.run(fixtures_only="true")


def test_drill_api_refuses_stage0_before_temporary_storage(monkeypatch):
    def refused(*_args, **_kwargs):
        pytest.fail("Stage 0 reached fixture setup")

    monkeypatch.setattr(execution_boundary, "_stage0_selected", False)
    monkeypatch.setattr(execution_boundary, "_effects_entered", False)
    monkeypatch.setattr(drill.tempfile, "TemporaryDirectory", refused)
    execution_boundary.select_stage0()
    with pytest.raises(execution_boundary.Stage0Denied, match=r"^STAGE0_OFFLINE_EFFECT_DENIED$"):
        drill.run(fixtures_only=True)
    with pytest.raises(execution_boundary.Stage0Denied, match=r"^STAGE0_OFFLINE_EFFECT_DENIED$"):
        drill.run(alert_settings=AlertSettings())


def test_cli_fixtures_only_exits_zero_and_rejects_alerts_before_settings(monkeypatch, capsys):
    from megalodon import cli, config

    def refused(*_args, **_kwargs):
        pytest.fail("fixture profile accessed alert settings")

    monkeypatch.setattr(config, "load_settings", refused)
    with pytest.raises(SystemExit) as result:
        cli.main(["drill", "--fixtures-only"])
    assert result.value.code == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["profile"] == "fixtures_only"
    assert "SKIPPED  listeners" in output.err
    with pytest.raises(SystemExit) as invalid:
        cli.main(["drill", "--fixtures-only", "--alerts"])
    assert invalid.value.code == 2
    assert capsys.readouterr().out == ""


def test_alerts_are_exercised_against_each_destination(tmp_path):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)
        settings = AlertSettings(destinations=(
            AlertDestination(name="siem", kind="syslog", host="127.0.0.1", port=listener.getsockname()[1]),
            AlertDestination(name="broken", kind="webhook", url_file=str(tmp_path / "missing.url"))))
        checks = by_name(drill.run(alert_settings=settings))
        assert listener.recvfrom(4096)[0].startswith(b"<")
    alerts = checks["alerts"]
    assert alerts["expected"] == ["broken", "siem"] and alerts["observed"] == ["siem"]
    assert alerts["status"] == "failed" and alerts["missing"] == ["broken"]
    assert by_name(drill.run(alert_settings=AlertSettings()))["alerts"]["status"] == "skipped"


def test_cli_exit_codes(monkeypatch, capsys):
    from megalodon.cli import main

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    monkeypatch.setattr(drill, "_ransomware", lambda work: (["RANSOMWARE_ENCRYPTION", "RANSOM_NOTE"], "stubbed"))
    assert code("drill") == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["failed"] == 0 and "PASSED   network" in out.err
    monkeypatch.setattr(drill, "_canary", lambda work: ([], "nothing reported"))
    assert code("drill") == 1
    assert "FAILED   canary" in capsys.readouterr().err


def test_cli_alerts_uses_the_selected_settings_without_running_the_drill(tmp_path, monkeypatch, capsys):
    from megalodon import cli

    settings = tmp_path / "selected.toml"
    settings.write_text('[alerts]\nenabled = true\n[[alerts.destination]]\n'
                        'name = "fixture"\nkind = "syslog"\nhost = "127.0.0.1"\n', encoding="utf-8")
    received = []

    def run(*, alert_settings, fixtures_only):
        received.append((alert_settings.enabled, alert_settings.destinations[0].name, fixtures_only))
        return {"checks": [], "failed": 0}

    monkeypatch.setattr(drill, "run", run)
    with pytest.raises(SystemExit) as result:
        cli.main(["drill", "--alerts", "--config", str(settings)])
    assert result.value.code == 0
    assert received == [(True, "fixture", False)]
    assert json.loads(capsys.readouterr().out)["failed"] == 0


@pytest.mark.parametrize("problem, reason", [(PermissionError(13, "x"), "may not run"),
                                             (subprocess.CalledProcessError(127, "x"), "exit code 127")])
def test_a_shell_that_cannot_be_copied_is_not_a_broken_detector(monkeypatch, tmp_path, problem, reason):
    def refused(*_args, **_kwargs):
        raise problem
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(drill, "_network", lambda work: (drill.NETWORK_RULES, ""))
    monkeypatch.setattr(drill, "_ransomware", lambda work: (["RANSOMWARE_ENCRYPTION", "RANSOM_NOTE"], ""))
    check = by_name(drill.run())["ancestry"]
    assert check["status"] == "skipped" and check["detail"].startswith("not testable here") and reason in check["detail"]


def test_the_copied_shell_is_called_sh(monkeypatch, tmp_path):
    """BusyBox does what its name says: called nginx, it answers `applet not found`."""
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **options: calls.append((argv[0], options["executable"])))
    drill._ancestry(tmp_path)
    assert calls == [("sh", str(tmp_path / "nginx"))]
