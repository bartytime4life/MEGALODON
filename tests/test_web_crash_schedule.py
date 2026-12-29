"""The scheduled web server crash check: this machine's logs, kept for `megalodon report` and the HUD's Host checks
panel, alerting only on findings the last run lacked.

Every log line here is made up, in the shapes nginx and the kernel write.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import json
import os

import pytest

from megalodon import cli, results
from megalodon import host_checks_view as hcv
from megalodon import schedule as sc
from megalodon import security_report as sr
from megalodon import web_crash_review as wcr
from megalodon.validation import ValidationError


def nginx(at, pid, signal=11):
    return f"{at:%Y/%m/%d %H:%M:%S} [alert] 1200#1200: worker process {pid} exited on signal {signal} (core dumped)\n"


def kernel_iso(at, pid, comm="nginx"):
    return (f"{at:%Y-%m-%dT%H:%M:%S}.000000+00:00 web kernel: {comm}[{pid}]: segfault at 0 ip 000055d0 sp 00007ffd "
            f"error 4 in {comm}[55d0+1000]\n")


@pytest.fixture
def scheduled(tmp_path, monkeypatch):
    """Run `web-crashes check --alert` as the scheduler does, on one error log written fresh for each run."""
    monkeypatch.setenv("HOME", str(tmp_path))
    log = tmp_path / "error.log"
    sent = []
    monkeypatch.setattr(cli, "_host_alert", lambda _a, findings, *_r: sent.append(
        [(f["rule_id"], f["techniques"], f["detail"]) for f in findings]))

    def run(*lines, extra=()):
        log.write_text("".join(lines))
        with pytest.raises(SystemExit) as exit_:
            cli.entry(["web-crashes", "check", "--alert", "--log", str(log), *extra])
        return exit_.value.code

    return type("Run", (), dict(run=staticmethod(run), sent=sent, log=log))


def test_the_scheduled_check_is_kept_and_alerts_each_finding_once(scheduled, capsys):
    now = datetime.now().replace(microsecond=0)
    first = nginx(now - timedelta(minutes=30), 5001)
    assert scheduled.run(first) == 1
    assert [[rule for rule, _, _ in batch] for batch in scheduled.sent] == [["WEB_WORKER_CRASH"]]
    assert scheduled.sent[0][0][1] == ["T1190"], "alerts carry the finding's techniques"
    record = results.latest()["web-crashes"]
    assert record["exit_code"] == 1 and record["findings"] == 1
    capsys.readouterr()
    # The next hour reads the same crash again: listed, not sent again. A burst is new, and is sent.
    assert scheduled.run(first) == 1
    assert len(scheduled.sent) == 1
    burst = [nginx(now - timedelta(minutes=5, seconds=-n), 6000 + n) for n in range(3)]
    assert scheduled.run(first, *burst) == 1
    assert [rule for rule, _, _ in scheduled.sent[1]] == ["WEB_CRASH_REPEAT"]


def test_a_run_whose_alert_failed_does_not_hide_its_findings_next_time(scheduled, monkeypatch, capsys):
    line = nginx(datetime.now() - timedelta(minutes=10), 5001)
    monkeypatch.setattr(cli, "_host_alert", lambda *_a: cli._ALERTS_UNAVAILABLE)
    assert scheduled.run(line) == 2
    assert results.latest()["web-crashes"]["exit_code"] == 2
    sent = []
    monkeypatch.setattr(cli, "_host_alert", lambda _a, findings, *_r: sent.append(len(findings)))
    assert scheduled.run(line) == 1
    assert sent == [1]


def test_crashes_older_than_the_window_are_counted_but_not_reported(scheduled, capsys):
    old = nginx(datetime.now() - timedelta(hours=30), 5001)
    assert scheduled.run(old) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == [] and report["crashes_before_since"] == 1 and report["fault_crashes"] == 0
    assert scheduled.run(old, extra=("--hours", "48")) == 1


def test_nginx_and_the_kernel_logging_one_crash_count_once_across_logs(tmp_path):
    now = datetime(2026, 12, 17, 12, 0, 0)
    logs = {"/var/log/nginx/error.log": [nginx(now, 5001)], "/var/log/kern.log": [kernel_iso(now, 5001)]}
    report = wcr.check(list(logs), hours=24, now=now + timedelta(minutes=5), installed=lambda: ["nginx"],
                       read=lambda path: (line.encode() for line in logs[path]))
    assert report["fault_crashes"] == 1 and report["logs_read"] == list(logs) and report["gaps"] == []
    assert report["schema"] == wcr.CHECK_SCHEMA and report["findings"][0]["location"] == "nginx workers"


def test_an_unreadable_log_is_a_gap_that_says_root_and_never_all_clear():
    def read(path):
        raise ValidationError("web log cannot be opened: Permission denied (reading web logs usually needs "
                              "membership in the adm group)")
        yield b""                       # a generator, like read_lines

    report = wcr.check(["/var/log/nginx/error.log"], hours=24, installed=lambda: ["nginx"], read=read)
    assert report["findings"] == [] and report["logs_read"] == []
    [gap] = report["gaps"]
    assert gap.startswith("/var/log/nginx/error.log could not be read") and sr.ROOT_GAP.search(gap)


def test_a_web_server_with_no_log_found_is_a_gap_and_no_web_server_is_not():
    report = wcr.check(["/var/log/kern.log"], hours=24, installed=lambda: ["nginx"], read=lambda _p: iter(()))
    assert "nginx is installed" in report["gaps"][0]
    assert wcr.check(["/var/log/kern.log"], hours=24, installed=lambda: [], read=lambda _p: iter(()))["gaps"] == []
    assert wcr.check([], hours=24, installed=lambda: ["nginx"], named=True)["gaps"] == [], \
        "logs named by hand are what the operator chose to read"


def test_default_logs_take_the_rotated_copy_only_when_recent(tmp_path):
    folder = tmp_path / "nginx"
    folder.mkdir()
    current, rotated = folder / "error.log", folder / "error.log.1"
    current.write_text("")
    rotated.write_text("")
    now = rotated.stat().st_mtime + 3600
    kernel, messages = tmp_path / "kern.log", tmp_path / "messages"
    messages.write_text("")
    found = wcr.default_logs(24, now=now, logs=(str(current), str(kernel)), fallback=str(messages))
    assert found == [str(rotated), str(current), str(messages)], "messages stands in where kern.log is missing"
    os.utime(rotated, (now - 30 * 3600, now - 30 * 3600))
    assert wcr.default_logs(24, now=now, logs=(str(current),), fallback=str(messages)) == [str(current)]


def test_a_log_given_with_input_is_reviewed_but_not_kept(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    log = tmp_path / "error.log"
    log.write_text(nginx(datetime.now(), 5001))
    with pytest.raises(SystemExit) as exit_:
        cli.main(["web-crashes", "--input", str(log)])
    assert exit_.value.code in (0, None)
    assert "web-crashes" not in results.latest()
    with pytest.raises(SystemExit) as exit_:
        cli.main(["web-crashes"])
    assert exit_.value.code == 2 and "web-crashes check" in capsys.readouterr().err


def test_the_report_and_host_checks_panel_show_it(scheduled, capsys):
    scheduled.run(nginx(datetime.now() - timedelta(minutes=10), 5001))
    finding = results.latest()["web-crashes"]["result"]["findings"][0]
    assert sr._where(finding) == "nginx workers"
    assert sr._meaning("web-crashes", "WEB_WORKER_CRASH") == wcr.RULES["WEB_WORKER_CRASH"][-1]
    report = sr.build()
    [view] = [c for c in report["checks"] if c["check"] == "web-crashes"]
    assert view["status"] == "findings" and view["title"] == "Web server crashes"
    panel = hcv.project(report)
    [card] = [c for c in panel["checks"] if c["check"] == "web-crashes"]
    assert card["status"] == "findings" and card["findings"][0]["rule_id"] == "WEB_WORKER_CRASH"
    assert card["findings"][0]["command"] == "megalodon web-crashes check"


def test_the_crash_check_runs_hourly_with_alerts():
    job = next(job for job in sc.JOBS if job.name == "web-crashes")
    assert job.command == ("web-crashes", "check", "--alert")
    assert (job.cron, job.interval, job.root_only) == ("37 * * * *", 3600, False)
    assert job.cron not in {other.cron for other in sc.JOBS if other is not job}


@pytest.mark.parametrize("text", [
    "plain words, not a log\n" * 20, "\x00\x01\x02\n",
    '203.0.113.9 - - [29/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"\n' * 20])
def test_a_file_that_is_no_error_log_is_a_gap_and_not_a_quiet_server(tmp_path, text):
    log = tmp_path / "wrong.log"
    log.write_text(text)
    good = tmp_path / "error.log"
    now = datetime.now().replace(microsecond=0)
    good.write_text(f"{now:%Y/%m/%d %H:%M:%S} [error] 9#9: *1 open() failed\n  continued text\n")
    report = wcr.check([str(log), str(good)], hours=24, installed=lambda: [], named=True)
    assert report["findings"] == [] and len(report["gaps"]) == 1
    assert str(log) in report["gaps"][0] and "was not understood" in report["gaps"][0]
    assert "was not understood" in wcr.review(wcr.read_lines(str(log)), source="x")["not_understood"]
    assert wcr.review(wcr.read_lines(str(good)), source="x")["not_understood"] is None


@pytest.mark.parametrize("line", [
    "2026/12/29 10:00:00 [notice] 1#1: signal process started",
    "[Tue Dec 29 10:00:00.123456 2026] [mpm_event:notice] [pid 1:tid 2] AH00489: Apache configured",
    "-- No entries --", "-- Boot 0123456789abcdef0123456789abcdef --",
    "[Tue Dec 29 10:00:00 2026] [notice] caught SIGTERM", "Dec 29 10:00:00 web kernel: usb 1-1: new device",
    "Dec  9 10:00:00 web dhclient[5]: bound", "2026-12-29T10:00:00.123456+00:00 web kernel: usb 1-1: new device"])
def test_an_ordinary_line_of_each_log_read_is_a_known_form(line):
    assert wcr.review([line.encode() + b"\n"], source="x")["not_understood"] is None


def test_an_empty_error_log_is_not_a_wrong_one(tmp_path):
    log = tmp_path / "error.log"
    log.write_text("")
    assert wcr.check([str(log)], hours=24, installed=lambda: [], named=True)["gaps"] == []
