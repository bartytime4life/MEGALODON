"""Web server worker crashes: WEB_WORKER_CRASH and WEB_CRASH_REPEAT.

Every line here is made up. The shapes are the ones nginx, Apache httpd and the Linux kernel write for a worker that
ends on a signal; no real crash or exploit was recorded.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import json

import pytest

from megalodon import cli
from megalodon import web_crash_review as wcr

NOW = datetime(2026, 12, 15, 12, 0, 0)


def nginx(at, pid, signal=11):
    return f"{at:%Y/%m/%d %H:%M:%S} [alert] 1200#1200: worker process {pid} exited on signal {signal} (core dumped)\n"


def apache(at, pid, name="Segmentation fault", signal=11):
    return (f"[{at:%a %b %d %H:%M:%S}.123456 {at:%Y}] [core:notice] [pid 900:tid 1] AH00051: child pid {pid} "
            f"exit signal {name} ({signal}), possible coredump in /etc/apache2\n")


def kernel_iso(at, pid, comm="nginx"):
    return (f"{at:%Y-%m-%dT%H:%M:%S}.000000+00:00 web kernel: {comm}[{pid}]: segfault at 0 ip 000055d0 sp 00007ffd "
            f"error 4 in {comm}[55d0+1000]\n")


def run(lines, reference=NOW + timedelta(hours=1)):
    return wcr.review([line.encode() for line in lines], source="test", reference=reference)


def rules(report):
    return [finding["rule_id"] for finding in report["findings"]]


def test_one_nginx_crash_is_medium():
    report = run([nginx(NOW, 5001)])
    assert rules(report) == ["WEB_WORKER_CRASH"]
    finding = report["findings"][0]
    assert finding["severity"] == "MEDIUM" and finding["server"] == "nginx"
    assert finding["evidence"]["signal"] == "SIGSEGV" and finding["evidence"]["worker_pid"] == "5001"
    assert report["fault_crashes"] == 1


def test_three_crashes_within_ten_minutes_repeat():
    report = run([nginx(NOW + timedelta(minutes=3 * n), 5000 + n) for n in range(3)])
    assert rules(report) == ["WEB_CRASH_REPEAT", "WEB_WORKER_CRASH"]
    repeat = report["findings"][0]
    assert repeat["severity"] == "HIGH" and repeat["evidence"]["crashes_in_window"] == 3
    assert report["findings"][1]["crashes"] == 3 and report["findings"][1]["evidence"]["crashes"] == 3


def test_crashes_spread_out_do_not_repeat():
    report = run([nginx(NOW + timedelta(minutes=6 * n), 5000 + n) for n in range(3)])
    assert "WEB_CRASH_REPEAT" not in rules(report)


def test_kill_and_stop_signals_are_not_faults():
    report = run([nginx(NOW, 5001, 9), nginx(NOW, 5002, 15), apache(NOW, 6001, "Killed", 9)])
    assert report["fault_crashes"] == 0 and report["findings"] == []


def test_apache_and_abort():
    report = run([apache(NOW, 6001), apache(NOW + timedelta(seconds=30), 6002, "Aborted", 6),
                  apache(NOW + timedelta(seconds=60), 6003, "Bus error", 7)])
    assert rules(report) == ["WEB_CRASH_REPEAT", "WEB_WORKER_CRASH"]
    assert report["findings"][0]["server"] == "apache2"
    assert report["crashes_by_signal"] == {"SIGABRT": 1, "SIGBUS": 1, "SIGSEGV": 1}


def test_kernel_lines_and_duplicates_count_once():
    # nginx and the kernel both log the same worker's crash: it is one crash.
    report = run([kernel_iso(NOW, 5001), nginx(NOW, 5001), kernel_iso(NOW, 7001, comm="httpd")])
    assert report["fault_crashes"] == 2
    assert report["crashes_by_source"] == {"kernel log": 2}
    assert {f["server"] for f in report["findings"]} == {"nginx", "apache2"}


def test_classic_syslog_gets_the_reference_year_and_other_programs_are_ignored():
    lines = [f"Dec 15 12:00:0{n} web kernel: [1234.5678] nginx[{8000 + n}]: segfault at 10 ip 1 sp 2 error 6\n"
             for n in range(3)]
    lines.append("Dec 15 12:00:05 web kernel: [1234.9] python3[9000]: segfault at 0 ip 1 sp 2 error 4\n")
    lines.append("Dec 15 12:00:06 web kernel: traps: nginx[8100] general protection fault ip:1 sp:2 error:0\n")
    report = run(lines, reference=datetime(2027, 1, 2))
    assert report["fault_crashes"] == 4
    assert report["first_crash"].startswith("2026-12-15")
    assert "WEB_CRASH_REPEAT" in rules(report)


def test_cooldown_makes_one_finding_per_hour():
    lines = [nginx(NOW + timedelta(minutes=minutes), 5000 + minutes) for minutes in (0, 20, 40, 80)]
    report = run(lines)
    crash = [f for f in report["findings"] if f["rule_id"] == "WEB_WORKER_CRASH"]
    assert len(crash) == 2 and crash[0]["crashes"] == 3


def test_limits_say_a_clean_log_proves_nothing():
    report = run(["2026/12/15 12:00:00 [notice] 1200#1200: signal process started\n"])
    assert report["findings"] == [] and report["lines_read"] == 1
    assert any("No crashes does not mean no attack" in limit for limit in report["limits"])


def test_cli_exit_codes(tmp_path, capsys):
    log = tmp_path / "error.log"
    log.write_text("".join(nginx(NOW + timedelta(seconds=n), 5000 + n) for n in range(3)))
    with pytest.raises(SystemExit) as exit_:
        cli.main(["web-crashes", "--input", str(log)])
    assert exit_.value.code == 1
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "megalodon-web-crash-review-v1"
    log.write_text(nginx(NOW, 5001))
    with pytest.raises(SystemExit) as exit_:
        cli.main(["web-crashes", "--input", str(log)])
    assert exit_.value.code in (0, None)
    capsys.readouterr()
    with pytest.raises(SystemExit) as exit_:
        cli.main(["web-crashes", "--input", str(tmp_path / "missing.log")])
    assert exit_.value.code == 2


def test_impossible_dates_are_skipped():
    # Found by the parser fuzzer: a month 42 ended the review with ValueError.
    report = run(["2026-42-17T06:00:04.000000+00:00 web kernel: traps: httpd[6002] general protection fault ip:1\n",
                  "2026/02/30 12:00:00 [alert] 1#1: worker process 5 exited on signal 11\n"])
    assert report["fault_crashes"] == 0 and report["lines_read"] == 2


def test_a_process_number_used_again_later_is_a_new_crash():
    # Codex review on #1614: one pid, two hours apart (reboot or wrap), is two workers.
    report = run([nginx(NOW + timedelta(hours=2 * n), 5001) for n in range(3)], reference=NOW + timedelta(hours=6))
    assert report["fault_crashes"] == 3
    assert [f["rule_id"] for f in report["findings"]] == ["WEB_WORKER_CRASH"] * 3


def test_out_of_order_lines_are_put_in_time_order():
    # Codex review on #1614: 12:00, 11:40, 11:20 are 20 minutes apart each, not a burst.
    report = run([nginx(NOW - timedelta(minutes=20 * n), 5000 + n) for n in range(3)])
    assert "WEB_CRASH_REPEAT" not in rules(report)
    report = run([nginx(NOW - timedelta(minutes=3 * n), 5000 + n) for n in range(3)])
    repeat = [f for f in report["findings"] if f["rule_id"] == "WEB_CRASH_REPEAT"]
    assert repeat and repeat[0]["evidence"]["span_seconds"] == 360


def test_huge_numbers_are_skipped_not_fatal():
    # Codex review on #1614: a 5,000-digit signal would pass the 8 KiB line limit and overflow int() conversion.
    digits = "1" * 5000
    report = run([f"2026/12/15 12:00:00 [alert] 1#1: worker process 5 exited on signal {digits}\n",
                  f"[Tue Dec 15 12:00:00 2026] [core:notice] AH00051: child pid 6 exit signal Segmentation fault "
                  f"({digits})\n"])
    assert report["fault_crashes"] == 0 and report["lines_read"] == 2
