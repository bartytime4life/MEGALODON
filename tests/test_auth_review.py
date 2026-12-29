from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os

import pytest

from megalodon.auth_review import (
    _sudo_account, AuthReviewer, AuthReviewSettings, LOCAL_LOGIN_SERVICES, MAX_LINE_BYTES, read_lines, review,
)
from megalodon.validation import ValidationError

REF = datetime(2026, 11, 17, 23, 0, tzinfo=timezone.utc)
UTC = timezone.utc
ATTACKER = "203.0.113.5"


def run(lines, **kwargs):
    raw = [(line + "\n").encode() for line in lines]
    report, reviewer = review(raw, source="test", reference=REF, zone=UTC, **kwargs)
    return report, reviewer


def rules(report):
    return [item["rule_id"] for item in report["findings"]]


def ssh_fail(minute, second, user="root", ip=ATTACKER, pid=1000, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return (f"Nov 17 22:{minute:02d}:{second:02d} web sshd[{pid}]: Failed password for {who} "
            f"from {ip} port {40000 + second} ssh2")


def test_burst_then_success_is_the_critical_signal():
    lines = [ssh_fail(1, s * 5, pid=1000 + s) for s in range(6)]
    lines.append(f"Nov 17 22:03:00 web sshd[2000]: Accepted password for root from {ATTACKER} "
                 "port 50000 ssh2")
    report, _ = run(lines)
    assert rules(report) == ["AUTH_FAILURE_BURST", "AUTH_SUCCESS_AFTER_FAILURES"]
    critical = report["findings"][1]
    assert critical["severity"] == "CRITICAL"
    assert critical["evidence"]["prior_failures"] == 6
    assert critical["evidence"]["user"] == "root"
    assert report["observed"]["failed_logins"] == 6
    assert report["observed"]["successful_logins"] == 1
    assert report["top_failing_sources"] == [{"source": ATTACKER, "failures": 6}]


def test_a_few_typos_then_success_is_quiet():
    lines = [ssh_fail(1, 0, user="alice"), ssh_fail(1, 10, user="alice"),
             f"Nov 17 22:01:20 web sshd[3]: Accepted password for alice from {ATTACKER} port 1 ssh2"]
    report, _ = run(lines)
    assert report["findings"] == []


def test_invalid_user_pair_from_one_connection_counts_once():
    lines = []
    for i in range(5):
        lines.append(f"Nov 17 22:10:{i:02d} web sshd[{500 + i}]: Invalid user u{i} from {ATTACKER} port {i}")
        lines.append(ssh_fail(10, i, user=f"u{i}", pid=500 + i, invalid=True))
    report, _ = run(lines)
    assert report["observed"]["failed_logins"] == 5
    assert rules(report) == ["PASSWORD_SPRAY"]
    assert report["findings"][0]["evidence"]["distinct_users"] == 4
    assert report["findings"][0]["evidence"]["usernames_tried"] == ["u0", "u1", "u2", "u3"]


def test_repeat_guesses_on_one_connection_each_count():
    lines = [ssh_fail(20, s, pid=777) for s in range(6)]
    report, _ = run(lines)
    assert rules(report) == ["AUTH_FAILURE_BURST"]


def test_slow_failures_outside_window_do_not_burst():
    lines = [f"Nov 17 {h:02d}:00:00 web sshd[{h}]: Failed password for root from {ATTACKER} port 1 ssh2"
             for h in range(10, 20)]
    report, _ = run(lines)
    assert "AUTH_FAILURE_BURST" not in rules(report)


def test_cooldown_reports_a_long_attack_once_per_hour():
    lines = [ssh_fail(m, s, pid=m * 100 + s) for m in range(0, 30) for s in (0, 20, 40)]
    report, _ = run(lines)
    assert rules(report).count("AUTH_FAILURE_BURST") == 1


def test_sudo_failures_denials_and_account_changes():
    lines = [
        "Nov 17 22:30:00 web sudo:    alice : 3 incorrect password attempts ; TTY=pts/0 ; "
        "PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        "Nov 17 22:31:00 web sudo:      bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; "
        "USER=root ; COMMAND=/bin/bash",
        "Nov 17 22:32:00 web useradd[999]: new user: name=backdoor, UID=1002, GID=1002, "
        "home=/home/backdoor, shell=/bin/bash, from=/dev/pts/0",
        "Nov 17 22:32:05 web usermod[1000]: add 'backdoor' to group 'sudo'",
        "Nov 17 22:32:05 web usermod[1000]: add 'backdoor' to shadow group 'sudo'",
        "Nov 17 22:33:00 web gpasswd[1100]: user eve added by root to group docker",
        "Nov 17 22:34:00 web usermod[1200]: add 'carol' to group 'audio'",
    ]
    report, _ = run(lines)
    assert rules(report) == ["SUDO_FAILURES", "SUDO_DENIED", "ACCOUNT_CREATED",
                             "PRIVILEGE_GRANT", "PRIVILEGE_GRANT"]
    grants = [f["evidence"] for f in report["findings"] if f["rule_id"] == "PRIVILEGE_GRANT"]
    assert grants == [{"user": "backdoor", "group": "sudo"}, {"user": "eve", "group": "docker"}]
    assert report["findings"][2]["evidence"] == {"user": "backdoor", "uid": 1002}


def test_iso_and_journalctl_timestamps_and_ipv6_mapped():
    lines = [f"2026-11-17T22:4{i}:00.123456+00:00 web sshd[{i}]: Failed password for root from "
             f"::ffff:{ATTACKER} port 1 ssh2" for i in range(3)]
    lines += [f"2026-11-17T22:4{i}:30+0000 web sshd[{i}]: Failed password for root from "
              f"{ATTACKER} port 1 ssh2" for i in range(3)]
    report, _ = run(lines)
    assert rules(report) == ["AUTH_FAILURE_BURST"]
    assert report["findings"][0]["subject"] == ATTACKER
    assert report["window"]["start"].startswith("2026-11-17T22:40:00.123456")


def test_a_client_on_a_link_local_address_is_counted_by_that_address():
    """sshd names a link-local client with the interface it came in on, as glibc's getnameinfo() writes it."""
    near = "fe80::1c2b:3aff:fe4d:5e6f"
    lines = [f"Nov 17 22:01:0{i} web sshd[{900 + i}]: Invalid user admin from {near}%eth0 port {50000 + i}"
             for i in range(3)]
    lines += [ssh_fail(1, 10 + i, ip=f"{near}%eth0", pid=910 + i) for i in range(3)]
    lines.append(f"Nov 17 22:03:00 web sshd[920]: Accepted password for root from {near}%eth0 port 50100 ssh2")
    report, reviewer = run(lines)
    assert rules(report) == ["AUTH_FAILURE_BURST", "AUTH_SUCCESS_AFTER_FAILURES"]
    assert {f["subject"] for f in report["findings"]} == {near}
    assert reviewer.attacker_sources()[0][0] == near


@pytest.mark.parametrize("stamp", ["0001-01-01T00:00:00Z", "0001-01-01T00:00:00+14:00", "1969-12-31T23:59:59Z"])
def test_a_time_before_1970_is_an_invalid_timestamp_not_the_end_of_the_review(stamp):
    """Near the calendar's start, a window reaching back from the line falls outside it; no log is that old."""
    lines = [f"{stamp} web sshd[{i}]: Failed password for root from {ATTACKER} port 1 ssh2" for i in range(12)]
    report, _ = run(lines + [f"2026-11-17T22:4{i}:00Z web sshd[{i}]: Failed password for root from {ATTACKER} "
                             "port 1 ssh2" for i in range(6)])
    assert report["input"]["invalid_timestamps"] == 12 and rules(report) == ["AUTH_FAILURE_BURST"]


def test_a_line_dated_years_ahead_does_not_pull_the_lines_after_it_into_one_burst():
    """Times never go back within a read: a line earlier than the last is placed at the last one's time. One line
    dated years ahead then put every real line after it at that time, so six failures an hour apart were a burst."""
    lines = [f"2036-01-01T10:00:00Z web sshd[1]: Failed password for root from {ATTACKER} port 1 ssh2"]
    lines += [(REF - timedelta(hours=7 - h)).strftime("%Y-%m-%dT%H:%M:%SZ")
              + f" web sshd[{2 + h}]: Failed password for root from 198.51.100.7 port 1 ssh2" for h in range(6)]
    report, _ = run(lines)
    assert rules(report) == [] and report["input"]["invalid_timestamps"] == 1


@pytest.mark.parametrize("ahead, taken", [(timedelta(hours=12), True), (timedelta(hours=23, minutes=59), True),
                                          (timedelta(days=1, minutes=1), False), (timedelta(days=3650), False)])
def test_a_time_more_than_a_day_ahead_is_an_invalid_timestamp(ahead, taken):
    """A classic stamp is never placed past tomorrow; an ISO one dated later is not taken either. The response engine
    reads on from the latest time it took, so a line dated years ahead would hide every real finding after it."""
    stamp = (REF + ahead).strftime("%Y-%m-%dT%H:%M:")
    report, _ = run([f"{stamp}{i:02d}Z web sshd[{i}]: Failed password for root from {ATTACKER} port 1 ssh2"
                     for i in range(6)])
    assert report["input"]["invalid_timestamps"] == (0 if taken else 6)
    assert rules(report) == (["AUTH_FAILURE_BURST"] if taken else [])


@pytest.mark.parametrize("stamp", ["9999-12-31T23:30:00-05:00", "9999-12-31T23:59:59-00:01"])
def test_a_time_past_the_calendars_end_in_utc_is_an_invalid_timestamp(stamp):
    """Late on the calendar's last day west of UTC is the year 10000 in UTC, which Python cannot hold: the response
    engine puts each finding's time in UTC to compare it with its cursor, so such a line ended the engine's pass."""
    lines = [f"{stamp[:17]}{i:02d}{stamp[19:]} web sshd[{i}]: Failed password for root from {ATTACKER} port 1 ssh2"
             for i in range(12)]
    report, _ = run(lines + [f"2026-11-17T22:4{i}:00Z web sshd[{i}]: Failed password for root from {ATTACKER} "
                             "port 1 ssh2" for i in range(6)])
    assert report["input"]["invalid_timestamps"] == 12 and rules(report) == ["AUTH_FAILURE_BURST"]


def test_classic_year_rolls_back_across_new_year():
    _, reviewer = review([b"Dec 31 23:59:59 web sshd[1]: Failed password for root from 198.51.100.1 port 1 ssh2\n"],
                         source="t", reference=datetime(2027, 1, 1, 0, 5, tzinfo=UTC), zone=UTC)
    assert reviewer.first.year == 2026


@pytest.fixture
def new_york(monkeypatch):
    """This machine's local time is New York's, summer time and all (a POSIX rule: no zone files needed)."""
    import time
    monkeypatch.setenv("TZ", "EST5EDT,M3.2.0,M11.1.0")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_a_classic_stamp_takes_the_local_offset_of_its_own_date(new_york):
    """A July line read in December was written in summer time: its offset is summer's, not today's. The engine's
    cursor compares these times, so a stamp an hour off around a change of clocks drops a finding or repeats one."""
    from megalodon.login_watch import events_from_lines
    december = datetime(2026, 12, 8, 17, 0, tzinfo=UTC)
    lines = [b"Jul 10 12:00:00 web useradd[1]: new user: name=eve, UID=1001, GID=1001\n",
             b"Dec  8 11:00:00 web useradd[2]: new user: name=mal, UID=1002, GID=1002\n"]
    report, _ = review(lines, source="t", reference=december)
    assert [f["observed_at"] for f in report["findings"]] == ["2026-07-10T12:00:00-04:00", "2026-12-08T11:00:00-05:00"]
    login = b"Jul 10 12:00:00 web sshd[3]: Accepted publickey for eve from 203.0.113.5 port 22 ssh2\n"
    assert events_from_lines([login], reference=december)[0]["when"].isoformat() == "2026-07-10T12:00:00-04:00"
    # A December line read just after New Year is still last year's, in its own offset.
    _, reviewer = review([b"Dec 31 23:59:59 web sshd[1]: Failed password for root from 198.51.100.1 port 1 ssh2\n"],
                         source="t", reference=datetime(2027, 1, 1, 5, 5, tzinfo=UTC))
    assert reviewer.first.isoformat() == "2026-12-31T23:59:59-05:00"


@pytest.mark.parametrize("reference, year", [
    (datetime(2025, 1, 10, tzinfo=UTC), 2024),     # the year after a leap year has no February 29
    (datetime(2024, 3, 1, tzinfo=UTC), 2024),
    (datetime(2028, 1, 10, tzinfo=UTC), 2024),     # read in January of a leap year: the last one before
    (datetime(2101, 1, 10, tzinfo=UTC), 2096),     # 2100 is not a leap year
])
def test_a_february_29_line_belongs_to_the_last_leap_year(reference, year):
    _, reviewer = review([b"Feb 29 12:00:00 web sshd[1]: Failed password for root from 198.51.100.1 port 1 ssh2\n"],
                         source="t", reference=reference, zone=UTC)
    assert reviewer.first == datetime(year, 2, 29, 12, tzinfo=UTC)


def test_a_date_no_year_has_is_an_invalid_timestamp():
    report, _ = run(["Feb 30 12:00:00 web sshd[1]: Failed password for root from 198.51.100.1 port 1 ssh2"])
    assert report["input"]["invalid_timestamps"] == 1


def test_hostile_usernames_are_bounded_data():
    evil = "\x1b[31mroot" + "A" * 500
    lines = [f"Nov 17 22:50:{i:02d} web sshd[{i}]: Invalid user {evil}{i} from {ATTACKER} port 1"
             for i in range(6)]
    report, _ = run(lines)
    for finding in report["findings"]:
        for user in finding["evidence"]["usernames_tried"]:
            assert len(user) <= 64 and "\x1b" not in user


def test_garbage_oversized_and_unrelated_lines_are_counted_not_fatal():
    lines = ["not a log line", "Nov 99 99:99:99 web sshd[1]: Failed password for root from 1.2.3.4 port 1",
             "Nov 17 22:00:00 web cron[5]: (root) CMD (run-parts /etc/cron.hourly)",
             "Nov 17 22:00:00 web sshd[1]: Failed password for root from not-an-ip port 1 ssh2",
             "x" * (MAX_LINE_BYTES + 10)]
    report, _ = run(lines)
    assert report["findings"] == []
    assert report["input"]["unrecognized_lines"] == 1
    assert report["input"]["invalid_timestamps"] == 1
    assert report["input"]["oversized_lines"] == 1
    assert report["network_access_performed"] is False


def test_attacker_sources_feed_a_watchlist():
    lines = [ssh_fail(1, s, pid=s) for s in range(6)]
    lines += [ssh_fail(2, s, ip="127.0.0.1", pid=100 + s) for s in range(6)]
    _, reviewer = run(lines)
    assert reviewer.attacker_sources() == [(ATTACKER, "auth-review AUTH_FAILURE_BURST")]


def test_large_single_source_attack_stays_bounded_and_fast():
    import time
    lines = (f"Nov 17 2{(i // 3600) % 3}:{(i // 60) % 60:02d}:{i % 60:02d} web sshd[{i}]: Failed password "
             f"for u{i % 50} from {ATTACKER} port 1 ssh2\n".encode() for i in range(60_000))
    started = time.monotonic()
    report, reviewer = review(lines, source="t", reference=REF, zone=UTC)
    assert time.monotonic() - started < 20
    state = reviewer.failures[ATTACKER]
    assert len(state.burst) <= 4096 and len(state.users) <= 4096
    assert report["observed"]["failed_logins"] == 60_000


def test_read_lines_refuses_fifo_symlink_and_directory(tmp_path):
    good = tmp_path / "auth.log"
    good.write_text(ssh_fail(1, 1) + "\n")
    assert list(read_lines(str(good)))
    link = tmp_path / "link.log"
    link.symlink_to(good)
    with pytest.raises(ValidationError, match="cannot be opened"):
        list(read_lines(str(link)))
    with pytest.raises(ValidationError, match="regular file"):
        list(read_lines(str(tmp_path)))
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValidationError, match="regular file"):
        list(read_lines(str(fifo)))


@pytest.mark.parametrize("field,value", [("failure_threshold", 1), ("spray_window_seconds", 0),
                                         ("cooldown_seconds", 90000), ("sudo_failure_threshold", True)])
def test_settings_are_bounded(field, value):
    with pytest.raises(ValueError):
        AuthReviewSettings(**{field: value})


def test_finding_cap_never_hides_a_later_attack():
    from megalodon.auth_review import MAX_FINDINGS
    lines = [f"Nov 17 20:{(i // 60) % 60:02d}:{i % 60:02d} web useradd[{i}]: new user: name=u{i}, UID={2000 + i}, GID=1"
             for i in range(MAX_FINDINGS + 20)]
    lines += [ssh_fail(10, s, pid=9000 + s) for s in range(6)]
    lines.append(f"Nov 17 22:11:00 web sshd[9999]: Accepted password for root from {ATTACKER} port 1 ssh2")
    report, reviewer = run(lines)
    assert report["truncated"] is True
    assert len(report["findings"]) == MAX_FINDINGS
    assert report["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": MAX_FINDINGS + 20, "LOW": 0}
    kept = [f["rule_id"] for f in report["findings"]]
    assert "AUTH_SUCCESS_AFTER_FAILURES" in kept and "AUTH_FAILURE_BURST" in kept
    stamps = [f["observed_at"] for f in report["findings"]]
    assert stamps == sorted(stamps), "retained findings stay chronological"
    assert reviewer.attacker_sources() == [(ATTACKER, "auth-review AUTH_FAILURE_BURST")]


@pytest.mark.parametrize("program", ["gdm-password]", "gdm-launch-environment]"])
def test_a_program_name_with_a_stray_bracket_is_read(program):
    """GDM logs under a name ending in `]`; its lines are read, not skipped as another format."""
    lines = [f"2026-11-17T22:40:00.123456-06:00 web {program}: placeholder",
             f"Nov 17 22:41:00 web {program}: placeholder"]
    report, reviewer = run(lines)
    assert (reviewer.stats["lines"], reviewer.stats["unrecognized_lines"]) == (2, 0)
    assert report["findings"] == []


def test_a_line_without_a_header_is_still_unrecognized():
    _, reviewer = run(["placeholder without a header", "web gdm-password]: placeholder"])
    assert (reviewer.stats["lines"], reviewer.stats["unrecognized_lines"]) == (2, 2)


# ------------------------------------------------- wrong passwords at the login screen
# Fed as values: a real login screen's lines are read in tests/test_live_pam.py, from PAM itself.

def local_failures(seconds, user="placeholder", service="gdm-password", settings=None):
    reviewer = AuthReviewer(settings, reference=REF, zone=UTC)
    for offset in seconds:
        reviewer.local_failure(REF - timedelta(hours=1) + timedelta(seconds=offset), service, user, "/dev/tty1")
    return reviewer.report("test"), reviewer


def test_three_wrong_passwords_at_the_login_screen_within_ten_minutes_are_reported():
    report, _reviewer = local_failures([0, 60, 120])
    [finding] = report["findings"]
    assert (finding["rule_id"], finding["severity"], finding["subject"]) == (
        "LOCAL_LOGIN_FAILURES", "MEDIUM", "placeholder")
    assert finding["evidence"] == {"user": "placeholder", "service": "gdm-password", "tty": "/dev/tty1",
                                   "threshold": 3, "window_seconds": 600}
    assert report["observed"]["local_login_failures"] == 3


@pytest.mark.parametrize("seconds", [[0, 60], [0, 400, 800]], ids=["two", "three-over-thirteen-minutes"])
def test_fewer_or_slower_wrong_passwords_are_not_reported(seconds):
    report, reviewer = local_failures(seconds)
    assert report["findings"] == [] and reviewer.stats["local_login_failures"] == len(seconds)


def test_each_account_is_counted_on_its_own():
    reviewer = AuthReviewer(reference=REF, zone=UTC)
    for offset, user in enumerate(["alice", "bob", "alice", "bob"]):
        reviewer.local_failure(REF - timedelta(minutes=30 - offset), "login", user, "/dev/tty2")
    assert reviewer.report("test")["findings"] == []


def test_more_wrong_passwords_within_the_hour_are_one_finding():
    report, reviewer = local_failures([0, 30, 60, 90, 120, 150])
    assert [f["rule_id"] for f in report["findings"]] == ["LOCAL_LOGIN_FAILURES"]
    assert reviewer.stats["local_login_failures"] == 6


def test_the_local_threshold_is_a_setting_and_at_least_two():
    report, _ = local_failures([0, 60], settings=AuthReviewSettings(local_failure_threshold=2))
    assert [f["rule_id"] for f in report["findings"]] == ["LOCAL_LOGIN_FAILURES"]
    with pytest.raises(ValueError, match="at least 2"):
        AuthReviewSettings(local_failure_threshold=1)


def retried(*steps, settings=None, span=0):
    """A login program retrying on one PAM handle: its first refusal, then libpam's count of the rest `span` seconds
    later, when the handle ends."""
    reviewer = AuthReviewer(settings, reference=REF, zone=UTC)
    when = REF - timedelta(hours=1)
    for step in steps:
        if step[0] == "handle":
            program, pid, service, user = (*step[1:], "placeholder")[:4]
            reviewer.local_handle(when, program, pid, user, service)
            if service in LOCAL_LOGIN_SERVICES:
                reviewer.local_failure(when, service, user, "/dev/tty1")
        else:
            program, pid, count, remote, user = (*step[1:], "placeholder")[:5]
            reviewer.local_more_failures(when + timedelta(seconds=span), program, pid, count, user, "/dev/tty1",
                                         remote=remote)
    return reviewer.report("test"), reviewer


def test_the_rest_of_one_handles_refusals_count_for_its_local_service():
    report, reviewer = retried(("handle", "login", "41", "login"), ("more", "login", "41", 2, False))
    assert reviewer.stats["local_login_failures"] == 3
    [finding] = report["findings"]
    assert (finding["rule_id"], finding["evidence"]["service"]) == ("LOCAL_LOGIN_FAILURES", "login")


@pytest.mark.parametrize("more", [("more", "login", "42", 2, False), ("more", "sshd", "41", 2, False),
                                  ("more", "login", "", 2, False), ("more", "login", "41", 2, True)],
                         ids=["another-process", "another-program", "no-process-id", "from-another-machine"])
def test_a_count_not_joined_to_a_local_refusal_is_not_counted(more):
    report, reviewer = retried(("handle", "login", "41", "login"), more)
    assert reviewer.stats["local_login_failures"] == 1 and report["findings"] == []


def test_each_accounts_count_on_one_handle_is_its_own():
    """pam_unix counts each account's refusals on a handle apart, and libpam logs one count for each."""
    report, reviewer = retried(("handle", "login", "41", "login", "first"),
                               ("handle", "login", "41", "login", "second"),
                               ("more", "login", "41", 2, False, "second"), ("more", "login", "41", 2, False, "first"))
    assert reviewer.stats["local_login_failures"] == 6
    assert sorted(f["subject"] for f in report["findings"]) == ["first", "second"]


def test_a_count_for_an_account_the_process_never_refused_is_not_counted():
    report, reviewer = retried(("handle", "login", "41", "login", "first"), ("more", "login", "41", 2, False, "second"))
    assert reviewer.stats["local_login_failures"] == 1 and report["findings"] == []


def test_a_count_after_a_refusal_through_another_service_is_that_services():
    """One wrong `login` password, then `sudo` retries for the same account in the same process: sudo's count is not
    the login screen's."""
    report, reviewer = retried(("handle", "login", "41", "login"), ("handle", "login", "41", "sudo"),
                               ("more", "login", "41", 2, False))
    assert reviewer.stats["local_login_failures"] == 1 and report["findings"] == []


@pytest.mark.parametrize("span, reported", [(9, True), (10, True), (11, False)],
                         ids=["within-the-window", "the-window-exactly", "longer-than-the-window"])
def test_a_handles_count_is_a_burst_only_when_its_tries_fit_in_the_window(span, reported):
    """libpam logs its count when the handle ends: the tries fell between the first refusal and then."""
    report, reviewer = retried(("handle", "login", "41", "login"), ("more", "login", "41", 3, False),
                               settings=AuthReviewSettings(local_window_seconds=10), span=span)
    assert reviewer.stats["local_login_failures"] == 4, "counted either way"
    assert bool(report["findings"]) is reported


def test_a_count_with_no_process_id_joins_its_programs_refusal_with_none():
    """A syslog file shows no pid for a program that logs without one: the program and account join them."""
    report, reviewer = retried(("handle", "login", "", "login"), ("more", "login", "", 2, False))
    assert reviewer.stats["local_login_failures"] == 3
    [finding] = report["findings"]
    assert finding["evidence"]["service"] == "login"


def test_a_handles_count_is_taken_once():
    _, reviewer = retried(("handle", "login", "41", "login"), ("more", "login", "41", 1, False),
                          ("more", "login", "41", 1, False))
    assert reviewer.stats["local_login_failures"] == 2


def sudo_tries(*steps, settings=None):
    """Values as auth-review reads them from sudo's and PAM's lines: (what, program, pid, user, seconds[, attempts])."""
    reviewer = AuthReviewer(settings, reference=REF, zone=UTC)
    start = REF - timedelta(hours=1)
    for what, program, pid, user, seconds, *attempts in steps:
        when = start + timedelta(seconds=seconds)
        if what == "refusal":
            reviewer.sudo_refusal(when, program, pid, user, *attempts)
        elif what == "summary":
            reviewer.sudo_wrong(when, program, pid, user, *attempts)
        else:
            reviewer.sudo_denied(when, program, pid, user)
    return reviewer.report("test"), reviewer


def test_sudo_rs_tries_count_from_pams_refusals_alone():
    """sudo-rs logs no line of its own for a wrong password: three failed tries leave three refusals."""
    report, reviewer = sudo_tries(*[("refusal", "sudo", "", "placeholder", 60 * n) for n in range(3)])
    assert reviewer.stats["sudo_failures"] == 3
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "placeholder")]


@pytest.mark.parametrize("pid", ["", "1468"], ids=["no-process-id", "process-id"])
@pytest.mark.parametrize("attempts", [1, 3])
def test_classic_sudos_summary_adds_only_what_its_refusal_did_not_count(pid, attempts):
    report, reviewer = sudo_tries(("refusal", "sudo", pid, "placeholder", 0),
                                  ("summary", "sudo", pid, "placeholder", 4, attempts))
    assert reviewer.stats["sudo_failures"] == attempts
    assert bool(report["findings"]) is (attempts >= 3)


def test_a_summary_with_no_refusal_before_it_counts_whole():
    _, reviewer = sudo_tries(("summary", "sudo", "", "placeholder", 0, 3))
    assert reviewer.stats["sudo_failures"] == 3


@pytest.mark.parametrize("other", [("sudo", "1469", 4), ("sudo", "1468", 4 + 901)], ids=["another-process", "too-late"])
def test_a_summary_does_not_take_another_tries_or_a_stale_refusal(other):
    program, pid, seconds = other
    _, reviewer = sudo_tries(("refusal", "sudo", "1468", "placeholder", 0),
                             ("summary", program, pid, "placeholder", seconds, 3))
    assert reviewer.stats["sudo_failures"] == 4


def test_two_users_tries_with_no_process_id_are_kept_apart():
    """Interleaved: each summary takes only its own user's refusal."""
    report, reviewer = sudo_tries(("refusal", "sudo", "", "first", 0), ("refusal", "sudo", "", "second", 1),
                                  ("summary", "sudo", "", "second", 5, 3), ("summary", "sudo", "", "first", 6, 1))
    assert reviewer.stats["sudo_failures"] == 4
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "second")]


def test_with_a_process_id_a_summary_takes_its_tries_refusal_for_another_account():
    """rootpw or targetpw: PAM checks the target account's password, the summary names the invoking user."""
    _, reviewer = sudo_tries(("refusal", "sudo", "1468", "root", 0), ("summary", "sudo", "1468", "placeholder", 4, 1))
    assert reviewer.stats["sudo_failures"] == 1


def test_a_tries_refusal_for_another_account_moves_to_the_invoking_users_window():
    """rootpw: three wrong passwords for root's password are the invoking user's, and reach the threshold there."""
    report, reviewer = sudo_tries(("refusal", "sudo", "1468", "root", 0),
                                  ("summary", "sudo", "1468", "placeholder", 4, 3))
    assert reviewer.stats["sudo_failures"] == 3
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "placeholder")]
    assert list(reviewer.sudo.get("root", [])) == [], "nothing left counted for root"


def test_tries_for_another_account_never_add_up_for_it():
    """Three rootpw tries, each one wrong password and its summary: none of it stays with root."""
    report, reviewer = sudo_tries(*[step for n in range(3) for step in (
        ("refusal", "sudo", str(1468 + n), "root", 60 * n),
        ("summary", "sudo", str(1468 + n), "placeholder", 60 * n + 4, 1))])
    assert reviewer.stats["sudo_failures"] == 3
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "placeholder")]


def test_a_move_takes_only_its_own_tries_refusals():
    """targetpw: Alice's try refused Bob's password; Bob's own refusal later stays his, and his next two make three."""
    report, _ = sudo_tries(("refusal", "sudo", "1", "second", 0), ("refusal", "sudo", "2", "second", 500),
                           ("summary", "sudo", "1", "first", 550, 1),
                           ("refusal", "sudo", "3", "second", 601), ("refusal", "sudo", "4", "second", 602))
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "second")]


def test_moved_refusals_keep_their_own_times():
    """A refusal moved at its summary 899 s later is still 899 s old: no ten minutes hold all three."""
    report, reviewer = sudo_tries(("refusal", "sudo", "1", "root", 0), ("refusal", "sudo", "2", "placeholder", 700),
                                  ("refusal", "sudo", "3", "placeholder", 800),
                                  ("summary", "sudo", "1", "placeholder", 899, 1))
    assert reviewer.stats["sudo_failures"] == 3 and report["findings"] == []


def test_a_move_out_of_a_full_window_leaves_the_rest_counted():
    """Bob's own at 0, 10 and 30, and Alice's try's refusal of his password at 20: moving hers out leaves his three."""
    _, reviewer = sudo_tries(("refusal", "sudo", "2", "second", 0), ("refusal", "sudo", "3", "second", 10),
                             ("refusal", "sudo", "1", "second", 20), ("refusal", "sudo", "4", "second", 30),
                             ("summary", "sudo", "1", "first", 40, 1))
    assert len(reviewer.sudo["second"]) == 3, "his three are all still counted"
    assert len(reviewer.sudo["first"]) == 1


@pytest.mark.parametrize("threshold", [1001, 5000])
def test_a_threshold_above_the_kept_stamps_still_reports(threshold):
    """A threshold above 1,000 is valid: that many wrong sudo passwords within the window are a finding."""
    reviewer = AuthReviewer(AuthReviewSettings(sudo_failure_threshold=threshold), reference=REF, zone=UTC)
    start = REF - timedelta(hours=1)
    for n in range(threshold):
        reviewer.sudo_refusal(start + timedelta(milliseconds=n), "sudo", str(1000 + n), "placeholder")
    report = reviewer.report("test")
    assert len(reviewer.sudo["placeholder"]) == threshold
    assert [f["rule_id"] for f in report["findings"]] == ["SUDO_FAILURES"]


@pytest.mark.parametrize("moved", [False, True], ids=["own-refusals", "moved-refusals"])
def test_a_large_sudo_threshold_stays_fast(moved):
    """20,000 wrong sudo passwords under a threshold of 20,000: each is added in turn, not by rebuilding the window."""
    import time
    threshold = 20_000
    reviewer = AuthReviewer(AuthReviewSettings(sudo_failure_threshold=threshold), reference=REF, zone=UTC)
    start = REF - timedelta(hours=1)
    started = time.monotonic()
    for n in range(threshold):
        when = start + timedelta(milliseconds=n)
        reviewer.sudo_refusal(when, "sudo", str(1000 + n), "second" if moved else "first")
        if moved:   # rootpw: PAM names the target account, sudo's summary the invoking user
            reviewer.sudo_wrong(when + timedelta(microseconds=500), "sudo", str(1000 + n), "first", 1)
    assert time.monotonic() - started < 5
    assert len(reviewer.sudo["first"]) == threshold and not reviewer.sudo.get("second")
    assert [f["subject"] for f in reviewer.report("test")["findings"]] == ["first"]


@pytest.mark.parametrize("window, steps", [
    (10, [("refusal", "sudo", "1", "second", 2), ("refusal", "sudo", "2", "first", 5),
          ("refusal", "sudo", "3", "first", 6), ("summary", "sudo", "1", "first", 13, 1)]),
    (600, [("refusal", "sudo", "1", "second", 0), ("refusal", "sudo", "2", "first", 100),
           ("refusal", "sudo", "3", "first", 200), ("summary", "sudo", "1", "first", 700, 1)]),
    (10, [("refusal", "sudo", "2", "first", 0), ("refusal", "sudo", "1", "second", 1),
          ("refusal", "sudo", "3", "first", 3), ("refusal", "sudo", "4", "first", 12),
          ("summary", "sudo", "1", "first", 14, 1)]),
    (10, [("refusal", "sudo", "1", "second", 0), ("refusal", "sudo", "1", "second", 50),
          ("refusal", "sudo", "2", "first", 52), ("refusal", "sudo", "3", "first", 53),
          ("summary", "sudo", "1", "first", 60, 2)]),
], ids=["summary-after-the-window", "default-window", "an-older-burst", "the-batchs-later-refusal"])
def test_a_moved_refusal_completes_the_burst_it_was_part_of(window, steps):
    """A rootpw refusal and two of Alice's own within the window are her burst, though sudo's summary that names her
    comes after the window has passed, and though newer refusals of hers have come since."""
    report, _ = sudo_tries(*steps, settings=AuthReviewSettings(sudo_window_seconds=window))
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "first")]


def test_the_burst_search_around_a_moved_refusal_matches_counting_every_span():
    import bisect
    import random
    from megalodon.auth_review import _burst_around
    chance = random.Random(950)
    for _ in range(3000):
        threshold, seconds = chance.randint(1, 5), chance.randint(0, 12)
        window = sorted(REF + timedelta(seconds=chance.randint(0, 40)) for _ in range(chance.randint(1, 14)))
        stamp = chance.choice(window)
        expected = 0
        for start in range(len(window)):           # every span of `seconds` that starts at a time and holds `stamp`
            end = bisect.bisect_right(window, window[start] + timedelta(seconds=seconds))
            if window[start] <= stamp <= window[end - 1] and end - start >= threshold:
                expected = 1
        found = _burst_around(window, [stamp], threshold, timedelta(seconds=seconds))
        assert bool(found) == bool(expected), (threshold, seconds, window, stamp)
        assert not found or found >= threshold


def test_the_burst_search_over_a_moved_batch_matches_counting_every_span():
    import bisect
    import random
    from megalodon.auth_review import _burst_around
    chance = random.Random(9501)
    for _ in range(3000):
        threshold, seconds = chance.randint(1, 5), chance.randint(0, 12)
        window = sorted(REF + timedelta(seconds=chance.randint(0, 40)) for _ in range(chance.randint(1, 14)))
        moved = sorted(chance.sample(window, chance.randint(1, min(4, len(window)))))
        expected = 0
        for start in range(len(window)):           # every span that starts at a time and holds one of the batch's
            end = bisect.bisect_right(window, window[start] + timedelta(seconds=seconds))
            if end - start >= threshold and any(stamp in moved for stamp in window[start:end]):
                expected = 1
        found = _burst_around(window, moved, threshold, timedelta(seconds=seconds))
        assert bool(found) == bool(expected), (threshold, seconds, window, moved)
        assert not found or found >= threshold


def test_wrong_sudo_passwords_spread_wider_than_the_window_are_no_burst():
    """Kept longer than the window, for a later move: at 0, 400 and 800, no ten minutes hold all three."""
    report, reviewer = sudo_tries(*[("refusal", "sudo", str(n), "placeholder", 400 * n) for n in range(3)])
    assert reviewer.stats["sudo_failures"] == 3 and len(reviewer.sudo["placeholder"]) == 3
    assert report["findings"] == []


def test_a_users_kept_wrong_sudo_passwords_stay_bounded():
    _, reviewer = sudo_tries(*[("refusal", "sudo", str(n), "placeholder", 0) for n in range(5000)])
    assert reviewer.stats["sudo_failures"] == 5000
    assert len(reviewer.sudo["placeholder"]) == 3 + 1000, "the threshold and 1,000 more"


def test_a_wrong_sudo_password_is_dropped_once_no_move_can_reach_it():
    """Kept for the window and the 15 minutes a try's summary may follow its refusal: 1,500 seconds by default."""
    _, reviewer = sudo_tries(("refusal", "sudo", "1", "placeholder", 0), ("refusal", "sudo", "2", "placeholder", 1500))
    assert len(reviewer.sudo["placeholder"]) == 2
    _, reviewer = sudo_tries(("refusal", "sudo", "1", "placeholder", 0), ("refusal", "sudo", "2", "placeholder", 1501))
    assert len(reviewer.sudo["placeholder"]) == 1


@pytest.mark.parametrize("refusals", [101, 250])
def test_every_refusal_a_try_counted_moves_to_the_summarys_user(refusals):
    """A rootpw try's PAM refusals for root, more than 100 of them, then its summary naming Alice: all are hers."""
    steps = [("refusal", "sudo", "1468", "second", n) for n in range(refusals)]
    report, reviewer = sudo_tries(*steps, ("summary", "sudo", "1468", "first", refusals, 1),
                                  settings=AuthReviewSettings(sudo_failure_threshold=refusals))
    assert reviewer.stats["sudo_failures"] == refusals
    assert len(reviewer.sudo["first"]) == refusals and not reviewer.sudo["second"]
    assert ("SUDO_FAILURES", "first") in [(f["rule_id"], f["subject"]) for f in report["findings"]]


def test_a_large_move_is_searched_once():
    """20,000 refusals of one try, spread so no ten minutes hold the threshold, moved at once."""
    import time
    threshold = 20_000
    steps = [("refusal", "sudo", "1468", "second", 899 * n / threshold) for n in range(threshold)]
    started = time.monotonic()
    report, reviewer = sudo_tries(*steps, ("summary", "sudo", "1468", "first", 899, 1),
                                  settings=AuthReviewSettings(sudo_failure_threshold=threshold))
    assert time.monotonic() - started < 1.5
    assert len(reviewer.sudo["first"]) == threshold and report["findings"] == []


def test_a_process_ids_new_try_after_a_stale_one_is_its_own():
    """The same pid 1,000 seconds on is a new try: its summary takes its own refusal, not the stale one's."""
    report, reviewer = sudo_tries(("refusal", "sudo", "7", "placeholder", 0), ("refusal", "sudo", "7", "placeholder", 1000),
                                  ("summary", "sudo", "7", "placeholder", 1001, 1))
    assert reviewer.stats["sudo_failures"] == 2
    assert report["findings"] == []


def test_a_large_move_among_the_users_own_is_merged_once():
    """50,000 refusals of one rootpw try, between 50,000 of Alice's own: merged into hers, and out of root's, at once."""
    import time
    threshold, count = 86_400, 50_000
    reviewer = AuthReviewer(AuthReviewSettings(sudo_failure_threshold=threshold), reference=REF, zone=UTC)
    start = REF - timedelta(hours=1)
    for n in range(count):
        when = start + timedelta(seconds=800 * n / count)
        reviewer.sudo_refusal(when, "sudo", "1468", "second")
        reviewer.sudo_refusal(when + timedelta(microseconds=1), "sudo", str(10**6 + n), "first")
    started = time.monotonic()
    reviewer.sudo_wrong(start + timedelta(seconds=800), "sudo", "1468", "first", 1)
    assert time.monotonic() - started < 0.8
    assert len(reviewer.sudo["first"]) == threshold + 1000 and not reviewer.sudo["second"]
    assert list(reviewer.sudo["first"]) == sorted(reviewer.sudo["first"])


@pytest.mark.parametrize("tries", [3, 40], ids=["one-at-a-time", "in-one-pass"])
def test_a_move_takes_only_its_own_from_refusals_at_the_same_second(tries):
    """Bob's own refusals at the same seconds as a targetpw try's refusals of his password: only the try's move."""
    steps = []
    for n in range(tries):
        steps += [("refusal", "sudo", "1", "second", n), ("refusal", "sudo", str(100 + n), "second", n)]
    _, reviewer = sudo_tries(*steps, ("summary", "sudo", "1", "first", tries, 1),
                             settings=AuthReviewSettings(sudo_failure_threshold=1000))
    assert len(reviewer.sudo["second"]) == tries and len(reviewer.sudo["first"]) == tries
    assert reviewer.stats["sudo_failures"] == 2 * tries


def test_a_moved_batch_does_not_report_a_burst_it_has_no_part_in():
    """A try's refusals for root at 0 and 200, Alice's own at 100, 101 and 102, and the try's summary naming her at
    201: her burst at 100 was reported once; neither moved refusal is part of it."""
    report, _ = sudo_tries(("refusal", "sudo", "1", "second", 0), ("refusal", "sudo", "10", "first", 100),
                           ("refusal", "sudo", "11", "first", 101), ("refusal", "sudo", "12", "first", 102),
                           ("refusal", "sudo", "1", "second", 200), ("summary", "sudo", "1", "first", 201, 1),
                           settings=AuthReviewSettings(sudo_window_seconds=10, cooldown_seconds=60))
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "first")]


@pytest.mark.parametrize("fields, account", [
    ({"ruser": "first", "user": "root", "tty": "/dev/pts/0"}, "first"),        # rootpw: root's password, asked of first
    ({"ruser": "first", "user": "second"}, "first"),                          # targetpw: second's password
    ({"ruser": "placeholder", "user": "placeholder"}, "placeholder"),         # sudo's own default
    ({"ruser": "", "user": "placeholder"}, "placeholder"),                    # no requesting user: the account checked
    ({"user": "placeholder"}, "placeholder"),
    ({}, "(unknown)"),
], ids=["rootpw", "targetpw", "own-password", "empty-ruser", "no-ruser", "neither"])
def test_a_sudo_refusal_is_the_wrong_password_of_the_user_who_ran_sudo(fields, account):
    assert _sudo_account(fields) == account


def test_libpams_count_on_a_sudo_handle_is_the_invoking_users():
    reviewer = AuthReviewer(None, reference=REF, zone=UTC)
    when = REF - timedelta(hours=1)
    reviewer.local_handle(when, "sudo", "41", "root", "sudo")
    reviewer.sudo_refusal(when, "sudo", "41", "first")
    reviewer.local_more_failures(when + timedelta(seconds=9), "sudo", "41", 2, "root", "/dev/pts/0", remote=False,
                                 invoker="first")
    assert reviewer.stats["sudo_failures"] == 3 and len(reviewer.sudo["first"]) == 3 and "root" not in reviewer.sudo
    assert [(f["rule_id"], f["subject"]) for f in reviewer.report("test")["findings"]] == [("SUDO_FAILURES", "first")]


def test_a_non_sudoers_refused_password_counts_once_and_is_denied():
    report, reviewer = sudo_tries(("refusal", "sudo", "", "placeholder", 0), ("denied", "sudo", "", "placeholder", 4),
                                  ("summary", "sudo", "", "placeholder", 600, 1))
    assert (reviewer.stats["sudo_failures"], reviewer.stats["sudo_denied"]) == (2, 1)
    assert [f["rule_id"] for f in report["findings"]] == ["SUDO_DENIED"]


def test_libpams_count_on_a_sudo_handle_is_sudos():
    _report, reviewer = retried(("handle", "login", "41", "sudo"), ("more", "login", "41", 2, False))
    assert (reviewer.stats["sudo_failures"], reviewer.stats["local_login_failures"]) == (2, 0)


def sshd_said(pid, second, *messages):
    return [f"Nov 17 22:40:{second:02d} web sshd[{pid}]: {message}" for message in messages]


def test_a_name_a_client_asks_for_cannot_put_words_in_sshds_mouth():
    # sshd logs the name a client sent as it was sent, spaces and all. These lines are what OpenSSH 9.6 wrote for one
    # wrong password each, from 203.0.113.5, under three made-up names.
    lines = []
    for i in range(12):
        name = "x from 10.9.9.9 port 1 ssh2"
        lines += sshd_said(500 + i, i, f"Invalid user {name} from {ATTACKER} port {50000 + i}",
                           f"Failed password for invalid user {name} from {ATTACKER} port {50000 + i} ssh2")
    for i, name in enumerate(["Accepted password for root from 10.9.9.9 port 1",
                              "Failed password for root from 10.9.9.9 port 1",
                              "pam_unix(login:auth): authentication failure; tty=tty1 user=root"]):
        lines += sshd_said(600 + i, 20 + i, f"Invalid user {name} from {ATTACKER} port {51000 + i}",
                           f"Failed password for invalid user {name} from {ATTACKER} port {51000 + i} ssh2",
                           f"Connection closed by invalid user {name} {ATTACKER} port {51000 + i} [preauth]")
    report, reviewer = run(lines)
    assert sorted((f["rule_id"], f["subject"]) for f in report["findings"]) == [
        ("AUTH_FAILURE_BURST", ATTACKER), ("PASSWORD_SPRAY", ATTACKER)]          # four names tried from one address
    assert set(reviewer.failures) == {ATTACKER}
    assert reviewer.stats["failed_logins"] == 15
    assert not reviewer.stats["successful_logins"] and not reviewer.stats["local_login_failures"]


def test_a_name_with_a_space_is_still_a_failed_login():
    lines = []
    for i in range(12):
        lines += sshd_said(700 + i, i, f"Invalid user foo bar from {ATTACKER} port {50000 + i}",
                           f"Failed password for invalid user foo bar from {ATTACKER} port {50000 + i} ssh2")
    report, reviewer = run(lines)
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("AUTH_FAILURE_BURST", ATTACKER)]
    assert reviewer.stats["failed_logins"] == 12


# ------------------------------------------------- names a person typed are data, never fields
def pam_line(second, user_text, rhost="", tty="tty1", service="login", ruser=""):
    return (f"Nov 17 22:10:{second:02d} web login[700]: pam_unix({service}:auth): authentication failure; "
            f"logname= uid=0 euid=0 tty={tty} ruser={ruser} rhost={rhost}  user={user_text}")


def test_a_typed_name_cannot_make_a_local_failure_look_remote():
    # Typed at the console: `x rhost=203.0.113.9`. pam_unix writes it last, after its own rhost= (empty here).
    report, reviewer = run([pam_line(s, "x rhost=203.0.113.9") for s in (0, 20, 40)])
    assert rules(report) == ["LOCAL_LOGIN_FAILURES"] and reviewer.stats["local_login_failures"] == 3
    assert report["findings"][0]["evidence"]["user"] == "xrhost=203.0.113.9"


def test_a_typed_name_cannot_make_a_remote_failure_look_local():
    report, reviewer = run([pam_line(s, "x rhost=", rhost=ATTACKER) for s in (0, 20, 40)])
    assert "LOCAL_LOGIN_FAILURES" not in rules(report) and reviewer.stats["local_login_failures"] == 0


def test_another_programs_ruser_text_cannot_hide_the_remote_host():
    report, reviewer = run([pam_line(s, "root", rhost=ATTACKER, ruser="a rhost=") for s in (0, 20, 40)])
    assert "LOCAL_LOGIN_FAILURES" not in rules(report) and reviewer.stats["local_login_failures"] == 0


def test_rsyslogs_repeated_messages_are_counted_each_time():
    """Ubuntu's rsyslog.conf sets `$RepeatedMsgReduction on`: tries on one connection are the same text, so it writes
    the first and a count. These three lines are what rsyslogd 8.2312.0 (Ubuntu 24.04) wrote for six refusals."""
    text = """\
Dec 29 17:57:25 vm sshd[4321]: Failed password for root from 203.0.113.5 port 4000 ssh2
Dec 29 17:57:25 vm sshd[4321]: message repeated 5 times: [ Failed password for root from 203.0.113.5 port 4000 ssh2]
Dec 29 17:57:26 vm sshd[4322]: Accepted password for root from 203.0.113.5 port 4001 ssh2
"""
    report, _ = review(text.encode().splitlines(keepends=True), source="t", zone=timezone.utc,
                       reference=datetime(2026, 12, 29, 18, tzinfo=timezone.utc))
    assert report["observed"]["failed_logins"] == 6 and report["observed"]["successful_logins"] == 1
    assert {f["rule_id"] for f in report["findings"]} == {"AUTH_FAILURE_BURST", "AUTH_SUCCESS_AFTER_FAILURES"}
    assert report["input"]["lines"] == 3


def test_a_repeat_count_is_bounded_and_a_name_cannot_make_one():
    head = "Dec 29 17:57:25 vm sshd[1]: "
    refused = "Failed password for root from 203.0.113.5 port 4000 ssh2"
    reference = datetime(2026, 12, 29, 18, tzinfo=timezone.utc)
    report, _ = review([f"{head}message repeated 999999999 times: [ {refused}]\n".encode()], source="t",
                       zone=timezone.utc, reference=reference)
    assert report["observed"]["failed_logins"] == 1000
    typed = f"Invalid user message repeated 50 times: [ {refused}] from 198.51.100.9 port 5"
    report, _ = review([f"{head}{typed}\n".encode()], source="t", zone=timezone.utc, reference=reference)
    assert report["observed"]["failed_logins"] == 1
    assert report["top_failing_sources"] == [{"source": "198.51.100.9", "failures": 1}]
