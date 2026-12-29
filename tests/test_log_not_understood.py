"""A log that was opened and not read must say so: an empty result is not a quiet day.

Every line is made up, with addresses from the documentation ranges."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import auth_review, cli, host_tripwires, login_watch, web_review
from megalodon import response_engine as re_
from megalodon.log_format import FormatWatch

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
IP = "203.0.113.9"
ATTACK = "/index.php?id=1%27%20UNION%20SELECT%201,2,3--%20-"


def common(path, at=0, request=None):
    when = (NOW + timedelta(seconds=at)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{IP} - - [{when}] "{request or f"GET {path} HTTP/1.1"}" 404 150'


def web_line(kind, path=ATTACK, at=0):
    iso = (NOW + timedelta(seconds=at)).isoformat().replace("+00:00", "Z")
    return {
        "combined": common(path, at) + ' "-" "probe"',
        "traefik_clf": common(path, at) + ' "-" "probe" 1 "web@docker" "http://172.18.0.2:80" 1ms',
        "nginx_own_names": json.dumps(dict(time=iso, ip=IP, req=f"GET {path} HTTP/1.1", status="404")),
        "traefik_host_only": json.dumps(dict(ClientHost=IP, RequestMethod="GET", RequestPath=path,
                                             DownstreamStatus=404, time=iso)),
        "haproxy_default": f"Dec 28 12:00:00 lb haproxy[9]: Connect from {IP}:4000 to 192.0.2.5:80 (web/HTTP)",
        "iis_no_heading": f"2026-12-28 12:00:00 192.0.2.5 GET {path.partition('?')[0]} - 443 - {IP} probe - 404 0 2 5",
        "logfmt": f'ts={iso} method=GET path="{path}" status=404 remote={IP}',
    }[kind]


def web(lines, **how):
    return web_review.review([(line + "\n").encode() for line in lines], source="synthetic",
                             reference=NOW + timedelta(hours=1), **how)[0]


UNREAD_WEB = ("nginx_own_names", "traefik_host_only", "haproxy_default", "iis_no_heading", "logfmt")


@pytest.mark.parametrize("kind", ["combined", "traefik_clf"])
def test_a_web_log_that_is_read_says_nothing(kind):
    report = web([web_line(kind, at=n) for n in range(3)])
    assert report["not_understood"] is None and report["severity_counts"]["MEDIUM"] == 1


@pytest.mark.parametrize("kind", UNREAD_WEB)
@pytest.mark.parametrize("count", [1, 40])
def test_a_web_log_in_another_format_says_so_and_repeats_nothing_of_it(kind, count):
    report = web([web_line(kind, at=n) for n in range(count)])
    assert report["findings"] == [] and "not understood" in report["not_understood"]
    assert IP not in report["not_understood"] and "UNION" not in report["not_understood"]


def test_an_empty_or_blank_web_log_is_only_empty():
    assert web([])["not_understood"] is None and web(["", "  "])["not_understood"] is None


@pytest.mark.parametrize("request_line", ["-", r"\x16\x03\x01\x02", "", "GET", r"\"quoted\" words"])
def test_what_broken_clients_leave_in_a_known_format_is_not_another_format(request_line):
    line = common("/").replace("GET / HTTP/1.1", request_line)
    assert web([line] * 40)["not_understood"] is None


def test_a_few_odd_lines_in_a_healthy_log_stay_quiet():
    healthy = [common("/", at=n) for n in range(100)]
    assert web(healthy + ["odd"] * 4)["not_understood"] is None        # fewer than five
    assert web(healthy + ["odd"] * 20)["not_understood"] is None       # a sixth of the end
    assert web(["odd"] * 90 + healthy * 2)["not_understood"] is None   # long ago


def test_a_server_that_changed_its_format_is_seen_behind_a_month_of_old_lines():
    said = web([common("/", at=n) for n in range(5000)] + [web_line("logfmt")] * 60)["not_understood"]
    assert "partly understood: 60 of its last 200 lines" in said


def test_requests_with_no_usable_time_were_not_read_either():
    assert "not understood" in web([common("/", at=86400 * 30)] * 3)["not_understood"]


# ------------------------------------------------------------------ logins

FAILED = f"Failed password for root from {IP} port 4242 ssh2"


def auth_line(kind, n=0, message=FAILED, program="sshd"):
    return {
        "classic": f"Dec 28 11:00:{n % 60:02d} h {program}[{100 + n}]: {message}",
        "iso": f"2026-12-28T11:00:{n % 60:02d}.123456+00:00 h {program}[{100 + n}]: {message}",
        "logread": f"Mon Dec 28 11:00:{n % 60:02d} 2026 authpriv.info {program}[{100 + n}]: {message}",
        "epoch": f"1798455600 h {program}[{100 + n}]: {message}",
    }[kind]


def auth(lines):
    return auth_review.review([(line + "\n").encode() for line in lines], source="synthetic", reference=NOW,
                              zone=timezone.utc)[0]


@pytest.mark.parametrize("kind", ["classic", "iso"])
def test_a_login_log_that_is_read_says_nothing(kind):
    report = auth([auth_line(kind, n) for n in range(40)])
    assert report["not_understood"] is None and report["severity_counts"]["HIGH"] == 1


@pytest.mark.parametrize("kind", ["logread", "epoch"])
def test_a_login_log_in_another_format_says_so(kind):
    report = auth([auth_line(kind, n) for n in range(40)])
    assert report["findings"] == [] and "not understood" in report["not_understood"]
    assert IP not in report["not_understood"]


@pytest.mark.parametrize("program", sorted(auth_review.UNREAD_LOGIN_PROGRAMS))
def test_a_login_service_whose_words_are_not_known_is_named(program):
    said = auth([auth_line("classic", program="/usr/sbin/" + program, message="Bad password attempt")])["not_understood"]
    assert f"logins through {program} " in said and "this log was" not in said


def test_a_quiet_machine_with_no_logins_says_nothing():
    lines = [auth_line("classic", n, "pam_unix(cron:session): session opened for user root", "CRON") for n in range(9)]
    assert auth(lines)["not_understood"] is None
    assert auth([])["not_understood"] is None


def test_journalctls_own_remarks_and_a_messages_later_lines_are_not_another_format():
    assert auth(["-- No entries --"])["not_understood"] is None
    assert auth(["-- Boot 0123 --", "    more of it", "\tand more", ""] * 9)["not_understood"] is None


# ------------------------------------------------------------------ where it is shown

def save(path, lines):
    path.write_text("".join(line + "\n" for line in lines))
    return str(path)


def collect(tmp_path, name, log):
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    rows, inside = [], False
    for row in policy.read_text().splitlines():
        inside = row == "[response.sources]" if row.startswith("[") else inside
        key, equals, value = row.partition(" = ")
        if inside and equals and key.replace("_", "").isalnum():
            value = f'"{log}"' if key == name else {"true": "false"}.get(value, '""' if value[0] == '"' else value)
            value = "true" if key == "web_scan" else value
            rows.append(f"{key} = {value}")
        else:
            rows.append(row)
    policy.write_text("\n".join(rows) + "\n")
    state = {}
    _, gaps = re_.collect(re_.load_policy(policy), state, NOW, root=str(tmp_path))
    return [gap for gap in gaps if gap.startswith(name.partition("_")[0] + ": ")], state


@pytest.mark.parametrize("name, lines", [
    ("web_log", [web_line(kind)] * 3) for kind in UNREAD_WEB] + [
    ("auth_log", [auth_line("logread")] * 3), ("mail_log", [auth_line("epoch")] * 3)])
def test_a_response_pass_says_which_log_it_did_not_read_and_what_to_do(tmp_path, name, lines):
    log = save(tmp_path / "a.log", lines)
    (gap,), _ = collect(tmp_path, name, log)
    assert log in gap and "not understood" in gap and "response policy" in gap


def test_a_response_pass_names_the_service_and_offers_no_other_log_for_it(tmp_path):
    log = save(tmp_path / "a.log", [auth_line("classic", program="vsftpd", message="Bad password attempt")])
    (gap,), _ = collect(tmp_path, "auth_log", log)
    assert "vsftpd" in gap and "journal" not in gap


@pytest.mark.parametrize("name, lines", [
    ("web_log", [common("/")]), ("web_log", []), ("auth_log", [auth_line("classic")]), ("auth_log", [])])
def test_a_response_pass_over_a_log_it_reads_or_an_empty_one_has_no_gap(tmp_path, name, lines):
    assert collect(tmp_path, name, save(tmp_path / "a.log", lines))[0] == []


def test_the_commands_say_it_on_standard_error_and_keep_their_exit_code(tmp_path, capsys):
    for command, lines in (("web-review", [web_line("iis_no_heading")]), ("auth-review", [auth_line("logread")])):
        with pytest.raises(SystemExit) as ended:
            cli.main([command, "--input", save(tmp_path / "a.log", lines)])
        assert ended.value.code == 0
        out = capsys.readouterr()
        assert "was not understood" in out.err and json.loads(out.out)["not_understood"] in out.err


def test_the_hud_shows_a_login_log_it_did_not_read_as_unreadable_never_as_quiet(tmp_path):
    unread = save(tmp_path / "auth.log", [auth_line("logread")] * 9)
    seen = host_tripwires.review(tmp_path, auth_paths=(unread,), reference=NOW)["auth"]
    assert seen["state"] == "unreadable" and "not understood" in seen["reason"] and set(seen) == {"state", "reason"}
    read = save(tmp_path / "auth.log", [auth_line("iso", n) for n in range(9)])
    assert host_tripwires.review(tmp_path, auth_paths=(read,), reference=NOW)["auth"]["state"] == "ready"


def test_the_hud_shows_what_it_did_not_read_beside_what_it_found(tmp_path):
    lines = [auth_line("classic", program="useradd", message="new user: name=eve, UID=1001, GID=1001, home=/home/eve, "
                                                             "shell=/bin/bash, from=none"),
             auth_line("classic", program="vsftpd", message="Bad password attempt")]
    seen = host_tripwires.review(tmp_path, auth_paths=(save(tmp_path / "auth.log", lines),), reference=NOW)["auth"]
    assert seen["state"] == "ready" and [f["rule_id"] for f in seen["findings"]] == ["ACCOUNT_CREATED"]
    assert "vsftpd" in seen["not_understood"]


def test_logins_check_has_a_gap_for_a_log_it_did_not_read(tmp_path):
    gaps = []
    assert login_watch.read_events([save(tmp_path / "a.log", [auth_line("logread")])], gaps) == []
    assert len(gaps) == 1 and "not understood" in gaps[0]
    gaps = []
    login_watch.read_events([save(tmp_path / "a.log", [auth_line("iso")])], gaps)
    assert gaps == []


def test_the_share_is_taken_over_the_logs_end():
    watch = FormatWatch()
    for known in [True] * 15 + [False] * 5:
        watch.add(known)
    assert "5 of its last 20 lines" in watch.unread("x")
    watch.add(True)
    assert watch.unread("x") is None


def test_short_log_majority_and_login_coverage():
    assert web([common('/'), 'odd'])['not_understood'] is None
    assert web([common('/'), 'odd', 'odd'])['not_understood']
    for name, message in [('sshd', 'Failed password for example from unknown'),
                          ('dropbear', 'Bad password attempt for example from unknown')]:
        odd = auth_line('classic', program=name, message=message)
        good = auth_line('classic')
        assert auth([good, odd])['not_understood'] is None
        assert auth([good, odd, odd])['not_understood']
        assert auth([good] * 9 + [odd])['not_understood'] is None
