"""Wrong passwords at a login screen, as the system's own PAM logs them: opt-in, with MEGALODON_TEST_LIVE_PAM=1, as
root on a machine where journald runs, with libpam and the `login` and `sudo` PAM services.

The test asks the real PAM library to check passwords made up here for `nobody`, an account no one can log in to:
three times as the `login` service (a text console; GDM's `gdm-password` behaves the same), three times as `login`
from a documentation address (192.0.2.10, so not this machine's own screen) and three times as `sudo`. pam_unix
writes its own `authentication failure` line for each to the journal, where it stays like any logged line. Then three
times on one handle, as `login` retries, locally and from that address: pam_unix logs the first refusal, and libpam
the rest as `PAM 2 more authentication failures` when the handle ends; and three times each for `nobody` and `daemon`
(another account no one can log in to) on one handle, which pam_unix counts apart; and one `login` refusal followed by
`sudo` retries in one process, whose count is sudo's; and four slow tries on one handle, a burst only in a window
their span fits; and `daemon`'s password as `sudo` asks it of `nobody`, as sudo's rootpw asks root's of the user who
ran it, naming that user as PAM's requesting user. A syslog file such as /var/log/auth.log shows no process id for a program that logs without one, as
pam_unix's lines here do: the two-account lines are also read as such a file writes them, from the journal's own
fields. The `sudo` refusals count as wrong sudo passwords. Each run's lines carry terminal names of its own.

Last, the system's own sudo is run as `nobody` with three made-up passwords on its standard input. Classic sudo asks
for them, logs PAM's refusal and `user NOT in sudoers`; sudo-rs (Ubuntu's sudo from 25.10) refuses `nobody` before
asking and logs nothing, which the test then shows. Nothing is logged in, no account or password changes, and nothing
is sent off this machine.
"""
from __future__ import annotations

import ctypes
import ctypes.util
from ctypes import CFUNCTYPE, POINTER, Structure, byref, c_char_p, c_int, c_uint, c_void_p, cast, sizeof
from datetime import datetime, timedelta, timezone
import json
import os
import pwd
import secrets
import shutil
import subprocess
import time

import pytest

from megalodon import auth_review
from megalodon import response_engine as re_


def _usable():
    try:
        pwd.getpwnam("nobody")
    except KeyError:
        return False
    return (hasattr(os, "geteuid") and os.geteuid() == 0 and ctypes.util.find_library("pam") is not None
            and all(os.path.isfile(f"/etc/pam.d/{name}") for name in ("login", "sudo"))
            and os.path.exists("/dev/log") and os.path.exists("/run/systemd/journal/socket")
            and shutil.which("journalctl") is not None)


pytestmark = pytest.mark.skipif(
    os.environ.get("MEGALODON_TEST_LIVE_PAM") != "1" or not _usable(),
    reason="explicit live PAM check: needs MEGALODON_TEST_LIVE_PAM=1, root, a running journald with /dev/log, "
           "libpam, the login and sudo PAM services and the nobody account")

REMOTE = "192.0.2.10"            # a documentation address: a login said to come from another machine
PAM_USER, PAM_TTY, PAM_RHOST, PAM_RUSER, PAM_FAIL_DELAY = 2, 3, 4, 8, 10


class _Message(Structure):
    _fields_ = [("msg_style", c_int), ("msg", c_char_p)]


class _Response(Structure):
    _fields_ = [("resp", c_void_p), ("resp_retcode", c_int)]


_CONVERSE = CFUNCTYPE(c_int, c_int, POINTER(POINTER(_Message)), POINTER(POINTER(_Response)), c_void_p)
_DELAY = CFUNCTYPE(None, c_int, c_uint, c_void_p)


class _Conversation(Structure):
    _fields_ = [("conv", _CONVERSE), ("appdata_ptr", c_void_p)]


def _wrong_password(service, tty, rhost=None, tries=1, then=None, pause=0.0, user="nobody", ruser=None):
    """PAM checks of `user` on one handle with a password made up here, then as much for the account `then`, asked by
    `ruser` where given (as sudo names the user who ran it); PAM's own results (never success)."""
    libc = ctypes.CDLL(ctypes.util.find_library("c"))
    libc.calloc.restype = c_void_p
    libc.strdup.restype, libc.strdup.argtypes = c_void_p, [c_char_p]
    pam = ctypes.CDLL(ctypes.util.find_library("pam"))
    pam.pam_start.argtypes = [c_char_p, c_char_p, POINTER(_Conversation), POINTER(c_void_p)]
    pam.pam_set_item.argtypes = [c_void_p, c_int, c_void_p]
    pam.pam_authenticate.argtypes = [c_void_p, c_int]
    pam.pam_end.argtypes = [c_void_p, c_int]
    password = secrets.token_hex(8).encode()

    def converse(count, _messages, responses, _data):
        replies = cast(libc.calloc(count, sizeof(_Response)), POINTER(_Response))   # PAM frees what it is given
        for i in range(count):
            replies[i].resp, replies[i].resp_retcode = libc.strdup(password), 0
        responses[0] = replies
        return 0
    conversation = _Conversation(_CONVERSE(converse), None)
    no_pause = _DELAY(lambda status, usec, data: None)        # not the login screen's 3 s pause after each one
    handle = c_void_p()
    assert pam.pam_start(service.encode(), user.encode(), byref(conversation), byref(handle)) == 0
    tty_item, rhost_item = c_char_p(tty.encode()), c_char_p(rhost.encode() if rhost else None)
    pam.pam_set_item(handle, PAM_TTY, cast(tty_item, c_void_p))
    if rhost:
        pam.pam_set_item(handle, PAM_RHOST, cast(rhost_item, c_void_p))
    ruser_item = c_char_p(ruser.encode() if ruser else None)
    if ruser:
        pam.pam_set_item(handle, PAM_RUSER, cast(ruser_item, c_void_p))
    pam.pam_set_item(handle, PAM_FAIL_DELAY, cast(no_pause, c_void_p))
    results = []
    for n in range(tries):
        time.sleep(pause if n else 0)
        results.append(pam.pam_authenticate(handle, 0))
    if then:
        then_item = c_char_p(then.encode())
        pam.pam_set_item(handle, PAM_USER, cast(then_item, c_void_p))
        results += [pam.pam_authenticate(handle, 0) for _ in range(tries)]
    pam.pam_end(handle, results[-1])
    return results


@pytest.fixture(scope="module")
def tried():
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"           # this run's lines, whatever else the journal holds
    start = datetime.now(timezone.utc)
    results = [r for _ in range(3) for r in _wrong_password("login", tty)]
    results += [r for _ in range(3) for r in _wrong_password("login", tty, REMOTE)]
    results += [r for _ in range(3) for r in _wrong_password("sudo", tty)]
    return dict(tty=tty, results=results, lines=_logged(start, tty, 9))


@pytest.fixture(scope="module")
def retried():
    """Three tries on one handle, as `login` retries: here, and from another machine (on terminals of its own)."""
    here, there = (f"/dev/megalodon-{secrets.token_hex(4)}" for _ in range(2))
    start = datetime.now(timezone.utc)
    results = _wrong_password("login", here, tries=3) + _wrong_password("login", there, REMOTE, tries=3)
    lines = _logged(start, here, 2) + _logged(start, there, 2)
    return dict(here=here, there=there, results=results, lines=lines)


def _logged(start, tty, count):
    lines = []
    for _ in range(50):                                       # journald writes them a moment later
        lines = [line for line in auth_review.read_journal(start - timedelta(seconds=2), [])
                 if tty.encode() in line and b"authentication failure" in line]
        if len(lines) >= count:
            break
        time.sleep(0.2)
    return lines


def _kept(lines, *parts):
    return [line for line in lines if all(part in line for part in parts)]


def test_pam_refused_every_one_and_logged_it_to_the_journal(tried):
    assert all(result != 0 for result in tried["results"]), "a made-up password never logs nobody in"
    assert len(tried["lines"]) == 9
    assert len(_kept(tried["lines"], b"pam_unix(login:auth)", b"rhost= ")) == 3
    assert len(_kept(tried["lines"], f"rhost={REMOTE}".encode())) == 3
    assert len(_kept(tried["lines"], b"pam_unix(sudo:auth)")) == 3


def test_three_at_this_machines_own_console_are_local_login_failures(tried):
    report, reviewer = auth_review.review(tried["lines"], source="journal")
    assert reviewer.stats["unrecognized_lines"] == 0
    assert reviewer.stats["local_login_failures"] == 3, "the remote and the sudo ones are not counted"
    [finding] = [f for f in report["findings"] if f["rule_id"] == "LOCAL_LOGIN_FAILURES"]
    assert (finding["rule_id"], finding["severity"]) == ("LOCAL_LOGIN_FAILURES", "MEDIUM")
    assert finding["evidence"] == {"user": "nobody", "service": "login", "tty": tried["tty"],
                                   "threshold": 3, "window_seconds": 600}


def test_from_another_machine_they_are_not(tried):
    report, reviewer = auth_review.review(_kept(tried["lines"], f"rhost={REMOTE}".encode()), source="journal")
    assert reviewer.stats["local_login_failures"] == 0 and report["findings"] == []


def test_through_sudo_they_are_wrong_sudo_passwords_not_the_login_screens(tried):
    """PAM's `pam_unix(sudo:auth)` refusals: all sudo-rs leaves for a wrong password."""
    report, reviewer = auth_review.review(_kept(tried["lines"], b"pam_unix(sudo:auth)"), source="journal")
    assert (reviewer.stats["local_login_failures"], reviewer.stats["sudo_failures"]) == (0, 3)
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "nobody")]


def test_retries_on_one_handle_are_counted_from_libpams_own_count(retried):
    assert all(result != 0 for result in retried["results"]) and len(retried["results"]) == 6
    here = _kept(retried["lines"], retried["here"].encode())
    assert len(here) == 2 and len(_kept(here, b"PAM 2 more authentication failures")) == 1
    report, reviewer = auth_review.review(here, source="journal")
    assert reviewer.stats["local_login_failures"] == 3, "the first refusal and libpam's count of the other two"
    [finding] = report["findings"]
    assert (finding["rule_id"], finding["evidence"]["service"], finding["evidence"]["tty"]) == (
        "LOCAL_LOGIN_FAILURES", "login", retried["here"])


def test_retries_from_another_machine_on_one_handle_are_not(retried):
    there = _kept(retried["lines"], retried["there"].encode())
    assert len(there) == 2 and len(_kept(there, f"rhost={REMOTE}".encode())) == 2
    report, reviewer = auth_review.review(there, source="journal")
    assert reviewer.stats["local_login_failures"] == 0 and report["findings"] == []


def test_each_accounts_retries_on_one_handle_count_for_that_account():
    try:
        pwd.getpwnam("daemon")
    except KeyError:
        pytest.skip("no daemon account here")
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"
    start = datetime.now(timezone.utc)
    results = _wrong_password("login", tty, tries=3, then="daemon")
    lines = _logged(start, tty, 4)
    assert all(result != 0 for result in results) and len(results) == 6
    assert len(_kept(lines, b"PAM 2 more authentication failures")) == 2, "one count for each account"
    report, reviewer = auth_review.review(lines, source="journal")
    assert reviewer.stats["local_login_failures"] == 6
    assert sorted(f["subject"] for f in report["findings"]) == ["daemon", "nobody"]
    as_written = _as_a_syslog_file_writes_them(start, tty)
    assert len(as_written) == 4 and all(b"]: " not in line for line in as_written), "no process id in the file"
    report, reviewer = auth_review.review(as_written, source="auth.log")
    assert reviewer.stats["local_login_failures"] == 6, "joined by program and account where there is no pid"
    assert sorted(f["subject"] for f in report["findings"]) == ["daemon", "nobody"]


def _as_a_syslog_file_writes_them(start, tty):
    """This run's journal records as rsyslog writes them to a file: `TIME HOST IDENTIFIER[PID]: MESSAGE`, with the
    `[PID]` only when the program gave one (SYSLOG_PID). journalctl's own text adds the pid it saw (_PID) instead."""
    since = f"@{int((start - timedelta(seconds=2)).timestamp())}"
    found = subprocess.run([shutil.which("journalctl"), "--no-pager", "-o", "json", f"--since={since}"],
                           capture_output=True, check=True).stdout
    lines = []
    for record in map(json.loads, found.splitlines()):
        message = record.get("MESSAGE")
        if not isinstance(message, str) or tty not in message or "authentication failure" not in message:
            continue
        when = datetime.fromtimestamp(int(record["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc).isoformat()
        pid = f"[{record['SYSLOG_PID']}]" if record.get("SYSLOG_PID") else ""
        lines.append(f"{when} {record['_HOSTNAME']} {record['SYSLOG_IDENTIFIER']}{pid}: {message}\n".encode())
    return lines


def test_sudos_retries_after_one_wrong_login_password_are_not_the_login_screens():
    """In one process: one wrong `login` password, then three wrong `sudo` passwords on one handle. libpam's count of
    sudo's retries follows sudo's own refusal."""
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"
    start = datetime.now(timezone.utc)
    results = _wrong_password("login", tty) + _wrong_password("sudo", tty, tries=3)
    lines = _logged(start, tty, 3)
    assert all(result != 0 for result in results) and len(results) == 4
    assert [len(_kept(lines, part)) for part in (b"pam_unix(login:auth)", b"pam_unix(sudo:auth)",
                                                 b"PAM 2 more authentication failures")] == [1, 1, 1]
    report, reviewer = auth_review.review(lines, source="journal")
    assert (reviewer.stats["local_login_failures"], reviewer.stats["sudo_failures"]) == (1, 3)
    assert [f["rule_id"] for f in report["findings"]] == ["SUDO_FAILURES"], "sudo's, not the login screen's"


def test_sudo_dash_is_own_pam_service_counts_too():
    """`sudo -i` asks through the `sudo-i` PAM service on Debian and Ubuntu."""
    if not os.path.isfile("/etc/pam.d/sudo-i"):
        pytest.skip("no sudo-i PAM service here")
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"
    start = datetime.now(timezone.utc)
    results = _wrong_password("sudo-i", tty)
    lines = _logged(start, tty, 1)
    assert all(result != 0 for result in results) and len(_kept(lines, b"pam_unix(sudo-i:auth)")) == 1
    _report, reviewer = auth_review.review(lines, source="journal")
    assert (reviewer.stats["sudo_failures"], reviewer.stats["local_login_failures"]) == (1, 0)


def test_a_rootpw_password_counts_for_who_ran_sudo():
    """As sudo asks under rootpw or targetpw: PAM checks another account's password (here `daemon`'s) and names the
    user who ran sudo as its requesting user (`nobody`). Three tries of one wrong password each, as sudo-rs and classic
    sudo each log them, then one try of three on one handle: all `nobody`'s, read from the journal and as a syslog
    file writes them, with no process id."""
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"
    start = datetime.now(timezone.utc)
    results = [r for _ in range(3) for r in _wrong_password("sudo", tty, user="daemon", ruser="nobody")]
    results += _wrong_password("sudo", tty, tries=3, user="daemon", ruser="nobody")
    lines = _logged(start, tty, 5)
    assert all(result != 0 for result in results) and len(results) == 6
    assert len(_kept(lines, b"pam_unix(sudo:auth)", b"ruser=nobody", b"user=daemon")) == 4
    assert len(_kept(lines, b"PAM 2 more authentication failures", b"ruser=nobody")) == 1
    for read in (lines, _as_a_syslog_file_writes_them(start, tty)):
        report, reviewer = auth_review.review(read, source="journal")
        assert reviewer.stats["sudo_failures"] == 6 and "daemon" not in reviewer.sudo
        assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_FAILURES", "nobody")]


def test_the_systems_own_sudo_as_nobody():
    """The real sudo, as an account that is not in sudoers, given three made-up passwords."""
    sudo, setpriv = shutil.which("sudo"), shutil.which("setpriv")
    if not (sudo and setpriv):
        pytest.skip("no sudo or setpriv here")
    version = subprocess.run([sudo, "-V"], capture_output=True, text=True, timeout=30)
    rust = "sudo-rs" in (version.stdout + version.stderr).lower()
    start = datetime.now(timezone.utc)
    guesses = "".join(f"{secrets.token_hex(8)}\n" for _ in range(3))
    tried = subprocess.run([setpriv, "--reuid=nobody", "--regid=nogroup", "--clear-groups", sudo, "-S", "-k", "-p",
                            "", "true"], input=guesses, capture_output=True, text=True, timeout=120,
                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    assert tried.returncode != 0, "nobody is not allowed to run sudo"
    mine = lambda line: b" sudo" in line and (b"user=nobody" in line or b"nobody : " in line)
    lines = []
    for _ in range(10 if rust else 50):                       # journald writes them a moment later
        lines = [line for line in auth_review.read_journal(start - timedelta(seconds=2), []) if mine(line)]
        if not rust and len(lines) >= 2:
            break
        time.sleep(0.2)
    report, reviewer = auth_review.review(lines, source="journal")
    if rust:
        assert lines == [], "sudo-rs refuses a user not in sudoers before asking, and logs nothing for it"
        return
    assert len(_kept(lines, b"pam_unix(sudo:auth)")) == 1 and len(_kept(lines, b"user NOT in sudoers")) == 1
    assert (reviewer.stats["sudo_failures"], reviewer.stats["sudo_denied"]) == (1, 1)
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [("SUDO_DENIED", "nobody")]


def test_slow_retries_on_one_handle_are_a_burst_only_in_a_window_they_fit():
    """Four tries on one handle 1 s apart: libpam logs its count of the last three when the handle ends, about 3 s after
    the first. In a 2-second window those three alone would be a burst at the handle's end; they are not."""
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"
    start = datetime.now(timezone.utc)
    results = _wrong_password("login", tty, tries=4, pause=1.0)
    lines = _logged(start, tty, 2)
    assert all(result != 0 for result in results) and len(_kept(lines, b"PAM 3 more authentication failures")) == 1
    for window, reported in ((2, False), (30, True)):
        report, reviewer = auth_review.review(lines, source="journal",
                                              settings=auth_review.AuthReviewSettings(local_window_seconds=window))
        assert reviewer.stats["local_login_failures"] == 4
        assert bool(report["findings"]) is reported, f"window {window}s"


def test_the_response_engine_decides_it_from_an_auth_log_file_and_only_notifies(tried, tmp_path):
    """The real lines, kept in an auth log file of this run's own: the engine's `auth_log` set to a file. The login
    screen's wrong passwords and the wrong sudo passwords are each decided, and each only notifies."""
    log = tmp_path / "auth.log"
    log.write_bytes(b"".join(tried["lines"]))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    text = policy.read_text()
    for name in ("process_review", "rootkit_check"):
        text = text.replace(f"{name} = true", f"{name} = false")
    keep = {"auth_log": str(log), "web_log": "", "canary_manifest": ""}
    lines = []
    for raw_line in text.splitlines():
        name = raw_line.split("=")[0].strip()
        if name in keep:
            line = f"{name} = {json.dumps(keep[name])}"
        elif name.endswith(("_manifest", "_file", "_db")):
            line = f'{name} = ""'
        else:
            line = raw_line
        lines.append(line)
    policy.write_text("\n".join(lines) + "\n")
    ledger = tmp_path / "ledger.jsonl"
    result = re_.run(policy_path=policy, ledger=ledger, state_path=tmp_path / "state.json", protected=set(),
                     now=datetime.now(timezone.utc))
    assert not [gap for gap in result["gaps"] if gap.startswith("auth")], result["gaps"]
    decisions = sorted((json.loads(line) for line in ledger.read_text().splitlines()), key=lambda d: d["playbook"])
    assert [(d["playbook"], d["signal"]["rule_id"]) for d in decisions] == [
        ("login-screen-guessing", "LOCAL_LOGIN_FAILURES"), ("sudo-misuse", "SUDO_FAILURES")]
    for decision in decisions:
        assert decision["signal"]["source"] == "auth" and decision["signal"]["entities"].get("account") == ["nobody"]
        assert [(a["action"], a["target"]) for a in decision["actions"]] == [("notify", None)]
