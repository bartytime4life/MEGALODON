"""Wrong passwords at a login screen, as the system's own PAM logs them: opt-in, with MEGALODON_TEST_LIVE_PAM=1, as
root on a machine where journald runs, with libpam and the `login` and `sudo` PAM services.

The test asks the real PAM library to check passwords made up here for `nobody`, an account no one can log in to:
three times as the `login` service (a text console; GDM's `gdm-password` behaves the same), three times as `login`
from a documentation address (192.0.2.10, so not this machine's own screen) and three times as `sudo`. pam_unix
writes its own `authentication failure` line for each to the journal, where it stays like any logged line; this
run's lines carry a terminal name of its own. Nothing is logged in, no account or password changes, and nothing is
sent off this machine.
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
PAM_TTY, PAM_RHOST, PAM_FAIL_DELAY = 3, 4, 10


class _Message(Structure):
    _fields_ = [("msg_style", c_int), ("msg", c_char_p)]


class _Response(Structure):
    _fields_ = [("resp", c_void_p), ("resp_retcode", c_int)]


_CONVERSE = CFUNCTYPE(c_int, c_int, POINTER(POINTER(_Message)), POINTER(POINTER(_Response)), c_void_p)
_DELAY = CFUNCTYPE(None, c_int, c_uint, c_void_p)


class _Conversation(Structure):
    _fields_ = [("conv", _CONVERSE), ("appdata_ptr", c_void_p)]


def _wrong_password(service, tty, rhost=None):
    """One PAM check of `nobody` with a password made up here; PAM's own result (never success)."""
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
    assert pam.pam_start(service.encode(), b"nobody", byref(conversation), byref(handle)) == 0
    tty_item, rhost_item = c_char_p(tty.encode()), c_char_p(rhost.encode() if rhost else None)
    pam.pam_set_item(handle, PAM_TTY, cast(tty_item, c_void_p))
    if rhost:
        pam.pam_set_item(handle, PAM_RHOST, cast(rhost_item, c_void_p))
    pam.pam_set_item(handle, PAM_FAIL_DELAY, cast(no_pause, c_void_p))
    result = pam.pam_authenticate(handle, 0)
    pam.pam_end(handle, result)
    return result


@pytest.fixture(scope="module")
def tried():
    tty = f"/dev/megalodon-{secrets.token_hex(4)}"           # this run's lines, whatever else the journal holds
    start = datetime.now(timezone.utc)
    results = [_wrong_password("login", tty) for _ in range(3)]
    results += [_wrong_password("login", tty, REMOTE) for _ in range(3)]
    results += [_wrong_password("sudo", tty) for _ in range(3)]
    lines = []
    for _ in range(50):                                       # journald writes them a moment later
        lines = [line for line in auth_review.read_journal(start - timedelta(seconds=2), [])
                 if tty.encode() in line and b"authentication failure" in line]
        if len(lines) >= 9:
            break
        time.sleep(0.2)
    return dict(tty=tty, results=results, lines=lines)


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
    [finding] = report["findings"]
    assert (finding["rule_id"], finding["severity"]) == ("LOCAL_LOGIN_FAILURES", "MEDIUM")
    assert finding["evidence"] == {"user": "nobody", "service": "login", "tty": tried["tty"],
                                   "threshold": 3, "window_seconds": 600}


@pytest.mark.parametrize("part", [f"rhost={REMOTE}".encode(), b"pam_unix(sudo:auth)"], ids=["remote", "sudo"])
def test_from_another_machine_or_through_sudo_they_are_not(tried, part):
    report, reviewer = auth_review.review(_kept(tried["lines"], part), source="journal")
    assert reviewer.stats["local_login_failures"] == 0 and report["findings"] == []


def test_the_response_engine_decides_it_from_an_auth_log_file_and_only_notifies(tried, tmp_path):
    """The real lines, kept in an auth log file of this run's own: the engine's `auth_log` set to a file."""
    log = tmp_path / "auth.log"
    log.write_bytes(b"".join(tried["lines"]))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    text = policy.read_text()
    for name in ("process_review", "rootkit_check"):
        text = text.replace(f"{name} = true", f"{name} = false")
    keep = {"auth_log": str(log), "web_log": "", "canary_manifest": ""}
    lines = []
    for line in text.splitlines():
        name = line.split("=")[0].strip()
        if name in keep:
            line = f"{name} = {json.dumps(keep[name])}"
        elif name.endswith(("_manifest", "_file", "_db")):
            line = f'{name} = ""'
        lines.append(line)
    policy.write_text("\n".join(lines) + "\n")
    ledger = tmp_path / "ledger.jsonl"
    result = re_.run(policy_path=policy, ledger=ledger, state_path=tmp_path / "state.json", protected=set(),
                     now=datetime.now(timezone.utc))
    assert not [gap for gap in result["gaps"] if gap.startswith("auth")], result["gaps"]
    [decision] = [json.loads(line) for line in ledger.read_text().splitlines()]
    assert decision["playbook"] == "login-screen-guessing" and decision["signal"]["source"] == "auth"
    assert decision["signal"]["entities"].get("account") == ["nobody"]
    assert [(a["action"], a["target"]) for a in decision["actions"]] == [("notify", None)]
