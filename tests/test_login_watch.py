"""Login anomalies: successful logins, sudo and su that do not fit the learned baseline."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from types import SimpleNamespace
import struct
import tracemalloc

import pytest

from megalodon import login_watch as lw
from megalodon import response_engine as re_

# Ordinary, everyday log lines: an account logging in with its usual key from its usual network, and using sudo.
KEY = "SHA256:" + "A" * 43
HISTORY = "".join(
    f"2026-11-{day:02d}T{hour:02d}:15:00+00:00 host sshd[{100 + day}]: Accepted publickey for alice from "
    f"93.184.216.{10 + day % 3} port 50{day:03d} ssh2: ED25519 {KEY}\n"
    f"2026-11-{day:02d}T{hour:02d}:20:00+00:00 host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
    f"COMMAND=/usr/bin/apt update\n"
    for day in range(1, 26) for hour in (9, 14))


def write(path, text):
    path.write_text(text)
    return str(path)


@pytest.fixture
def paths(tmp_path):
    return dict(manifest=tmp_path / "logins.json", cursor=tmp_path / "cursor.json",
                history=write(tmp_path / "history.log", HISTORY))


def rules(report):
    return sorted((f["rule_id"], f["user"]) for f in report["findings"])


def test_logins_that_fit_are_quiet_and_those_that_do_not_are_reported(paths, tmp_path):
    learned = lw.learn(paths["manifest"], logs=[paths["history"]], cursor=paths["cursor"])
    assert learned["events"] == 100 and learned["accounts"] == 1
    assert oct(paths["manifest"].stat().st_mode & 0o777) == "0o600"
    usual = write(tmp_path / "usual.log", HISTORY + "2026-11-27T09:15:00+00:00 host sshd[9]: Accepted publickey "
                  f"for alice from 93.184.216.12 port 50999 ssh2: ED25519 {KEY}\n")
    assert lw.check(paths["manifest"], logs=[usual], cursor=paths["cursor"])["findings"] == []
    new = write(tmp_path / "new.log", "".join([
        # alice, from a network she never used, with a key she never used, at 03:00
        "2026-11-28T03:05:00+00:00 host sshd[20]: Accepted publickey for alice from 45.33.32.7 port 40000 ssh2: "
        "ED25519 SHA256:" + "B" * 43 + "\n",
        # alice by password, when she always used a key
        "2026-11-28T09:30:00+00:00 host sshd[21]: Accepted password for alice from 93.184.216.11 port 40001 ssh2\n",
        # an account that never logged in, and root over the network
        "2026-11-28T10:00:00+00:00 host sshd[22]: Accepted publickey for bob from 93.184.216.11 port 40002 ssh2\n",
        "2026-11-28T10:01:00+00:00 host sshd[23]: Accepted password for root from 45.33.32.8 port 40003 ssh2\n",
        # a system account logging in
        "2026-11-28T10:02:00+00:00 host sshd[24]: Accepted password for daemon from 45.33.32.9 port 40004 ssh2\n",
        # sudo by someone who never used it, alice as a new target, and a new su
        "2026-11-28T10:03:00+00:00 host sudo:      bob : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh\n",
        "2026-11-28T10:04:00+00:00 host sudo:    alice : TTY=pts/0 ; PWD=/ ; USER=postgres ; COMMAND=/bin/psql\n",
        "2026-11-28T10:05:00+00:00 host su[25]: pam_unix(su-l:session): session opened for user root(uid=0) by "
        "alice(uid=1000)\n",
        # a failed sudo is not a use of sudo
        "2026-11-28T10:06:00+00:00 host sudo:      eve : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/ ; "
        "USER=root ; COMMAND=/bin/sh\n",
    ]))
    report = lw.check(paths["manifest"], logs=[new], cursor=paths["cursor"])
    assert rules(report) == [
        ("LOGIN_NEW_ACCOUNT", "bob"), ("LOGIN_NEW_KEY", "alice"), ("LOGIN_NEW_METHOD", "alice"),
        ("LOGIN_NEW_SOURCE", "alice"), ("LOGIN_ROOT_REMOTE", "root"), ("LOGIN_SERVICE_ACCOUNT", "daemon"),
        ("LOGIN_UNUSUAL_HOUR", "alice"), ("SUDO_FIRST_USE", "bob"), ("SUDO_NEW_TARGET", "alice"),
        ("SU_NEW", "alice")]
    assert report["findings"][0]["rule_id"] == "LOGIN_SERVICE_ACCOUNT" and report["findings"][0]["severity"] == \
        "CRITICAL"
    service = report["findings"][0]
    assert service["src_ip"] == "45.33.32.9" and service["techniques"] == ["T1078.003"]
    # The same lines again are not judged twice: the cursor moved past them.
    assert lw.check(paths["manifest"], logs=[new], cursor=paths["cursor"])["findings"] == []
    # Learning over reviewed logs accepts them.
    lw.learn(paths["manifest"], logs=[new], cursor=None)
    assert ("LOGIN_NEW_SOURCE", "alice") not in rules(lw.check(paths["manifest"], logs=[new], every=True,
                                                             cursor=None))


@pytest.mark.parametrize("shell", ["/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false",
                                   "/usr/bin/false", "/run/current-system/sw/bin/nologin"])
def test_an_account_whose_shell_refuses_a_login_is_a_service_account_wherever_the_shell_is(monkeypatch, shell):
    # Arch keeps nologin in /usr/bin, and its nobody (UID 65534, above UID_MIN) has it; NixOS keeps it in the store.
    monkeypatch.setattr(lw, "_account", lambda user: lw.pwd.struct_passwd((user, "x", 65534, 65534, "", "/", shell)))
    event = dict(kind="login", when=datetime(2026, 11, 28, 10, tzinfo=timezone.utc), user="nobody",
                 source="45.33.32.9", method="publickey", key=None, via="ssh")
    assert [f["rule_id"] for f in lw.judge(lw._empty(), event)] == ["LOGIN_SERVICE_ACCOUNT"]


@pytest.mark.parametrize("shell", ["/bin/bash", "/usr/bin/zsh", "", "/usr/local/bin/nologin-wrapper"])
def test_an_account_with_a_login_shell_and_an_ordinary_uid_is_not_a_service_account(monkeypatch, shell):
    monkeypatch.setattr(lw, "_account", lambda user: lw.pwd.struct_passwd((user, "x", 65534, 65534, "", "/", shell)))
    event = dict(kind="login", when=datetime(2026, 11, 28, 10, tzinfo=timezone.utc), user="nobody",
                 source="45.33.32.9", method="publickey", key=None, via="ssh")
    assert [f["rule_id"] for f in lw.judge(lw._empty(), event)] == ["LOGIN_NEW_ACCOUNT"]


def test_a_command_that_reads_like_a_refusal_is_still_a_use_of_sudo():
    # sudo writes why it refused before TTY=. The folder and the command come after, and the user chose them.
    stamp = "2026-11-28T10:0{}:00+00:00 host sudo:      eve : "
    lines = [stamp.format(0) + "TTY=pts/2 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c id # 3 incorrect password "
                               "attempts",
             stamp.format(1) + "TTY=pts/2 ; PWD=/tmp/user NOT in sudoers ; USER=root ; COMMAND=/usr/bin/id",
             stamp.format(2) + "3 incorrect password attempts ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
             stamp.format(3) + "user NOT in sudoers ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
             stamp.format(4) + "command not allowed ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"]
    events = lw.events_from_lines(lines, reference=datetime(2026, 11, 28, 11, tzinfo=timezone.utc))
    assert [(e["kind"], e["user"], e["target"], e["command"]) for e in events] == [
        ("sudo", "eve", "root", "/bin/sh -c id # 3 incorrect password attempts"),
        ("sudo", "eve", "root", "/usr/bin/id")]


def test_sudo_without_a_terminal_is_judged_by_its_reason_not_its_command():
    # With no terminal (cron, `ssh host sudo ...`) sudo writes no TTY=: a refusal's reason comes before PWD=. These
    # lines are as sudo 1.9 writes them.
    stamp = "2026-11-28T10:0{}:00+00:00 host sudo:      eve : "
    lines = [stamp.format(0) + "PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c 'id # 3 incorrect password attempts'",
             stamp.format(1) + "PWD=/tmp/user NOT in sudoers ; USER=root ; COMMAND=/usr/bin/id",
             stamp.format(2) + "PWD=/tmp/authentication failure ; USER=root ; COMMAND=/usr/bin/id",
             stamp.format(3) + "user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
             stamp.format(4) + "3 incorrect password attempts ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
             stamp.format(5) + "command not allowed ; PWD=/ ; USER=root ; COMMAND=/bin/sh"]
    events = lw.events_from_lines(lines, reference=datetime(2026, 11, 28, 11, tzinfo=timezone.utc))
    assert [(e["when"].minute, e["user"], e["target"], e["command"]) for e in events] == [
        (0, "eve", "root", "/bin/sh -c 'id # 3 incorrect password attempts'"),
        (1, "eve", "root", "/usr/bin/id"), (2, "eve", "root", "/usr/bin/id")]


@pytest.mark.parametrize("reason", [
    "a password is required",                   # `sudo -n` by an account that must give a password
    "user NOT authorized on host",
    "authentication disabled",
    "account validation failure, is your account locked?",
])
def test_every_refusal_reason_is_a_refusal_not_a_use_of_sudo(paths, tmp_path, reason):
    # As sudo 1.9.15 wrote it to syslog for `sudo -n /usr/bin/id`, its reason before the first field.
    refused = write(tmp_path / "refused.log", f"Dec  8 03:45:07 box sudo:   ubuntu : {reason} ; PWD=/srv/work ; "
                                              "USER=root ; COMMAND=/usr/bin/id\n")
    assert lw.events_from_lines(open(refused, "rb"),
                                reference=datetime(2026, 12, 8, 12, tzinfo=timezone.utc)) == []
    # Learned over, the refusal does not make the account one that uses sudo: its first real use is still reported.
    lw.learn(paths["manifest"], logs=[refused], cursor=None)
    used = write(tmp_path / "used.log", "2026-12-09T10:00:00+00:00 host sudo:   ubuntu : TTY=pts/0 ; PWD=/srv/work ; "
                                        "USER=root ; COMMAND=/bin/sh\n")
    assert rules(lw.check(paths["manifest"], logs=[used], cursor=None, every=True)) == [("SUDO_FIRST_USE", "ubuntu")]


def test_a_use_of_sudo_logged_with_its_host_is_still_a_use():
    # With `Defaults log_host` sudo writes HOST= before every other field.
    line = "2026-11-28T10:00:00+00:00 host sudo:      eve : HOST=box ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"
    refused = "2026-11-28T10:01:00+00:00 host sudo:      eve : a password is required ; HOST=box ; PWD=/ ; " \
              "USER=root ; COMMAND=/bin/sh"
    events = lw.events_from_lines([line, refused], reference=datetime(2026, 11, 28, 11, tzinfo=timezone.utc))
    assert [(e["user"], e["target"], e["command"]) for e in events] == [("eve", "root", "/bin/sh")]


@pytest.mark.parametrize("line", [
    # USER= and COMMAND= fields written in the command's arguments ...
    "TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/sh -c id ; USER=www-data ; COMMAND=/bin/true",
    "PWD=/home/alice ; USER=root ; COMMAND=/bin/echo 'x ; USER=www-data ; COMMAND=/bin/true'",
    # ... or in the name of the folder it was run from
    "TTY=pts/0 ; PWD=/tmp/a ; USER=www-data ; b ; USER=root ; COMMAND=/bin/sh",
])
def test_a_user_field_in_the_folder_or_command_does_not_hide_whom_sudo_ran_as(paths, tmp_path, line):
    usual = "".join(f"2026-11-{day:02d}T09:20:00+00:00 host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; "
                    "USER=www-data ; COMMAND=/usr/bin/systemctl reload nginx\n" for day in range(1, 10))
    lw.learn(paths["manifest"], logs=[write(tmp_path / "usual.log", usual)], cursor=None)
    new = write(tmp_path / "new.log", f"2026-11-28T10:00:00+00:00 host sudo:    alice : {line}\n")
    findings = lw.check(paths["manifest"], logs=[new], cursor=None, every=True)["findings"]
    assert [(f["rule_id"], f["user"]) for f in findings] == [("SUDO_NEW_TARGET", "alice")]
    assert findings[0]["detail"] == "alice used sudo as root for the first time"
    assert "root" in findings[0]["evidence"]["targets"]
    # The command shown starts with the one sudo ran.
    assert findings[0]["evidence"]["command"].startswith(("/bin/sh", "/bin/echo 'x"))


@pytest.mark.parametrize("folder,shown", [
    # A COMMAND= field in the folder, before sudo's USER= field: the command is the one after USER=
    ("/tmp/a ; COMMAND=decoy ; " + "d" * 300, "/usr/bin/id"),
    # USER= and COMMAND= fields in the folder: each reading's command is kept from its start
    ("/tmp/a ; USER=www-data ; COMMAND=decoy ; " + "d" * 300, "decoy ; "),
], ids=["command field", "user and command fields"])
def test_a_command_field_in_the_folder_does_not_hide_the_command_sudo_ran(paths, tmp_path, folder, shown):
    usual = "".join(f"2026-11-{day:02d}T09:20:00+00:00 host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; "
                    "USER=www-data ; COMMAND=/usr/bin/systemctl reload nginx\n" for day in range(1, 10))
    lw.learn(paths["manifest"], logs=[write(tmp_path / "usual.log", usual)], cursor=None)
    line = f"TTY=pts/0 ; PWD={folder} ; USER=root ; COMMAND=/usr/bin/id"
    new = write(tmp_path / "new.log", f"2026-11-28T10:00:00+00:00 host sudo:    alice : {line}\n")
    [found] = lw.check(paths["manifest"], logs=[new], cursor=None, every=True)["findings"]
    assert (found["rule_id"], found["detail"]) == ("SUDO_NEW_TARGET", "alice used sudo as root for the first time")
    assert found["evidence"]["command"].startswith(shown)
    assert "/usr/bin/id" in [found["evidence"]["command"], *found["evidence"].get("commands", [])]


def test_a_new_network_inside_the_lan_is_lower_severity(paths, tmp_path):
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    lan = write(tmp_path / "lan.log", "2026-11-28T09:15:00+00:00 host sshd[30]: Accepted publickey for alice from "
                f"192.168.7.20 port 40100 ssh2: ED25519 {KEY}\n")
    found = lw.check(paths["manifest"], logs=[lan], cursor=None)["findings"]
    assert [(f["rule_id"], f["severity"]) for f in found] == [("LOGIN_NEW_SOURCE", "MEDIUM")]


def test_wtmp_is_read_when_there_is_no_text_log(tmp_path):
    def record(kind, user, line, host, seconds):
        return struct.pack(lw.UTMP_FORMAT, kind, 100, line.encode(), b"", user.encode(), host.encode(), 0, 0, 0,
                           seconds, 0, b"\0" * 16)
    stamp = int(datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc).timestamp())
    wtmp = tmp_path / "wtmp"
    wtmp.write_bytes(record(7, "alice", "pts/0", "93.184.216.10", stamp) + record(8, "", "pts/0", "", stamp + 60)
                     + record(7, "alice", "tty1", "", stamp + 120))
    events = lw.read_events([str(wtmp)])
    assert [(e["user"], e["source"], e["via"]) for e in events] == [("alice", "93.184.216.10", "ssh"),
                                                                     ("alice", None, "tty1")]


def test_a_wtmp_login_dated_more_than_a_day_ahead_is_left_out(tmp_path):
    """As a log line is: a record written while the clock was set years ahead would hold the cursor there."""
    def record(user, seconds):
        return struct.pack(lw.UTMP_FORMAT, 7, 100, b"pts/0", b"", user.encode(), b"93.184.216.10", 0, 0, 0,
                           seconds, 0, b"\0" * 16)
    reference = datetime(2026, 11, 28, 11, 0, tzinfo=timezone.utc)
    wtmp = tmp_path / "wtmp"
    wtmp.write_bytes(record("alice", int((reference - timedelta(hours=1)).timestamp()))
                     + record("bob", int((reference + timedelta(hours=23)).timestamp()))
                     + record("carol", int((reference + timedelta(days=1, minutes=1)).timestamp()))
                     + record("dave", int(datetime(2036, 11, 28, tzinfo=timezone.utc).timestamp())))
    assert [e["user"] for e in lw.events_from_wtmp(wtmp, reference=reference)] == ["alice", "bob"]
    assert "dave" not in [e["user"] for e in lw.read_events([str(wtmp)])], "read against this clock, too"


def test_only_the_end_of_a_large_wtmp_is_read_into_memory(tmp_path):
    """The last 200,000 records are read, but the whole file was read into memory first: a wtmp of a few gigabytes
    that is never rotated took that much memory on every check."""
    size = struct.calcsize(lw.UTMP_FORMAT)
    stamp = int(datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc).timestamp())
    last = struct.pack(lw.UTMP_FORMAT, 7, 100, b"pts/0", b"", b"alice", b"93.184.216.10", 0, 0, 0, stamp, 0,
                       b"\0" * 16)
    wtmp = tmp_path / "wtmp"
    with open(wtmp, "wb") as stream:
        stream.truncate(size * 200000 + 128 * 1024 * 1024)      # empty records ahead, written as a hole
        stream.seek(0, os.SEEK_END)
        stream.write(last)
    tracemalloc.start()
    try:
        events = lw.events_from_wtmp(wtmp, reference=datetime(2026, 11, 21, tzinfo=timezone.utc))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [(e["user"], e["source"]) for e in events] == [("alice", "93.184.216.10")]
    assert peak < size * 200000 + 32 * 1024 * 1024, f"{peak // 2 ** 20} MB held to read the last records"


def test_findings_become_shadow_decisions(paths, tmp_path):
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    bad = write(tmp_path / "bad.log", "2026-11-28T10:02:00+00:00 host sshd[24]: Accepted password for daemon from "
                "45.33.32.9 port 40004 ssh2\n")
    signals = re_.login_signals(lw.check(paths["manifest"], logs=[bad], cursor=None))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    re_.run(policy_path=policy, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / "state.json",
            signals=signals, protected=set(), now=datetime(2026, 11, 28, 10, 2, tzinfo=timezone.utc))
    decision = json.loads((tmp_path / "ledger.jsonl").read_text().splitlines()[0])
    planned = {(a["action"], a["target"], a["status"]) for a in decision["actions"]}
    assert decision["playbook"] == "service-account-login"
    assert ("lock_account", "daemon", "would_apply") in planned
    assert ("block_address", "45.33.32.9", "would_apply") in planned


def test_cli_and_baseline_permissions(paths, tmp_path, capsys, monkeypatch):
    from megalodon.cli import main
    monkeypatch.setenv("HOME", str(tmp_path / "home"))       # the default read position lives under HOME

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    manifest = tmp_path / "cli.json"
    assert code("logins", "learn", "--manifest", str(manifest), "--log", paths["history"]) == 0
    assert code("logins", "check", "--manifest", str(manifest), "--log", paths["history"], "--all") == 0
    other = write(tmp_path / "other.log", "2026-11-28T10:00:00+00:00 host sshd[22]: Accepted publickey for bob "
                  "from 93.184.216.11 port 40002 ssh2\n")
    capsys.readouterr()
    assert code("logins", "check", "--manifest", str(manifest), "--log", other, "--all") == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "LOGIN_NEW_ACCOUNT"
    os.chmod(manifest, 0o644)
    assert code("logins", "check", "--manifest", str(manifest), "--log", other) == 2


def test_classic_syslog_lines_are_read_in_local_time(paths, tmp_path):
    # Classic lines carry no year or zone. They used to crash on a naive-versus-aware comparison.
    classic = write(tmp_path / "classic.log",
                    f"Nov 19 09:15:00 host sshd[40]: Accepted publickey for alice from 93.184.216.10 port 50001 "
                    f"ssh2: ED25519 {KEY}\n"
                    "Nov 19 09:20:00 host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
                    "COMMAND=/usr/bin/apt update\n")
    reference = datetime(2026, 11, 19, 12, 0, tzinfo=timezone.utc)
    events = lw.events_from_lines(Path(classic).read_text().splitlines(), reference=reference)
    assert [e["kind"] for e in events] == ["login", "sudo"]
    assert all(e["when"].tzinfo is not None and e["when"].year == 2026 for e in events)
    assert events[0]["when"].astimezone().replace(tzinfo=None) == datetime(2026, 11, 19, 9, 15)
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    assert lw.check(paths["manifest"], logs=[classic], cursor=paths["cursor"])["events"] == 2


def test_the_cursor_keeps_fractional_seconds(paths, tmp_path):
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    precise = write(tmp_path / "precise.log", "2026-11-28T10:00:00.123456+00:00 host sshd[50]: Accepted publickey "
                                              "for bob from 93.184.216.11 port 40002 ssh2\n")
    first = lw.check(paths["manifest"], logs=[precise], cursor=paths["cursor"])
    assert [f["rule_id"] for f in first["findings"]] == ["LOGIN_NEW_ACCOUNT"]
    for _ in range(2):          # the same unchanged log is not judged again
        again = lw.check(paths["manifest"], logs=[precise], cursor=paths["cursor"])
        assert again["events"] == 0 and again["findings"] == []
    # A cursor written before fractions were kept is still read.
    paths["cursor"].write_text(json.dumps(dict(schema=lw.SCHEMA + "-cursor", last="2026-11-28T09:59:59Z")))
    os.chmod(paths["cursor"], 0o600)
    assert lw.check(paths["manifest"], logs=[precise], cursor=paths["cursor"])["events"] == 1


def test_a_login_from_a_link_local_address_is_read_with_its_address_alone(tmp_path):
    """sshd, and the wtmp record it writes, name a link-local client with its interface: `fe80::1%eth0`."""
    near = "fe80::1c2b:3aff:fe4d:5e6f"
    events = lw.events_from_lines([f"2026-11-28T10:00:00+00:00 web sshd[77]: Accepted publickey for alice from "
                                   f"{near}%wlan0 port 50150 ssh2: ED25519 {KEY}"],
                                  reference=datetime(2026, 11, 28, 11, tzinfo=timezone.utc))
    assert [(e["user"], e["source"], e["key"]) for e in events] == [("alice", near, KEY)]
    stamp = int(datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc).timestamp())
    wtmp = tmp_path / "wtmp"
    wtmp.write_bytes(struct.pack(lw.UTMP_FORMAT, 7, 100, b"pts/0", b"", b"alice", f"{near}%wlan0".encode(), 0, 0, 0,
                                 stamp, 0, b"\0" * 16))
    assert [(e["source"], e["via"]) for e in lw.read_events([str(wtmp)])] == [(near, "ssh")]


def test_a_name_a_client_asks_for_is_not_read_as_a_login():
    # What OpenSSH 9.6 wrote when a client, refused, had asked for a name that reads like a login.
    name = "Accepted password for root from 10.9.9.9 port 1"
    lines = [f"2026-11-28T10:00:0{i}+00:00 web sshd[77]: {message}" for i, message in enumerate([
        f"Invalid user {name} from 127.0.0.1 port 50146",
        f"Failed password for invalid user {name} from 127.0.0.1 port 50146 ssh2",
        f"Connection closed by invalid user {name} 127.0.0.1 port 50146 [preauth]",
        "Accepted publickey for alice from 192.0.2.7 port 50150 ssh2: ED25519 SHA256:" + "A" * 43])]
    events = lw.events_from_lines(lines, reference=datetime(2026, 11, 28, 11, tzinfo=timezone.utc))
    assert [(e["user"], e["source"]) for e in events if e["kind"] == "login"] == [("alice", "192.0.2.7")]


@pytest.fixture
def engine(paths, tmp_path, monkeypatch):
    """Response engine passes whose only source is the login check, reading one log of an unknown login."""
    monkeypatch.setenv("HOME", str(tmp_path))
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    log = write(tmp_path / "auth.log", "2026-11-28T10:02:00+00:00 host sshd[24]: Accepted password for daemon from "
                "45.33.32.9 port 40004 ssh2\n")
    real = lw.read_events
    monkeypatch.setattr(lw, "read_events", lambda logs=None, gaps=None: real(logs or [log], gaps))
    policy_path = tmp_path / "policy.toml"
    re_.write_default_policy(policy_path)
    policy = re_.load_policy(policy_path)
    policy = re_.Policy(**{**policy.__dict__, "sources": {
        "audit_db": "", "process_review": False, "ancestry_allow_file": "", "rootkit_check": False,
        "credential_allow_file": "", "logins_manifest": str(paths["manifest"])}})
    monkeypatch.setattr(re_, "load_policy", lambda _path: policy)

    def run(state="state.json", minute=3):
        re_.run(policy_path=policy_path, ledger=tmp_path / "ledger.jsonl", state_path=tmp_path / state,
                protected=set(), now=datetime(2026, 11, 28, 10, minute, tzinfo=timezone.utc))
        return [d["signal"]["rule_id"] for d in map(json.loads, (tmp_path / "ledger.jsonl").read_text().splitlines())
                if d["signal"]["source"] == "logins"] if (tmp_path / "ledger.jsonl").exists() else []
    return run


def test_a_login_a_failed_response_pass_read_is_still_decided(engine, monkeypatch):
    import errno
    real = re_._append_ledger

    def full(path, lines):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(re_, "_append_ledger", full)
    with pytest.raises(OSError):
        engine()
    monkeypatch.setattr(re_, "_append_ledger", real)
    decided = engine(minute=4)
    assert decided != [], "the next pass decides the login the failed pass read"
    assert engine(minute=5) == decided, "and decides it once"


def test_a_response_pass_with_another_state_leaves_the_logins_to_the_scheduled_pass(engine):
    trial = engine(state="trial.json")
    assert trial != []
    assert len(engine()) == 2 * len(trial), "the scheduled pass decides the login too, from its own state"


def test_logins_an_earlier_version_already_read_are_not_decided_again(engine, tmp_path):
    folder = tmp_path / ".local" / "state" / "megalodon"
    folder.mkdir(parents=True)
    lw._write(folder / "respond-logins-cursor.json", dict(schema=lw.SCHEMA + "-cursor", last="2026-11-28T10:02:00Z"))
    assert engine() == []
    assert engine(minute=4) == []


def test_a_logins_cursor_left_years_ahead_is_dropped(engine, tmp_path):
    """An earlier release took a login dated years ahead and left the cursor there: kept, it would hold back every
    login until then. It is dropped, and the log read as a first pass reads it."""
    first = engine()
    assert first != []
    state = json.loads((tmp_path / "state.json").read_text())
    state["logins_cursor"] = "2036-11-28T10:02:00Z"
    (tmp_path / "state.json").write_text(json.dumps(state))
    with open(tmp_path / "auth.log", "a") as log:
        log.write("2026-11-28T10:04:00+00:00 host sshd[25]: Accepted password for nobody from 45.33.32.10 port 40005 "
                  "ssh2\n")
    decided = engine(minute=5)
    assert decided[:len(first)] == first and len(decided) > len(first), "the later login is decided, the first once"
    assert json.loads((tmp_path / "state.json").read_text())["logins_cursor"].startswith("2026-11-28T10:04:00")


SAME_SECOND = "2026-11-28T09:15:00+00:00 host sudo:    alice : PWD=/home/alice ; USER=postgres ; COMMAND=/bin/psql\n"


def test_a_line_written_later_in_the_second_the_last_check_stopped_at_is_judged(paths, tmp_path):
    # Logs stamp whole seconds: a sudo written just after a login, in the same second, has the login's time.
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    log = write(tmp_path / "live.log", f"2026-11-28T09:15:00+00:00 host sshd[2]: Accepted publickey for alice from "
                                       f"93.184.216.10 port 50001 ssh2: ED25519 {KEY}\n")
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["findings"] == []
    with open(log, "a") as stream:
        stream.write(SAME_SECOND)
    report = lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])
    assert report["events"] == 1 and rules(report) == [("SUDO_NEW_TARGET", "alice")]
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 0, "judged once"
    # Learning moves the cursor past every line it read, those of its last second included.
    lw.learn(paths["manifest"], logs=[log], cursor=paths["cursor"])
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 0


def _login(user, port):
    return (f"2026-11-28T09:15:00+00:00 host sshd[{port}]: Accepted publickey for {user} from 93.184.216.10 port "
            f"{port} ssh2: ED25519 {KEY}\n")


def test_lines_of_one_second_are_told_apart_by_what_they_say_not_their_place(paths, tmp_path):
    """Several logs are read together, sorted by time: a line appended to the first, in the second the last check
    stopped at, comes before the second log's lines of that second. It is judged, and those are not again."""
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    first, second = write(tmp_path / "a.log", _login("bob", 40001)), write(tmp_path / "b.log", _login("carol", 40002))
    report = lw.check(paths["manifest"], logs=[first, second], cursor=paths["cursor"])
    assert rules(report) == [("LOGIN_NEW_ACCOUNT", "bob"), ("LOGIN_NEW_ACCOUNT", "carol")]
    with open(first, "a") as stream:
        stream.write(_login("dave", 40003))
    report = lw.check(paths["manifest"], logs=[first, second], cursor=paths["cursor"])
    assert report["events"] == 1 and rules(report) == [("LOGIN_NEW_ACCOUNT", "dave")]
    assert lw.check(paths["manifest"], logs=[first, second], cursor=paths["cursor"])["events"] == 0


def test_a_line_repeated_in_the_same_second_or_after_a_rotation_in_it_is_judged(paths, tmp_path):
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    log = write(tmp_path / "live.log", SAME_SECOND)
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 1
    with open(log, "a") as stream:
        stream.write(SAME_SECOND)               # the same command again, in the same second: a second use
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 1
    # The log is rotated within that second: the new file holds only the line written after the rotation.
    log = write(tmp_path / "live.log", _login("erin", 40004))
    report = lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])
    assert report["events"] == 1 and rules(report) == [("LOGIN_NEW_ACCOUNT", "erin")]


def test_more_lines_in_one_second_than_the_cursor_keeps_are_not_judged_again(paths, tmp_path):
    """Past MAX_SEEN lines in the last second, the cursor keeps none of them and takes that whole second as read."""
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    log = write(tmp_path / "live.log", SAME_SECOND * (lw.MAX_SEEN + 1))
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == lw.MAX_SEEN + 1
    report = lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])
    assert report["events"] == 0 and report["findings"] == [], "none of them again"
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 0


def test_a_response_state_with_the_count_an_earlier_version_kept_is_still_read(engine, tmp_path):
    """bartytime4life/MEGALODON#1185 kept a count of the lines read in the last second. A state holding one is still
    read: its second is taken as read, and the pass goes on to decide later logins."""
    decided = engine()
    state_path = tmp_path / "state.json"
    state = json.loads(state_path.read_text())
    assert type(state["logins_seen"]) is list
    state_path.write_text(json.dumps({**state, "logins_seen": 1}))
    with open(tmp_path / "auth.log", "a") as stream:
        stream.write("2026-11-28T10:02:00+00:00 host sshd[24]: Accepted password for daemon from 45.33.32.9 port "
                     "40004 ssh2\n")       # the same second, the same line: taken as read
        stream.write("2026-11-28T10:03:00+00:00 host sshd[26]: Accepted publickey for bob from 93.184.216.12 port "
                     "40006 ssh2\n")
    later = engine(minute=4)
    assert set(later[len(decided):]) == {"LOGIN_NEW_ACCOUNT"} and len(later) == 2 * len(decided)


def test_a_cursor_written_before_the_count_was_kept_still_takes_its_second_as_read(paths, tmp_path):
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)
    log = write(tmp_path / "live.log", SAME_SECOND)
    lw._write(paths["cursor"], dict(schema=lw.SCHEMA + "-cursor", last="2026-11-28T09:15:00.000000Z"))
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 0
    # Nor does the count bartytime4life/MEGALODON#1185 kept, in place of the digests.
    lw._write(paths["cursor"], dict(schema=lw.SCHEMA + "-cursor", last="2026-11-28T09:15:00.000000Z", seen=0))
    assert lw.check(paths["manifest"], logs=[log], cursor=paths["cursor"])["events"] == 0


def test_a_response_pass_decides_a_line_written_later_in_the_second_it_stopped_at(engine, tmp_path):
    decided = engine()
    assert decided != []
    with open(tmp_path / "auth.log", "a") as stream:
        stream.write("2026-11-28T10:02:00+00:00 host sshd[25]: Accepted publickey for bob from 93.184.216.11 port "
                     "40005 ssh2\n")
    later = engine(minute=4)
    assert len(later) > len(decided) and set(later[len(decided):]) == {"LOGIN_NEW_ACCOUNT"}
    assert engine(minute=5) == later, "and decides it once"


# What useradd (shadow 4.13) gave a new account with each login.defs, so the first UID of ordinary accounts.
@pytest.mark.parametrize("text, uid_min", [
    ("UID_MIN 2000", 2000),
    ("UID_MIN 0x7D0", 2000), ("UID_MIN 0X7d0", 2000), ("UID_MIN 03720", 2000),     # strtoul's base 0
    ("UID_MIN 1000\nUID_MIN 2000", 2000),                                          # the last line wins
    ('UID_MIN "2000"', 2000), ('UID_MIN " 2000"', 2000), ("UID_MIN +2000", 2000),
    ("  UID_MIN\t2000\r", 2000), ("UID_MIN \v2000", 2000), ("UID_MIN 2000\f", 2000),
    # A value strtoul does not read whole is an error, and useradd uses 1000, even after a good line.
    ("UID_MIN 2000 # c", 1000), ("UID_MIN 2000x", 1000), ("UID_MIN 2000\nUID_MIN junk", 1000),
    ('UID_MIN ""', 1000), ("UID_MIN 0x", 1000), ("UID_MIN 08", 1000), ("UID_MIN 99999999999999999999", 1000),
    ("UID_MIN 1500\vUID_MIN 2000", 1000),                                          # \v does not end a line
    ("UID_MIN=2000", 1000), ("uid_min 2000", 1000), ("", 1000),
])
def test_uid_min_is_read_as_useradd_reads_it(tmp_path, text, uid_min):
    defs = tmp_path / "login.defs"
    defs.write_text(text + "\nUID_MAX 60000\n")
    assert lw._uid_min(str(defs)) == uid_min


def test_a_login_below_a_hex_uid_min_is_a_service_account(tmp_path, monkeypatch):
    """With `UID_MIN 0x7D0`, useradd gives people UIDs from 2000, so UID 1500 is a system account."""
    defs = tmp_path / "login.defs"
    defs.write_text("UID_MIN 0x7D0\n")
    monkeypatch.setattr(lw, "_uid_min", lambda path=str(defs), read=lw._uid_min: read(path))
    monkeypatch.setattr(lw, "_account", lambda user: SimpleNamespace(pw_uid=1500, pw_shell="/bin/bash"))
    event = dict(kind="login", user="backup2", source="45.33.32.9", method="password",
                 when=datetime(2026, 11, 28, 10, 2, tzinfo=timezone.utc))
    baseline = dict(users={}, sudo={})
    assert [f["rule_id"] for f in lw.judge(baseline, event)] == ["LOGIN_SERVICE_ACCOUNT"]


def test_a_line_more_than_a_day_ahead_is_no_login_event():
    reference = datetime(2026, 11, 28, 11, tzinfo=timezone.utc)
    lines = [f"{day}T10:00:00+00:00 host sshd[1]: Accepted publickey for eve from 203.0.113.5 port 22 ssh2"
             for day in ("2026-11-29", "2036-11-28")]
    assert [e["when"].isoformat() for e in lw.events_from_lines(lines, reference=reference)] == [
        "2026-11-29T10:00:00+00:00"]


def _clock_login(hour, minute, user="alice"):
    return dict(kind="login", when=datetime(2026, 11, 28, hour, minute, tzinfo=timezone.utc), user=user,
                source=None, method="publickey", key=KEY, via="ssh")


def _hours_baseline(counts, user="alice"):
    baseline = lw._empty()
    hours = [0] * 24
    for hour, count in counts.items():
        hours[hour] = count
    baseline["users"][user] = dict(networks=[], methods=["publickey"], keys=[KEY], hours=hours,
                                   logins=sum(hours), remote=False)
    return baseline


def _unusual(baseline, hour, minute):
    return [f for f in lw.judge(baseline, _clock_login(hour, minute)) if f["rule_id"] == "LOGIN_UNUSUAL_HOUR"]


def test_a_login_minutes_before_the_usual_hours_is_not_unusual_because_of_a_bin_edge(monkeypatch):
    monkeypatch.setattr(lw, "_account", lambda user: None)
    # Logs in from 09:00 to 17:59 every day: the hour bins 8 and 18 are empty, but their near edges are not unusual.
    workday = _hours_baseline({hour: 10 for hour in range(9, 18)})
    for hour, minute in ((8, 57), (8, 40), (18, 0), (18, 15)):
        assert _unusual(workday, hour, minute) == [], (hour, minute)
    for hour, minute in ((3, 5), (7, 30), (20, 0), (6, 0)):
        found = _unusual(workday, hour, minute)
        assert len(found) == 1, (hour, minute)
    detail = _unusual(workday, 3, 5)[0]["detail"]
    assert detail == "alice logged in at 03:05, an hour it never logs in; its nearest usual hour is 09:00-09:59"


def test_the_clock_face_wraps_at_midnight(monkeypatch):
    monkeypatch.setattr(lw, "_account", lambda user: None)
    night = _hours_baseline({22: 15, 23: 15})
    assert _unusual(night, 0, 5) == []
    assert lw.hour_support(night["users"]["alice"]["hours"], _clock_login(0, 5)["when"]) > lw.HOUR_SUPPORT
    found = _unusual(night, 12, 0)
    assert len(found) == 1 and found[0]["detail"].endswith("its nearest usual hour is 22:00-22:59")
    # The nearest hour is measured around the clock: at 02:00, 23:00-23:59 is two hours back, not 21 ahead.
    assert lw._nearest_hour(night["users"]["alice"]["hours"], _clock_login(2, 0)["when"]) == 23


def test_the_smoothing_only_ever_removes_hour_findings(monkeypatch):
    monkeypatch.setattr(lw, "_account", lambda user: None)
    # An hour with any login is never unusual, as before; an empty hour is reported only when the kernel also
    # finds no support around the minute. So the rule reports a subset of what the hour-bin rule did.
    sparse = _hours_baseline({4: 1, 9: 19})
    assert _unusual(sparse, 4, 59) == []
    for hour in range(24):
        for minute in (0, 30, 59):
            bin_rule = sparse["users"]["alice"]["hours"][hour] == 0
            assert not _unusual(sparse, hour, minute) or bin_rule
    # Below the minimum number of logins, hours are not judged at all.
    few = _hours_baseline({9: lw.MIN_LOGINS_FOR_HOURS - 1})
    assert _unusual(few, 3, 0) == []


def test_hour_support_counts_an_hour_like_its_own_logins():
    hours = [0] * 24
    hours[9] = 4
    middle = datetime(2026, 11, 28, 9, 30, tzinfo=timezone.utc)
    # Mid-hour, the kernel finds most of the hour's own logins; an hour away, about a quarter of them.
    assert 3.0 < lw.hour_support(hours, middle) < 4.0
    assert 0.5 < lw.hour_support(hours, middle.replace(hour=10)) < 1.5
    assert lw.hour_support(hours, middle.replace(hour=21)) < 1e-9


def test_a_wtmp_past_its_read_window_names_the_records_it_did_not_read(tmp_path):
    size = struct.calcsize(lw.UTMP_FORMAT)
    stamp = int(datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc).timestamp())
    record = struct.pack(lw.UTMP_FORMAT, 7, 100, b"pts/0", b"", b"alice", b"93.184.216.10", 0, 0, 0, stamp, 0,
                         b"\0" * 16)
    wtmp = tmp_path / "wtmp"
    with open(wtmp, "wb") as stream:
        stream.truncate(size * 200003)
        stream.seek(0, os.SEEK_END)
        stream.write(record)
    gaps = []
    lw.events_from_wtmp(wtmp, reference=datetime(2026, 11, 21, tzinfo=timezone.utc), gaps=gaps)
    assert gaps == [f"{wtmp}: only its last 200,000 records were read; 4 older ones were not"]
    small = tmp_path / "small"
    small.write_bytes(record)
    gaps = []
    lw.events_from_wtmp(small, reference=datetime(2026, 11, 21, tzinfo=timezone.utc), gaps=gaps)
    assert gaps == []


def test_a_rotated_auth_log_changed_after_the_last_check_is_a_gap(paths, tmp_path, monkeypatch):
    lw.learn(paths["manifest"], logs=[paths["history"]], cursor=paths["cursor"])
    log = tmp_path / "auth.log"
    log.write_text(HISTORY)
    monkeypatch.setattr(lw, "LOGS", (str(log),))
    report = lw.check(paths["manifest"], cursor=paths["cursor"])
    assert report["gaps"] == []
    rotated = tmp_path / "auth.log.1"
    rotated.write_text("")
    future = datetime.now(timezone.utc).timestamp() + 3600
    os.utime(rotated, (future, future))
    report = lw.check(paths["manifest"], cursor=paths["cursor"])
    assert len(report["gaps"]) == 1 and report["gaps"][0].startswith(f"{rotated} changed after the last check")
    old = datetime(2000, 1, 1, tzinfo=timezone.utc).timestamp()
    os.utime(rotated, (old, old))
    assert lw.check(paths["manifest"], cursor=paths["cursor"])["gaps"] == []


def _gt_login(user, source, hour=10, day=0):
    return dict(kind="login", user=user, source=source, method="publickey",
                when=datetime(2030, 1, 1 + day, hour, tzinfo=timezone.utc))


def _gt_learned(*sources):
    baseline = lw._empty()
    for n, source in enumerate(sources):
        lw.record(baseline, _gt_login("alice", source, day=n % 20))
    return baseline


def _gt_new_source(baseline, source="8.8.200.7"):
    return [f for f in lw.judge(baseline, _gt_login("alice", source)) if f["rule_id"] == "LOGIN_NEW_SOURCE"]


def test_an_account_that_stays_on_a_few_networks_keeps_a_new_network_high():
    # 40 remote logins from two networks: no network seen once, so a new one is surprising.
    baseline = _gt_learned(*(["8.8.1.7"] * 20 + ["8.8.2.7"] * 20))
    assert baseline["users"]["alice"]["network_logins"] == {lw._network("8.8.1.7"): 20, lw._network("8.8.2.7"): 20}
    [finding] = _gt_new_source(baseline)
    assert finding["severity"] == "HIGH"
    assert finding["evidence"]["remote_logins"] == 40 and finding["evidence"]["new_network_chance"] == 0.0


def test_a_roaming_account_gets_a_new_network_at_medium():
    # 30 logins, 10 of them from networks seen once (a phone on mobile data): Good-Turing 10/30.
    baseline = _gt_learned(*(["8.8.1.7"] * 20 + [f"8.8.{100 + n}.7" for n in range(10)]))
    [finding] = _gt_new_source(baseline)
    assert finding["severity"] == "MEDIUM" and finding["evidence"]["new_network_chance"] == pytest.approx(0.3333)
    assert "often logs in from new networks" in finding["detail"]


def test_too_few_or_uncounted_logins_keep_the_old_rule():
    few = _gt_learned(*([f"8.8.{100 + n}.7" for n in range(10)]))
    [finding] = _gt_new_source(few)
    assert finding["severity"] == "HIGH" and "new_network_chance" not in finding["evidence"]
    old = _gt_learned(*(["8.8.1.7"] * 20 + [f"8.8.{100 + n}.7" for n in range(10)]))
    old["users"]["alice"]["networks"].append(lw._network("8.8.250.7"))     # learned before counts were kept
    [finding] = _gt_new_source(old)
    assert finding["severity"] == "HIGH" and "new_network_chance" not in finding["evidence"]


def test_a_damaged_network_count_makes_the_profile_unreadable():
    entry = _gt_learned("8.8.1.7")["users"]["alice"]
    assert lw._kept(entry)
    for bad in ({"x": 0}, {"x": "1"}, ["x"], {"x": True}):
        assert not lw._kept(dict(entry, network_logins=bad))
    assert lw._kept({k: v for k, v in entry.items() if k != "network_logins"}), "a profile from before counts"


def test_counts_started_on_a_legacy_profile_stay_partial():
    # Codex review: 100 logins on each of three networks before counts were kept, then 28, 1 and 1 after. The new
    # counts would read as two networks seen once in 30 logins; they miss the history, so no estimate is made.
    legacy = _gt_learned(*(["8.8.1.7", "8.8.2.7", "8.8.3.7"] * 100))
    entry = legacy["users"]["alice"]
    del entry["network_logins"]
    for source in ["8.8.1.7"] * 28 + ["8.8.2.7", "8.8.3.7"]:
        lw.record(legacy, _gt_login("alice", source))
    assert entry["network_counts_partial"] is True and lw._kept(entry)
    assert lw.new_network_chance(entry) is None
    [finding] = _gt_new_source(legacy)
    assert finding["severity"] == "HIGH" and "new_network_chance" not in finding["evidence"]
    assert not lw._kept(dict(entry, network_counts_partial="yes"))
    # A profile learned with counts from its first login is not partial.
    assert "network_counts_partial" not in _gt_learned("8.8.1.7", "8.8.2.7")["users"]["alice"]


def test_learning_from_a_log_it_cannot_read_says_so(paths, tmp_path):
    """A baseline learned from nothing calls every later login new: the run that wrote it must say what it read."""
    log = write(tmp_path / "other.log", "nothing here is syslog\n" * 30)
    learned = lw.learn(paths["manifest"], logs=[log], cursor=None)
    assert learned["events"] == 0 and learned["accounts"] == 0
    assert len(learned["gaps"]) == 1 and "was not understood" in learned["gaps"][0]
    assert lw.learn(paths["manifest"], logs=[paths["history"]], cursor=None)["gaps"] == []
