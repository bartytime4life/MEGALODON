"""Enforcement: only allowed decisions, made under the pinned policy and recent, are carried out, once, and undone."""
from __future__ import annotations

import base64
from datetime import timedelta
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import struct
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from megalodon import enforcement as en
from megalodon import response_engine as re_


def paths(tmp_path):
    return dict(policy=tmp_path / "response.toml", ledger=tmp_path / "ledger.jsonl", state=tmp_path / "state.json",
                enforce=tmp_path / "enforce.toml", journal=tmp_path / "enforced.jsonl",
                enforce_state=tmp_path / "enforce-state.json", quarantine=tmp_path / "quarantine")


def decide(p, signals, now=None):
    re_.run(policy_path=p["policy"], ledger=p["ledger"], state_path=p["state"], signals=signals, protected=set(),
            now=now)


def enable(p, actions, playbooks, **extra):
    text = p["enforce"].read_text()
    text = text.replace("enabled = false", "enabled = true").replace("actions = []", f"actions = {json.dumps(actions)}")
    text = text.replace("playbooks = []", f"playbooks = {json.dumps(playbooks)}")
    text = text.replace(f'quarantine_folder = "{en.DEFAULT_QUARANTINE}"', f'quarantine_folder = "{p["quarantine"]}"')
    for key, value in extra.items():
        text = text.replace(f"{key} = ", f"{key} = {value}\n# was: {key} = ", 1)
    p["enforce"].write_text(text)


def enforce(p, **kw):
    return en.run(policy_path=p["enforce"], response_policy=p["policy"], ledger=p["ledger"], journal=p["journal"],
                  state_path=p["enforce_state"], protected=set(), **kw)


@pytest.fixture
def p(tmp_path):
    p = paths(tmp_path)
    re_.write_default_policy(p["policy"])
    en.init(p["enforce"], response_policy=p["policy"])
    return p


def state_of(pid):
    text = Path(f"/proc/{pid}/stat").read_text()
    return text[text.rindex(")") + 2]


@pytest.fixture
def child():
    process = subprocess.Popen(["sleep", "60"])
    time.sleep(0.1)
    yield process
    process.kill()
    process.wait()


def memory_signal(process, start=None, *, at=None):
    text = Path(f"/proc/{process.pid}/stat").read_text()
    started = int(text[text.rindex(")") + 2:].split()[19])
    exe = os.readlink(f"/proc/{process.pid}/exe")
    report = dict(checked_at=en._iso(at or en._now()), findings=[dict(
        rule_id="MEMORY_ELF_IN_ANONYMOUS", severity="CRITICAL", subject=f"memory:{process.pid}:{start}",
        detail="an ELF image in anonymous memory",
        evidence=dict(processes=[dict(pid=process.pid, start=started if start is None else start, program=exe)]))])
    return re_.memory_signals(report)


def test_off_by_default_and_a_strict_policy(p):
    assert "enabled = false" in p["enforce"].read_text() and oct(p["enforce"].stat().st_mode & 0o777) == "0o600"
    assert enforce(p)["enabled"] is False
    assert not p["journal"].with_name("enforced.jsonl.lock").exists(), "a run that is off creates nothing"
    os.chmod(p["enforce"], 0o666)                                   # anyone could turn enforcement on
    with pytest.raises(re_.ResponseError, match="writable only by you"):
        en.load_policy(p["enforce"])
    os.chmod(p["enforce"], 0o600)
    p["enforce"].write_text(p["enforce"].read_text().replace("actions = []", 'actions = ["wipe_disk"]'))
    with pytest.raises(en.EnforcementError, match="actions may list only"):
        en.load_policy(p["enforce"])


@pytest.mark.skipif(not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open"), reason="needs pidfd")
def test_the_exact_process_is_suspended_once_and_resumed(p, child):
    enable(p, ["suspend_process"], ["code-loaded-into-memory"])
    decide(p, memory_signal(child))
    result = enforce(p)
    assert [r["action"] for r in result["applied"]] == ["suspend_process"]
    for _ in range(50):
        if state_of(child.pid) == "T":
            break
        time.sleep(0.02)
    assert state_of(child.pid) == "T", "stopped, not killed"
    assert enforce(p)["applied"] == [], "carried out once"
    journal = en.entries(p["journal"])
    assert oct(p["journal"].stat().st_mode & 0o777) == "0o600"
    assert [r["status"] for r in journal] == ["pending", "applied"]
    assert [r["id"] for r in en.active(p["journal"])] == [result["applied"][0]["id"]]
    en.undo(result["applied"][0]["id"], journal=p["journal"])
    time.sleep(0.05)
    assert state_of(child.pid) in "SR" and en.active(p["journal"]) == []
    with pytest.raises(en.EnforcementError, match="no applied"):
        en.undo(result["applied"][0]["id"], journal=p["journal"])


@pytest.mark.skipif(not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open"), reason="needs pidfd")
def test_a_different_start_time_is_never_signalled(p, child):
    enable(p, ["suspend_process"], ["code-loaded-into-memory"])
    decide(p, memory_signal(child, start=1))                         # the PID now names another process
    result = enforce(p)
    assert result["applied"] == [] and "no longer the one decided on" in result["refused"][0]["reason"]
    assert state_of(child.pid) in "SR"


def test_refused_unless_pinned_recent_and_listed(p, child):
    enable(p, ["suspend_process"], ["some-other-playbook"])
    decide(p, memory_signal(child))
    assert "not listed" in enforce(p)["refused"][0]["reason"]
    enable(p, ["suspend_process"], ["code-loaded-into-memory"])
    p["enforce"].write_text(p["enforce"].read_text().replace('["some-other-playbook"]', '["code-loaded-into-memory"]'))
    decide(p, memory_signal(child, start=2))
    later = en._now() + timedelta(minutes=30)
    assert "too old" in enforce(p, now=later)["refused"][0]["reason"]
    with open(p["policy"], "a") as policy:                          # the response policy is edited after review
        policy.write("# edited\n")
    decide(p, memory_signal(child, start=3))
    assert "other than the pinned one" in enforce(p)["refused"][0]["reason"]
    assert state_of(child.pid) in "SR"


def test_a_file_is_quarantined_and_restored(p, tmp_path):
    shell = tmp_path / "uploads/shell.php"
    shell.parent.mkdir()
    shell.write_text("<?php echo 1; ?>")
    os.chmod(shell, 0o640)
    digest = hashlib.sha256(shell.read_bytes()).hexdigest()
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(shell))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    result = enforce(p)
    assert [r["action"] for r in result["applied"]] == ["quarantine_file"] and not shell.exists()
    kept = Path(result["applied"][0]["undo"]["kept"])
    assert stat_mode(kept) == 0 and result["applied"][0]["undo"]["sha256"] == digest
    en.undo(result["applied"][0]["id"], journal=p["journal"])
    assert hashlib.sha256(shell.read_bytes()).hexdigest() == digest and stat_mode(shell) == 0o640
    assert not kept.exists()



@pytest.mark.skipif(os.geteuid() != 0, reason="only root's undo sets the owner, where the kernel clears the bits")
@pytest.mark.parametrize("mode", [0o4755, 0o2750, 0o6711])
def test_a_file_is_restored_with_its_setuid_and_setgid_bits(p, tmp_path, mode):
    tool = tmp_path / "uploads/tool"
    tool.parent.mkdir()
    tool.write_bytes(b"#!/bin/sh\n")
    os.chown(tool, 0, 0)
    os.chmod(tool, mode)
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(tool))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    applied = enforce(p)["applied"][0]
    assert applied["undo"]["mode"] == mode and not tool.exists()
    en.undo(applied["id"], journal=p["journal"])
    assert oct(os.stat(tool).st_mode & 0o7777) == oct(mode)


def quarantine_and_undo(p, path):
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(path))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    applied = enforce(p)["applied"][0]
    assert applied["action"] == "quarantine_file" and not path.exists()
    en.undo(applied["id"], journal=p["journal"])
    return applied


def test_a_file_is_restored_with_its_extended_attributes(p, tmp_path, monkeypatch):
    page = tmp_path / "uploads/page.php"
    page.parent.mkdir()
    page.write_text("<?php ?>")
    try:
        os.setxattr(page, "user.origin", b"upload\x00form")
        os.setxattr(page, "user.note", b"0123456789")
    except OSError as exc:
        pytest.skip(f"this file system keeps no user extended attributes: {exc}")
    monkeypatch.setattr(en, "MAX_XATTR_BYTES", 12)     # room for the first, by name, and not the second
    undo = quarantine_and_undo(p, page)["undo"]
    assert undo["xattrs"] == {"user.note": base64.b64encode(b"0123456789").decode()}
    assert undo["xattrs_left_out"] == ["user.origin"]
    assert os.getxattr(page, "user.note") == b"0123456789" and "user.origin" not in os.listxattr(page)


@pytest.mark.skipif(os.geteuid() != 0, reason="only root sets file capabilities and gives the file back its owner")
def test_a_file_is_restored_with_its_acl_and_file_capabilities(p, tmp_path):
    tool = tmp_path / "uploads/tool"
    tool.parent.mkdir()
    tool.write_bytes(b"#!/bin/sh\n")
    os.chmod(tool, 0o750)
    # Owner rwx, the owning group nothing, account 65534 r-x, mask r-x, others nothing. The mode's group bits are the
    # mask: without the ACL they would be the owning group's, which it keeps out.
    entries = ((1, 7, 0xFFFFFFFF), (4, 0, 0xFFFFFFFF), (8, 5, 65534), (0x10, 5, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF))
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    # cap_net_raw permitted and effective, as `setcap cap_net_raw+ep` writes it (VFS_CAP_REVISION_2).
    caps = struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0)
    try:
        os.setxattr(tool, "system.posix_acl_access", acl)
        os.setxattr(tool, "security.capability", caps)
    except OSError as exc:
        pytest.skip(f"this file system keeps no ACLs or file capabilities: {exc}")
    quarantine_and_undo(p, tool)
    assert os.getxattr(tool, "system.posix_acl_access") == acl
    assert os.getxattr(tool, "security.capability") == caps and stat_mode(tool) == 0o750

def test_a_file_without_an_acl_does_not_come_back_with_its_folders_default_acl(p, tmp_path):
    page = tmp_path / "uploads/page.php"
    page.parent.mkdir()
    page.write_text("<?php ?>")
    os.chmod(page, 0o640)
    # A default ACL the folder got after the file was made, naming group 65534 rw-: a file made in the folder now
    # takes it as its own access ACL, and with mode 0640 the mask lets that group read.
    entries = ((1, 7, 0xFFFFFFFF), (4, 5, 0xFFFFFFFF), (8, 6, 65534), (0x10, 7, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF))
    try:
        os.setxattr(page.parent, "system.posix_acl_default",
                    struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries))
    except OSError as exc:
        pytest.skip(f"this file system keeps no ACLs: {exc}")
    applied = quarantine_and_undo(p, page)
    assert applied["undo"]["xattrs"] == {}
    assert "system.posix_acl_access" not in os.listxattr(page) and stat_mode(page) == 0o640


def fills_at(monkeypatch, folder, room=65536):
    """A disk under `folder` with `room` bytes free, as the kernel fills one: a write that does not fit writes what
    does and raises nothing; only the next one fails with ENOSPC."""
    real = os.write

    def write(fd, data):
        try:
            path = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            path = ""
        if not path.startswith(str(folder)):
            return real(fd, data)
        left = room - sum(f.stat().st_size for f in Path(folder).rglob("*") if f.is_file())
        if left <= 0:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, bytes(data[:left]))
    monkeypatch.setattr(os, "write", write)


def test_a_file_is_never_removed_for_a_copy_cut_short_by_a_full_disk(p, tmp_path, monkeypatch):
    shell = tmp_path / "uploads/shell.php"
    shell.parent.mkdir()
    shell.write_bytes(os.urandom(100 * 1024))
    digest = hashlib.sha256(shell.read_bytes()).hexdigest()
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(shell))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    p["quarantine"].mkdir(parents=True)
    with monkeypatch.context() as patch:
        fills_at(patch, p["quarantine"])
        result = enforce(p)
    assert result["applied"] == [] and "could not be copied" in result["refused"][0]["reason"]
    assert hashlib.sha256(shell.read_bytes()).hexdigest() == digest, "the file is still there, whole"
    assert list(p["quarantine"].iterdir()) == [], "no part copy is left behind"


def test_a_file_put_back_onto_a_full_disk_is_not_left_cut_short(p, tmp_path, monkeypatch):
    shell = tmp_path / "uploads/shell.php"
    shell.parent.mkdir()
    shell.write_bytes(os.urandom(100 * 1024))
    digest = hashlib.sha256(shell.read_bytes()).hexdigest()
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(shell))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    applied = enforce(p)["applied"][0]
    kept = Path(applied["undo"]["kept"])
    with monkeypatch.context() as patch:
        fills_at(patch, shell.parent)
        with pytest.raises(en.EnforcementError, match="could not be written back"):
            en.undo(applied["id"], journal=p["journal"])
    assert not shell.exists(), "no part of the file is left in its place"
    os.chmod(kept, 0o600)
    assert hashlib.sha256(kept.read_bytes()).hexdigest() == digest, "the quarantined copy is kept, whole"
    os.chmod(kept, 0)
    # With room again, the same undo puts the whole file back.
    en.undo(applied["id"], journal=p["journal"])
    assert hashlib.sha256(shell.read_bytes()).hexdigest() == digest and not kept.exists()


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


class Commands:
    def __init__(self, missing=()):
        self.ran, self.missing = [], set(missing)

    def __call__(self, argv, data=None):
        self.ran.append(list(argv))
        if argv[:3] == ["nft", "list", "table"] and "table" in self.missing:
            self.missing.discard("table")
            return SimpleNamespace(returncode=1, stdout="", stderr="No such file or directory")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


@pytest.mark.parametrize("line", ['[]', '"x"', '{"actions": 5}', '{"actions": ["block_address"]}',
                                  '{"actions": [{"action": "block_address", "status": "would_apply"}]}'])
def test_a_ledger_line_a_run_cannot_read_never_stops_it_after_an_earlier_decision_was_carried_out(p, line):
    commands = Commands(missing=["table"])
    enable(p, ["block_address"], ["dropped-tool-phoning-home"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program="/tmp/x", address="93.184.216.250", port=443,
        protocol="tcp", detail="a dropped tool", evidence=dict(processes=[]))])
    decide(p, re_.egress_signals(report))
    with open(p["ledger"], "a") as stream:
        stream.write(line + "\n")               # changed by hand, or by someone else
    result = enforce(p, executor=en.Executor(run=commands, quarantine=p["quarantine"]))
    assert [r["action"] for r in result["applied"]] == ["block_address"] and result["skipped_lines"] == 1
    # The block that was carried out is journaled, so it can be listed and undone; the next run reads nothing new.
    assert [(r["action"], r["status"]) for r in en.entries(p["journal"])] == [
        ("block_address", "pending"), ("block_address", "applied")]
    again = enforce(p, executor=en.Executor(run=commands, quarantine=p["quarantine"]))
    assert again["decisions"] == 0 and again["applied"] == [] and again["skipped_lines"] == 0


def test_a_ledger_cut_short_in_place_is_read_from_its_start(tmp_path):
    """Emptied in place (`copytruncate`, or by hand) it is the same file: decisions written since are not passed over."""
    def line(number):
        return json.dumps(dict(actions=[], number=number)) + "\n"
    ledger, state = tmp_path / "ledger.jsonl", {}
    ledger.write_text(line(1) + line(2) + line(3))
    assert [d["number"] for d in en._decisions(ledger, state)] == [1, 2, 3]
    ledger.write_text(line(4))
    assert [d["number"] for d in en._decisions(ledger, state)] == [4]
    assert en._decisions(ledger, state) == []


def test_a_decision_is_read_only_with_the_parts_its_actions_read(p):
    enable(p, ["block_address"], ["dropped-tool-phoning-home"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program="/tmp/x", address="93.184.216.250", port=443,
        protocol="tcp", detail="a dropped tool", evidence=dict(processes=[]))])
    decide(p, re_.egress_signals(report))
    decision = json.loads(p["ledger"].read_text().splitlines()[0])
    assert en._readable(decision)
    noticed = json.loads(json.dumps(decision))
    noticed["actions"].append(dict(action="notify", target=None, status="would_apply"))
    assert en._readable(noticed)
    noticed["signal"].pop("summary")
    assert not en._readable(noticed), "a notice says what the finding was"
    for change in (lambda d: d["signal"].pop("rule_id"), lambda d: d["signal"].update(entities=[]),
                   lambda d: d["actions"][0].pop("status"), lambda d: d["actions"][0].update(minutes=[60]),
                   lambda d: d["actions"][0].update(minutes=10**12), lambda d: d.update(incident="x"),
                   lambda d: d.update(playbook=["x"]), lambda d: d.update(decided_at="2026-01-01T00:00:00")):
        damaged = json.loads(json.dumps(decision))
        change(damaged)
        assert not en._readable(damaged)


def test_an_address_block_expires_and_is_undone(p):
    commands = Commands(missing=["table"])
    enable(p, ["block_address"], ["dropped-tool-phoning-home"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program="/tmp/x", address="93.184.216.250", port=443,
        protocol="tcp", detail="a dropped tool", evidence=dict(processes=[]))])
    decide(p, re_.egress_signals(report))
    result = enforce(p, executor=en.Executor(run=commands, quarantine=p["quarantine"]))
    assert [r["action"] for r in result["applied"]] == ["block_address"]
    assert commands.ran[:2] == [["nft", "list", "table", "inet", "megalodon"], ["nft", "-f", "-"]]
    assert commands.ran[2] == ["nft", "add", "element", "inet", "megalodon", "blocked_v4", "{", "93.184.216.250",
                               "timeout", "3600s", "}"], "a block that expires by itself"
    # A second block uses the table that is there; loading it again would add its rules again.
    en.Executor(run=commands).block_address("93.184.216.251", dict(playbook="x", actions=[]))
    assert commands.ran[-2:] == [["nft", "list", "table", "inet", "megalodon"],
                                 ["nft", "add", "element", "inet", "megalodon", "blocked_v4", "{", "93.184.216.251",
                                  "timeout", "3600s", "}"]]
    en.undo(result["applied"][0]["id"], journal=p["journal"], executor=en.Executor(run=commands))
    assert commands.ran[-1] == ["nft", "delete", "element", "inet", "megalodon", "blocked_v4", "{", "93.184.216.250",
                                "}"]


class Nft(Commands):
    """nft as the kernel keeps it: an element added with a timeout is gone once that time is up."""

    def __init__(self):
        super().__init__()
        self.elements = {}

    def __call__(self, argv, data=None):
        self.ran.append(list(argv))
        if argv[:2] == ["nft", "add"]:
            self.elements[argv[7]] = self.clock + int(argv[9].removesuffix("s"))
        elif argv[:2] == ["nft", "delete"]:
            if self.elements.pop(argv[7], 0) <= self.clock:
                return SimpleNamespace(returncode=1, stdout="",
                                       stderr="Error: Could not process rule: No such file or directory")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


def test_an_address_block_that_ended_by_itself_is_no_longer_listed_nor_undone(p, monkeypatch):
    nft = Nft()
    nft.clock = 0
    enable(p, ["block_address"], ["dropped-tool-phoning-home"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program="/tmp/x", address="93.184.216.252", port=443,
        protocol="tcp", detail="a dropped tool", evidence=dict(processes=[]))])
    decide(p, re_.egress_signals(report))
    applied = enforce(p, executor=en.Executor(run=nft, quarantine=p["quarantine"]))["applied"][0]
    assert [r["id"] for r in en.active(p["journal"])] == [applied["id"]], "in force for its hour"
    # The hour is up: the kernel dropped the element, so the block is over, as `enforce list` must say.
    later = en._now() + timedelta(minutes=61)
    nft.clock = 61 * 60
    monkeypatch.setattr(en, "_now", lambda: later)
    assert en.active(p["journal"]) == []
    with pytest.raises(en.EnforcementError, match="ended by itself"):
        en.undo(applied["id"], journal=p["journal"], executor=en.Executor(run=nft))
    assert nft.ran[-1][:2] == ["nft", "add"], "nothing was deleted: there was nothing left"
    # Undone in the moment it ends, the element the kernel dropped first is not an error either.
    en.Executor(run=nft).undo_block_address(applied)
    assert nft.ran[-1][:2] == ["nft", "delete"]
    # While it is in force, a delete that fails still fails.
    monkeypatch.setattr(en, "_now", lambda: later - timedelta(minutes=30))
    with pytest.raises(en.EnforcementError, match="No such file"):
        en.Executor(run=nft).undo_block_address(applied)


def test_a_block_whose_table_was_slow_to_set_up_is_not_taken_as_ended_before_the_kernel_drops_it(monkeypatch):
    moment = [en._now()]
    monkeypatch.setattr(en, "_now", lambda: moment[0])

    class Slow(Commands):
        def __call__(self, argv, data=None):
            if argv[:2] == ["nft", "-f"]:
                moment[0] += timedelta(seconds=90)       # loading the table took a minute and a half
            if argv[:2] == ["nft", "add"]:
                self.added = moment[0]
            return super().__call__(argv, data)

    nft = Slow(missing=["table"])
    target = "93.184.216.253"
    undo = en.Executor(run=nft).block_address(target, dict(playbook="x", actions=[dict(target=target, minutes=1)]))
    # The kernel drops the element a minute after it was added, not a minute after the block was planned.
    assert en._parse(undo["until"]) >= nft.added + timedelta(minutes=1)
    record = dict(action="block_address", target=target, undo=undo)
    assert not en._block_ended(record, nft.added + timedelta(seconds=59)), "still in force: listed, and undone"


class Kernel(Commands):
    """nft over a set as Linux 6.18 keeps it: `nft list` shows the time each element has left, adding an element
    that is there already gives it the new time, and `nft -f` runs its lines as one transaction."""

    def __init__(self):
        super().__init__(missing=["table"])
        self.clock, self.elements = 0, {}

    def _apply(self, words):
        if words[0] == "add":
            self.elements[words[6]] = self.clock + int(words[8].removesuffix("s"))
        elif self.elements.pop(words[6], 0) <= self.clock:
            raise LookupError(words[6])

    def __call__(self, argv, data=None):
        self.ran.append(list(argv))
        ok = SimpleNamespace(returncode=0, stdout="", stderr="")
        gone = SimpleNamespace(returncode=1, stdout="",
                               stderr="Error: Could not process rule: No such file or directory")
        if argv[:3] == ["nft", "list", "table"]:
            if "table" in self.missing:
                self.missing.discard("table")
                return gone
            left = {a: e - self.clock for a, e in self.elements.items() if e > self.clock}
            shown = ",\n\t\t\t     ".join(f"{a} timeout 1h expires {s // 3600}h{s % 3600 // 60}m{s % 60}s996ms"
                                          for a, s in left.items())
            return SimpleNamespace(returncode=0, stderr="", stdout=(
                "table inet megalodon {\n\tset blocked_v4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n"
                + (f"\t\telements = {{ {shown} }}\n" if shown else "") + "\t}\n}\n"))
        lines = [] if argv[:2] != ["nft", "-f"] or "table inet" in data else [["nft", *line.split()]
                                                                            for line in data.splitlines()]
        kept = dict(self.elements)
        try:
            for words in lines or ([argv] if argv[:2] != ["nft", "-f"] else []):
                self._apply(words[1:])
        except LookupError:
            self.elements = kept                  # a transaction that fails changes nothing
            return gone
        return ok


def test_an_address_blocked_twice_stays_blocked_until_both_end(p, monkeypatch):
    nft, start = Kernel(), en._now()
    monkeypatch.setattr(en, "_now", lambda: start + timedelta(seconds=nft.clock))
    address = "93.184.216.254"
    executor = en.Executor(run=nft)
    hour = executor.block_address(address, dict(playbook="watchlisted-name",
                                                actions=[dict(target=address, minutes=60)]))
    # A shorter block later, from another finding: adding the element again would have cut the hour to 15 minutes.
    nft.clock = 5 * 60
    quarter = executor.block_address(address, dict(playbook="reverse-shell",
                                                   actions=[dict(target=address, minutes=15)]))
    assert 60 * 60 <= nft.elements[address] <= 60 * 60 + 1, "the hour block still holds"
    assert en._parse(quarter["until"]) < en._parse(hour["until"]), "each block keeps its own end"
    records = [dict(schema=en.SCHEMA, id=name, at=en._iso(en._now()), action="block_address", target=address,
                    status="applied", undo=undo) for name, undo in (("hour", hour), ("quarter", quarter))]
    en._journal(p["journal"], records)
    assert [r["id"] for r in en.active(p["journal"])] == ["hour", "quarter"]
    # Undoing one block keeps the address blocked for the other, until that one ends.
    nft.clock = 10 * 60
    done = en.undo("hour", journal=p["journal"], executor=executor)
    assert done["note"] == "still blocked by quarter"
    assert 20 * 60 <= nft.elements[address] <= 20 * 60 + 2, "until the 15-minute block ends"
    assert [r["id"] for r in en.active(p["journal"])] == ["quarter"]
    en.undo("quarter", journal=p["journal"], executor=executor)
    assert address not in nft.elements and en.active(p["journal"]) == []
    # A block longer than the one in force lengthens it.
    nft.clock = 20 * 60
    executor.block_address(address, dict(playbook="x", actions=[dict(target=address, minutes=15)]))
    executor.block_address(address, dict(playbook="x", actions=[dict(target=address, minutes=60)]))
    assert nft.elements[address] == 20 * 60 + 60 * 60


def test_accounts_are_locked_with_their_expiry_and_root_never(tmp_path):
    commands = Commands()
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/shadow").write_text("nobody:*:19000:0:99999:7:::\nsvc:!:19000:0:99999:7::20000:\n")
    executor = en.Executor(root=str(tmp_path), run=commands)
    with pytest.raises(en.EnforcementError, match="UID 0"):
        executor.lock_account("root", {})
    undo = executor.lock_account("nobody", {})
    assert commands.ran[-1] == ["usermod", "--lock", "--expiredate", "1", "nobody"] \
        and undo == dict(previous_expiry="", password_was_locked=False)
    executor.undo_lock_account(dict(target="nobody", undo=undo))
    assert commands.ran[-1] == ["usermod", "--unlock", "--expiredate", "", "nobody"]



@pytest.mark.parametrize("before", [b"caf\xe9:*:19000:0:99999:7:::\n", "svc\u2028nobody:*:1:0:99999:7::1:\n".encode()],
                         ids=["not-utf8", "line-separator"])
def test_an_account_is_locked_whatever_bytes_another_line_holds(tmp_path, before):
    commands = Commands()
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/shadow").write_bytes(before + b"nobody:!placeholder:19000:0:99999:7::20000:\n")
    executor = en.Executor(root=str(tmp_path), run=commands)
    undo = executor.lock_account("nobody", {})
    assert commands.ran[-1] == ["usermod", "--lock", "--expiredate", "1", "nobody"]
    assert undo == dict(previous_expiry="20000", password_was_locked=True)


def test_rate_limit_dry_run_and_stage0(p, monkeypatch):
    calls = []

    class Recording(en.Executor):
        def suspend_process(self, target, decision):
            calls.append(target)
            return {}
    enable(p, ["suspend_process"], ["code-loaded-into-memory"], max_actions_per_hour="1")
    fake = SimpleNamespace(pid=os.getpid())
    signals = memory_signal(fake) + [s for s in memory_signal(fake, start=4)]
    decide(p, signals)
    preview = enforce(p, dry_run=True)
    assert [r["status"] for r in preview["applied"]] == ["would_enforce", "would_enforce"] and calls == []
    result = enforce(p, executor=Recording())
    assert len(calls) == 1 and "rate limit" in result["refused"][0]["reason"]
    from megalodon import execution_boundary
    monkeypatch.setattr(execution_boundary, "_stage0_selected", True)
    p["journal"].with_name("enforced.jsonl.lock").unlink()
    with pytest.raises(en.EnforcementError, match="Stage 0"):
        enforce(p, executor=Recording())
    with pytest.raises(en.EnforcementError, match="Stage 0"):
        en.undo("anything", journal=p["journal"])
    assert not p["journal"].with_name("enforced.jsonl.lock").exists(), "refused before the lock file is created"


def test_the_cli(p, capsys, monkeypatch):
    from megalodon.cli import main
    monkeypatch.setattr(en, "DEFAULT_JOURNAL", str(p["journal"]))
    with pytest.raises(SystemExit) as exit_:
        main(["enforce", "list", "--policy", str(p["enforce"])])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out) == dict(active=[])


def test_a_folder_swapped_for_a_symlink_is_never_followed(p, tmp_path):
    # A stand-in for a protected folder, reached through an upload subfolder replaced by a symlink.
    protected = tmp_path / "protected"
    protected.mkdir()
    (protected / "accounts").write_text("placeholder\n")
    (tmp_path / "uploads").mkdir()
    os.symlink(protected, tmp_path / "uploads/sub")
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(tmp_path / "uploads/sub/accounts"))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    result = enforce(p)
    assert result["applied"] == [] and "symlink" in result["refused"][0]["reason"]
    assert (protected / "accounts").read_text() == "placeholder\n", "the file behind the symlink is untouched"
    assert not p["quarantine"].exists() or not any(p["quarantine"].iterdir())


def test_undo_never_restores_through_a_symlinked_folder(p, tmp_path):
    shell = tmp_path / "uploads/shell.php"
    shell.parent.mkdir()
    shell.write_text("<?php echo 1; ?>")
    enable(p, ["quarantine_file"], ["web-shell-file"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(rule_id="WEB_SHELL_PATTERN", severity="HIGH",
                                                                    path=str(shell))])
    decide(p, re_.path_signals(report, "webroot", "path"))
    record = enforce(p)["applied"][0]
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "uploads").rmdir()
    os.symlink(elsewhere, tmp_path / "uploads")
    with pytest.raises(en.EnforcementError, match="symlink"):
        en.undo(record["id"], journal=p["journal"])
    assert list(elsewhere.iterdir()) == [] and Path(record["undo"]["kept"]).exists()


def test_a_password_locked_before_stays_locked_after_undo(tmp_path):
    commands = Commands()
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/shadow").write_text("nobody:!placeholder:19000:0:99999:7::20000:\n")
    executor = en.Executor(root=str(tmp_path), run=commands)
    undo = executor.lock_account("nobody", {})
    assert undo == dict(previous_expiry="20000", password_was_locked=True)
    executor.undo_lock_account(dict(target="nobody", undo=undo))
    assert commands.ran[-1] == ["usermod", "--expiredate", "20000", "nobody"], "the expiry comes back, the lock stays"



class Usermod(Commands):
    """usermod over a shadow file as shadow-utils edits it: --lock puts ! before the password, --unlock takes it off,
    --expiredate sets the eighth field (1, or empty for none)."""

    def __init__(self, shadow):
        super().__init__()
        self.shadow = shadow

    def __call__(self, argv, data=None):
        self.ran.append(list(argv))
        fields = self.shadow.read_text().rstrip("\n").split(":")
        if "--lock" in argv and not fields[1].startswith("!"):
            fields[1] = "!" + fields[1]
        if "--unlock" in argv:
            fields[1] = fields[1].removeprefix("!")
        fields[7] = argv[argv.index("--expiredate") + 1]
        self.shadow.write_text(":".join(fields) + "\n")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


@pytest.mark.parametrize("together", [False, True], ids=["apart", "together"])
@pytest.mark.parametrize("first", ["first", "second"])
def test_an_account_locked_twice_is_put_back_as_it_was_when_both_are_undone(p, tmp_path, together, first):
    enable(p, ["lock_account"], ["new-backdoor-account"])
    # An account that exists, other than root and the account running this, which the guard never locks.
    name = next(e.pw_name for e in pwd.getpwall() if e.pw_uid not in (0, os.getuid()) and ":" not in e.pw_name)
    (tmp_path / "etc").mkdir()
    shadow = tmp_path / "etc/shadow"
    shadow.write_text(f"{name}:$6$salt$hash:19000:0:99999:7:::\n")
    usermod = Usermod(shadow)
    executor = en.Executor(root=str(tmp_path), run=usermod)
    reports = [dict(checked_at=en._iso(en._now()), findings=[dict(
        change=change, category="account", location=name, severity="CRITICAL")]) for change in ("added", "changed")]
    ids = []
    for report in ([reports[0] | dict(findings=reports[0]["findings"] + reports[1]["findings"])] if together
                   else reports):
        decide(p, re_.persistence_signals(report))
        ids += [r["id"] for r in enforce(p, executor=executor)["applied"]]
    assert len(ids) == 2 and shadow.read_text().startswith(f"{name}:!$6$salt$hash:"), "locked by both"
    # Undoing one lock leaves the account locked for the other; undoing the last puts it back as it was before both.
    ids = ids if first == "first" else ids[::-1]
    ran = len(usermod.ran)
    assert en.undo(ids[0], journal=p["journal"], executor=executor)["note"] == f"still locked by {ids[1]}"
    assert len(usermod.ran) == ran and shadow.read_text().startswith(f"{name}:!"), "still locked"
    en.undo(ids[1], journal=p["journal"], executor=executor)
    assert shadow.read_text() == f"{name}:$6$salt$hash:19000:0:99999:7:::\n"
    assert en.active(p["journal"]) == []



def test_a_device_blocked_twice_stays_blocked_until_both_are_undone(p):
    let_in = []

    class Ports(en.Executor):
        def undo_block_device(self, record):
            let_in.append(record["id"])

    target = "1-2:7:046d:c52b:serial"
    en._journal(p["journal"], [dict(schema=en.SCHEMA, id=name, at=en._iso(en._now()), action="block_device",
                                    target=target, status="applied", undo=dict(port="1-2", interfaces=[]))
                               for name in ("one", "two")])
    assert en.undo("one", journal=p["journal"], executor=Ports())["note"] == "still blocked by two"
    assert let_in == [], "the other block still holds the device off"
    en.undo("two", journal=p["journal"], executor=Ports())
    assert let_in == ["two"]


def test_one_run_at_a_time(p):
    import fcntl
    held = []

    class Probe(en.Executor):
        def suspend_process(self, target, decision):
            # A second run trying now would wait: the lock is held from reading the state to writing it.
            fd = os.open(str(p["journal"]) + ".lock", os.O_RDWR)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(True)
            finally:
                os.close(fd)
            return {}
    enable(p, ["suspend_process"], ["code-loaded-into-memory"])
    decide(p, memory_signal(SimpleNamespace(pid=os.getpid())))
    assert len(enforce(p, executor=Probe())["applied"]) == 1 and held == [True]
    fd = os.open(str(p["journal"]) + ".lock", os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)       # released once the run is done
    finally:
        os.close(fd)


def test_the_enforce_service_can_write_the_account_files():
    from megalodon import schedule
    jobs = {job.name: job for job in schedule.JOBS}
    enforce_unit = schedule.units(jobs["enforce"], ["megalodon"], True)["megalodon-enforce.service"]
    assert "ProtectSystem=full" in enforce_unit and "ReadWritePaths=/etc\n" in enforce_unit
    assert "ReadWritePaths" not in schedule.units(jobs["hardening"], ["megalodon"], True)["megalodon-hardening.service"]


def test_an_action_carried_out_is_not_carried_out_again_when_its_run_could_not_save_where_it_stopped(p, monkeypatch):
    commands = Commands(missing=["table"])
    enable(p, ["block_address"], ["dropped-tool-phoning-home"])
    report = dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program="/tmp/x", address="93.184.216.250", port=443,
        protocol="tcp", detail="a dropped tool", evidence=dict(processes=[]))])
    decide(p, re_.egress_signals(report))
    real = os.replace

    def replace(source, target):
        # The block is carried out and journaled; then the disk is full when the run saves where it stopped.
        if str(target) == str(p["enforce_state"]):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(source, target)
    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", replace)
        with pytest.raises(OSError, match="No space"):
            enforce(p, executor=en.Executor(run=commands, quarantine=p["quarantine"]))
    added = [argv for argv in commands.ran if argv[:3] == ["nft", "add", "element"]]
    assert len(added) == 1 and [r["status"] for r in en.entries(p["journal"])] == ["pending", "applied"]
    again = enforce(p, executor=en.Executor(run=commands, quarantine=p["quarantine"]))
    assert again["applied"] == [] and [argv for argv in commands.ran if argv[:3] == ["nft", "add", "element"]] == added
    assert [r["status"] for r in en.entries(p["journal"])] == ["pending", "applied"], "one block, with one record to undo"
