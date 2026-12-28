"""Restoring owner-named files (coverage RC-04) from a synthetic backup into a new private folder."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile

import pytest

from megalodon import backup_evidence, cli
from megalodon import file_restore as fr

from test_backup_evidence import NOW, packet, records

SSHD = b"PermitRootLogin no\n"
HOSTS = b"127.0.0.1 localhost\n"


def entry(name, content=b"", **changes):
    member = tarfile.TarInfo(name)
    member.size, member.mode, member.uid, member.gid = len(content), 0o644, 0, 0
    for key, value in changes.items():
        setattr(member, key, value)
    return member, content


ENTRIES = [
    entry("./etc", type=tarfile.DIRTYPE, mode=0o755),
    entry("./etc/hosts", HOSTS),
    entry("./etc/ssh/sshd_config", SSHD, mode=0o600),
    entry("./etc/link", type=tarfile.SYMTYPE, linkname="/etc/shadow"),
    entry("./etc/hard", type=tarfile.LNKTYPE, linkname="./etc/hosts"),
    entry("../outside", b"climbs out"),
    entry("etc/twice", b"one"),
    entry("/etc/twice", b"two"),
]


class Case:
    """A home with verified evidence for one archive."""

    def __init__(self, home, entries=ENTRIES, mode="w:gz"):
        self.home, self.archive = home, home / "backup.tar"
        with tarfile.open(self.archive, mode) as tar:
            for member, content in entries:
                tar.addfile(member, io.BytesIO(content))
        self.archive.chmod(0o600)
        self.plan_path, self.out = home / "plan.json", home / "restored"
        self.pin()

    def pin(self, **changes):
        backup, test, trust = records()
        digest = sha256(self.archive.read_bytes()).hexdigest()
        backup.update(artifact_sha256=digest, artifact_bytes=self.archive.stat().st_size)
        test.update(artifact_sha256=digest, **changes)
        paths = backup_evidence._paths(self.home)
        backup_raw, test_raw, trust_raw = packet(backup, test, trust)
        for path, raw in zip(paths, (trust_raw, backup_raw, test_raw), strict=True):
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o600)

    def plan(self, *names):
        plan = fr.make_plan(self.archive, list(names), home=self.home, now=NOW)
        return fr.save_plan(plan, self.plan_path)

    def restore(self, approved, out=None):
        return fr.restore(self.archive, self.plan_path, approved, out or self.out, home=self.home, now=NOW)


@pytest.fixture
def case(private_tmp_path):
    return Case(private_tmp_path)


@pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz"])
def test_named_files_come_back_in_a_new_private_folder_and_are_checked(private_tmp_path, mode):
    case = Case(private_tmp_path, mode=mode)
    receipt = case.restore(case.plan("/etc/ssh/sshd_config", "etc/hosts"))
    assert receipt["status"] == "completed" and receipt["destination_state"] == "verified"
    assert receipt["files"] == [dict(name="etc/hosts", state="matches"),
                                dict(name="etc/ssh/sshd_config", state="matches")]
    assert (case.out / "etc/ssh/sshd_config").read_bytes() == SSHD
    assert sorted(str(p.relative_to(case.out)) for p in case.out.rglob("*") if p.is_file()) == [
        "etc/hosts", "etc/ssh/sshd_config"]                                    # and nothing that was not named
    for path in (case.out, *case.out.rglob("*")):
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)


def test_planning_restores_nothing_and_neither_step_starts_a_process_or_a_connection(case, monkeypatch):
    def prohibited(*_args, **_kwargs):
        pytest.fail("a restore must stay local")
    monkeypatch.setattr(socket, "socket", prohibited)
    monkeypatch.setattr(subprocess, "Popen", prohibited)
    before = set(case.home.iterdir())
    approved = case.plan("etc/hosts")
    assert set(case.home.iterdir()) - before == {case.plan_path}
    assert case.plan_path.stat().st_mode & 0o777 == 0o600
    assert case.restore(approved)["status"] == "completed"


def test_without_the_owners_exact_approval_nothing_is_written(case):
    approved = case.plan("etc/hosts")
    for wrong in ("", "yes", "0" * 64, approved.upper()):
        with pytest.raises(fr.RestoreError):
            case.restore(wrong)
    case.plan_path.write_bytes(case.plan_path.read_bytes().replace(b"etc/hosts", b"etc/twice"))
    with pytest.raises(fr.RestoreError, match="not the approved plan"):
        case.restore(approved)
    assert not case.out.exists()


def test_evidence_must_be_verified_and_the_same_when_restoring(case):
    approved = case.plan("etc/hosts")
    trust = backup_evidence._paths(case.home)[0]
    saved = trust.read_bytes()
    trust.unlink()                                                             # the owner withdrew approval
    with pytest.raises(fr.RestoreError, match="missing"):
        case.restore(approved)
    trust.write_bytes(saved)
    trust.chmod(0o600)
    with pytest.raises(fr.RestoreError, match="expired"):
        fr.restore(case.archive, case.plan_path, approved, case.out, home=case.home,
                   now=datetime(2026, 11, 30, tzinfo=timezone.utc))
    case.pin(test_id="another-test")
    with pytest.raises(fr.RestoreError, match="another backup or restore test"):
        case.restore(approved)
    assert not case.out.exists()


def test_approval_withdrawn_while_the_archive_is_read_stops_the_restore(case, monkeypatch):
    approved = case.plan("etc/hosts")
    real = fr._open_archive

    def slow(*args):
        backup_evidence._paths(case.home)[0].unlink()
        return real(*args)
    monkeypatch.setattr(fr, "_open_archive", slow)
    with pytest.raises(fr.RestoreError, match="missing"):
        case.restore(approved)
    assert not case.out.exists()


def test_a_changed_archive_is_refused_before_it_is_parsed(case, monkeypatch):
    approved = case.plan("etc/hosts")
    case.archive.write_bytes(case.archive.read_bytes() + b"x")
    monkeypatch.setattr(fr.tarfile, "open", lambda *a, **k: pytest.fail("parsed an unverified archive"))
    with pytest.raises(fr.RestoreError, match="SHA-256 differs"):
        case.restore(approved)
    with pytest.raises(fr.RestoreError, match="SHA-256 differs"):
        fr.make_plan(case.archive, ["etc/hosts"], home=case.home, now=NOW)
    assert not case.out.exists()


@pytest.mark.parametrize("name, why", [
    ("etc/link", "not a regular file"), ("etc/hard", "not a regular file"), ("etc", "not a regular file"),
    ("etc/twice", "more than once"), ("etc/absent", "not in the archive"),
    ("../outside", "not a plain file path"), ("etc/../../x", "not a plain file path"), ("/", "not a plain file path"),
    ("etc//hosts", "not a plain file path"), ("etc/\udcff", "not a UTF-8"),
])
def test_entries_that_cannot_be_restored_plainly_are_refused(case, name, why):
    with pytest.raises(fr.RestoreError, match=why):
        case.plan(name)
    assert not case.plan_path.exists()


def test_a_file_below_another_named_file_is_refused(case):
    with pytest.raises(fr.RestoreError, match="below another file"):
        case.plan("etc/hosts", "etc/hosts/x")


def test_sizes_are_bounded(case, monkeypatch):
    monkeypatch.setattr(fr, "MAX_TOTAL_BYTES", len(SSHD) + 1)
    with pytest.raises(fr.RestoreError, match="over the limit"):
        case.plan("etc/hosts", "etc/ssh/sshd_config")
    monkeypatch.undo()
    monkeypatch.setattr(fr, "MAX_MEMBERS", 2)
    with pytest.raises(fr.RestoreError, match="more than 2 entries"):
        case.plan("etc/hosts")


def test_the_destination_must_be_new_and_in_a_private_folder(case):
    approved = case.plan("etc/hosts")
    case.out.mkdir()
    (case.out / "mine").write_bytes(b"keep")
    with pytest.raises(fr.RestoreError, match="already exists"):
        case.restore(approved)
    assert [p.name for p in case.out.iterdir()] == ["mine"]
    shared = case.home / "shared"
    shared.mkdir()
    shared.chmod(0o755)                                                        # as /etc and other system folders are
    with pytest.raises(fr.RestoreError, match="this account only"):
        case.restore(approved, shared / "new")
    link = case.home / "link"
    link.symlink_to(case.home)
    with pytest.raises(fr.RestoreError, match="this account only"):
        case.restore(approved, link / "new")
    dangling = case.home / "dangling"
    dangling.symlink_to(case.home / "elsewhere")
    with pytest.raises(fr.RestoreError, match="already exists"):
        case.restore(approved, dangling)
    assert not (shared / "new").exists() and not (case.home / "elsewhere").exists()


def test_a_full_disk_is_refused_first_and_a_failed_write_is_kept_and_named(case, monkeypatch):
    approved = case.plan("etc/hosts", "etc/ssh/sshd_config")
    monkeypatch.setattr(fr, "FREE_RESERVE_BYTES", 2**62)
    with pytest.raises(fr.RestoreError, match="free space"):
        case.restore(approved)
    assert not case.out.exists()
    monkeypatch.undo()
    real, calls = fr.os.fsync, []

    def failing(descriptor):
        calls.append(descriptor)
        if len(calls) == 2:
            raise OSError(28, "No space left on device")
        real(descriptor)
    monkeypatch.setattr(fr.os, "fsync", failing)
    receipt = case.restore(approved)
    assert (receipt["status"], receipt["destination_state"]) == ("failed", "incomplete_preserved")
    assert "No space left" in receipt["reason"]
    assert (case.out / "etc/hosts").read_bytes() == HOSTS


def test_a_copy_changed_before_the_read_back_fails_the_restore(case, monkeypatch):
    approved = case.plan("etc/hosts")
    real = fr._write

    def tampered(*args):
        real(*args)
        (case.out / "etc/hosts").write_bytes(HOSTS[::-1])
    monkeypatch.setattr(fr, "_write", tampered)
    receipt = case.restore(approved)
    assert receipt["status"] == "failed" and receipt["files"] == [dict(name="etc/hosts", state="differs")]


def test_verify_tells_the_states_apart_and_changes_nothing(case):
    approved = case.plan("etc/hosts", "etc/ssh/sshd_config")
    case.restore(approved)
    report = fr.verify(case.plan_path, approved, case.out)
    assert report["all_match"] is True
    assert [row["mode_as_backed_up"] for row in report["files"]] == [False, True]      # 644 in the backup, 600 here
    hosts, sshd = case.out / "etc/hosts", case.out / "etc/ssh/sshd_config"
    hosts.write_bytes(HOSTS + b"more")
    sshd.unlink()

    def states():
        value = fr.verify(case.plan_path, approved, case.out)
        assert value["all_match"] is False
        return [row["state"] for row in value["files"]]
    assert states() == ["differs", "missing"]
    sshd.symlink_to(hosts)
    hosts.unlink()
    os.mkfifo(hosts)
    assert states() == ["not_a_regular_file", "unreadable"]
    with pytest.raises(fr.RestoreError, match="not the approved plan"):
        fr.verify(case.plan_path, "0" * 64, case.out)


@pytest.mark.parametrize("change", [
    lambda plan: plan["files"][0].update(name="../../etc/cron.d/x"),
    lambda plan: plan["files"][0].update(size=True),
    lambda plan: plan["files"][0].update(size=fr.MAX_FILE_BYTES + 1),
    lambda plan: plan["files"][0].update(sha256="x"),
    lambda plan: plan.update(extra=1),
    lambda plan: plan.update(files=[]),
    lambda plan: plan.update(files=plan["files"] * 2),
])
def test_an_approved_but_malformed_plan_is_refused(case, change):
    plan = fr.make_plan(case.archive, ["etc/hosts"], home=case.home, now=NOW)
    change(plan)
    approved = fr.save_plan(plan, case.plan_path)
    with pytest.raises(fr.RestoreError, match="usable restore plan"):
        case.restore(approved)
    assert not case.out.exists()


def test_the_commands_run_the_three_steps(case, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: case.home))
    real = backup_evidence.snapshot
    monkeypatch.setattr(backup_evidence, "snapshot", lambda home, now=None: real(home, now=NOW))

    def run(*args):
        with pytest.raises(SystemExit) as stopped:
            cli.main(["recovery", "files", *map(str, args)])
        return stopped.value.code, capsys.readouterr()
    code, out = run("plan", case.archive, "--file", "/etc/hosts", "--plan", case.plan_path)
    planned = json.loads(out.out)
    assert code == 0 and planned["files"] == [dict(name="etc/hosts", size=len(HOSTS), mode="0644", uid=0, gid=0)]
    approved = planned["plan_sha256"]
    code, out = run("restore", case.archive, "--plan", case.plan_path, "--approve", "0" * 64, "--to", case.out)
    assert code == 2 and "not the approved plan" in out.err and not case.out.exists()
    code, out = run("restore", case.archive, "--plan", case.plan_path, "--approve", approved, "--to", case.out)
    assert code == 0 and json.loads(out.out)["live_files_changed"] is False
    check = ("verify", "--plan", case.plan_path, "--plan-sha256", approved, "--root", case.out)
    assert run(*check)[0] == 0
    (case.out / "etc/hosts").write_bytes(b"changed")
    assert run(*check)[0] == 1
