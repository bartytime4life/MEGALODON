"""Enforcement: what undoes an action is on disk before the machine is changed, whatever happens next."""
# ruff: noqa: F811 - the shared fixture is imported by name
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from megalodon import enforcement as en
from megalodon import response_engine as re_
from test_device_blocking import laptop, plugged  # noqa: F401
from test_device_watch import sysfs  # noqa: F401
from test_enforcement import Commands, Nft, decide, enable, enforce, p  # noqa: F401
from test_enforcement_persistence import Machine

ADDRESSES = ["93.184.216.250", "93.184.216.251"]


def dropped_file(p, tmp_path):
    target = tmp_path / "www" / "shell.php"
    target.parent.mkdir()
    target.write_text("<?php system($_GET['c']); ?>")
    enable(p, ["quarantine_file"], ["web-shell-file"])
    decide(p, re_.path_signals(dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="WEB_SHELL_PATTERN", severity="HIGH", path=str(target))]), "webroot", "path"))
    return target


def blocks(p, addresses=ADDRESSES):
    enable(p, ["block_address"], ["dropped-tool-phoning-home"])
    decide(p, re_.egress_signals(dict(checked_at=en._iso(en._now()), findings=[dict(
        rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program=f"/tmp/x{n}", address=address, port=443,
        protocol="tcp", detail="a dropped tool", evidence=dict(processes=[])) for n, address in enumerate(addresses)])))


@pytest.mark.parametrize("fault", ["torn", "full"])
def test_nothing_is_moved_when_the_journal_cannot_take_its_record(p, tmp_path, monkeypatch, fault):
    target = dropped_file(p, tmp_path)
    if fault == "torn":
        p["journal"].write_bytes(b'{"incomplete":')
    else:
        monkeypatch.setattr(en, "MAX_JOURNAL_BYTES", 10)
    p["journal"].touch(mode=0o600)
    p["journal"].chmod(0o600)
    with pytest.raises(en.EnforcementError, match="journal"):
        enforce(p)
    assert target.exists(), "moved with no record of where to"
    assert not list(p["quarantine"].glob("*")), "a copy of a file that was never moved"


def test_a_move_whose_outcome_could_not_be_written_is_listed_and_undone(p, tmp_path, monkeypatch):
    target = dropped_file(p, tmp_path)
    before, write = target.read_bytes(), en._journal

    def only_the_announcement(path, records, **more):
        if any(r["status"] == "applied" for r in records):
            raise OSError(28, "No space left on device")
        write(path, records, **more)

    monkeypatch.setattr(en, "_journal", only_the_announcement)
    with pytest.raises(OSError):
        enforce(p)
    monkeypatch.setattr(en, "_journal", write)
    assert not target.exists()
    assert enforce(p)["applied"] == [], "the same decision is not carried out twice"
    [record] = en.active(p["journal"])
    assert record["status"] == "pending"
    en.undo(record["id"], journal=p["journal"], executor=en.Executor(quarantine=p["quarantine"]))
    assert target.read_bytes() == before and en.active(p["journal"]) == []


def test_a_move_that_stopped_before_the_file_was_removed_can_be_undone(p, tmp_path, monkeypatch):
    target = dropped_file(p, tmp_path)

    class Killed(BaseException):
        pass

    def killed(name, **kw):
        raise Killed

    with monkeypatch.context() as m:
        m.setattr(en.os, "unlink", killed)
        with pytest.raises(Killed):
            enforce(p)
    [record] = en.active(p["journal"])
    en.undo(record["id"], journal=p["journal"], executor=en.Executor(quarantine=p["quarantine"]))
    assert target.exists() and en.active(p["journal"]) == []
    assert not list(p["quarantine"].glob("*")), "a copy no record names any more"


class Table(Nft):
    clock = 0


class Hangs(Table):
    """An nft that never answers once it is asked to add the second address, after adding it."""

    def __call__(self, argv, data=None):
        result = super().__call__(argv, data)
        if "add" in argv and any(ADDRESSES[1] in word for word in argv):
            raise subprocess.TimeoutExpired(argv, 30)
        return result


def test_a_command_that_hangs_loses_no_record(p):
    blocks(p)
    nft = Hangs()
    result = enforce(p, executor=en.Executor(run=nft))
    [done], [unknown] = result["applied"], result["refused"]
    assert done["target"] != unknown["target"] == ADDRESSES[1]
    assert "did not answer" in unknown["reason"] and unknown["id"] in unknown["note"]
    assert {r["target"] for r in en.active(p["journal"])} == set(ADDRESSES), "the hung one may be blocked: it is listed"
    for record in en.active(p["journal"]):
        en.undo(record["id"], journal=p["journal"], executor=en.Executor(run=nft))
    assert en.active(p["journal"]) == []


def test_a_block_that_was_never_made_can_be_undone_but_one_still_there_is_not_forgotten(p):
    blocks(p, ADDRESSES[1:])
    enforce(p, executor=en.Executor(run=Hangs()))
    [record] = en.active(p["journal"])

    def nft(listing):
        def run(argv, data=None):
            if "delete" in argv:
                return SimpleNamespace(returncode=1, stdout="", stderr="Error: could not process rule")
            return SimpleNamespace(returncode=0, stdout=listing, stderr="")
        return en.Executor(run=run)

    with pytest.raises(en.EnforcementError):
        en.undo(record["id"], journal=p["journal"],
                executor=nft(f"{ADDRESSES[1]} timeout 1h expires 59m59s996ms"))
    assert en.active(p["journal"])
    en.undo(record["id"], journal=p["journal"], executor=nft("elements = { }"))
    assert en.active(p["journal"]) == []


def test_a_block_nft_refuses_is_not_listed(p):
    blocks(p, ADDRESSES[:1])

    def refuses(argv, data=None):
        code = 1 if "element" in argv else 0
        return SimpleNamespace(returncode=code, stdout="", stderr="Error: refused")

    [failed] = enforce(p, executor=en.Executor(run=refuses))["refused"]
    assert failed["status"] == "failed" and failed["changed"] is False
    assert en.active(p["journal"]) == []


def test_enforcement_goes_on_past_four_thousand_actions(p):
    keys = [hashlib.sha256(str(n).encode()).hexdigest() for n in range(en.MAX_APPLIED_KEYS)]
    p["enforce_state"].write_text(json.dumps(dict(offset=0, inode=None, applied=keys)))
    p["enforce_state"].chmod(0o600)
    blocks(p, ADDRESSES[:1])
    assert len(enforce(p, executor=en.Executor(run=Table()))["applied"]) == 1
    assert enforce(p, executor=en.Executor(run=Table()))["applied"] == [], "and its own state is still read"


ADDED = dict(signal=dict(rule_id="PERSISTENCE_ADDED"))


class NoRoom(Exception):
    pass


def refuse_record(undo):
    raise NoRoom


def test_a_device_is_not_cut_off_without_a_record(laptop):
    target = plugged(laptop, "1-7", 5)
    executor = en.Executor(sysfs=str(laptop))
    executor.intend = refuse_record
    with pytest.raises(NoRoom):
        executor.block_device(target, {})
    assert (laptop / "bus/usb/devices/1-7/authorized").read_text()[0] == "1"


def test_an_account_is_not_locked_without_a_record(tmp_path):
    commands = Commands()
    executor = en.Executor(root=str(tmp_path), run=commands)
    executor.intend = refuse_record
    with pytest.raises(NoRoom):
        executor.lock_account("nobody", {})
    assert commands.ran == []


def test_a_link_is_not_removed_without_a_record_that_can_put_it_back(p, tmp_path):
    machine = Machine(tmp_path, p)
    location = "/etc/systemd/system/multi-user.target.wants/agent.service"
    link = machine.path(location)
    link.parent.mkdir(parents=True)
    link.symlink_to("/etc/systemd/system/agent.service")
    machine.executor.intend = refuse_record
    with pytest.raises(NoRoom):
        machine.executor.disable_persistence(f"systemd:{location}", ADDED)
    assert link.is_symlink()
    announced = []
    machine.executor.intend = announced.append
    assert machine.executor.disable_persistence(f"systemd:{location}", ADDED) == announced[-1]
    machine.executor.undo_disable_persistence(dict(undo=announced[-1]))
    assert os.readlink(link) == "/etc/systemd/system/agent.service"


def test_a_running_timer_is_recorded_as_running_before_it_is_stopped(p, tmp_path):
    machine = Machine(tmp_path, p)
    machine.place("/etc/systemd/system/sync.timer", b"[Timer]\nOnCalendar=minutely\n")
    announced = []
    machine.executor.intend = lambda undo: announced.append((undo, len(machine.commands.ran)))
    machine.executor.disable_persistence("systemd:/etc/systemd/system/sync.timer", ADDED)
    undo, ran = announced[-1]
    assert undo["unit"] == dict(name="sync.timer", was_active=True)
    assert machine.commands.ran[ran:] == [["systemctl", "stop", "sync.timer"]]


def test_an_entry_that_could_not_be_put_back_stays_listed(p, tmp_path, monkeypatch):
    machine = Machine(tmp_path, p)
    machine.place("/etc/systemd/system/sync.timer", b"[Timer]\nOnCalendar=minutely\n")

    def hangs(argv, data=None):
        raise subprocess.TimeoutExpired(argv, 30)

    machine.executor.run = hangs
    monkeypatch.setattr(machine.executor, "_put_back", lambda *a, **k: refuse())

    def refuse():
        raise OSError(28, "No space left on device")

    with pytest.raises(en.OutcomeUnknown, match="also failed"):
        machine.executor.disable_persistence("systemd:/etc/systemd/system/sync.timer", ADDED)


def test_no_new_action_uses_the_room_kept_for_undos(p, tmp_path, monkeypatch):
    target = dropped_file(p, tmp_path)
    monkeypatch.setattr(en, "MAX_JOURNAL_BYTES", en.JOURNAL_RESERVE + 100)
    [failed] = enforce(p)["refused"]
    assert "no journal capacity" in failed["reason"] and target.exists()
    en._journal(p["journal"], [dict(status="undone", undo_of="x")])


def test_an_action_that_changed_nothing_does_not_use_up_the_hourly_limit(p):
    blocks(p, ADDRESSES[:1])
    p["enforce"].write_text(p["enforce"].read_text().replace("max_actions_per_hour = 5", "max_actions_per_hour = 1"))

    def refuses(argv, data=None):
        return SimpleNamespace(returncode=1 if "element" in argv else 0, stdout="", stderr="Error: refused")

    assert enforce(p, executor=en.Executor(run=refuses))["refused"][0]["changed"] is False
    signal = dict(rule_id="OUTBOUND_FROM_TEMPORARY", severity="HIGH", program="/tmp/y", port=443, protocol="tcp",
                  detail="a dropped tool", evidence=dict(processes=[]))
    for address, unknown in ((ADDRESSES[1], True), ("93.184.216.252", False)):
        decide(p, re_.egress_signals(dict(checked_at=en._iso(en._now()), findings=[dict(signal, address=address)])))
        result = enforce(p, executor=en.Executor(run=Hangs()))
        assert ("did not answer" if unknown else "rate limit") in result["refused"][0]["reason"]
