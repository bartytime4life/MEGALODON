"""Root's side of the approval screen: the socket alone lets an account look and stop, never approve."""
from __future__ import annotations

from datetime import timedelta
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread
from types import SimpleNamespace

import pytest

from megalodon import guardian as gd
from megalodon import guardian_view as gv
from megalodon import schedule
from test_guardian import Desk, run_cli

if not sys.platform.startswith("linux"):
    pytest.skip("enforcement is Linux only", allow_module_level=True)

from megalodon import guardian_link as gl
from megalodon import guardian_root as gr

WORDS = "correct horse battery"


@pytest.fixture
def desk(tmp_path):
    """Root's desk behind a real socket, and the HUD's screen in front of it."""
    made = Desk(tmp_path)
    made.g.enable()
    made.access = gr.Access(made.g)
    made.access.give(os.geteuid(), WORDS)
    made.jobs, made.errors = {"enforce"}, []
    inner = gv.GuardianScreen(made.g, policy=made.enforce, jobs=lambda: (made.jobs, None), root=None,
                              command="sudo megalodon guardian")
    made.path = tmp_path / "s"
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(made.path))
    listener.listen(8)

    def serve():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                try:
                    gr.answer(connection, desk=made.g, access=made.access, screen=inner)
                except (ValueError, OSError) as exc:
                    made.errors.append(str(exc))

    Thread(target=serve, daemon=True).start()
    made.over = lambda body: gl.ask(body, made.path, server=os.geteuid())
    made.screen = gv.GuardianScreen(made.g, root=made.over)
    yield made
    listener.shutdown(socket.SHUT_RDWR)
    listener.close()


def approve(identifier, code, words=WORDS):
    return dict(action="approve", request=identifier, code=code, **({} if words is None else {"passphrase": words}))


def test_the_owner_approves_through_root_with_the_passphrase(desk):
    identifier, code = desk.asked()
    view = desk.screen.snapshot()
    assert view["state"] == "ready" and view["passphrase"] is True and view["token"] == desk.screen.token
    assert view["waiting"][0]["code"] == code and view["waiting"][0]["carry"] == "ready"
    assert view["command"] == "sudo megalodon guardian"
    done = desk.screen.action(approve(identifier, code))
    assert done["accepted"] and done["recent"][0]["status"] == "approved"
    assert [r["action"] for r in desk.carry()["applied"]] == ["quarantine_file"]
    assert not desk.screen.action(approve(identifier, code))["accepted"]           # one approval, once


@pytest.mark.parametrize("words", [None, "wrong horse battery", WORDS.upper()])
def test_no_or_a_wrong_passphrase_approves_nothing(desk, words):
    identifier, code = desk.asked()
    done = desk.screen.action(approve(identifier, code, words))
    assert not done["accepted"] and "passphrase" in done["said"]
    assert desk.g.outcome(identifier)["status"] == "waiting" and desk.carry()["applied"] == []


def test_the_right_passphrase_still_needs_the_code_of_that_request(desk):
    first, _ = desk.asked("one.bin")
    second, other = desk.asked("two.bin")
    assert not desk.screen.action(approve(first, other))["accepted"]
    desk.response.write_text(desk.response.read_text() + "\n# changed\n")
    assert not desk.screen.action(approve(second, other))["accepted"], "the policy changed since"
    assert desk.carry()["applied"] == []


def test_wrong_tries_run_out_and_come_back(desk):
    identifier, code = desk.asked()
    said = [desk.screen.action(approve(identifier, code, "wrong passphrase"))["said"] for _ in range(6)]
    assert [s[-2:] for s in said[:5]] == ["4.", "3.", "2.", "1.", "0."] and "Too many" in said[5]
    assert not desk.screen.action(approve(identifier, code))["accepted"], "the right one waits too"
    log = [json.loads(line)["event"] for line in desk.g.audit.read_text().splitlines()]
    assert log.count("wrong_passphrase") == 5, "a flood writes no more"
    desk.now += timedelta(minutes=16)
    identifier, code = desk.asked("later.bin")
    assert desk.screen.action(approve(identifier, code))["accepted"]
    assert desk.access.read()["wrong"] == []


def test_a_try_counts_even_when_it_is_cut_off(desk, monkeypatch):
    def stop(*_args):
        raise KeyboardInterrupt
    monkeypatch.setattr(gr.PasswordVerifier, "verify", stop)
    with pytest.raises(KeyboardInterrupt):
        desk.access.check(os.geteuid(), WORDS)
    assert len(desk.access.read()["wrong"]) == 1


def test_stopping_needs_no_passphrase(desk):
    first, _ = desk.asked("one.bin")
    assert desk.screen.action(dict(action="deny", request=first))["accepted"]
    off = desk.screen.action(dict(action="disable"))
    assert off["accepted"] and off["state"] == "off" and "sudo megalodon guardian enable" in off["said"]


@pytest.mark.parametrize("body", [
    dict(action="enable"), dict(action="request"), dict(action="read", extra=1), dict(action="deny", request="../x"),
    dict(action="approve", request="req-" + "0" * 16, code="0" * 12, passphrase="short"),
    dict(action="deny", request="req-" + "0" * 16, passphrase=WORDS), {},
])
def test_only_the_four_questions_are_answered(desk, body):
    with pytest.raises((ValueError, OSError)):
        desk.over(dict(body, action=body.get("action", "")))
    assert desk.g.status()["enabled"]


def test_another_account_gets_nothing(desk):
    identifier, code = desk.asked()
    desk.access.give(os.geteuid() + 1, WORDS)
    for body in (dict(action="read"), approve(identifier, code), dict(action="disable")):
        with pytest.raises((ValueError, OSError)):
            desk.over(body)
    assert desk.g.status()["enabled"] and "was not given" in desk.errors[0]
    desk.access.withdraw()
    with pytest.raises((ValueError, OSError)):
        desk.over(dict(action="read"))


def test_the_hud_refuses_a_socket_root_does_not_serve(desk):
    with pytest.raises(ValueError, match="not served by root"):
        gl.ask(dict(action="read"), desk.path, server=os.geteuid() + 1)
    view = gv.GuardianScreen(desk.g, root=lambda body: gl.ask(body, desk.path, server=os.geteuid() + 1)).snapshot()
    assert view["state"] == "unavailable" and view["waiting"] == []


def test_a_lost_answer_is_not_called_a_refusal(desk):
    identifier, code = desk.asked()

    def lost(body):
        if body["action"] != "read":
            desk.over(body)
            raise TimeoutError
        return desk.over(body)
    done = gv.GuardianScreen(desk.g, root=lost).action(approve(identifier, code))
    assert not done["accepted"] and "may or may not" in done["said"] and done["recent"][0]["status"] == "approved"


def test_a_passphrase_never_reaches_this_accounts_own_requests(desk):
    identifier, code = desk.asked()
    done = gv.GuardianScreen(desk.g, policy=desk.enforce, jobs=lambda: (desk.jobs, None), root=None).action(
        approve(identifier, code))
    assert not done["accepted"] and desk.g.outcome(identifier)["status"] == "waiting"


def test_the_passphrase_is_kept_only_as_a_check_and_nowhere_else(desk):
    identifier, code = desk.asked()
    desk.screen.action(approve(identifier, code, "a wrong passphrase"))
    desk.screen.action(approve(identifier, code))
    desk.carry()
    assert desk.access.path.stat().st_mode & 0o777 == 0o600
    for path in Path(desk.access.path.parent).iterdir():
        if path.is_file():
            assert WORDS not in path.read_text() and "a wrong passphrase" not in path.read_text()


@pytest.fixture
def host(tmp_path, monkeypatch):
    calls = []
    folder = tmp_path / "units"
    folder.mkdir()
    made = Desk(tmp_path)
    monkeypatch.setattr(schedule, "untrusted", lambda launcher: [])
    monkeypatch.setattr(gr, "_account", lambda name: SimpleNamespace(pw_name=name, pw_uid=1234))
    result = SimpleNamespace(returncode=0, stderr="")

    def runner(system, *args):
        calls.append(args)
        return result
    return SimpleNamespace(desk=made, folder=folder, calls=calls, result=result, runner=runner,
                           access=gr.Access(made.g), options=dict(folder=folder, runner=runner))


def test_turning_it_on_opens_one_socket_for_one_account(host):
    gr.on("alice", WORDS, access=host.access, launcher=["/usr/bin/python3", "-s", "-P", "-m", "megalodon"], **host.options)
    text = (host.folder / "megalodon-guardian-screen.socket").read_text()
    assert "SocketUser=1234" in text and "SocketMode=0600" in text and f"ListenStream={gl.SOCKET}" in text
    service = (host.folder / "megalodon-guardian-screen@.service").read_text()
    assert "ExecStart=/usr/bin/python3 -s -P -m megalodon guardian screen answer\n" in service
    assert host.access.read()["uid"] == 1234 and host.calls[-1][0] == "restart"
    if Path("/usr/bin/systemd-analyze").exists():
        done = subprocess.run(["systemd-analyze", "verify", host.folder / "megalodon-guardian-screen.socket"],
                              text=True, capture_output=True, timeout=60)
        assert "megalodon-guardian" not in done.stderr, done.stderr
    result = gr.off(access=host.access, **host.options)
    assert len(result["removed"]) == 2 and not list(host.folder.iterdir()) and host.access.read() is None


def test_a_socket_that_did_not_start_leaves_nobody_with_access(host):
    host.access.give(1234, WORDS)
    host.result.returncode, host.result.stderr = 1, "no"
    with pytest.raises(gr.ScreenError, match="stays closed"):
        gr.on("alice", WORDS, access=host.access, **host.options)
    assert host.access.read() is None


def test_a_unit_someone_else_wrote_and_untrusted_code_are_refused(host, monkeypatch):
    foreign = host.folder / "megalodon-guardian-screen.socket"
    foreign.write_text("[Socket]\n")
    for call in (lambda: gr.on("alice", WORDS, access=host.access, **host.options),
                 lambda: gr.off(access=host.access, **host.options)):
        with pytest.raises(gr.ScreenError, match="left alone"):
            call()
    assert foreign.read_text() == "[Socket]\n"
    foreign.unlink()
    monkeypatch.setattr(schedule, "untrusted", lambda launcher: ["/home/alice/x"])
    with pytest.raises(gr.ScreenError, match="only root can change"):
        gr.on("alice", WORDS, access=host.access, **host.options)
    assert host.calls == [] and host.access.read() is None


def test_removing_the_schedule_closes_the_screen_and_the_reports_do_not_call_it_a_job(host, monkeypatch):
    from megalodon import security_report, tamper
    gr.on("alice", WORDS, access=host.access, **host.options)
    monkeypatch.setattr(schedule, "unit_dir", lambda system: host.folder)
    assert security_report._marked_units(True) == []
    assert "megalodon-guardian-screen.socket" in tamper._units(host.folder)
    host.calls.clear()
    removed = schedule.remove(system=True, directory=host.folder, runner=host.runner)
    assert len(removed["removed"]) == 2 and host.calls[0] == ("disable", "--now", "megalodon-guardian-screen.socket")


@pytest.mark.parametrize("name", ["", "root", "no-such-account-here"])
def test_root_and_service_accounts_are_refused(name):
    with pytest.raises(gr.ScreenError):
        gr._account(name)


def test_the_command_needs_root_and_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert run_cli("guardian", "screen", "on", "--user", "alice") == 2
    assert "terminal" in capsys.readouterr().err
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert run_cli("guardian", "screen", "answer") == 2
    assert "sudo" in capsys.readouterr().err


def test_root_and_the_hud_agree_on_the_board(desk):
    assert gd._read(desk.g.state)["enabled"]
    assert set(desk.over(dict(action="read"))) == gl.BOARD
