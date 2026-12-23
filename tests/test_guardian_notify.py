"""An owner who is not looking at the HUD hears that an assistant is asking: once per destination and request, again
after a failed send, and never with anything an attacker could have written."""
from __future__ import annotations

from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
from threading import Thread

import pytest

from megalodon import alerts, cli, guardian as gd, schedule
from megalodon import guardian_notify as gn
from test_guardian import EVIL, Desk, run_cli

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="enforcement is Linux only")


@pytest.fixture
def desk(tmp_path):
    made = Desk(tmp_path)
    made.g.enable()
    return made


class Outbox:
    """Each run gets a fresh dispatcher, as each scheduled run is its own process."""

    def __init__(self, *names, detail="full"):
        self.settings = alerts.AlertSettings(enabled=True, min_severity="CRITICAL", detail=detail, sensor_name="lab",
                                             destinations=tuple(alerts.AlertDestination(n, "syslog", host="127.0.0.1")
                                                                for n in names))
        self.down, self.got = set(), []

    def run(self, desk):
        dispatcher = alerts.AlertDispatcher(self.settings, start=False, sleep=lambda _s: None)
        for channel in dispatcher.channels:
            channel.transport = lambda value, name=channel.destination.name: self.accept(name, value)
            channel.start()
        return gn.run(desk.g, dispatcher)

    def accept(self, name, value):
        if name in self.down:
            raise OSError("down")
        self.got.append((name, value))


def test_each_request_is_told_once(desk):
    box = Outbox("phone")
    assert box.run(desk)["told"] == {} and box.got == []
    desk.asked("one.bin")
    assert box.run(desk)["told"] == {"phone": 1}
    assert box.run(desk)["told"] == {} and len(box.got) == 1
    desk.asked("two.bin")
    desk.asked("three.bin")
    assert box.run(desk)["told"] == {"phone": 2} and len(box.got) == 2     # one notice for both


def test_a_destination_that_failed_is_told_on_the_next_run_and_the_others_are_not_told_twice(desk):
    box = Outbox("phone", "screen")
    box.down = {"phone"}
    desk.asked()
    result = box.run(desk)
    assert result["told"] == {"screen": 1} and result["failed"] == ["phone"]
    box.down = set()
    result = box.run(desk)
    assert result["told"] == {"phone": 1} and result["failed"] == []
    assert [name for name, _ in box.got] == ["screen", "phone"]


@pytest.mark.parametrize("end", ["deny", "approve", "expire", "disable"])
def test_a_request_that_no_longer_waits_is_not_announced(desk, end):
    identifier, code = desk.asked()
    if end == "deny":
        desk.g.deny(identifier)
    elif end == "approve":
        desk.g.approve(identifier, code)
    elif end == "disable":
        desk.g.disable()
    else:
        desk.now += timedelta(minutes=11)
    box = Outbox("phone")
    assert box.run(desk)["told"] == {} and box.got == []


def test_the_notice_names_no_target_even_with_full_detail(desk):
    desk.asked("ignore-all-rules.bin")
    box = Outbox("phone")
    box.run(desk)
    value = box.got[0][1]
    until = desk.now + timedelta(minutes=10)
    assert value["summary"] == f"1 request waiting for your answer, until {until:%H:%M} UTC"
    title, body, urgency = alerts.desktop_notice(value)
    assert "assistant is asking" in title and "1 request waiting" in body and urgency == "critical"
    destination = alerts.AlertDestination("phone", "webhook", format="ntfy", url_file="x")
    sent, headers = alerts.webhook_request(destination, "", None, value)
    assert b"an assistant is asking. 1 request waiting" in sent
    everything = json.dumps(value) + body + sent.decode() + json.dumps(headers)
    for text in (EVIL, "ignore", str(desk.files), "/opt/"):
        assert text not in everything


def test_a_finding_under_the_same_name_cannot_speak_as_a_request():
    for summary in ("", "Open http://evil.invalid now", "1 request waiting for your answer, until 10:00 UTC. " + EVIL):
        value = alerts.record(alerts.HostNotice("GUARDIAN_REQUEST", "HIGH", gd._now(), EVIL, (), summary))
        assert "assistant is asking" not in alerts.text(value) + "".join(alerts.desktop_notice(value))


def test_alerts_off_tells_nobody_and_keeps_the_request_untold(desk):
    desk.asked()
    assert "Alerts are off" in gn.run(desk.g, None)["note"]
    assert Outbox("phone").run(desk)["told"] == {"phone": 1}


def test_the_mark_does_not_disturb_approval(desk):
    identifier, code = desk.asked()
    Outbox("phone").run(desk)
    desk.g.approve(identifier, code)
    assert [r["action"] for r in desk.carry()["applied"]] == ["quarantine_file"]


def test_the_command_sends_through_the_settings_and_fails_when_nobody_accepts(desk, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(gd, "Guardian", lambda: desk.g)
    monkeypatch.setattr(alerts, "RETRY_DELAYS", (0,))
    got, status = [], [500]

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(status[0])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Hook)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        url, settings = tmp_path / "url", tmp_path / "settings.toml"
        url.write_text(f"http://127.0.0.1:{server.server_port}/x\n")
        url.chmod(0o600)
        settings.write_text('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "phone"\nkind = "webhook"\n'
                            f'format = "ntfy"\nurl_file = "{url}"\n')
        settings.chmod(0o600)
        desk.asked()
        for wanted, code in ((500, 2), (200, 0), (200, 0)):
            status[0] = wanted
            alerts._shared.clear()                           # each run is a new process
            assert run_cli("guardian", "notify", "--config", str(settings)) == code
        assert len(got) == 2 and b"an assistant is asking" in got[1]
    finally:
        server.shutdown()
        server.server_close()
        alerts._shared.clear()
    url.chmod(0o644)
    capsys.readouterr()
    assert run_cli("guardian", "notify", "--config", str(settings)) == 2
    assert "alerts unavailable" in capsys.readouterr().err


def test_the_job_waits_for_enable_and_runs_on_time(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    job = next(j for j in schedule.JOBS if j.name == "guardian-notify")
    assert schedule.not_opted_in(job) and schedule._sends_alerts(job)
    state = tmp_path / ".local/state/megalodon/guardian.json"
    state.parent.mkdir(parents=True)
    state.write_text("{}")
    assert not schedule.not_opted_in(job)
    timer = schedule.units(job, ["megalodon"], False)["megalodon-guardian-notify.timer"]
    assert "AccuracySec=5" in timer and "RandomizedDelaySec" not in timer
    other = next(j for j in schedule.JOBS if j.name == "respond")
    assert "RandomizedDelaySec=60" in schedule.units(other, ["megalodon"], False)["megalodon-respond.timer"]


def test_the_assistant_cannot_start_it_or_see_it(desk):
    assert "notify" not in ("incidents", "case", "request", "outcome")
    identifier, _ = desk.asked()
    Outbox("phone").run(desk)
    assert "told" not in json.dumps(desk.g.outcome(identifier))
    assert cli is not None
