"""A scheduled check whose alert nobody accepted sends it again once a destination is back.

Every notice, log line and address here is made up. The receiver is a real HTTP server on loopback.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from threading import Event, Thread

import pytest

from megalodon import alerts, cli, malware_check, results


def notice(rule="NEW_LISTENER"):
    return alerts.HostNotice(rule, "HIGH", datetime(2026, 1, 1, tzinfo=timezone.utc), "synthetic")


def dispatcher(transports, **settings):
    """One syslog destination for each transport, with no waiting between attempts."""
    names = [f"d{n}" for n in range(len(transports))]
    made = alerts.AlertDispatcher(alerts.AlertSettings(enabled=True, destinations=tuple(
        alerts.AlertDestination(name, "syslog", host="192.0.2.1") for name in names), **settings),
        start=False, sleep=lambda _s: None)
    for channel, transport in zip(made.channels, transports, strict=True):
        channel.transport = transport
        channel.start()
    return made


def down(_value):
    raise ConnectionRefusedError


def up(_value):
    return None


def test_a_notice_no_destination_accepted_is_untold():
    made, lost = dispatcher([down, down]), notice()
    made.submit([lost])
    assert made.untold(5) == [lost]
    made.close(1)


def test_one_destination_accepting_is_enough():
    made = dispatcher([down, up])
    made.submit([notice()])
    assert made.untold(5) == []
    made.close(1)


def test_only_the_notice_that_was_lost_is_untold():
    def first_down(value):
        if value["rule_id"] == "NEW_LISTENER":
            raise ConnectionRefusedError
    made, lost = dispatcher([first_down]), notice()
    made.submit([lost, notice("PERSISTENCE_CHANGE")])
    assert made.untold(5) == [lost]
    made.close(1)


def test_what_the_rate_limit_held_back_is_not_a_failed_delivery():
    made = dispatcher([up], max_per_minute=1)
    made.submit([notice(), notice()])
    assert made.untold(5) == [] and made.channels[0].stats["rate_limited"] == 1
    made.close(1)


def test_what_is_still_being_sent_when_the_time_is_up_is_untold():
    release = Event()
    made, sending, queued = dispatcher([lambda _v: release.wait(10)]), notice(), notice()
    made.submit([sending, queued])
    assert made.untold(0.05) == [sending, queued]
    release.set()
    assert made.untold(5) == []
    made.close(1)


class Outage:
    """A destination that is down until told otherwise, and a clock the test moves."""

    def __init__(self, **settings):
        self.up, self.now, self.arrived, self.tries = False, 1000.0, [], 0
        self.made = dispatcher([self.send], **settings)
        self.channel = self.made.channels[0]
        self.channel.clock = lambda: self.now
        self.channel.refilled = self.now

    def send(self, value):
        self.tries += 1
        if not self.up:
            raise ConnectionRefusedError
        self.arrived.append((value["rule_id"], value["suppressed_before"]))

    def after(self, seconds):
        with self.channel.condition:
            self.now += seconds
            self.channel.condition.notify_all()
        return self.settle()

    def settle(self):
        self.made.untold(5)
        return self.arrived

    def submit(self, *rules):
        self.made.submit([notice(rule) for rule in rules])
        return self.settle()


def test_a_running_watch_sends_a_missed_finding_again_once_the_destination_is_back():
    watch = Outage()
    assert watch.submit("NEW_LISTENER") == [] and watch.tries == 3
    assert watch.after(59) == [] and watch.tries == 3
    assert watch.after(1) == [] and watch.tries == 4
    watch.up = True
    assert watch.after(119) == [] and watch.tries == 4
    assert watch.after(1) == [("NEW_LISTENER", 0)], "sent after all, so not reported as missed"
    assert watch.after(3600) == [("NEW_LISTENER", 0)] and watch.made.untold(5) == []
    watch.made.close(1)


def test_an_accepted_finding_brings_the_held_ones_with_it():
    watch = Outage()
    watch.submit("A_ONE", "A_TWO")
    watch.up = True
    assert [rule for rule, _ in watch.submit("A_THREE")] == ["A_THREE", "A_ONE", "A_TWO"]
    assert watch.made.snapshot()["d0"]["held"] == 0
    watch.made.close(1)


def test_a_finding_never_accepted_is_given_up_after_a_day_and_counted():
    watch = Outage()
    watch.submit("A_ONE")
    for _ in range(400):
        watch.after(300)
    assert not watch.channel.held and watch.tries < 300
    watch.up = True
    assert watch.submit("A_TWO") == [("A_TWO", 1)]
    watch.made.close(1)


@pytest.mark.parametrize("tokens", [10.0, 0.0])
def test_a_finding_held_past_a_day_is_not_sent_late(tokens):
    """Neither to a destination that is back, nor kept longer because the rate limit is used up."""
    watch = Outage()
    watch.submit("A_OLD", "A_OLDER")
    watch.up = True
    with watch.channel.condition:       # the clock and the rate limit move together
        watch.now += 90000
        watch.channel.tokens, watch.channel.refilled = tokens, watch.now
        watch.channel.condition.notify_all()
    assert watch.settle() == [] and not watch.channel.held and watch.channel.stats["dropped"] == 2
    watch.after(60)
    assert watch.submit("A_NEW") == [("A_NEW", 2)]
    watch.made.close(1)


def test_one_finding_the_destination_always_refuses_does_not_hold_up_the_rest():
    watch = Outage()
    watch.submit("A_BAD", "A_GOOD")

    def send(value):
        if value["rule_id"] == "A_BAD":
            raise ConnectionRefusedError
        watch.arrived.append((value["rule_id"], 0))
    watch.channel.transport = send
    watch.after(60)
    assert watch.after(120) == [("A_GOOD", 0)]
    watch.made.close(1)


def test_held_findings_are_bounded_and_leave_room_for_new_ones(monkeypatch):
    monkeypatch.setattr(alerts, "MAX_QUEUE", 6)
    watch = Outage(max_per_minute=10)
    for n in range(8):
        watch.submit(f"OLD_{n}")
        watch.after(6)
    assert [f.rule_id for f, _ in watch.channel.held] != [] and len(watch.channel.held) == 6
    assert watch.channel.stats["dropped"] == 2
    watch.channel.tokens = 7.0
    watch.up = True
    watch.submit("NEW_ONE")
    assert watch.channel.tokens >= 4.5, "held findings stop at half the limit"
    assert [r for r, _ in watch.submit("NEW_TWO", "NEW_THREE")][-2:] == ["NEW_TWO", "NEW_THREE"]
    for _ in range(6):
        watch.after(6)
    assert not watch.channel.held and len(watch.arrived) == 9
    watch.made.close(1)


def test_closing_does_not_wait_for_held_findings():
    watch = Outage()
    watch.submit("A_ONE")
    watch.made.close(5)
    assert not watch.channel.thread.is_alive() and watch.tries == 3


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A home whose one webhook answers 503 until `machine.up` is set, and the rules that arrived."""
    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if state.up:
                received.append(body["rule_id"])
            self.send_response(200 if state.up else 503)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Receiver)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setattr(alerts, "RETRY_DELAYS", (0, 0, 0))
    monkeypatch.setattr(alerts, "_shared", {})
    folder = tmp_path / ".config" / "megalodon"
    folder.mkdir(parents=True)
    url = folder / "hook.url"
    url.write_text(f"http://127.0.0.1:{server.server_port}/\n")
    url.chmod(0o600)
    (folder / "settings.toml").write_text(
        '[alerts]\nenabled = true\nmin_severity = "LOW"\n\n[[alerts.destination]]\nname = "phone"\n'
        f'kind = "webhook"\nurl_file = "{url}"\n')

    def run(*argv):
        alerts._shared.clear()          # each scheduled run is a process of its own
        with pytest.raises(SystemExit) as exit_:
            cli.entry([str(word) for word in argv])
        for made in alerts._shared.values():
            made.close(5)
        return exit_.value.code

    state = type("Machine", (), dict(up=False, received=received, run=staticmethod(run), home=tmp_path))
    yield state
    server.shutdown()
    server.server_close()


def recovers(machine, capsys, argv, rule, *, after):
    """Down: an error each run, saying why. Back: sent once, not again. `after` is a run with nothing new."""
    for _ in range(2):
        assert machine.run(*argv) == 2
        assert "alert not delivered: no destination accepted it" in capsys.readouterr().err
    record = results.latest()[argv[0]]
    assert record["exit_code"] == 2 and "alert not delivered" in record["reason"] and record["findings"] == 1
    assert machine.received == []
    machine.up = True
    assert machine.run(*argv) == 1 and machine.received == [rule]
    assert machine.run(*argv) == after and machine.received == [rule]


def test_a_web_crash_alert_gets_through_once_the_receiver_is_back(machine, capsys):
    log = machine.home / "error.log"
    at = datetime.now() - timedelta(minutes=10)
    log.write_text(f"{at:%Y/%m/%d %H:%M:%S} [alert] 1200#1200: worker process 5001 exited on signal 11 (core dumped)\n")
    recovers(machine, capsys, ["web-crashes", "check", "--alert", "--log", log], "WEB_WORKER_CRASH", after=1)


def test_a_login_alert_gets_through_once_the_receiver_is_back(machine, capsys):
    def accepted(minutes, address):
        at = datetime.now() - timedelta(minutes=minutes)
        return f"{at:%b} {at.day:2d} {at:%H:%M:%S} web sshd[99]: Accepted password for amy from {address} port 5022 ssh2\n"
    log = machine.home / "auth.log"
    log.write_text(accepted(50, "192.168.1.5"))
    assert machine.run("logins", "learn", "--log", log) == 0
    log.write_text(accepted(50, "192.168.1.5") + accepted(5, "203.0.113.9"))
    capsys.readouterr()
    # Once told, the login is judged: the next check has nothing new.
    recovers(machine, capsys, ["logins", "check", "--alert", "--log", log], "LOGIN_NEW_SOURCE", after=0)


def test_a_malware_alert_gets_through_once_the_receiver_is_back(machine, capsys, monkeypatch):
    finding = dict(rule_id="CLAMAV_MATCH", severity="HIGH", path="/synthetic/bad.bin", detail="matched a test signature",
                   sha256="0" * 64)
    monkeypatch.setattr(malware_check, "read_folders", lambda _path: ["/synthetic"])
    monkeypatch.setattr(malware_check, "check_saved", lambda *_a: (dict(findings=[dict(finding)], gaps=[]), None))
    recovers(machine, capsys, ["malware", "check", "--alert"], "CLAMAV_MATCH", after=1)


def test_a_login_accepted_after_the_wait_ends_gives_one_answer_for_the_cursor_and_the_exit_code(machine, monkeypatch):
    """Accepted late, between two waits, it was exit 1 (told) with the cursor left behind: the next check sent it
    again, though this run reported no failure."""
    monkeypatch.setattr("megalodon.login_watch.check", lambda *_a, **_k: dict(findings=[dict(
        rule_id="LOGIN_NEW_SOURCE", severity="MEDIUM", detail="synthetic", techniques=["T1078"], summary="synthetic")],
        last="2026-01-01T00:00:00.000000Z", seen=None))
    moved = []
    monkeypatch.setattr("megalodon.login_watch.move_cursor", moved.append)
    answers = [[notice()], []]          # untold at the first wait, accepted by a second one
    monkeypatch.setattr(alerts, "untold", lambda *_a: answers.pop(0))
    machine.up = True
    code = machine.run("logins", "check", "--alert")
    assert (code, len(moved)) == (2, 0)
