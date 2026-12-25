"""Being configured is not being delivered: what the report says about alerts that are refused, taken or never sent."""
from __future__ import annotations

import json
import os
import stat

import pytest

from megalodon import alert_delivery, alerts, security_report
from megalodon.alerts import AlertDestination, AlertSettings
from test_alerts import Receiver, finding, secret

fcntl = pytest.importorskip("fcntl")


@pytest.fixture
def account(tmp_path, monkeypatch):
    """An account whose settings send alerts to one webhook at a local receiver."""
    receiver = Receiver()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(alert_delivery, "DEFAULT_PATH", "~/.local/state/megalodon/alert-delivery.json")
    folder = tmp_path / ".config/megalodon"
    folder.mkdir(parents=True, mode=0o700)
    url = secret(folder, "ops.url", receiver.url)
    settings = folder / "settings.toml"
    settings.write_text('[alerts]\nenabled = true\n[[alerts.destination]]\nname = "ops"\nkind = "webhook"\n'
                        f'url_file = "{url}"\n')
    settings.chmod(0o600)
    yield receiver, AlertSettings(enabled=True, destinations=(AlertDestination("ops", "webhook", url_file=url),))
    receiver.close()


def row():
    return next(r for r in security_report._setup(False) if r["item"] == "alerts")


def channel(settings):
    return alerts.Channel(settings.destinations[0], settings, sleep=lambda _s: None)


def test_configured_and_never_tried_is_not_called_working(account):
    said = row()
    assert said["ok"] is None and "none is on record as accepted by ops yet" in said["text"]


def test_an_accepted_alert_is_on_record(account):
    _, settings = account
    assert channel(settings).deliver(finding())
    said = row()
    assert said["ok"] is True and "the last was accepted 0 minutes ago" in said["text"]


def test_refused_alerts_fail_the_report_until_one_is_accepted(account):
    receiver, settings = account
    assert channel(settings).deliver(finding())
    receiver.status = 410
    for _ in range(2):                                      # each from a process of its own, as scheduled checks are
        assert not channel(settings).deliver(finding())
    said = row()
    assert said["ok"] is False and said["fix"] == "megalodon alerts test"
    assert "ops refused the last 2 attempts" in said["text"] and "last accepted one at" in said["text"]
    receiver.status = 200
    assert alerts.test_destinations(settings)["ops"]["ok"]
    assert row()["ok"] is True


def test_the_record_holds_no_alert_text_address_url_or_token(account):
    receiver, settings = account
    receiver.status = 500
    channel(settings).deliver(finding())
    path = alert_delivery.Path(alert_delivery.DEFAULT_PATH).expanduser()
    text = path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not any(part in text for part in ("127.0.0.1", "secret-token", "203.0.113.9", "BRUTE_FORCE", "connection"))
    assert set(json.loads(text)["destinations"]["ops"]) == {"kind", "accepted", "refused", "refused_since", "refusals",
                                                            "error"}


def test_a_record_that_cannot_be_kept_never_stops_an_alert(account, monkeypatch):
    receiver, settings = account

    def full(*args, **kwargs):
        raise OSError("No space left on device")
    monkeypatch.setattr(alert_delivery, "keep", full)
    assert channel(settings).deliver(finding()) and len(receiver.requests) == 1


def test_another_writer_never_holds_an_alert_up(account):
    _, settings = account
    path = alert_delivery.Path(alert_delivery.DEFAULT_PATH).expanduser()
    path.parent.mkdir(parents=True, mode=0o700)
    lock = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert channel(settings).deliver(finding())
    finally:
        os.close(lock)
    assert not path.exists()


@pytest.mark.parametrize("damage", ["{", "[]", '{"schema":"other","destinations":{}}',
                                    '{"schema":"megalodon-alert-delivery-v1","destinations":{"ops":{"kind":1}}}'])
def test_a_damaged_record_is_never_read_as_working_and_the_next_attempt_replaces_it(account, damage):
    _, settings = account
    alert_delivery.keep("ops", "webhook", True)
    path = alert_delivery.Path(alert_delivery.DEFAULT_PATH).expanduser()
    path.write_text(damage)
    assert row()["ok"] is None and "cannot be read" in row()["text"]
    channel(settings).deliver(finding())
    assert row()["ok"] is True


def test_a_record_others_can_write_is_not_trusted(account):
    alert_delivery.keep("ops", "webhook", True)
    alert_delivery.Path(alert_delivery.DEFAULT_PATH).expanduser().chmod(0o666)
    assert row()["ok"] is None


def test_another_destination_of_that_name_starts_over(account):
    alert_delivery.keep("ops", "syslog", True)
    assert row()["ok"] is None


def test_udp_syslog_is_sent_and_never_called_accepted():
    from datetime import datetime, timezone
    alert_delivery.keep("siem", "syslog", True)
    said = security_report._delivery((AlertDestination("siem", "syslog", host="192.0.2.1"),),
                                     datetime.now(timezone.utc))
    assert "the last was sent" in said["text"] and "cannot say whether an alert arrived" in said["text"]


def test_records_are_bounded(tmp_path):
    for number in range(alert_delivery.MAX_ENTRIES + 5):
        alert_delivery.keep(f"d{number}", "webhook", True, path=tmp_path / "record.json")
    kept = alert_delivery.read(tmp_path / "record.json")
    assert len(kept) == alert_delivery.MAX_ENTRIES and "d0" not in kept
