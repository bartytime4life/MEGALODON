"""Fleet timeline: each machine's incidents pushed to the collector, signed, and joined across machines."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import urllib.error
import urllib.request

import pytest

from megalodon import fleet, tamper
from megalodon import response_engine as re_
from megalodon import timeline as tl
from test_fleet import collector, machine  # noqa: F401

# Recent, not a fixed date: the view lists the last week as of now, so a fixed date falls out of it a week on.
T0 = (datetime.now(timezone.utc) - timedelta(hours=6)).replace(second=0, microsecond=0)


class Machine:
    """One enrolled machine: its heartbeat configuration and its own response engine records."""

    def __init__(self, tmp_path, url, data, name):
        self.name, self.dir = name, tmp_path / name
        self.dir.mkdir()
        self.config, key = machine(tmp_path, url, name)
        fleet.enroll(name, key, data=data)
        self.policy, self.ledger, self.state = self.dir / "policy.toml", self.dir / "ledger.jsonl", self.dir / "s.json"
        re_.write_default_policy(self.policy)

    def finds(self, key, source, rule, summary, minutes, **entities):
        signal = re_.Signal(key, source, rule, "HIGH", (T0 + timedelta(minutes=minutes)).strftime(
            '%Y-%m-%dT%H:%M:%SZ'), summary, re_._entities(**entities))
        re_.run(policy_path=self.policy, ledger=self.ledger, state_path=self.state, signals=[signal],
                protected=set(), now=T0 + timedelta(minutes=minutes))

    def push(self, **kw):
        return tl.push(config=self.config, cursor_path=self.dir / "cursor.json", ledger=self.ledger,
                       journal=self.dir / "enforced.jsonl", now=kw.pop("now", None), **kw)


def get(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read().decode()


def test_two_machines_one_attacker(collector, tmp_path):
    data, url, view = collector
    web, db, other = (Machine(tmp_path, url, data, n) for n in ("web-1", "db-1", "mail-1"))
    web.finds("w1", "egress", "OUTBOUND_FROM_TEMPORARY", "/tmp/x connects to 203.0.113.9", 0,
              address=["203.0.113.9"], process=["/tmp/x"])
    db.finds("d1", "logins", "LOGIN_NEW_SOURCE", "root logged in from 203.0.113.9", 120,
             address=["203.0.113.9"], account=["root"])
    other.finds("m1", "webroot", "WEB_SHELL_PATTERN", "a shell in uploads", 5, file=["/var/www/up/x.php"])
    for one in (web, db, other):
        assert one.push()["sent"] >= 1
    assert web.push()["sent"] == 0, "what was sent is not sent again"
    listed = fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=3))["incidents"]
    assert len(listed) == 2
    joined = next(r for r in listed if len(r["machines"]) == 2)
    assert (joined["machines"], joined["linked_by"], joined["sources"]) == (
        ["db-1", "web-1"], ["203.0.113.9"], ["egress", "logins"])
    shown = fleet.fleet_show(joined["incident"][:6], data=data)
    assert [(e["machine"], e["kind"]) for e in shown["events"]] == [
        ("web-1", "finding"), ("web-1", "decision"), ("db-1", "finding"), ("db-1", "decision")], \
        "each machine's findings and the decisions on them, in order"
    text = tl.text(shown)
    assert "machines: db-1, web-1 (joined by 203.0.113.9)" in text and "web-1" in text.split("\n\n", 1)[1]
    assert len(fleet.fleet_show(entity="address:203.0.113.9", data=data)["events"]) == 4
    assert len(fleet.fleet_show(entity="Address:203.0.113.9", data=data)["events"]) == 4
    from megalodon.timeline import TimelineError
    with pytest.raises(TimelineError, match="KIND is one of"):
        fleet.fleet_show(entity="ip:203.0.113.9", data=data)
    # The view, on its loopback listener only.
    page = get(view + "/timeline")
    assert f'href="/timeline/{joined["incident"]}"' in page and "<script" not in page
    assert "db-1/" in get(view + f"/timeline/{joined['incident']}")
    assert len(json.loads(get(view + "/timeline.json"))["incidents"]) == 2
    with pytest.raises(urllib.error.HTTPError) as hidden:
        get(url + "/timeline")
    assert hidden.value.code == 404


def test_far_apart_sightings_are_not_joined(collector, tmp_path):
    data, url, _view = collector
    web, db = (Machine(tmp_path, url, data, n) for n in ("web-1", "db-1"))
    web.finds("w1", "egress", "OUTBOUND_FROM_TEMPORARY", "first", 0, address=["198.51.100.7"])
    db.finds("d1", "egress", "OUTBOUND_FROM_TEMPORARY", "a day and more later", 30 * 60, address=["198.51.100.7"])
    web.push(), db.push()
    assert len(fleet.fleet_timeline(data=data, now=T0 + timedelta(days=2))["incidents"]) == 2


def test_forged_replayed_and_unknown_batches(collector, tmp_path):
    data, url, _view = collector
    web = Machine(tmp_path, url, data, "web-1")
    web.finds("w1", "egress", "UNDECIDED_RULE", "x", 0, address=["192.0.2.10"])
    bodies = []
    result = web.push(send=lambda settings, body: (bodies.append(body), tamper.send(settings, body)))
    assert result["sent"] == 1 and len(bodies) == 1

    def post(body):
        request = urllib.request.Request(url + "/events", data=json.dumps(body).encode(), method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code
    assert post(bodies[0]) == 409, "a batch sent again adds nothing"
    forged = dict(bodies[0], sequence=bodies[0]["sequence"] + 10,
                  events=[dict(bodies[0]["events"][0], summary="nothing happened here")])
    assert post(forged) == 401
    assert post(dict(forged, sensor="stranger")) == 403
    assert post(dict(schema="other")) == 400
    events = fleet.fleet_events(data=data)
    assert len(events) == 1 and events[0]["summary"] == "x", "neither the replay nor the forgery was kept"
    # A machine that lost its cursor sends everything again, in a new batch: still one event each.
    (web.dir / "cursor.json").unlink()
    # Batches are numbered by the sending machine's clock: the resend is later than the first push, whenever
    # this runs (a fixed date here would fall before the first push once that date had passed).
    assert web.push(now=datetime.now(timezone.utc) + timedelta(days=1))["sent"] == 1
    assert len(fleet.fleet_events(data=data)) == 1


def test_the_cli_and_a_plain_monitor(collector, tmp_path, capsys):
    data, url, _view = collector
    web = Machine(tmp_path, url, data, "web-1")
    web.finds("w1", "egress", "UNDECIDED_RULE", "x", 0, address=["192.0.2.10"])
    from megalodon.cli import main
    common = ["--config", str(web.config), "--ledger", str(web.ledger), "--journal", str(web.dir / "j.jsonl")]
    with pytest.raises(SystemExit) as exit_:
        main(["timeline", "push", "--url", url + "/nowhere", *common])
    assert exit_.value.code == 0 and "takes no timelines" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exit_:
        main(["timeline", "push", "--dry-run", *common])
    assert exit_.value.code == 0 and json.loads(capsys.readouterr().out)["sent"] == 1
    web.push()
    with pytest.raises(SystemExit) as exit_:
        main(["fleet", "timeline", "--data", str(data), "--hours", "1000000"])
    assert exit_.value.code == 0 and "on web-1" in capsys.readouterr().out


def test_every_incident_in_the_window_is_joined(collector, tmp_path):
    """Two of one machine's incidents saw the address before another machine did: both are joined."""
    data, url, _view = collector
    web, db = (Machine(tmp_path, url, data, n) for n in ("web-1", "db-1"))
    web.finds("w1", "egress", "UNDECIDED_RULE", "first", 0, address=["198.51.100.20"])
    web.finds("w2", "egress", "UNDECIDED_RULE", "two hours on", 120, address=["198.51.100.20"])
    db.finds("d1", "logins", "UNDECIDED_RULE", "three hours on", 180, address=["198.51.100.20"])
    assert len(tl.incidents(ledger=web.ledger, journal=web.dir / "enforced.jsonl", now=T0)["incidents"]) == 2, \
        "on web-1 they are two incidents, too far apart to correlate"
    web.push(), db.push()
    listed = fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=4))["incidents"]
    assert len(listed) == 1 and len(listed[0]["machine_incidents"]) == 3


def test_a_merge_after_the_push_reaches_the_fleet(collector, tmp_path):
    """Incidents already sent, then merged on the machine: the fleet tells them as one, all events kept."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data, "web-1")
    web.finds("a", "webroot", "UNDECIDED_RULE", "file a", 0, file=["/srv/a"])
    web.finds("b", "webroot", "UNDECIDED_RULE", "file b", 5, file=["/srv/b"])
    web.push()
    assert len(fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=1))["incidents"]) == 2
    web.finds("c", "webroot", "UNDECIDED_RULE", "both files", 10, file=["/srv/a", "/srv/b"])
    local = tl.incidents(ledger=web.ledger, journal=web.dir / "enforced.jsonl", now=T0)["incidents"]
    assert len(local) == 1, "on the machine the two incidents merged"
    assert web.push()["sent"] >= 2, "the new finding and the merge"
    listed = fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=1))["incidents"]
    assert len(listed) == 1
    shown = fleet.fleet_show(listed[0]["incident"], data=data)
    assert sorted(e["summary"] for e in shown["events"]) == ["both files", "file a", "file b"]
    assert all(e["kind"] != "merge" for e in shown["events"]), "a merge is applied, not told"


def test_one_machines_misshapen_events_do_not_stop_the_fleet_views(collector, tmp_path):
    """An enrolled machine signs what it sends, but a damaged or foreign sender's events must not stop the views of
    every machine's incidents. A time without an offset is read as UTC, as each machine reads one."""
    data, url, _view = collector
    web, db = Machine(tmp_path, url, data, "web-1"), Machine(tmp_path, url, data, "db-1")
    web.finds("w1", "egress", "OUTBOUND_FROM_TEMPORARY", "/tmp/x connects to 203.0.113.9", 0,
              address=["203.0.113.9"], process=["/tmp/x"])
    web.push()
    plain = (T0 + timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%S')
    good = dict(kind="finding", event_id="d-1", incident="d" * 12, at=plain, severity="HIGH", source="logins",
                rule_id="LOGIN_NEW_SOURCE", summary="root from 203.0.113.9", entities={"address": ["203.0.113.9"]})
    misshapen = [dict(good, event_id="d-2", entities=["203.0.113.9"]), dict(good, event_id="d-3", severity="loud"),
                 dict(good, event_id="d-4", rule_id=7), dict(good, event_id="d-5", incident=["x"]),
                 dict(good, event_id="d-6", kind="decision", actions=None), dict(good, event_id="d-7", kind=[]),
                 dict(good, event_id="d-8", at=[7])]
    settings = json.loads(db.config.read_text())
    body = dict(schema=fleet.BATCH_SCHEMA, sensor="db-1", sequence=1, sent_at=plain, events=[good, *misshapen])
    body["mac"] = tamper._sign(settings["key"], body)
    assert fleet.receive_events(body, data=data) == (200, "ok")
    stored = (data / "machines/db-1/events.jsonl").read_text().splitlines()
    assert [json.loads(line)["event_id"] for line in stored] == ["d-1"], "only the event in the shape sent is kept"
    # One stored before events were checked this closely is passed over when read.
    with open(data / "machines/db-1/events.jsonl", "a") as stream:
        stream.write(json.dumps(dict(misshapen[0], machine="db-1")) + "\n")
    listed = fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=3))["incidents"]
    assert [r["machines"] for r in listed] == [["db-1", "web-1"]], "joined by the address, the plain time read as UTC"
    shown = fleet.fleet_show(entity="address:203.0.113.9", data=data)
    assert [e["machine"] for e in shown["events"] if e["kind"] == "finding"] == ["web-1", "db-1"]
    assert "db-1" in tl.text(shown) and "db-1" in tl.page(shown)


def test_names_that_are_not_utf8_and_odd_incident_ids_do_not_stop_the_fleet_views(collector, tmp_path):
    """A program whose path is not UTF-8 reaches the fleet as a surrogate escape (\\udcff), and a damaged sender can
    name an incident with any lone surrogate (\\ud800). Neither may stop the views: the incident is still grouped,
    and its text and page show each such character as an escape that UTF-8 can carry."""
    data, url, _view = collector
    plain = (T0 + timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%S')

    def send(name, **event):
        settings = json.loads(Machine(tmp_path, url, data, name).config.read_text())
        event = dict(dict(kind="finding", at=plain, severity="HIGH", entities={"address": ["203.0.113.9"]}), **event)
        body = dict(schema=fleet.BATCH_SCHEMA, sensor=name, sequence=1, sent_at=plain, events=[event])
        body["mac"] = tamper._sign(settings["key"], body)
        assert fleet.receive_events(body, data=data) == (200, "ok")
    send("web-1", event_id="w-1", incident="a" * 12, source="egress", rule_id="OUTBOUND_FROM_TEMPORARY",
         summary="/tmp/x\udcff connects to 203.0.113.9",
         entities={"address": ["203.0.113.9"], "process": ["/tmp/x\udcff"]})
    send("db-1", event_id="d-1", incident="d\ud800", source="logins", rule_id="LOGIN_NEW_SOURCE",
         summary="root from 203.0.113.9")
    listed = fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=3))
    assert [r["machines"] for r in listed["incidents"]] == [["db-1", "web-1"]]
    shown = fleet.fleet_show(entity="address:203.0.113.9", data=data)
    for rendered in (tl.text(listed), tl.list_page(listed), tl.text(shown), tl.page(shown)):
        rendered.encode("utf-8")
    assert "/tmp/x\\xff" in tl.text(shown) and "d\\ud800" in tl.text(shown)
    assert "/tmp/x\\xff" in tl.page(shown)


def test_a_record_written_after_a_later_one_still_reaches_the_fleet(collector, tmp_path):
    # Each writer stamps its records with when its pass or run began and writes them when it ends: an enforcement run
    # that began at minute 10 can be written before a response pass that began at minute 5. A push in between had
    # already moved past minute 5, so the pass's records were never sent.
    from megalodon import enforcement as en
    data, url, _view = collector
    web = Machine(tmp_path, url, data, "web-1")
    web.finds("w1", "egress", "OUTBOUND_FROM_TEMPORARY", "/tmp/x connects to 203.0.113.9", 0,
              address=["203.0.113.9"], process=["/tmp/x"])
    assert web.push()["sent"] == 2
    at = (T0 + timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
    en._journal(web.dir / "enforced.jsonl", [dict(schema=en.SCHEMA, id="a1", at=at, action="notify", target=None,
                                                  status="applied", playbook="p", rule_id="R", decided_at=at)])
    assert web.push()["sent"] == 1
    web.finds("w2", "logins", "LOGIN_NEW_SOURCE", "root logged in from 203.0.113.9", 5,
              address=["203.0.113.9"], account=["root"])
    assert web.push()["sent"] == 2, "the pass that began at minute 5: its finding and its decision"
    assert web.push()["sent"] == 0, "what was sent is not sent again"
    held = [e for e in fleet.fleet_events(data=data) if e["kind"] == "finding"]
    assert sorted(e["rule_id"] for e in held) == ["LOGIN_NEW_SOURCE", "OUTBOUND_FROM_TEMPORARY"]


def test_one_machines_times_out_of_range_do_not_stop_the_fleet_views(collector, tmp_path):
    """An enrolled machine can send a time that UTC cannot tell (year 1 at +05:00 is still year 0; 9999-12-31 at
    -05:00 is already year 10000) or one before year 1000. Such an event is kept and shown, its time left out like
    one that does not parse; an incident in year 999 is told with four digits, so the window can read it back."""
    data, url, view = collector
    web, db = Machine(tmp_path, url, data, "web-1"), Machine(tmp_path, url, data, "db-1")
    web.finds("w1", "egress", "OUTBOUND_FROM_TEMPORARY", "/tmp/x connects to 203.0.113.9", 0,
              address=["203.0.113.9"], process=["/tmp/x"])
    web.push()
    good = dict(kind="finding", severity="LOW", source="logins", rule_id="LOGIN_NEW_SOURCE", summary="root",
                entities={"address": ["203.0.113.9"]})
    odd = [dict(good, event_id="d-1", incident="d1", at="0001-01-01T00:00:00+05:00"),
           dict(good, event_id="d-2", incident="d2", at="0999-06-01T00:00:00Z"),
           dict(good, event_id="d-3", incident="d3", at="9999-12-31T23:00:00-05:00"),
           dict(good, event_id="d-4", incident="d4", at="9999-12-31T23:59:00-05:00",
                observed_at="9999-12-31T23:00:00-05:00")]
    settings = json.loads(db.config.read_text())
    body = dict(schema=fleet.BATCH_SCHEMA, sensor="db-1", sequence=1, sent_at="2026-01-01T00:00:00Z", events=odd)
    body["mac"] = tamper._sign(settings["key"], body)
    assert fleet.receive_events(body, data=data) == (200, "ok")
    listed = fleet.fleet_timeline(data=data, now=T0 + timedelta(hours=3))
    assert [r["machines"] for r in listed["incidents"]] == [["web-1"]], "the other machine's incidents have no time"
    assert json.loads(get(view + "/timeline.json"))["incidents"][0]["machines"] == ["web-1"]
    assert "web-1" in get(view + "/timeline")
    every = fleet.fleet_timeline(data=data, now=T0, hours=10_000_000)["incidents"]
    assert [(r["machines"], r["last"]) for r in every if r["machines"] == ["db-1"]] == [
        (["db-1"], "0999-06-01T00:00:00Z")]
    shown = fleet.fleet_show(entity="address:203.0.113.9", data=data)
    assert sorted(e["event_id"] for e in shown["events"] if e["machine"] == "db-1") == ["d-1", "d-2", "d-3", "d-4"]
    assert "db-1" in tl.text(shown) and "db-1" in tl.page(shown)
    for identifier in fleet.fleet_groups(data=data):
        assert identifier in get(view + f"/timeline/{identifier}")


def _journal_at(one, ident, at):
    from megalodon import enforcement as en
    en._journal(one.dir / "enforced.jsonl", [dict(schema=en.SCHEMA, id=ident, at=at, action="notify", target=None,
                                                  status="applied", playbook="p", rule_id="R", decided_at=at)])


def test_a_push_in_the_first_hour_of_year_1_is_sent(collector, tmp_path):
    """A record dated in the first hour of year 1: how far back a late record can be written is the start of year 1.
    Taking an hour off raised after the batch was sent and before the push kept a record of it, so every push failed
    and sent it all again."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data, "web-1")
    _journal_at(web, "a1", "0001-01-01T00:30:00Z")
    assert web.push()["sent"] == 1
    _journal_at(web, "a2", "0001-01-01T00:10:00Z")
    assert web.push()["sent"] == 1, "written late, and still within the hour"
    assert web.push()["sent"] == 0


def test_a_record_written_late_before_year_1000_or_at_an_offset_still_reaches_the_fleet(collector, tmp_path):
    """The hour back is written as records give times, with a four-digit year and in UTC: '999-06-01' sorts after
    every '0999-06-01' record, and a time at +05:00 taken an hour back is five hours past the same time in UTC."""
    data, url, _view = collector
    web = Machine(tmp_path, url, data, "web-1")
    _journal_at(web, "a1", "0999-06-01T01:00:00Z")
    assert web.push()["sent"] == 1
    _journal_at(web, "a2", "0999-06-01T00:30:00Z")
    assert web.push()["sent"] == 1, "written late, and still within the hour"
    assert web.push()["sent"] == 0
    late = dict(at="2025-12-31T23:30:00Z", event_id="late")
    assert tl.pending(dict(last_at="2026-01-01T05:00:00+05:00", ids=[]), every=[late]) == [late], \
        "half an hour before 2026-01-01T00:00:00Z, which is the time sent"
