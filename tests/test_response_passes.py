"""A quiet period and a period nobody watched must not read the same: when the engine ran, and what it could not read."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import response_engine as engine
from megalodon import response_passes as passes
from megalodon import security_report, timeline

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
WEEK = 168


def ran(*minutes_ago, every=300, gaps=(), state=None):
    state = {} if state is None else state
    for ago in minutes_ago:
        passes.note(state, NOW - timedelta(minutes=ago), list(gaps), every=every)
    return state


def said(state, hours=WEEK):
    return " ".join(passes.sentences(passes.view(state, NOW, hours), NOW, hours))


@pytest.fixture
def home(tmp_path, monkeypatch):
    """An account with a response policy, whose collectors find nothing."""
    monkeypatch.setenv("HOME", str(tmp_path))
    engine.write_default_policy()
    monkeypatch.setattr(engine, "collect", lambda *a, **k: ([], []))
    return tmp_path


def listed(now=NOW, hours=WEEK):
    return timeline.text(timeline.incidents(now=now, hours=hours))


def response_row():
    return next(r for r in security_report._setup(False) if r["item"] == "response")


def test_a_week_of_passes_is_one_span_and_says_nothing():
    state = ran(*range(8 * 24 * 60, -1, -5))
    assert len(state["passes"]) == 1
    assert said(state) == ""


def test_two_missed_passes_are_late_and_four_are_a_gap():
    assert len(ran(20, 5)["passes"]) == 1
    assert len(ran(25, 5)["passes"]) == 2


def test_the_time_nothing_looked_is_named():
    state = ran(*range(9 * 24 * 60, 3000, -5), *range(1200, -1, -5))
    seen = passes.view(state, NOW, WEEK)
    assert seen["running"] is True and len(seen["missing"]) == 1
    assert seen["missing_seconds"] == (3005 - 1200) * 60
    text = said(state)
    assert "did not run for 30 hours" in text and seen["missing"][0]["from"] in text
    assert "what was running then was not looked at" in text
    assert said(state, hours=6) == ""                       # that gap is not part of the last six hours


def test_a_stopped_engine_is_said_first_and_its_silence_is_not_repeated_as_a_past_gap():
    text = said(ran(*range(9 * 24 * 60, 4 * 24 * 60 - 1, -5)))
    assert text.startswith("The response engine last ran 4 days ago") and "did not run for" not in text


def test_an_hourly_watch_is_not_called_stopped():
    state = ran(*range(9 * 24 * 60, 59, -60), every=3600)
    assert len(state["passes"]) == 1 and said(state) == ""


def test_what_ran_before_recording_began_is_unknown():
    assert "on record only since" in said(ran(60, 55, 50, 45, 40, 35, 30, 25, 20, 15, 10, 5, 0))


def test_a_clock_that_was_ahead_never_makes_a_stopped_engine_look_awake():
    state = ran(*range(9 * 24 * 60, 600, -5), -5000)         # one pass stamped three days from now
    assert passes.view(state, NOW, WEEK)["running"] is False
    ran(5, 0, state=state)                                   # the clock was set right and the engine runs again
    assert passes.view(state, NOW, WEEK)["running"] is True


def test_spans_are_bounded():
    state = ran(*range(60 * 2000, 0, -60))
    assert len(state["passes"]) == passes.MAX_SPANS


def test_a_source_left_out_on_purpose_keeps_what_was_last_said_of_it():
    state = ran(10, gaps=["rootkit: /boot could not be read", "auth: no log"])
    passes.note(state, NOW, [], deferred=["rootkit"])
    assert list(state["unread"]) == ["rootkit"]
    passes.note(state, NOW, [])
    assert state["unread"] == {}


@pytest.mark.parametrize("damage", [
    dict(passes={}), dict(passes=[1]), dict(passes=[{"from": "x", "to": "x", "every": 300}]),
    dict(passes=[{"from": "2026-12-20T00:00:00Z", "to": "2026-12-20T00:00:00Z", "every": 0}]),
    dict(unread=[]), dict(unread=dict(auth=dict(since="2026-12-20T00:00:00Z", gaps=[1])))])
def test_a_damaged_record_is_refused_like_the_rest_of_the_state(home, damage):
    path = home / ".local/state/megalodon/response-state.json"
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_text(json.dumps(damage))
    path.chmod(0o600)
    with pytest.raises(engine.ResponseError):
        engine._read_state(path)


def test_no_incidents_from_a_stopped_engine_is_not_the_all_clear(home):
    for minutes in range(8 * 24 * 60, 5 * 24 * 60, -5 * 60):
        engine.run(now=NOW - timedelta(minutes=minutes), every=5 * 3600)
    text = listed()
    assert text.startswith("No incidents in the last 168 hours.\nThe response engine last ran 5 days ago")


def test_a_running_engine_says_only_that_there_are_none(home):
    for minutes in (200, 100, 0):
        engine.run(now=NOW - timedelta(minutes=minutes), every=3600)
    assert listed(hours=2) == "No incidents in the last 2 hours.\n"


def test_findings_handed_over_by_a_live_watch_are_not_a_pass(home):
    engine.run(now=NOW - timedelta(days=5))
    engine.run(now=NOW, signals=[], protected=set())
    assert "last ran 5 days ago" in listed()


def test_what_the_last_pass_could_not_read_is_said(home, monkeypatch):
    monkeypatch.setattr(engine, "collect", lambda *a, **k: ([], ["auth: the log cannot be read"]))
    engine.run(now=NOW)
    assert "could not read everything: auth: the log cannot be read." in listed()


def test_an_unreadable_state_is_said_and_never_a_traceback(home):
    engine.run(now=NOW)
    state = home / ".local/state/megalodon/response-state.json"
    state.write_text("{")
    assert "cannot be read" in listed()
    assert response_row()["ok"] is False


def test_the_report_tells_a_policy_from_an_engine_that_runs(home, monkeypatch):
    row = response_row()
    assert (row["ok"], row["fix"]) == (False, "megalodon respond run") and "has not run yet" in row["text"]
    engine.run()
    assert response_row()["ok"] is True
    state = home / ".local/state/megalodon/response-state.json"
    old = json.loads(state.read_text())
    past = (datetime.now(timezone.utc) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old["passes"] = [{"from": past, "to": past, "every": 300}]
    state.write_text(json.dumps(old))
    row = response_row()
    assert row["ok"] is False and "last ran 3 days ago" in row["text"]
    del old["passes"]                                       # written by a version that kept no passes
    state.write_text(json.dumps(old))
    assert response_row()["ok"] is None
    monkeypatch.setattr(engine, "collect", lambda *a, **k: ([], ["auth: the log cannot be read"]))
    engine.run()
    row = response_row()
    assert row["ok"] is False and "auth: the log cannot be read" in row["text"]
