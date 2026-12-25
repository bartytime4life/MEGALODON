"""What an attacker can make a lot of never pushes out what ties their findings together.

An incident is joined through a limited number of entities, and a limited number of incidents is kept. Both limits
used to be cut without regard to what was lost: links in alphabetical order, incidents by the time they opened.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from megalodon import response_engine as re_

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
PROGRAM = "/tmp/dropped"


def signal(key, *, source="network", severity="HIGH", rule="BEACONING", **entities):
    return re_.Signal(key, source, rule, severity, re_._iso(NOW), "s", re_._entities(**entities))


def address(i, first=9):
    return f"{first}.{i // 62500}.{i // 250 % 250}.{i % 250 + 1}"


def test_a_program_that_contacts_many_addresses_stays_one_incident():
    state, notes = {}, []
    for i in range(400):
        re_.correlate(state, [signal(f"s{i}", process=[PROGRAM], address=[address(i)])], NOW, 30, notes=notes)
    [incident] = state["incidents"]
    assert f"process:{PROGRAM}" in incident["entities"] and len(incident["entities"]) == re_.MAX_LINKS
    assert f"address:{address(399)}" in incident["entities"]        # the finding just seen keeps its own
    assert any("name more than 256 things" in note for note in notes)
    # A host finding that names only the program still joins it.
    re_.correlate(state, [signal("host", source="process_review", process=[PROGRAM])], NOW, 30)
    assert state["incidents"][0]["sources"] == ["network", "process_review"] and len(state["incidents"]) == 1


def test_an_incident_still_going_on_is_kept_through_a_flood(monkeypatch):
    monkeypatch.setattr(re_, "MAX_INCIDENTS", 50)
    state, notes = {}, []
    ours = signal("ours", process=[PROGRAM])
    kept = re_.correlate(state, [ours, signal("host", source="process_review", process=[PROGRAM])], NOW, 30)["ours"]["id"]
    # Two sources saw it. Then it is quiet while others, each seen by one source, open after it.
    re_.correlate(state, [signal(f"n{i}", address=[address(i)]) for i in range(200)], NOW + timedelta(minutes=5), 30,
                  notes=notes)
    assert len(state["incidents"]) == 50 and any("151 seen by fewest sources" in note for note in notes)
    assert re_.correlate(state, [ours], NOW + timedelta(minutes=6), 30)["ours"]["id"] == kept


def test_closed_incidents_are_forgotten_first_without_a_note(monkeypatch):
    monkeypatch.setattr(re_, "MAX_INCIDENTS", 3)
    state, notes = {}, []
    re_.correlate(state, [signal(f"old{i}", address=[address(i)]) for i in range(3)], NOW, 30)
    new = re_.correlate(state, [signal("new", process=[PROGRAM])], NOW + timedelta(hours=2), 30, notes=notes)["new"]
    assert len(state["incidents"]) == 3 and state["incidents"][-1] is new and notes == []


def test_the_most_severe_finding_is_planned_before_the_hourly_limit_is_spent(tmp_path):
    path = tmp_path / "policy.toml"
    re_.write_default_policy(path)
    path.write_text(path.read_text().replace("max_actions_per_hour = 20", "max_actions_per_hour = 1"))
    path.chmod(0o600)
    policy, state = re_.load_policy(path), {}
    lesser = [signal(f"b{i}", source="network", rule="BRUTE_FORCE", address=[address(i)]) for i in range(3)]
    worst = signal("worst", source="network", rule="BRUTE_FORCE", severity="CRITICAL", address=["9.9.9.9"])
    decisions = re_.decide(policy, state, [*lesser, worst], NOW, guards=re_.Guards(policy, state, NOW, protected=set()))
    planned = [a["target"] for d in decisions for a in d["actions"]
               if a["action"] == "block_address" and a["status"] == "would_apply"]
    assert decisions[0]["signal"]["severity"] == "CRITICAL" and planned == ["9.9.9.9"]
