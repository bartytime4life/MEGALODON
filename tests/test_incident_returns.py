"""Links between incidents the engine keeps apart: what comes back, what is only alike, and what must stay quiet."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import time

import pytest

from megalodon import incident_returns as back
from megalodon import response_engine as re_
from megalodon import security_report
from megalodon import timeline as tl
from test_enforcement import paths

T0 = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)
A, B = "198.51.100.7", "203.0.113.9"


def iso(at):
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def finding(incident, minutes, rule="WEB_SHELL_PATTERN", source="webroot", severity="HIGH", key=None, **entities):
    at = iso(T0 + timedelta(minutes=minutes))
    return dict(kind="finding", incident=incident, at=at, observed_at=at, rule_id=rule, source=source,
                severity=severity, key=key or f"{incident}:{minutes}:{rule}", entities=entities)


def action(incident, minutes, name, target, **more):
    return dict(kind="action", incident=incident, at=iso(T0 + timedelta(minutes=minutes)), action=name, target=target,
                status="applied", id=f"{name}:{minutes}", **more)


def hows(events, incident="two", **options):
    found = back.links(events, **options).get(incident, dict(links=[]))
    return [(k["incident"], k["how"]) for k in found["links"]]


SHELL = "/var/www/up/x.php"


@pytest.mark.parametrize("minutes, linked", [(120, True), (30 * 24 * 60, True), (31 * 24 * 60, False)])
def test_the_same_file_links_for_thirty_days(minutes, linked):
    events = [finding("one", 0, file=[SHELL]), finding("two", minutes, "CODE_IN_NON_SCRIPT_FILE", file=[SHELL])]
    assert hows(events) == ([("one", "shared")] if linked else [])
    assert hows(events, "one") == [], "the earlier incident does not come back from the later one"


def test_the_same_finding_again_is_not_called_a_return():
    """A check says what stays true again each day: that is no sign of anybody coming back."""
    events = [finding("one", 0, key="k", file=[SHELL]), finding("two", 25 * 60, key="k", file=[SHELL])]
    link, = back.links(events)["two"]["links"]
    assert link["how"] == "reported_again" and "may have been here all along" in link["text"]
    assert "coming back" not in link["text"]


@pytest.mark.parametrize("extra, how", [
    ([], "removed_and_back"),
    ([dict(kind="undo", incident="one", at=iso(T0 + timedelta(minutes=9)), undo_of="quarantine_file:5")],
     "reported_again")])
def test_a_file_taken_away_and_reported_again_is_back(extra, how):
    events = [finding("one", 0, key="k", file=[SHELL]), action("one", 5, "quarantine_file", SHELL), *extra,
              finding("two", 120, key="k", file=[SHELL])]
    assert hows(events) == [("one", how)], "one you put back yourself did not come back"


def test_a_removal_is_told_as_the_incidents_that_removed_it():
    events = [finding("one", 0, file=[SHELL]), finding("two", 60, "OTHER", file=[SHELL]),
              action("two", 65, "quarantine_file", SHELL), finding("three", 180, file=[SHELL])]
    texts = [k["text"] for k in back.links(events)["three"]["links"]]
    assert len(texts) == 2 and all("removed 2026-11-26 13:05 UTC (incident two)" in text for text in texts)


@pytest.mark.parametrize("lifted, how", [(20, [("one", "after_block")]), (8, [])])
def test_a_block_lifted_later_still_came_before(lifted, how):
    """Undoing it afterwards does not change what was in force when the other incident began."""
    events = [finding("one", 0, "SERVICE_SPAWNED_SHELL", "ancestry", address=[A]), action("one", 2, "block_address", A),
              finding("two", 12, "SERVICE_SPAWNED_SHELL", "ancestry", address=[B]),
              dict(kind="undo", incident="one", at=iso(T0 + timedelta(minutes=lifted)), undo_of="block_address:2")]
    assert hows(events) == how


def test_a_busy_history_ends_quickly():
    events = []
    for n in range(800):
        events += [finding(f"a{n}", n / 20, address=[f"198.18.{n // 250}.{n % 250}"]),
                   action(f"a{n}", n / 20, "block_address", f"198.18.{n // 250}.{n % 250}"),
                   finding(f"b{n}", n / 20, "OTHER_RULE", address=[f"198.19.{n // 250}.{n % 250}"])]
    started = time.monotonic()
    back.links(events)
    assert time.monotonic() - started < 10      # it took 38 seconds; now well under one


def test_an_action_that_failed_took_nothing_away():
    events = [finding("one", 0, key="k", file=[SHELL]), dict(action("one", 5, "quarantine_file", SHELL), status="failed"),
              finding("two", 120, key="k", file=[SHELL])]
    assert hows(events) == [("one", "reported_again")]


def test_a_new_address_soon_after_a_block_is_no_proven_link():
    def story(minutes, rule="SERVICE_SPAWNED_SHELL", severity="HIGH"):
        return [finding("one", 0, rule, "ancestry", address=[A]), action("one", 2, "block_address", A),
                finding("two", minutes, rule, "ancestry", severity, address=[B])]
    link, = back.links(story(12))["two"]["links"]
    assert link["how"] == "after_block" and "10 minutes after 198.51.100.7 was blocked" in link["text"]
    assert "No proven link" in link["text"]
    assert hows(story(63)) == []
    assert hows(story(12, severity="MEDIUM")) == []
    assert hows(story(12, "BRUTE_FORCE")) == [], "the internet guesses passwords all day, blocked or not"


def test_addresses_accounts_and_system_programs_are_weak():
    for entities in (dict(address=[A]), dict(account=["root"]), dict(process=["/usr/bin/bash"])):
        both = [finding("one", 0, **entities), finding("two", 120, "REVERSE", **entities)]
        link, = back.links(both)["two"]["links"]
        assert link["how"] == "weak" and "coming back" not in link["text"]
        quiet = [finding("one", 0, **entities), finding("two", 120, "REVERSE", severity="MEDIUM", **entities)]
        assert hows(quiet) == []
    mixed = [finding("one", 0, peer=[A]), finding("two", 120, "REVERSE", address=[A])]
    assert hows(mixed) == [("one", "weak")]
    assert hows(mixed, exclude={A}) == [], "the router or this machine's own address links nothing"


def test_a_file_that_was_only_read_is_weak():
    key = "/home/u/.ssh/id_ed25519"
    events = [finding("one", 0, "CREDENTIAL_READ", "credentials", file=[key]),
              finding("two", 120, "CREDENTIAL_SWEEP", "credentials", file=[key])]
    assert hows(events) == [("one", "weak")]


def test_ports_process_ids_and_minor_findings_link_nothing():
    for entities in (dict(port=["4444"]), dict(process_id=["12@34:/tmp/x"])):
        assert hows([finding("one", 0, **entities), finding("two", 120, "OTHER", **entities)]) == []
    minor = [finding("one", 0, severity="LOW", file=[SHELL]), finding("two", 120, "OTHER", file=[SHELL])]
    assert hows(minor) == []


def test_the_strongest_links_come_first_and_few_are_named():
    events = [finding(f"old{n}", n, file=[SHELL]) for n in range(5)]
    events += [finding("weak", 10, address=[A])]
    events += [finding("two", 120, "OTHER", file=[SHELL], address=[A])]
    assert hows(events) == [("old4", "shared"), ("old3", "shared"), ("old2", "shared")]


def test_a_name_an_attacker_chose_cannot_break_the_line():
    name = "/tmp/\x1b[2J\nok" + "x" * 400
    text = back.links([finding("one", 0, file=[name]), finding("two", 120, "OTHER", file=[name])])["two"]["links"][0]["text"]
    assert "\x1b" not in text and "\n" not in text and len(text) < 500


def persistence(minutes, *names):
    return re_.persistence_signals(dict(checked_at=iso(T0 + timedelta(minutes=minutes)), findings=[
        dict(change="added", category="cron", location=f"/etc/cron.d/{n}", severity="HIGH") for n in names]))


@pytest.fixture
def p(tmp_path):
    p = paths(tmp_path)
    re_.write_default_policy(p["policy"])
    return p


def run(p, signals, minutes):
    re_.run(policy_path=p["policy"], ledger=p["ledger"], state_path=p["state"], signals=signals, protected=set(),
            now=T0 + timedelta(minutes=minutes))


def test_entries_found_in_one_check_are_told_together(p):
    run(p, persistence(0, *"abcdef"), 0)
    rows = tl.incidents(now=T0 + timedelta(hours=1), ledger=p["ledger"], journal=p["journal"])["incidents"]
    assert len(rows) == 6, "the engine still keeps them apart"
    for row in rows:
        assert len(row["returns"]["together"]["entries"]) == 6
        assert "6 new startup entries, accounts or keys were found together" in tl.text(dict(
            action="list", incidents=[row]))
    two = [e for e in tl.events(ledger=p["ledger"], journal=p["journal"])][:2]
    assert back.links(two) == {}, "two are not a group"


def test_a_return_is_told_in_the_list_the_story_the_page_and_the_report(p, monkeypatch):
    def shell(rule, minutes):
        return [re_.Signal(f"webroot:{rule}", "webroot", rule, "HIGH", iso(T0 + timedelta(minutes=minutes)), "x",
                           re_._entities(file=[SHELL]))]
    run(p, shell("WEB_SHELL_PATTERN", 0), 0)
    run(p, shell("CODE_IN_NON_SCRIPT_FILE", 120), 120)
    recorded = dict(ledger=p["ledger"], journal=p["journal"])
    listed = tl.incidents(now=T0 + timedelta(hours=3), **recorded)
    assert len(listed["incidents"]) == 2, "linked, never merged"
    later = next(r for r in listed["incidents"] if r["returns"]["links"])
    told = "This may be the same attacker coming back"
    assert tl.text(listed).count(told) == 1
    shown = tl.show(later["incident"], **recorded)
    assert f"linked: {told}" in tl.text(shown) and told in tl.page(shown)
    monkeypatch.setattr(tl, "incidents", lambda **_: listed)
    rows, gap = security_report._incidents(168, T0 + timedelta(hours=3))
    assert gap is None and sum(told in " ".join(r["returns"]) for r in rows) == 1


def planted(minutes, *paths):
    return re_.path_signals(dict(checked_at=iso(T0 + timedelta(minutes=minutes)), findings=[
        dict(rule_id="SCRIPT_IN_UPLOAD_FOLDER", severity="HIGH", path=path) for path in paths]), "webroot", "path")


def pass_(p, signals, minutes, looked=("webroot",)):
    return re_.run(policy_path=p["policy"], ledger=p["ledger"], state_path=p["state"], signals=signals, protected=set(),
                   now=T0 + timedelta(minutes=minutes), looked=looked)


def rows_of(p):
    return tl.incidents(now=T0 + timedelta(hours=30), ledger=p["ledger"], journal=p["journal"])["incidents"]


def test_the_same_finding_back_within_the_day_is_recorded_and_not_decided_again(p):
    """The engine decides on one finding once a day, so a return two hours later was not recorded at all."""
    pass_(p, planted(0, SHELL), 0)
    decided = p["ledger"].read_text()
    pass_(p, [], 60)
    for minutes in (120, 125):
        pass_(p, planted(minutes, SHELL), minutes)
    assert p["ledger"].read_text() == decided, "no second decision, action or alert"
    later, first = sorted(rows_of(p), key=lambda r: r["first"], reverse=True)
    link, = later["returns"]["links"]
    assert (link["how"], link["incident"], later["findings"]) == ("removed_and_back", first["incident"], 1)
    assert "a check 2026-11-26 13:00 UTC no longer found it" in link["text"]


def test_a_finding_that_never_left_is_not_recorded_twice(p):
    for minutes in (0, 60, 120):
        pass_(p, planted(minutes, SHELL), minutes)
    assert len(rows_of(p)) == 1


def test_a_pass_that_did_not_look_says_nothing_is_gone(p):
    pass_(p, planted(0, SHELL), 0)
    pass_(p, [], 60, looked=("persistence",))
    pass_(p, planted(120, SHELL), 120)
    assert len(rows_of(p)) == 1


def test_a_return_is_no_earlier_finding_for_breakout(p):
    for minutes, found in ((0, [SHELL]), (60, []), (120, [SHELL])):
        pass_(p, planted(minutes, *found), minutes)
    assert len(tl._records(re_.observations_path(p["ledger"]))) == 2 and len(re_._recorded(p["ledger"], [])) == 1


def test_a_whole_pass_notices_a_real_file_removed_and_put_back(p, tmp_path):
    from megalodon import webroot_watch
    web, manifest = tmp_path / "www", tmp_path / "web.json"
    (web / "uploads").mkdir(parents=True)
    webroot_watch.baseline(manifest, web_roots=[str(web)])
    policy = replace(re_.load_policy(p["policy"]), sources={"webroot_manifest": str(manifest)})
    page = web / "uploads" / "x.php"
    for there in (True, False, True):
        page.write_text('<?php echo "x"; ?>') if there else page.unlink()
        collected = {}
        signals, _ = re_.collect(policy, collected, re_._now())
        # The pass also reviews this machine's own processes, and a busy one can have findings.
        assert collected["looked"] == ["webroot"] and sum(s.source == "webroot" for s in signals) == there


def test_the_engine_decides_without_it():
    folder = Path(re_.__file__).parent
    users = {f.name for f in folder.glob('*.py') if 'incident_returns' in f.read_text(encoding='utf-8')}
    assert users == {"timeline.py"}
