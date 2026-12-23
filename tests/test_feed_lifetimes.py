"""Feed listing lifetimes: a Kaplan-Meier estimate of how long a feed keeps an indicator, from its own refreshes."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path

import pytest

from megalodon import feed_lifetimes, threat_feeds
from megalodon.feed_lifetimes import estimate, kaplan_meier
from megalodon.threat_feeds import FeedSettings, FeedSource

URL = "https://feeds.example.test/list"
T0 = datetime(2026, 11, 1, tzinfo=timezone.utc)


def at(days):
    return (T0 + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def settings_for(tmp_path, *sources):
    return FeedSettings(output=str(tmp_path / "out" / "feeds.watchlist"), state_dir=str(tmp_path / "state"),
                        sources=tuple(sources), warninglists=())


class Feed:
    """Serves whatever list is set, dated by a clock the test moves."""

    def __init__(self, monkeypatch):
        self.lines, self.day, self.status = [], 0, 200
        monkeypatch.setattr(threat_feeds, "_now", lambda: at(self.day))

    def __call__(self, source, meta):
        return self.status, "".join(f"{v}\n" for v in self.lines).encode(), None, None

    def serve(self, settings, day, addresses, status=200):
        self.day, self.lines, self.status = day, list(addresses), status
        return threat_feeds.refresh(settings, fetcher=self)


def ip(n):
    return f"203.0.{n // 250}.{n % 250 + 1}"


def test_the_product_limit_estimate_matches_a_hand_computation():
    # Removed at 1, 2, 3; still listed at 2 and 4.
    curve = kaplan_meier([1, 2, 2, 3, 4], [1, 1, 0, 1, 0])
    assert [(t, n, d) for t, n, d, _, _ in curve] == [(1, 5, 1), (2, 4, 1), (3, 2, 1)]
    assert [round(s, 4) for _, _, _, s, _ in curve] == [0.8, 0.6, 0.3]
    # Greenwood: S * sqrt(sum d / (n (n - d))).
    assert curve[0][4] == pytest.approx(0.8 * math.sqrt(1 / 20))
    assert curve[2][4] == pytest.approx(0.3 * math.sqrt(1 / 20 + 1 / 12 + 1 / 2))
    assert kaplan_meier([5, 6], [0, 0]) == [], "nothing removed: no drop"


def test_refreshes_open_and_close_listing_spells(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(1), ip(2)])
    feed.serve(settings, 1, [ip(1), ip(2), ip(3)])
    feed.serve(settings, 4, [ip(2)])
    history = feed_lifetimes.load(settings.state_dir, "c2")
    # ip(1) was listed before the history began: its removal has no known length, so it is not a spell.
    assert history["closed"] == [[at(1), at(4)]]
    assert history["open"] == {ip(2): None}
    assert history["max_gap_hours"] == 72
    feed.serve(settings, 5, [ip(2), ip(3)])
    assert feed_lifetimes.load(settings.state_dir, "c2")["open"][ip(3)] == at(5), "listed again: a new spell"
    assert (Path(settings.state_dir) / "c2.listing.json").stat().st_mode & 0o077 == 0


def test_a_failed_or_unchanged_download_removes_nothing(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(1)])
    feed.serve(settings, 1, [ip(1), ip(2)])
    assert feed.serve(settings, 2, [], status=500)["sources"]["c2"]["status"] == "failed"
    assert feed.serve(settings, 3, [], status=304)["sources"]["c2"]["status"] == "not_modified"
    history = feed_lifetimes.load(settings.state_dir, "c2")
    assert history["closed"] == [] and set(history["open"]) == {ip(1), ip(2)}
    assert history["last_fetch"] == at(3), "a 304 confirms the list, so removals are timed more finely"


def test_a_truncated_download_closes_nothing(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL, max_entries=2))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(1)])
    feed.serve(settings, 1, [ip(1), ip(2)])
    # Three listed, two kept: ip(2) may have been cut off rather than removed.
    feed.serve(settings, 2, [ip(1), ip(3), ip(2)])
    history = feed_lifetimes.load(settings.state_dir, "c2")
    assert history["closed"] == [] and history["skipped_closures"] == 1
    assert ip(2) in history["open"]
    item = feed_lifetimes.estimate(history)
    assert any("max_entries" in gap for gap in item["gaps"])


def test_a_new_url_or_a_damaged_file_starts_the_history_again(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(1)])
    feed.serve(settings, 1, [ip(1), ip(2)])
    moved = settings_for(tmp_path, FeedSource("c2", URL + "/v2"))
    feed.serve(moved, 2, [ip(2)])
    history = feed_lifetimes.load(moved.state_dir, "c2")
    assert history["url"] == URL + "/v2" and history["closed"] == [] and history["open"] == {ip(2): None}
    path = Path(settings.state_dir) / "c2.listing.json"
    for bad in ("[" * 20000, json.dumps(dict(history, closed=[["x", "y"]])),
                json.dumps(dict(history, open={ip(2): 7})), json.dumps(dict(history, max_gap_hours=-1)),
                json.dumps(dict(history, skipped_closures="bad")), json.dumps(dict(history, skipped_closures=[1])),
                json.dumps(dict(history, discarded_open=-1))):
        path.write_text(bad)
        assert feed_lifetimes.load(settings.state_dir, "c2") is None
    assert feed.serve(moved, 3, [ip(2)])["sources"]["c2"]["status"] == "updated"
    assert feed_lifetimes.load(moved.state_dir, "c2")["first_fetch"] == at(3)


def test_too_few_removals_give_no_estimate(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(0)])
    feed.serve(settings, 1, [ip(0)] + [ip(n) for n in range(1, 6)])
    feed.serve(settings, 3, [ip(0)])
    item = feed_lifetimes.report(settings, now=at(4))["sources"]["c2"]
    assert item["status"] == "insufficient_evidence" and item["removed"] == 5
    assert item["listed_before_history"] == 1 and "suggested_lifetime_days" not in item
    assert feed_lifetimes.report(settings_for(tmp_path / "other", FeedSource("c2", URL)))["sources"]["c2"][
        "status"] == "no_history"


def test_a_feed_that_drops_indicators_after_about_ten_days_gets_a_suggestion(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL, lifetime_days=120))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(0)])
    # Each day 5 new indicators are listed and each stays 10 days.
    for day in range(1, 41):
        listed = [ip(n) for n in range(1, 400) if 0 <= day - (1 + (n - 1) // 5) < 10]
        feed.serve(settings, day, [ip(0)] + listed)
    item = feed_lifetimes.report(settings, now=at(40))["sources"]["c2"]
    assert item["status"] == "estimated" and item["removed"] == 150
    assert item["median_days"] == 10 and item["removed_90_days"] == 10
    assert item["suggested_lifetime_days"] == 10 and item["configured_lifetime_days"] == 120
    assert item["survival"]["7"] == dict(listed=1.0, se=0.0) and item["survival"]["30"]["listed"] == 0.0
    assert item["resolution_hours"] == 24 and item["listed_before_history"] == 1


def test_long_lived_indicators_give_a_median_but_no_suggestion():
    spells = [[at(0), at(d)] for d in range(1, 31)]
    history = dict(first_fetch=at(0), last_fetch=at(60), max_gap_hours=24, skipped_closures=0, closed=spells,
                   open={f"k{n}": at(0) for n in range(10)})
    item = estimate(history)
    assert item["status"] == "estimated" and item["median_days"] == 20
    assert item["removed_90_days"] is None and "suggested_lifetime_days" not in item
    assert any("90%" in gap for gap in item["gaps"])


def test_the_history_stays_bounded(tmp_path):
    history = None
    for step in range(3):
        keys = [f"k{n}" for n in range(step * 15000, step * 15000 + 15000)]
        history = feed_lifetimes.record(tmp_path, "c2", keys, at(step), truncated=False, url=URL,
                                        write=lambda path, data: path.write_bytes(data))
    assert len(history["closed"]) == 15000, "the first list has no starts; the second list's spells closed"
    history = feed_lifetimes.record(tmp_path, "c2", [], at(9), truncated=False, url=URL,
                                    write=lambda path, data: path.write_bytes(data))
    assert len(history["closed"]) == feed_lifetimes.MAX_CLOSED and history["open"] == {}


def test_cli_lifetimes(tmp_path, monkeypatch, capsys):
    from megalodon.cli import main
    config = tmp_path / "settings.toml"
    config.write_text(f'[feeds]\noutput = "{tmp_path}/o.watchlist"\nstate_dir = "{tmp_path}/s"\n'
                      f'[[feeds.source]]\nname = "c2"\nurl = "{URL}"\n', encoding="utf-8")
    with pytest.raises(SystemExit) as exit_:
        main(["feeds", "lifetimes", "--config", str(config)])
    assert exit_.value.code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "megalodon-feed-lifetimes-v1" and report["sources"]["c2"]["status"] == "no_history"


def test_a_damaged_counter_never_stops_the_refresh(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL), FeedSource("next", URL + "/2"))
    feed = Feed(monkeypatch)
    feed.serve(settings, 0, [ip(1)])
    path = Path(settings.state_dir) / "c2.listing.json"
    path.write_text(json.dumps(dict(json.loads(path.read_text()), skipped_closures="bad")))
    report = feed.serve(settings, 1, [ip(1)])
    assert {n: v["status"] for n, v in report["sources"].items()} == {"c2": "updated", "next": "updated"}
    assert feed_lifetimes.load(settings.state_dir, "c2")["first_fetch"] == at(1)


def test_repeated_truncated_downloads_keep_open_spells_bounded(tmp_path, monkeypatch):
    settings = settings_for(tmp_path, FeedSource("c2", URL, max_entries=2))
    feed = Feed(monkeypatch)
    for day in range(20):
        feed.serve(settings, day, [ip(2 * day), ip(2 * day + 1), ip(999)])
    history = feed_lifetimes.load(settings.state_dir, "c2")
    assert len(history["open"]) == feed_lifetimes.OPEN_SLACK * 2
    assert history["discarded_open"] == 40 - 4
    assert any("discarded" in gap for gap in feed_lifetimes.estimate(history)["gaps"])


def test_open_spells_are_censored_at_the_last_refresh_not_the_report_time(tmp_path):
    # 20 removed after 10 days; 20 opened a day before the last refresh. Nothing is known after that refresh.
    history = dict(schema=feed_lifetimes.SCHEMA, url=URL, first_fetch=at(0), last_fetch=at(12), max_gap_hours=24,
                   skipped_closures=0, discarded_open=0, closed=[[at(0), at(10)] for _ in range(20)],
                   open={f"k{n}": at(11) for n in range(20)})
    (tmp_path / "c2.listing.json").write_text(json.dumps(history))
    settings = settings_for(tmp_path, FeedSource("c2", URL))
    settings = FeedSettings(output=settings.output, state_dir=str(tmp_path), sources=settings.sources, warninglists=())
    soon = feed_lifetimes.report(settings, now=at(12))["sources"]["c2"]
    much_later = feed_lifetimes.report(settings, now=at(400))["sources"]["c2"]
    assert soon == much_later
    assert soon["survival"]["30"]["listed"] == 0.0 and soon["suggested_lifetime_days"] == 10


def test_a_curve_that_lands_exactly_on_ninety_percent_counts():
    # 27 removals at days 1-27 and 3 censored at day 200: survival reaches 3/30 = 0.1 at day 27.
    spells = [[at(0), at(d)] for d in range(1, 28)]
    history = dict(first_fetch=at(0), last_fetch=at(200), max_gap_hours=24, skipped_closures=0, discarded_open=0,
                   closed=spells, open={f"k{n}": at(0) for n in range(3)})
    item = estimate(history)
    assert item["removed_90_days"] == 27 and item["suggested_lifetime_days"] == 27
