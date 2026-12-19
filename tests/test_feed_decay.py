"""Feed indicator decay: a copy that is not confirmed current loses score by MISP's polynomial decaying model and
stops matching once it falls below its threshold. Off unless a source sets lifetime_days."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from megalodon import threat_feeds
from megalodon.config import load_settings
from megalodon.threat_feeds import FeedError, FeedSettings, FeedSource, decay_score
from megalodon.validation import ValidationError
from megalodon.watchlist import load_watchlist

FEED = "203.0.113.66\n198.51.100.7\n"
URL = "https://feeds.example.test/list"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def stamp(days):
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def settings_for(tmp_path, *sources):
    return FeedSettings(output=str(tmp_path / "out" / "feeds.watchlist"), state_dir=str(tmp_path / "state"),
                        sources=tuple(sources), warninglists=())


def age_copy(settings, name, days):
    path = Path(settings.state_dir) / f"{name}.json"
    meta = json.loads(path.read_text())
    path.write_text(json.dumps(dict(meta, checked_at=stamp(days), validated_at=stamp(days))))


@pytest.fixture
def clock(monkeypatch):
    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW if tz else NOW.replace(tzinfo=None)
    monkeypatch.setattr(threat_feeds, "datetime", Fixed)


def test_the_polynomial_model_matches_misps_nids_numbers():
    source = FeedSource("x", URL, lifetime_days=120)
    assert decay_score(source, stamp(0), now=NOW) == 80.0
    # 80 * (1 - sqrt(30 / 120)) = 40
    assert decay_score(source, stamp(30), now=NOW) == 40.0
    assert decay_score(source, stamp(120), now=NOW) == 0.0 and decay_score(source, stamp(500), now=NOW) == 0.0
    # Below the threshold of 30 after about 47 days.
    assert decay_score(source, stamp(46), now=NOW) > 30 > decay_score(source, stamp(48), now=NOW)
    linear = FeedSource("y", URL, lifetime_days=10, decay_speed=1, base_score=100, decay_threshold=0)
    assert decay_score(linear, stamp(5), now=NOW) == 50.0
    assert decay_score(FeedSource("z", URL), stamp(400), now=NOW) is None, "off by default"
    assert decay_score(source, None, now=NOW) == 0.0
    assert decay_score(source, "2027-01-01T00:00:00Z", now=NOW) == 0.0, "a copy dated in the future is not trusted"


def test_a_fresh_copy_is_labelled_with_its_score(tmp_path, clock):
    settings = settings_for(tmp_path, FeedSource("c2", URL, lifetime_days=120))
    report = threat_feeds.refresh(settings, fetcher=lambda *_: (200, FEED.encode(), None, None))
    assert report["output"]["decay"] == {"c2": dict(score=80.0, threshold=30, left_out=0)}
    watch = load_watchlist(Path(report["output"]["path"]))
    assert watch.match("198.51.100.7") == ("198.51.100.7", "feed:c2 score:80")


def test_a_copy_not_confirmed_for_too_long_stops_matching(tmp_path, clock):
    settings = settings_for(tmp_path, FeedSource("c2", URL, lifetime_days=120), FeedSource("plain", URL + "2"))
    threat_feeds.refresh(settings, fetcher=lambda source, *_: (200, (FEED if source.name == "c2" else
                                                                    "192.0.2.10\n").encode(), None, None))
    age_copy(settings, "c2", 30)
    built = threat_feeds.build_output(settings)
    assert built["decay"]["c2"]["score"] == 40.0
    assert load_watchlist(Path(built["path"])).match("203.0.113.66")[1] == "feed:c2 score:40"
    age_copy(settings, "c2", 60)
    built = threat_feeds.build_output(settings)
    assert built["decay"]["c2"] == dict(score=23.4, threshold=30, left_out=2)
    assert built["from_feeds"] == {"c2": 0, "plain": 1}
    watch = load_watchlist(Path(built["path"]))
    assert watch.match("203.0.113.66") is None
    assert watch.match("192.0.2.10") == ("192.0.2.10", "feed:plain"), "a source without decay is unchanged"
    status = threat_feeds.status(settings)["sources"]
    assert status["c2"]["decayed"] is True and status["c2"]["score"] == 23.4
    assert "score" not in status["plain"]


def test_a_304_confirms_the_copy_and_restores_its_score(tmp_path, clock):
    settings = settings_for(tmp_path, FeedSource("c2", URL, lifetime_days=120))
    threat_feeds.refresh(settings, fetcher=lambda *_: (200, FEED.encode(), None, None))
    age_copy(settings, "c2", 60)
    report = threat_feeds.refresh(settings, fetcher=lambda *_: (304, b"", None, None))
    assert report["output"]["decay"]["c2"]["score"] == 80.0
    assert report["output"]["from_feeds"] == {"c2": 2}


def test_a_failed_download_keeps_decaying(tmp_path, clock):
    settings = settings_for(tmp_path, FeedSource("c2", URL, lifetime_days=120))
    threat_feeds.refresh(settings, fetcher=lambda *_: (200, FEED.encode(), None, None))
    age_copy(settings, "c2", 60)

    def failing(*_):
        raise OSError("down")
    report = threat_feeds.refresh(settings, fetcher=failing)
    assert report["sources"]["c2"]["status"] == "failed"
    assert report["output"]["decay"]["c2"]["left_out"] == 2, "the last good copy no longer counts once decayed"


def test_decay_settings_are_checked(tmp_path):
    for bad in (dict(lifetime_days=-1), dict(lifetime_days=4000), dict(lifetime_days=True),
                dict(decay_speed=0), dict(decay_speed=True), dict(decay_speed="2"),
                dict(base_score=0), dict(base_score=101), dict(decay_threshold=80), dict(decay_threshold=-1)):
        with pytest.raises(FeedError):
            FeedSource("x", URL, **bad)
    path = tmp_path / "settings.toml"
    path.write_text('[[feeds.source]]\nname = "c2"\nurl = "https://h.example/x"\nlifetime_days = 120\n'
                    'decay_speed = 0.5\ndecay_threshold = 20\nbase_score = 90\n', encoding="utf-8")
    source = load_settings(path).feeds.sources[0]
    assert (source.lifetime_days, source.decay_speed, source.decay_threshold, source.base_score) == (120, 0.5, 20, 90)
    for body in ('lifetime_days = "120"\n', 'decay_speed = "fast"\n', 'base_score = 9.5\n'):
        path.write_text('[[feeds.source]]\nname = "c2"\nurl = "https://h.example/x"\n' + body, encoding="utf-8")
        with pytest.raises(ValidationError):
            load_settings(path)
