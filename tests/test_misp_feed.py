"""MISP feeds (format = "misp"): manifest, newest events, to_ids attributes only, per-indicator dates for decay.
Synthetic feeds only, served by a fake fetcher."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

import pytest

from megalodon import misp_feed, threat_feeds
from megalodon.threat_feeds import FeedSettings, FeedSource
from megalodon.watchlist import load_watchlist

BASE = "https://feeds.example.test/misp"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
E1 = "5b2c7a1e-0d3c-4f0e-9a51-6f8d0e1c2a01"
E2 = "5b2c7a1e-0d3c-4f0e-9a51-6f8d0e1c2a02"
DRILL = "5b2c7a1e-0d3c-4f0e-9a51-6f8d0e1c2a03"
DAY = 86400
T = int(NOW.timestamp())


def attr(kind, value, to_ids=True, when=T, **extra):
    return dict(type=kind, value=value, to_ids=to_ids, timestamp=str(when), **extra)


EVENTS = {
    E1: dict(Event=dict(uuid=E1, timestamp=str(T), Attribute=[
        attr("ip-dst", "203.0.113.66"),
        attr("ip-src|port", "198.51.100.7|4444", when=T - 60 * DAY),
        attr("domain", "c2.bad.example"),
        attr("url", "https://c2.bad.example/x"),                 # not a type a watchlist holds
        attr("ip-dst", "192.0.2.50", to_ids=False),              # context only
        attr("ip-dst", "192.0.2.51", deleted=True),
        attr("domain", "not a domain"),
    ], Object=[dict(name="domain-ip", Attribute=[attr("domain|ip", "relay.bad.example|192.0.2.77")])])),
    E2: dict(Event=dict(uuid=E2, timestamp=str(T - DAY), Attribute=[
        attr("hostname", "stage.bad.example", last_seen="2026-11-30T12:00:00+00:00"),
        attr("ja3-fingerprint-md5", "72a589da586844d7f0818ce684948eea"),
        attr("ip-dst", "203.0.113.66", when=T - 90 * DAY),       # an older sighting of E1's address
    ])),
    DRILL: dict(Event=dict(uuid=DRILL, Tag=[dict(name="exercise:generic")],
                           Attribute=[attr("ip-dst", "192.0.2.99")])),
}
MANIFEST = {E1: dict(timestamp=str(T)), E2: dict(timestamp=str(T - DAY)),
            DRILL: dict(timestamp=str(T), Tag=[dict(name="exercise:generic")]), "not-a-uuid": {}}


class Server:
    def __init__(self, manifest=MANIFEST, events=EVENTS):
        self.manifest, self.events, self.asked = manifest, events, []

    def __call__(self, source, previous):
        self.asked.append(source.url)
        name = source.url.rsplit("/", 1)[1]
        if name == "manifest.json":
            if previous and previous.get("etag") == '"m1"':
                return 304, None, None, None
            return 200, json.dumps(self.manifest).encode(), '"m1"', None
        event = self.events.get(name[:-5])
        if event is None:
            raise threat_feeds.FeedError("HTTP 404")
        return 200, json.dumps(event).encode(), None, None


@pytest.fixture
def clock(monkeypatch):
    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW if tz else NOW.replace(tzinfo=None)
    monkeypatch.setattr(threat_feeds, "datetime", Fixed)


def settings_for(tmp_path, **extra):
    return FeedSettings(output=str(tmp_path / "out" / "feeds.watchlist"), state_dir=str(tmp_path / "state"),
                        sources=(FeedSource("misp", BASE, format="misp", **extra),), warninglists=())


def test_a_misp_feed_gives_its_detection_attributes(tmp_path, clock):
    server = Server()
    report = threat_feeds.refresh(settings_for(tmp_path), fetcher=server)
    item = report["sources"]["misp"]
    assert item["status"] == "updated" and item["indicators"] == 7
    assert item["misp"] == dict(events=2, attributes=11, used=7, not_for_detection=2, unreadable=2, exercise=0)
    assert f"{BASE}/{DRILL}.json" not in server.asked, "an exercise event is not read"
    watch = load_watchlist(Path(report["output"]["path"]))
    assert watch.match("203.0.113.66") == ("203.0.113.66", "feed:misp")
    assert watch.match("198.51.100.7")[1] == "feed:misp"
    assert watch.match("192.0.2.77") and watch.match_domain("relay.bad.example")
    assert watch.match_domain("x.stage.bad.example")[0] == "stage.bad.example"
    assert watch.match_fingerprint("ja3", "72a589da586844d7f0818ce684948eea")
    for absent in ("192.0.2.50", "192.0.2.51", "192.0.2.99"):
        assert watch.match(absent) is None


def test_the_manifest_is_asked_conditionally(tmp_path, clock):
    settings, server = settings_for(tmp_path), Server()
    threat_feeds.refresh(settings, fetcher=server)
    server.asked.clear()
    report = threat_feeds.refresh(settings, fetcher=server)
    assert report["sources"]["misp"]["status"] == "not_modified" and server.asked == [f"{BASE}/manifest.json"]
    assert report["output"]["from_feeds"] == {"misp": 7}


def test_each_indicator_decays_from_when_misp_last_saw_it(tmp_path, clock):
    report = threat_feeds.refresh(settings_for(tmp_path, lifetime_days=120), fetcher=Server())
    watch = load_watchlist(Path(report["output"]["path"]))
    # Seen now in E1 (and 90 days ago in E2): the newest sighting counts.
    assert watch.match("203.0.113.66")[1] == "feed:misp score:80"
    # Last seen 60 days ago: 80 * (1 - sqrt(0.5)) = 23.4, below the threshold of 30.
    assert watch.match("198.51.100.7") is None
    assert watch.match_domain("stage.bad.example")[1] == "feed:misp score:" + str(
        threat_feeds.decay_score(FeedSource("x", BASE, lifetime_days=120), "2026-11-30T12:00:00Z", now=NOW))
    assert report["output"]["decay"]["misp"]["left_out"] == 1


def test_a_missing_event_fails_the_source_and_keeps_the_last_good_copy(tmp_path, clock):
    settings = settings_for(tmp_path)
    threat_feeds.refresh(settings, fetcher=Server())
    broken = Server(manifest=dict(MANIFEST, **{"5b2c7a1e-0d3c-4f0e-9a51-6f8d0e1c2a09": dict(timestamp=str(T))}))
    report = threat_feeds.refresh(settings, fetcher=lambda s, p: broken(s, None))
    assert report["sources"]["misp"]["status"] == "failed"
    assert report["output"]["from_feeds"] == {"misp": 7}


@pytest.mark.parametrize("manifest", [[], {}, {"not-a-uuid": {}}, "x", {E1: "x"}])
def test_what_is_not_a_misp_manifest_is_refused(tmp_path, clock, manifest):
    report = threat_feeds.refresh(settings_for(tmp_path), fetcher=Server(manifest=manifest))
    assert report["sources"]["misp"]["status"] == "failed"


def test_only_the_newest_events_are_read(monkeypatch):
    monkeypatch.setattr(misp_feed, "MAX_EVENTS", 1)
    events = misp_feed.parse_manifest(json.dumps(MANIFEST).encode())
    assert events == [(E1, misp_feed._stamp(str(T)))]


def test_untrusted_event_shapes_do_not_break_the_reader():
    key = threat_feeds._key
    for body in (b"[]", b'{"Event": []}', b"\xff", b"[" * 100000):
        with pytest.raises(misp_feed.MispFeedError):
            misp_feed.parse_event(body, key)
    odd = dict(Event=dict(Attribute=[None, 5, dict(type=1, value=2), dict(type="ip-dst", value="x" * 600, to_ids=True),
                                     dict(type="ip-dst", value="0.0.0.0/0", to_ids=True),
                                     dict(type="ip-dst", value="203.0.113.9", to_ids="1", timestamp="bogus")],
                          Object="nope"))
    found, dates, counts = misp_feed.parse_event(json.dumps(odd).encode(), key)
    assert [key(v) for v in found] == ["203.0.113.9"] and dates == {"203.0.113.9": None}
    assert counts["unreadable"] == 3
    assert misp_feed._stamp("99999999999999") is None and misp_feed._stamp(True) is None


def test_misp_format_is_accepted_in_settings(tmp_path):
    from megalodon.config import load_settings
    path = tmp_path / "settings.toml"
    path.write_text(f'[[feeds.source]]\nname = "circl"\nurl = "{BASE}"\nformat = "misp"\n', encoding="utf-8")
    assert load_settings(path).feeds.sources[0].format == "misp"
