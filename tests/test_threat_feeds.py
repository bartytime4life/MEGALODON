"""Threat-feed refresh: strict parsing, conditional fetches, last-good fallback, output watchlist."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import threading

import pytest

from megalodon import threat_feeds
from megalodon.config import Settings, load_settings
from megalodon.models import PacketEvent
from megalodon.service import MegalodonService
from megalodon.storage import Store
from megalodon.threat_detector import ThreatDetectionSettings
from megalodon.threat_feeds import FeedError, FeedSettings, FeedSource, parse_feed
from megalodon.validation import ValidationError
from megalodon.watchlist import load_watchlist

FEODO = """# Feodo Tracker Botnet C2 IP Blocklist
# Last updated: 2026-11-18
203.0.113.66
198.51.100.7
not-an-ip
"""
DROP = """; Spamhaus DROP List
192.0.2.0/24 ; SBL123456
10.0.0.0/4 ; far too broad, refused
"""
HOSTS = """# URLhaus-style hostfile
127.0.0.1\tlocalhost
0.0.0.0 malware-drop.example
0.0.0.0 c2.bad-domain.test # comment
"""
JA3 = """# ja3_md5,Firstseen,Lastseen,Listingreason
72a589da586844d7f0818ce684948eea,2019-01-01 00:00:00,2026-11-01 00:00:00,Trickbot
not-a-hash,x,y,z
"""


class Server:
    def __init__(self):
        self.bodies, self.requests = {}, []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.requests.append((self.path, dict(self.headers)))
                route = owner.bodies.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, body, headers = route
                if headers.get("ETag") and self.headers.get("If-None-Match") == headers["ETag"]:
                    self.send_response(304)
                    self.end_headers()
                    return
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def serve(self, path, body, status=200, **headers):
        self.bodies[path] = (status, body.encode() if isinstance(body, str) else body, headers)
        return self.base + path

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class RawServer:
    """Sends each request the bytes set for its path, then closes: replies no HTTP server library would send."""

    def __init__(self):
        self.replies = {}
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.base = f"http://127.0.0.1:{self.socket.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.socket.accept()
            except OSError:
                return
            with conn:
                request = b""
                while b"\r\n\r\n" not in request:
                    part = conn.recv(4096)
                    if not part:
                        break
                    request += part
                words = request.split(b" ", 2)
                path = words[1].decode() if len(words) > 2 else ""
                conn.sendall(self.replies.get(path, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))

    def close(self):
        self.socket.close()


def raw_reply(body, *headers):
    return b"HTTP/1.1 200 OK\r\nConnection: close\r\n" + b"".join(h + b"\r\n" for h in headers) + b"\r\n" + body


@pytest.fixture
def raw():
    value = RawServer()
    yield value
    value.close()


@pytest.fixture
def server():
    value = Server()
    yield value
    value.close()


def settings_for(tmp_path, *sources, **extra):
    return FeedSettings(output=str(tmp_path / "out" / "feeds.watchlist"), state_dir=str(tmp_path / "state"),
                        sources=tuple(sources), **extra)


# ------------------------------------------------------------- parsing

def test_formats_parse_strictly_and_count_unreadable_lines():
    ips, bad = parse_feed(FEODO, "ip")
    assert [str(v.network_address) for v in ips] == ["203.0.113.66", "198.51.100.7"] and bad == 1
    nets, bad = parse_feed(DROP, "ip")
    assert [v.with_prefixlen for v in nets] == ["192.0.2.0/24"] and bad == 1, "a /4 is refused"
    names, bad = parse_feed(HOSTS, "hosts")
    assert names == ["malware-drop.example", "c2.bad-domain.test"] and bad == 0
    prints, bad = parse_feed(JA3, "ja3")
    assert prints == [("ja3", "72a589da586844d7f0818ce684948eea")] and bad == 1
    assert parse_feed("evil.example\ncom\n", "domain") == (["evil.example"], 1)


def test_a_hosts_line_names_every_host_after_the_address():
    # hosts(5) gives one address then any number of names; compressed blocklists put several on a line.
    text = ("0.0.0.0 ads.example tracker.example c2.example # three on a line\n"
            "127.0.0.1 localhost localhost.localdomain\n"
            "0.0.0.0 good.example -bad-\n")
    assert parse_feed(text, "hosts") == (["ads.example", "tracker.example", "c2.example", "good.example"], 1)


def test_settings_parse_and_refuse(tmp_path):
    path = tmp_path / "settings.toml"
    path.write_text('[feeds]\nbase = "~/watch.txt"\n[[feeds.source]]\nname = "feodo"\n'
                    'url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"\n', encoding="utf-8")
    feeds = load_settings(path).feeds
    assert feeds.sources[0].format == "ip" and feeds.base == "~/watch.txt"
    assert Settings().feeds.sources == ()
    for body in ('[[feeds.source]]\nname = "x"\nurl = "http://feeds.example/x"\n',
                 '[[feeds.source]]\nname = "x"\nurl = "https://h/x"\nformat = "stix"\n',
                 '[[feeds.source]]\nname = "x"\nurl = "https://h/x"\nmax_entries = 0\n',
                 '[[feeds.source]]\nname = "x"\nurl = "https://h/x"\nheader_name = "Auth-Key"\n',
                 '[[feeds.source]]\nname = "x"\n',
                 '[feeds]\nmystery = 1\n'):
        path.write_text(body, encoding="utf-8")
        with pytest.raises(ValidationError):
            load_settings(path)


# ------------------------------------------------------------- refresh

def test_refresh_builds_a_labeled_watchlist_after_the_base_list(tmp_path, server):
    base = tmp_path / "mine.txt"
    base.write_text("203.0.113.66  # my own note\n", encoding="utf-8")
    base.chmod(0o600)
    settings = settings_for(
        tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO)),
        FeedSource("urlhaus", server.serve("/hosts", HOSTS), format="hosts"),
        FeedSource("sslbl", server.serve("/ja3", JA3), format="ja3"), base=str(base))
    report = threat_feeds.refresh(settings)
    assert {name: item["status"] for name, item in report["sources"].items()} == {
        "feodo": "updated", "urlhaus": "updated", "sslbl": "updated"}
    assert report["output"]["from_base"] == 1 and report["output"]["from_feeds"] == {
        "feodo": 1, "urlhaus": 2, "sslbl": 1}, "the base list's entry is not repeated"
    output = Path(report["output"]["path"])
    assert oct(output.stat().st_mode & 0o777) == "0o600"
    watch = load_watchlist(output)
    assert watch.match("203.0.113.66") == ("203.0.113.66", "my own note")
    assert watch.match("198.51.100.7") == ("198.51.100.7", "feed:feodo")
    assert watch.match_domain("x.malware-drop.example") == ("malware-drop.example", "feed:urlhaus")
    assert watch.match_fingerprint("ja3", "72a589da586844d7f0818ce684948eea")[1] == "feed:sslbl"
    assert all(item["stale"] is False for item in threat_feeds.status(settings)["sources"].values())


def test_the_base_list_comment_ends_only_at_a_line_end_as_the_service_reads_it(tmp_path, server):
    base = tmp_path / "mine.txt"
    base.write_text("203.0.113.66  # my own note\u2028203.0.113.9\r\n198.51.100.2\n", encoding="utf-8")
    base.chmod(0o600)
    report = threat_feeds.refresh(settings_for(
        tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO)), base=str(base)))
    assert report["output"]["from_base"] == 2
    watch = load_watchlist(Path(report["output"]["path"]))
    assert watch.match("203.0.113.9") is None and watch.match("198.51.100.2") is not None


def test_conditional_requests_and_if_older(tmp_path, server):
    url = server.serve("/feodo", FEODO, ETag='"v1"')
    settings = settings_for(tmp_path, FeedSource("feodo", url))
    threat_feeds.refresh(settings)
    second = threat_feeds.refresh(settings)
    assert second["sources"]["feodo"]["status"] == "not_modified" and second["sources"]["feodo"]["indicators"] == 2
    assert server.requests[-1][1].get("If-None-Match") == '"v1"'
    count = len(server.requests)
    assert threat_feeds.refresh(settings, only_if_older_minutes=60)["sources"]["feodo"]["status"] == "skipped_recent"
    assert len(server.requests) == count


@pytest.mark.parametrize("future_fields", [("checked_at", "validated_at"), ("validated_at",)])
def test_feed_cache_after_clock_rollback_is_stale_and_rechecked(tmp_path, future_fields):
    source = FeedSource("feodo", "https://feeds.example.test/feodo")
    settings = settings_for(tmp_path, source)
    threat_feeds.refresh(settings, fetcher=lambda *_: (200, FEODO.encode(), None, None))
    metadata = Path(settings.state_dir) / "feodo.json"
    cached = json.loads(metadata.read_text())
    assert cached["indicators"] == 2
    future = "2099-01-01T00:00:00Z"
    metadata.write_text(json.dumps(dict(cached, **dict.fromkeys(future_fields, future))))
    observations = []

    def unavailable(current, previous):
        observations.append(current.name)
        assert previous["validated_at"] == future
        raise FeedError("fixture source unavailable")

    snapshot = threat_feeds.status(settings)
    report = threat_feeds.refresh(settings, fetcher=unavailable, only_if_older_minutes=60)
    result = report["sources"]["feodo"]
    assert snapshot["sources"]["feodo"]["stale"] is True
    assert observations == ["feodo"]
    assert result["status"] == "failed" and result["stale"] is True and result["indicators"] == 2
    assert load_watchlist(report["output"]["path"]).match("203.0.113.66")


@pytest.mark.parametrize(("age_hours", "stale"), [(0, False), (2, True)])
def test_feed_recent_skip_reports_freshness(tmp_path, monkeypatch, age_hours, stale):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 1, 21, 0, tzinfo=tz)

    monkeypatch.setattr(threat_feeds, "datetime", FixedClock)
    settings = settings_for(tmp_path, FeedSource("feodo", "https://feeds.example.test/feodo"), stale_hours=1)
    threat_feeds.refresh(settings, fetcher=lambda *_: (200, FEODO.encode(), None, None))
    metadata = Path(settings.state_dir) / "feodo.json"
    cached = json.loads(metadata.read_text())
    stamp = (FixedClock.now(timezone.utc) - timedelta(hours=age_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    metadata.write_text(json.dumps(dict(cached, checked_at=stamp, validated_at=stamp)))

    def forbidden(*_args):
        pytest.fail("a recent verified cache should skip fetching")

    result = threat_feeds.refresh(settings, fetcher=forbidden, only_if_older_minutes=180)["sources"]["feodo"]
    assert result["status"] == "skipped_recent"
    assert result["stale"] is stale


@pytest.mark.parametrize("route", ["html", "error", "empty", "binary"])
def test_a_bad_download_keeps_the_last_good_copy(tmp_path, server, route):
    settings = settings_for(tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO)))
    threat_feeds.refresh(settings)
    if route == "html":
        server.serve("/feodo", "<html><body>Service unavailable</body></html>\n<p>try later</p>\n")
    elif route == "error":
        server.serve("/feodo", "down", status=503)
    elif route == "empty":
        server.serve("/feodo", "# nothing today\n")
    else:
        server.serve("/feodo", b"\xff\xfe\x00garbage")
    report = threat_feeds.refresh(settings)
    assert report["sources"]["feodo"]["status"] == "failed" and report["sources"]["feodo"]["indicators"] == 2
    assert load_watchlist(report["output"]["path"]).match("203.0.113.66")


FEODO_BYTES = FEODO.encode()
FEODO_FIRST = FEODO_BYTES[:FEODO_BYTES.index(b"198.51")]     # its header lines and the first address only


@pytest.mark.parametrize("reply", [
    # The whole feed's length, then the connection closes after its first address.
    raw_reply(FEODO_FIRST, b"Content-Length: %d" % len(FEODO_BYTES)),
    # Chunked: the size of a chunk holding the whole feed, its first address, then the connection closes.
    raw_reply(b"%x\r\n" % len(FEODO_BYTES) + FEODO_FIRST, b"Transfer-Encoding: chunked"),
    b"SSH-2.0-OpenSSH_9.6\r\n",
], ids=["cut-short", "chunk-cut-short", "not-http"])
def test_a_download_cut_short_or_not_http_fails_and_keeps_the_last_good_copy(tmp_path, server, raw, reply):
    raw.replies["/feodo"] = raw_reply(FEODO_BYTES, b"Content-Length: %d" % len(FEODO_BYTES))
    settings = settings_for(tmp_path, FeedSource("feodo", raw.base + "/feodo"),
                            FeedSource("drop", server.serve("/drop", DROP)))
    assert threat_feeds.refresh(settings)["sources"]["feodo"]["indicators"] == 2
    raw.replies["/feodo"] = reply
    report = threat_feeds.refresh(settings)
    assert report["sources"]["feodo"]["status"] == "failed" and report["sources"]["feodo"]["indicators"] == 2
    assert report["sources"]["drop"]["status"] == "updated", "one source's reply does not stop the next"
    watchlist = load_watchlist(report["output"]["path"])
    assert watchlist.match("203.0.113.66") and watchlist.match("198.51.100.7") and watchlist.match("192.0.2.1")


def test_a_content_length_in_other_digits_is_no_length(tmp_path, raw):
    # http.client reads such a body to the end of the connection; so does a refresh.
    raw.replies["/feodo"] = raw_reply(FEODO_BYTES, "Content-Length: ²".encode("latin-1"))
    report = threat_feeds.refresh(settings_for(tmp_path, FeedSource("feodo", raw.base + "/feodo")))
    assert report["sources"]["feodo"]["status"] == "updated" and report["sources"]["feodo"]["indicators"] == 2


def test_first_failure_and_unreachable_sources_are_reported(tmp_path, server):
    settings = settings_for(tmp_path, FeedSource("gone", server.base + "/missing"),
                            FeedSource("down", "http://127.0.0.1:1/never"))
    report = threat_feeds.refresh(settings)
    assert report["sources"]["gone"]["error"] == "HTTP 404" and report["sources"]["down"]["status"] == "failed"
    assert all(item["stale"] for item in report["sources"].values())
    assert report["output"]["indicators"] == 0


def test_redirects_may_not_downgrade_or_carry_the_token(tmp_path, server):
    token = tmp_path / "key"
    token.write_text("SECRET-KEY\n", encoding="utf-8")
    token.chmod(0o600)
    target = server.serve("/real", FEODO)
    server.serve("/hop", "", status=302, Location=target)
    settings = settings_for(tmp_path, FeedSource("hop", server.base + "/hop", header_name="Auth-Key",
                                                 token_file=str(token)))
    assert threat_feeds.refresh(settings)["sources"]["hop"]["status"] == "updated"
    first, follow = server.requests[-2:]
    assert first[1].get("Auth-Key") == "SECRET-KEY" and "Auth-Key" not in follow[1]
    server.serve("/hop", "", status=302, Location="http://feeds.example/plain")
    report = threat_feeds.refresh(settings_for(tmp_path / "b", FeedSource("hop", server.base + "/hop")))
    assert report["sources"]["hop"]["status"] == "failed"


@pytest.mark.parametrize("location", ["http://[", "https://[::1/x", "http://a]b/"])
def test_a_redirect_to_an_address_that_cannot_be_read_fails_that_feed_only(tmp_path, server, location):
    server.serve("/hop", "", status=302, Location=location)
    settings = settings_for(tmp_path, FeedSource("hop", server.base + "/hop"),
                            FeedSource("feodo", server.serve("/feodo", FEODO)))
    report = threat_feeds.refresh(settings)
    assert report["sources"]["hop"]["status"] == "failed"
    assert report["sources"]["hop"]["error"] == "the reply redirected to an address that cannot be read"
    assert report["sources"]["feodo"]["status"] == "updated", "the feeds after it are still refreshed"


def test_a_feed_url_that_cannot_be_read_is_refused_in_the_settings():
    with pytest.raises(FeedError, match="feed hop: the URL cannot be read"):
        FeedSource("hop", "http://[")


def test_a_long_run_of_304s_stays_fresh_but_failures_go_stale(tmp_path, server):
    settings = settings_for(tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO, ETag='"v1"')), stale_hours=1)
    threat_feeds.refresh(settings)
    meta_path = tmp_path / "state" / "feodo.json"
    meta = json.loads(meta_path.read_text())
    old = "2026-01-01T00:00:00Z"
    meta_path.write_text(json.dumps(dict(meta, fetched_at=old, validated_at=old)))
    report = threat_feeds.refresh(settings)
    assert report["sources"]["feodo"]["status"] == "not_modified" and report["sources"]["feodo"]["stale"] is False
    assert threat_feeds.status(settings)["sources"]["feodo"]["stale"] is False, "a confirmed-current feed is fresh"
    meta_path.write_text(json.dumps(dict(json.loads(meta_path.read_text()), validated_at=old)))
    server.serve("/feodo", "down", status=500)
    report = threat_feeds.refresh(settings)
    assert report["sources"]["feodo"]["status"] == "failed" and report["sources"]["feodo"]["stale"] is True


def test_a_changed_url_never_reuses_the_old_sources_copy(tmp_path, server):
    first = settings_for(tmp_path, FeedSource("feed", server.serve("/a", "203.0.113.66\n", ETag='"v1"')))
    threat_feeds.refresh(first)
    # Same name, new endpoint that happens to share the ETag.
    second = settings_for(tmp_path, FeedSource("feed", server.serve("/b", "198.51.100.7\n", ETag='"v1"')))
    report = threat_feeds.refresh(second)
    assert report["sources"]["feed"]["status"] == "updated"
    assert "If-None-Match" not in server.requests[-1][1], "validators belong to the old URL"
    watch = load_watchlist(report["output"]["path"])
    assert watch.match("198.51.100.7") and watch.match("203.0.113.66") is None
    # A format change on the same URL also starts over.
    third = settings_for(tmp_path, FeedSource("feed", server.base + "/b", format="ja3"))
    assert threat_feeds.refresh(third)["sources"]["feed"]["status"] == "failed"
    assert threat_feeds.build_output(third)["indicators"] == 0


def test_the_secret_never_reaches_a_redirect_target_whatever_its_header(tmp_path, server):
    token = tmp_path / "key"
    token.write_text("SECRET-KEY\n", encoding="utf-8")
    token.chmod(0o600)
    for reserved in ("User-Agent", "accept", "If-None-Match", "Host"):
        with pytest.raises(FeedError, match="does not set itself"):
            FeedSource("x", server.base + "/x", header_name=reserved, token_file=str(token))
    target = server.serve("/real", FEODO)
    server.serve("/hop", "", status=302, Location=target)
    for name in ("Auth-Key", "X-Custom-Token", "Authorization"):
        settings = settings_for(tmp_path / name, FeedSource("hop", server.base + "/hop", header_name=name,
                                                            token_file=str(token)))
        assert threat_feeds.refresh(settings)["sources"]["hop"]["status"] == "updated"
        first, follow = server.requests[-2:]
        assert first[1].get(name) == "SECRET-KEY"
        assert "SECRET-KEY" not in json.dumps(follow[1]), f"{name} leaked to the redirect target"


def test_size_and_entry_caps(tmp_path, server, monkeypatch):
    many = "\n".join(f"198.51.{i // 250}.{i % 250 + 1}" for i in range(500))
    settings = settings_for(tmp_path, FeedSource("big", server.serve("/many", many), max_entries=100))
    report = threat_feeds.refresh(settings)
    assert report["sources"]["big"]["indicators"] == 100 and report["sources"]["big"]["truncated"] == 400
    monkeypatch.setattr(threat_feeds, "MAX_FEED_BYTES", 1000)
    huge = settings_for(tmp_path / "h", FeedSource("huge", server.serve("/huge", "203.0.113.1\n" * 200)))
    assert "16 MiB" in threat_feeds.refresh(huge)["sources"]["huge"]["error"]


def test_an_unsafe_state_folder_or_base_list_is_refused(tmp_path, server):
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0o755)
    settings = settings_for(tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO)))
    with pytest.raises(FeedError, match="private directory"):
        threat_feeds.refresh(settings)
    state.chmod(0o700)
    shared = tmp_path / "shared.txt"
    shared.write_text("203.0.113.9\n", encoding="utf-8")
    shared.chmod(0o666)
    with pytest.raises(ValidationError, match="group- or world-writable"):
        threat_feeds.refresh(settings_for(tmp_path, *settings.sources, base=str(shared)))


# ------------------------------------------------------------- service

def test_refreshed_feed_drives_ioc_match_with_its_label(tmp_path, server):
    settings = settings_for(tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO)))
    output = threat_feeds.refresh(settings)["output"]["path"]
    config = Settings(db_path=tmp_path / "audit.db",
                      threat=ThreatDetectionSettings(watchlist_path=output))
    with Store(config.db_path) as store:
        service = MegalodonService(config, store)
        found = service.process(PacketEvent(datetime.now(timezone.utc) - timedelta(seconds=30), "192.168.1.20",
                                            "203.0.113.66", "TCP", src_port=50000, dst_port=443,
                                            tcp_flags=frozenset({"SYN"})))
    assert [(f.rule_id, f.evidence.get("indicator_label")) for f in found] == [("IOC_MATCH", "feed:feodo")]


def test_cli_refresh_and_status(tmp_path, server, capsys):
    from megalodon.cli import main
    config = tmp_path / "settings.toml"
    config.write_text(f'[feeds]\noutput = "{tmp_path}/o.watchlist"\nstate_dir = "{tmp_path}/s"\n'
                      f'[[feeds.source]]\nname = "feodo"\nurl = "{server.serve("/feodo", FEODO)}"\n',
                      encoding="utf-8")

    def code(*argv):
        with pytest.raises(SystemExit) as exit_:
            main(list(argv))
        return exit_.value.code
    assert code("feeds", "status", "--config", str(config)) == 1, "never fetched is stale"
    capsys.readouterr()
    assert code("feeds", "refresh", "--config", str(config)) == 0
    assert json.loads(capsys.readouterr().out)["output"]["indicators"] == 2
    assert code("feeds", "status", "--config", str(config)) == 0
    server.serve("/feodo", "down", status=500)
    assert code("feeds", "refresh", "--config", str(config)) == 1
    assert os.path.exists(tmp_path / "o.watchlist")


def test_a_cached_copy_nested_past_pythons_limit_is_no_copy(tmp_path, server):
    settings = settings_for(tmp_path, FeedSource("feodo", server.serve("/feodo", FEODO)))
    threat_feeds.refresh(settings)
    # json.loads raises RecursionError, not ValueError, for a file nested this deep.
    (tmp_path / "state" / "feodo.json").write_text("[" * 20000 + "]" * 20000)
    source = threat_feeds.status(settings)["sources"]["feodo"]
    assert source["indicators"] == 0 and source["stale"] is True and source["fetched_at"] is None
    report = threat_feeds.refresh(settings)
    assert report["sources"]["feodo"]["indicators"] == 2
    assert load_watchlist(report["output"]["path"]).match("203.0.113.66")



def test_the_tor_bulk_exit_list_reads_as_an_ip_feed():
    found, invalid = parse_feed("185.220.101.1\n185.220.101.2\n2001:db8::7\n\n", "ip")
    assert [str(v.network_address) for v in found] == ["185.220.101.1", "185.220.101.2", "2001:db8::7"]
    assert invalid == 0
