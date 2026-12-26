"""Path scans in the web access log: one address answered "not found" for many different pages is WEB_PATH_SCAN.

Every request here is made up: addresses from the documentation ranges, asking for pages named /missing-N. The
paces are the request rates ARTEX's noise profiles give its web scanners (`ffuf -rate` and `nuclei -rate-limit` of
2, 5 and 20 a second, v0.7.0), read from its source and not captured from a run.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

import pytest

from megalodon import campaign as campaigns
from megalodon import canary
from megalodon import response_engine as re_
from megalodon import timeline
from megalodon import web_review
from megalodon.validation import ValidationError

ATTACKER = "203.0.113.120"
OTHER = "198.51.100.8"
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
PAGE = "/ops-k3x9qe7m2a"
RULE = "WEB_PATH_SCAN"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def ask(reviewer, count, *, every=0.5, address=ATTACKER, start=NOW, status=404, first=0):
    """`count` requests for different pages, one every `every` seconds, each answered `status`."""
    for n in range(count):
        reviewer._request(start + timedelta(seconds=every * n), address, "GET", f"/missing-{first + n:04d}", status)


def scans(reviewer):
    return [f for f in reviewer.findings if f["rule_id"] == RULE]


def line(when, address, target, status):
    stamp = f"{when.day:02d}/{MONTHS[when.month - 1]}/{when.year}:{when:%H:%M:%S} +0000"
    return f'{address} - - [{stamp}] "GET {target} HTTP/1.1" {status} 0 "-" "-"\n'


# ------------------------------------------------------------------ reading the log

def test_a_request_as_long_as_a_line_may_be_is_read():
    """nginx takes a request line of up to 8k by default: a scanner that pads each request with a long query is still
    read, as is a lure page asked for with one."""
    padding = "?q=" + "a" * 6000
    lines = [line(NOW + timedelta(seconds=n), ATTACKER, f"/missing-{n:04d}{padding}", 404).encode() for n in range(40)]
    lines.append(line(NOW + timedelta(seconds=41), OTHER, PAGE + padding, 404).encode())
    assert all(len(text) < web_review.MAX_LINE_BYTES for text in lines)
    report, _ = web_review.review(lines, source="placeholder", lure_pages=[PAGE])
    assert report["input"]["requests"] == 41 and report["input"]["unrecognized_lines"] == 0
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [(RULE, ATTACKER), ("LURE_FOLLOWED", OTHER)]



# What Apache's access log holds for a request that asked for `?"`, `?a\"b` and `?<control byte>"`.
@pytest.mark.parametrize("logged", ['?\\"', '?a\\\\\\"b', '?\\x01\\"'], ids=["quote", "backslash", "control-byte"])
def test_a_quote_apache_escapes_in_the_request_does_not_end_it(logged):
    """Apache's access log writes a `"` and a `\\` inside the request as `\"` and `\\`: a scanner that adds `?"` to
    each page it asks for is answered 404 for each all the same, and its scan is read; so is a lure's page."""
    lines = [line(NOW + timedelta(seconds=n), ATTACKER, f"/missing-{n:04d}{logged}", 404).encode() for n in range(40)]
    lines.append(line(NOW + timedelta(seconds=41), OTHER, PAGE + logged, 200).encode())
    report, _ = web_review.review(lines, source="placeholder", lure_pages=[PAGE])
    assert report["input"]["requests"] == 41 and report["input"]["unrecognized_lines"] == 0
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [(RULE, ATTACKER), ("LURE_FOLLOWED", OTHER)]


def test_the_status_is_read_from_both_formats_and_a_line_without_one_is_still_a_request():
    stamp = "[30/Nov/2026:12:00:00 +0000]"
    lines = [f'{ATTACKER} - - {stamp} "GET /placeholder-a HTTP/1.1" 404 153 "-" "-"\n'.encode(),
             f'{ATTACKER} - - {stamp} "GET /placeholder-b HTTP/1.1" 410 0\n'.encode(),
             f'{ATTACKER} - - {stamp} "GET /placeholder-c HTTP/1.1" 200 5\n'.encode(),
             f'{ATTACKER} - - {stamp} "GET /placeholder-d HTTP/1.1"\n'.encode(),
             f'{ATTACKER} - - {stamp} "GET /placeholder-e HTTP/1.1" 4040 5\n'.encode(),
             f'{ATTACKER} - - {stamp} "GET /placeholder-f HTTP/1.1" 999 5\n'.encode(),
             # Apache writes a quote in a request as \": it is part of the request, and the status after it is read.
             f'{ATTACKER} - - {stamp} "GET /placeholder-g\\"x HTTP/1.1" 404 5\n'.encode()]
    report, _ = web_review.review(lines, source="placeholder")
    assert report["input"]["requests"] == 7 and report["input"]["unrecognized_lines"] == 0
    assert report["path_scan"] == dict(enabled=True, window_seconds=600, distinct_paths=40, not_found_requests=3,
                                       distinct_params=40, query_parameters=0, distinct_ids=40, id_density=4,
                                       numbered_requests=0, ai_api_requests=0, race_requests=10,
                                       state_changing_requests=0, failure_streak=15, failure_pages=2,
                                       upstream_failures=0, attack_requests=0, requests_not_read_for_attacks=0,
                                       last_not_read_for_attacks=None, refused_pages=25, refused_requests=0,
                                       refused_sign_ins=25, sign_ins_refused=0)
    assert report["findings"] == [] and report["lure_pages_watched"] == 0


def test_a_name_with_spaces_in_a_basic_authorization_header_does_not_hide_the_request():
    # nginx logs the name a client sends in a Basic Authorization header for any request, whether the site asks for
    # one or not, up to its first colon. This is what nginx 1.24 wrote for `-u "a b [01/Jan/2026 ...:pw"`.
    name = "a b [01/Jan/2026"
    lines = [line(NOW + timedelta(seconds=n), ATTACKER, f"/missing-{n:04d}", 404).replace(" - - [", f" - {name} [")
             .encode() for n in range(40)]
    report, _ = web_review.review(lines, source="placeholder")
    assert report["input"]["requests"] == 40 and report["input"]["unrecognized_lines"] == 0
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [(RULE, ATTACKER)]


def test_forty_different_missing_pages_from_one_address_is_a_scan():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 39)
    assert reviewer.findings == [], "one page short"
    ask(reviewer, 1, first=39, start=NOW + timedelta(seconds=19.5))
    [finding] = reviewer.findings
    assert finding == {
        "rule_id": RULE, "severity": "MEDIUM", "subject": ATTACKER,
        "observed_at": (NOW + timedelta(seconds=19.5)).isoformat(),
        "message": f"{ATTACKER} asked this site for 40 different pages that are not there within 19 s.",
        "evidence": {"source": ATTACKER, "distinct_paths": 40, "threshold": 40, "window_seconds": 600,
                     "span_seconds": 19, "served_pages": 0, "sample": [f"/missing-{n:04d}" for n in range(35, 40)]},
        "attack": ["T1595.003"], "identity": f"{ATTACKER}:paths",
    }
    assert reviewer.report("placeholder")["severity_counts"] == dict(CRITICAL=0, HIGH=0, MEDIUM=1, LOW=0)


@pytest.mark.parametrize("rate", [2, 5, 20])
def test_each_pace_artex_gives_its_web_scanners_is_reported_at_the_fortieth_page(rate):
    reviewer = web_review.WebReviewer()
    ask(reviewer, 39, every=1 / rate)
    assert not reviewer.findings
    ask(reviewer, 200, every=1 / rate, first=39, start=NOW + timedelta(seconds=39 / rate))
    [finding] = scans(reviewer)
    assert finding["evidence"]["span_seconds"] == int(39 / rate), "and once, however long it goes on"


def test_a_slow_scan_inside_the_window_is_reported_and_a_slower_one_is_not():
    inside, outside = web_review.WebReviewer(), web_review.WebReviewer()
    ask(inside, 40, every=15)            # 40 pages over 585 s
    ask(outside, 400, every=16)          # never 40 within 600 s
    assert [f["evidence"]["span_seconds"] for f in scans(inside)] == [585] and not outside.findings


def test_pages_older_than_the_window_are_forgotten():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 39)
    ask(reviewer, 39, first=39, start=NOW + timedelta(seconds=19 + 601))
    assert not reviewer.findings, "39 and, more than ten minutes later, 39 more"
    ask(reviewer, 1, first=78, start=NOW + timedelta(seconds=660))
    assert len(scans(reviewer)) == 1


# ------------------------------------------------------------------ what is not a scan

@pytest.mark.parametrize("status", [200, 204, 301, 302, 304, 400, 401, 403, 405, 429, 500, 503, None])
def test_only_not_found_answers_count(status):
    reviewer = web_review.WebReviewer()
    ask(reviewer, 200, status=status)
    # Being refused everywhere is a finding of its own.
    assert {f["rule_id"] for f in reviewer.findings} == ({"WEB_REFUSAL_RUN"} if status in (401, 403) else set())
    assert reviewer.report("placeholder")["path_scan"]["not_found_requests"] == 0


def test_gone_counts_as_not_found():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 40, status=410)
    assert len(scans(reviewer)) == 1


def test_one_missing_page_asked_for_many_times_is_one_page():
    reviewer = web_review.WebReviewer()
    for n in range(500):
        reviewer._request(NOW + timedelta(seconds=n / 10), ATTACKER, "GET", "/missing-0000", 404)
    assert reviewer.findings == []
    assert reviewer.report("placeholder")["path_scan"]["not_found_requests"] == 500


def test_the_same_missing_page_however_it_is_written_is_one_page():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 39)
    for n, target in enumerate(["/missing-0000?v=1", "/missing-0000?v=2", "/missing-0000/", "/MISSING-0000",
                                "/missing%2D0000", "https://placeholder.example/missing-0000?v=3",
                                "/missing-0000#top"]):
        reviewer._request(NOW + timedelta(seconds=30 + n), ATTACKER, "GET", target, 404)
    assert reviewer.findings == [], "still 39 pages"
    reviewer._request(NOW + timedelta(seconds=40), ATTACKER, "GET", "/missing-0039", 404)
    assert len(scans(reviewer)) == 1


def test_each_address_is_counted_on_its_own():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 39)
    ask(reviewer, 39, address=OTHER, first=39)
    assert reviewer.findings == []


@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.0.53", "::1"])
def test_this_machines_own_requests_are_not_counted(address):
    reviewer = web_review.WebReviewer()
    ask(reviewer, 200, address=address)
    assert reviewer.findings == [] and not reviewer.misses.keys
    assert reviewer.report("placeholder")["path_scan"]["not_found_requests"] == 200


def test_an_ipv4_client_logged_as_ipv4_mapped_is_that_ipv4_address():
    """A server listening on IPv6 for IPv4 too (nginx's ipv6only=off) logs an IPv4 client as ::ffff:a.b.c.d: it is
    that IPv4 address, and its loopback (a proxy on this machine) is loopback whatever Python reads it with."""
    lines = []
    for n in range(45):
        when = NOW + timedelta(seconds=n)
        lines += [line(when, f"::ffff:{ATTACKER}", f"/missing-{n:04d}", 404).encode(),
                  line(when, "::ffff:127.0.0.1", f"/missing-{n:04d}", 404).encode()]
    report, reviewer = web_review.review(lines, source="placeholder")
    assert [(f["subject"], f["evidence"]["source"]) for f in scans(reviewer)] == [(ATTACKER, ATTACKER)]
    assert list(reviewer.misses.keys) == [ATTACKER]
    assert report["path_scan"]["not_found_requests"] == 90


def test_a_lures_page_that_is_not_there_is_the_lure_and_not_a_missing_page():
    reviewer = web_review.WebReviewer([PAGE])
    ask(reviewer, 39)
    reviewer._request(NOW + timedelta(seconds=30), ATTACKER, "GET", PAGE, 404)
    assert [(f["rule_id"], f["severity"]) for f in reviewer.findings] == [("LURE_FOLLOWED", "CRITICAL")]
    assert reviewer.report("placeholder")["severity_counts"] == dict(CRITICAL=1, HIGH=0, MEDIUM=0, LOW=0)
    ask(reviewer, 1, first=39, start=NOW + timedelta(seconds=31))
    assert [f["rule_id"] for f in reviewer.findings] == ["LURE_FOLLOWED", RULE]
    assert reviewer.report("placeholder")["severity_counts"] == dict(CRITICAL=1, HIGH=0, MEDIUM=1, LOW=0)


def test_scan_off_reports_lures_only():
    reviewer = web_review.WebReviewer([PAGE], scan=False)
    ask(reviewer, 200)
    reviewer._request(NOW + timedelta(seconds=200), ATTACKER, "GET", PAGE, 200)
    assert [f["rule_id"] for f in reviewer.findings] == ["LURE_FOLLOWED"] and not reviewer.misses.keys
    assert reviewer.report("placeholder")["path_scan"] == dict(enabled=False)


# ------------------------------------------------------------------ repeats, order and bounds

def test_still_scanning_within_the_hour_is_one_finding_and_after_it_another():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 7300, every=0.5)       # two pages a second for an hour and fifty seconds
    assert [f["observed_at"][11:19] for f in scans(reviewer)] == ["12:00:19", "13:00:19"]


def test_lines_a_little_out_of_order_are_counted_and_the_finding_has_the_latest_time_seen():
    reviewer = web_review.WebReviewer()
    for n in range(40):
        seconds = n + (3 if n % 2 else 0)        # each odd line three seconds ahead of the even one after it
        reviewer._request(NOW + timedelta(seconds=seconds), ATTACKER, "GET", f"/missing-{n:04d}", 404)
    [finding] = scans(reviewer)
    assert finding["observed_at"] == (NOW + timedelta(seconds=42)).isoformat()
    assert finding["evidence"]["span_seconds"] == 42


def test_no_more_pages_than_four_times_the_threshold_are_kept_for_an_address():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 5000, every=0.01)
    pages, shown = reviewer.misses.keys[ATTACKER]
    assert len(pages) == 160 and len(shown) == 5 and all(len(digest) == 8 for digest in pages)


def test_the_least_recently_seen_address_is_forgotten_first(monkeypatch):
    monkeypatch.setattr(web_review, "MAX_SCAN_ADDRESSES", 3)
    reviewer = web_review.WebReviewer()
    ask(reviewer, 39)
    for n in range(3):
        ask(reviewer, 1, address=f"198.51.100.{n + 1}", start=NOW + timedelta(seconds=30 + n))
    assert list(reviewer.misses.keys) == ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
    ask(reviewer, 39, first=39, start=NOW + timedelta(seconds=40))
    assert reviewer.findings == [], "its 39 pages were forgotten: it starts again"
    ask(reviewer, 1, first=78, start=NOW + timedelta(seconds=60))
    assert len(scans(reviewer)) == 1


def test_the_pages_shown_are_the_last_as_logged_without_their_queries_and_bounded():
    reviewer = web_review.WebReviewer()
    ask(reviewer, 38)
    reviewer._request(NOW + timedelta(seconds=30), ATTACKER, "GET", "/missing%2Dlong/" + "a" * 300 + "?token=x", 404)
    reviewer._request(NOW + timedelta(seconds=31), ATTACKER, "GET", "/missing-last?token=placeholder", 404)
    [finding] = scans(reviewer)
    sample = finding["evidence"]["sample"]
    assert sample[-1] == "/missing-last" and sample[-2] == ("/missing%2Dlong/" + "a" * 300)[:96]
    assert len(sample) == 5 and not any("?" in page or len(page) > 96 for page in sample)


def test_the_thresholds_can_be_set():
    reviewer = web_review.WebReviewer(scan=web_review.ScanSettings(window_seconds=60, distinct_paths=5))
    ask(reviewer, 4)
    assert not reviewer.findings
    ask(reviewer, 1, first=4, start=NOW + timedelta(seconds=10))
    [finding] = scans(reviewer)
    assert (finding["evidence"]["threshold"], finding["evidence"]["window_seconds"]) == (5, 60)


@pytest.mark.parametrize("settings", [dict(window_seconds=9), dict(window_seconds=86401), dict(distinct_paths=4),
                                      dict(distinct_paths=1001), dict(distinct_paths=True),
                                      dict(window_seconds=60.0), dict(distinct_paths="40")])
def test_thresholds_out_of_range_or_of_the_wrong_type_are_refused(settings):
    with pytest.raises(ValidationError, match=r"web scan (window_seconds|distinct_paths) must be an integer from"):
        web_review.ScanSettings(**settings)


def test_findings_past_the_reports_limit_are_still_handed_on(monkeypatch):
    monkeypatch.setattr(web_review, "MAX_FINDINGS", 2)
    handed = []
    reviewer = web_review.WebReviewer(on_finding=handed.append)
    for n in range(4):
        ask(reviewer, 40, address=f"198.51.100.{n + 1}")
    report = reviewer.report("placeholder")
    assert len(handed) == 4 and len(report["findings"]) == 2 and report["truncated"] is True
    assert report["severity_counts"] == dict(CRITICAL=0, HIGH=0, MEDIUM=4, LOW=0), "every finding, kept or not"
    assert [f["subject"] for f in report["findings"]] == ["198.51.100.1", "198.51.100.2"], "none is more severe"


def test_a_lures_page_asked_for_after_the_report_is_full_of_scans_is_still_counted_and_kept(monkeypatch):
    monkeypatch.setattr(web_review, "MAX_FINDINGS", 3)
    reviewer = web_review.WebReviewer(lure_pages=[PAGE])
    for n in range(5):
        ask(reviewer, 40, address=f"198.51.100.{n + 1}")
    assert reviewer.truncated and len(reviewer.findings) == 3
    reviewer._request(NOW + timedelta(minutes=1), ATTACKER, "GET", PAGE, 200)
    reviewer._request(NOW + timedelta(minutes=2), OTHER, "GET", PAGE, 200)
    report = reviewer.report("placeholder")
    assert report["severity_counts"] == dict(CRITICAL=2, HIGH=0, MEDIUM=5, LOW=0)
    # Each lure finding took the place of the newest scan kept; what is kept stays in the order found.
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [
        (RULE, "198.51.100.1"), ("LURE_FOLLOWED", ATTACKER), ("LURE_FOLLOWED", OTHER)]
    assert report["truncated"] is True


def test_when_the_report_is_full_of_lure_findings_a_later_one_is_counted_and_not_kept(monkeypatch):
    monkeypatch.setattr(web_review, "MAX_FINDINGS", 2)
    reviewer = web_review.WebReviewer(lure_pages=[PAGE])
    for n in range(3):
        reviewer._request(NOW + timedelta(seconds=n), f"198.51.100.{n + 1}", "GET", PAGE, 200)
    ask(reviewer, 40)
    report = reviewer.report("placeholder")
    assert report["severity_counts"] == dict(CRITICAL=3, HIGH=0, MEDIUM=1, LOW=0)
    assert [f["subject"] for f in report["findings"]] == ["198.51.100.1", "198.51.100.2"], "nothing less severe to drop"


# ------------------------------------------------------------------ the response engine

def only_web(text, **sources):
    """The default policy with every source off but the web log, and `sources` set as given (None removes one)."""
    out, inside = [], False
    for raw_row in text.splitlines():
        if raw_row.startswith("["):
            inside = raw_row == "[response.sources]"
        name = raw_row.split(" = ")[0]
        row = raw_row
        if inside and " = " in raw_row and not raw_row.startswith("#"):
            if name in sources:
                if sources[name] is None:
                    continue
                row = f"{name} = {json.dumps(sources[name])}"
            elif name not in ("web_log", "web_scan"):
                row = f"{name} = false" if raw_row.endswith((" = true", " = false")) else f'{name} = ""'
        out.append(row)
    return "\n".join(out) + "\n"


@pytest.fixture
def engine(tmp_path, monkeypatch):
    log = tmp_path / "access.log"
    log.write_text("")
    monkeypatch.setattr(web_review, "WEB_SERVERS", (("nginx", str(log)),))
    policy = tmp_path / "policy.toml"
    re_.write_default_policy(policy)
    default = policy.read_text()
    policy.write_text(only_web(default))
    return dict(policy=policy, log=log, ledger=tmp_path / "ledger.jsonl", state=tmp_path / "state.json",
                default=default)


def scanned(engine, *, count=45, start=NOW - timedelta(minutes=5), address=ATTACKER, extra=()):
    rows = [line(start + timedelta(seconds=n // 2), address, f"/missing-{n:04d}", 404) for n in range(count)]
    Path(engine["log"]).write_text("".join(rows) + "".join(extra))


def run(engine, now=NOW):
    return re_.run(policy_path=engine["policy"], ledger=engine["ledger"], state_path=engine["state"],
                   protected=set(), now=now)


def observed(engine, rule=RULE):
    path = re_.observations_path(engine["ledger"])
    rows = [json.loads(row) for row in path.read_text().splitlines()] if path.exists() else []
    return [row["signal"] for row in rows if row["kind"] == "finding" and row["signal"]["rule_id"] == rule]


def decided(engine, rule=RULE):
    path = Path(engine["ledger"])
    rows = [json.loads(row) for row in path.read_text().splitlines()] if path.exists() else []
    return [row for row in rows if row["signal"]["rule_id"] == rule]


def test_the_default_policy_turns_web_scan_on_and_a_policy_without_it_leaves_it_off(engine):
    assert re_.load_policy(engine["policy"]).sources["web_scan"] is True
    assert "WEB_PATH_SCAN" in next(b for b in re_.default_playbook_blocks()
                                   if b["name"] == "attacker-at-the-door")["rules"]
    engine["policy"].write_text(only_web(engine["default"], web_scan=None))
    assert "web_scan" not in re_.load_policy(engine["policy"]).sources
    engine["policy"].write_text(only_web(engine["default"], web_scan="yes"))
    with pytest.raises(re_.ResponseError, match=r"response.sources.web_scan must be true or false"):
        re_.load_policy(engine["policy"])


def test_a_path_scan_in_the_access_log_is_recorded_once_and_no_action_is_planned(engine):
    scanned(engine)
    assert not [gap for gap in run(engine)["gaps"] if gap.startswith("web:")]
    [signal] = observed(engine)
    assert (signal["source"], signal["severity"], signal["entities"]) == ("web", "MEDIUM", {"address": [ATTACKER]})
    assert signal["summary"] == (f"{ATTACKER} asked this site for 40 different pages that are not there within "
                                 "19 s: a scanner working through a list of paths.")
    assert signal["observed_at"] == re_._iso(NOW - timedelta(minutes=5) + timedelta(seconds=19))
    assert decided(engine) == [], "MEDIUM: below the playbook's HIGH, so no playbook decides it"
    shown = [e for e in timeline.events(ledger=engine["ledger"], journal=engine["ledger"].with_name("none"))
             if e.get("rule_id") == RULE]
    assert [(e["kind"], e["source"], e["severity"]) for e in shown] == [("finding", "web", "MEDIUM")]
    run(engine, NOW + timedelta(minutes=10))
    run(engine, NOW + timedelta(days=2))
    assert len(observed(engine)) == 1, "the same log read again is the same finding"
    assert json.loads(Path(engine["state"]).read_text())["web_cursor"]["at"] == signal["observed_at"]


@pytest.mark.parametrize("stamp", ["31/Dec/9999:23:59:59 -1400", "01/Jan/0001:00:00:00 +0100",
                                   "01/Jan/0001:00:05:00 +0000"])
def test_a_time_past_the_calendars_ends_is_one_unread_line_not_the_end_of_the_pass(engine, stamp):
    """Whoever can write the log (on Debian the web server's own account owns it) can add a line whose time, put
    in UTC, falls outside the years a time can have: the line is not read, and the rest of the log and pass are."""
    scanned(engine, extra=[f'{ATTACKER} - - [{stamp}] "GET /x HTTP/1.1" 404 0 "-" "-"\n'])
    assert not [gap for gap in run(engine)["gaps"] if gap.startswith("web:")]
    assert len(observed(engine)) == 1
    report, _ = web_review.review([Path(engine["log"]).read_bytes().splitlines()[-1]], source="placeholder")
    assert (report["input"]["requests"], report["input"]["invalid_timestamps"]) == (0, 1)


@pytest.mark.parametrize(("ahead", "taken"), [(timedelta(hours=12), True), (timedelta(hours=23, minutes=59), True),
                                             (timedelta(days=1, minutes=1), False), (timedelta(days=3650), False)],
                         ids=["12h", "23h59m", "1d1m", "10y"])
def test_a_request_more_than_a_day_ahead_is_an_invalid_timestamp(ahead, taken):
    """As an auth line is: no server logs a request after tomorrow, so such a line is counted and not read."""
    lines = [line(NOW + ahead + timedelta(seconds=n), ATTACKER, f"/missing-{n:04d}", 404).encode() for n in range(40)]
    report, _ = web_review.review(lines, source="placeholder", reference=NOW)
    assert (report["input"]["requests"], report["input"]["invalid_timestamps"]) == ((40, 0) if taken else (0, 40))
    assert [f["rule_id"] for f in report["findings"]] == ([RULE] if taken else [])


def test_a_scan_dated_years_ahead_does_not_hide_the_scans_after_it(engine):
    """The engine reads on from the latest finding it took: a scan whose lines are dated years ahead (whoever can
    write the log can add them) would have held every real one back until then."""
    ahead = [line(NOW + timedelta(days=3650, seconds=n // 2), OTHER, f"/missing-{n:04d}", 404) for n in range(45)]
    scanned(engine, extra=ahead)
    run(engine)
    assert [s["entities"] for s in observed(engine)] == [{"address": [ATTACKER]}]
    later = "198.51.100.9"
    with Path(engine["log"]).open("a") as log:
        log.write("".join(line(NOW + timedelta(minutes=5, seconds=n // 2), later, f"/missing-{n:04d}", 404)
                          for n in range(45)))
    run(engine, NOW + timedelta(minutes=10))
    assert [s["entities"] for s in observed(engine)] == [{"address": [ATTACKER]}, {"address": [later]}]
    assert json.loads(Path(engine["state"]).read_text())["web_cursor"]["at"].startswith("2026-11-30T12:")


def test_a_cursor_left_years_ahead_is_dropped(engine):
    """A pass whose clock was set years ahead took a scan dated then, and left the cursor there: kept, it would hold
    back every scan until then. It is dropped, and the log read as a first pass reads it."""
    ahead = NOW + timedelta(days=3650)
    scanned(engine, start=ahead - timedelta(minutes=5), address=OTHER)
    run(engine, ahead)
    assert json.loads(Path(engine["state"]).read_text())["web_cursor"]["at"].startswith("2036-")
    scanned(engine, extra=[])
    run(engine, NOW + timedelta(minutes=10))
    assert [s["entities"] for s in observed(engine)] == [{"address": [OTHER]}, {"address": [ATTACKER]}]
    assert json.loads(Path(engine["state"]).read_text())["web_cursor"]["at"].startswith("2026-11-30T11:55:")


@pytest.mark.parametrize("web_scan", [False, None])
def test_without_web_scan_and_without_a_lure_the_log_is_not_read(engine, monkeypatch, web_scan):
    engine["policy"].write_text(only_web(engine["default"], web_scan=web_scan))
    scanned(engine)

    def unread(*_, **__):
        raise AssertionError("without web_scan, the web log is read only for a lure's page")
    monkeypatch.setattr(web_review, "read_lines", unread)
    assert not [gap for gap in run(engine)["gaps"] if gap.startswith("web:")] and not observed(engine)


def test_an_unreadable_access_log_is_a_gap_when_it_is_read_for_scans(engine):
    Path(engine["log"]).unlink()
    assert any(gap.startswith("web: web log cannot be opened") for gap in run(engine)["gaps"])


@pytest.fixture
def planted(tmp_path):
    bait = tmp_path / "bait"
    bait.mkdir()
    manifest = tmp_path / "canaries.json"
    result = canary.plant(str(bait), str(manifest), count=1, lure=True)
    return dict(result=result, manifest=manifest)


def test_a_policy_from_before_web_scan_still_finds_its_lures_page_and_reports_no_scan(engine, planted):
    engine["policy"].write_text(only_web(engine["default"], web_scan=None, canary_manifest=str(planted["manifest"])))
    [page] = planted["result"]["lure_pages"]
    scanned(engine, extra=[line(NOW - timedelta(minutes=1), ATTACKER, page, 404)])
    run(engine)
    assert len(observed(engine, "LURE_FOLLOWED")) == 1 and not observed(engine)


def test_with_web_scan_a_lures_page_and_a_scan_are_both_found(engine, planted):
    engine["policy"].write_text(only_web(engine["default"], canary_manifest=str(planted["manifest"])))
    [page] = planted["result"]["lure_pages"]
    scanned(engine, extra=[line(NOW - timedelta(minutes=1), ATTACKER, page, 404)])
    run(engine)
    assert len(observed(engine, "LURE_FOLLOWED")) == 1 and len(observed(engine)) == 1


def test_lures_that_name_no_page_are_still_a_gap_while_the_log_is_read_for_scans(engine, planted):
    data = json.loads(planted["manifest"].read_text())
    del data["canaries"][-1]["lure_path"]
    planted["manifest"].write_text(json.dumps(data))
    os.chmod(planted["manifest"], 0o600)
    engine["policy"].write_text(only_web(engine["default"], canary_manifest=str(planted["manifest"])))
    scanned(engine)
    gaps = run(engine)["gaps"]
    assert any(gap.startswith("web: the canary manifest's lures name no page") for gap in gaps)
    assert len(observed(engine)) == 1


def test_the_summary_is_made_from_the_counts_and_never_from_the_pages_asked_for():
    reviewer = web_review.WebReviewer()
    for n in range(40):
        reviewer._request(NOW + timedelta(seconds=n), ATTACKER, "GET", f"/PLACEHOLDER-MARKER-{n}", 404)
    [signal], cursor = re_.web_signals(dict(findings=reviewer.findings), None, {})
    assert "marker" not in signal.summary.casefold()
    assert {kind: values for kind, values in signal.entities.items() if values} == {"address": {ATTACKER}}
    assert signal.key == f"web:{RULE}:{ATTACKER}:paths:{(NOW + timedelta(seconds=39)).isoformat()}"
    assert cursor["at"] == re_._iso(NOW + timedelta(seconds=39))
    odd = dict(reviewer.findings[0], evidence=dict(source=ATTACKER, distinct_paths="40", span_seconds=None))
    [signal], _ = re_.web_signals(dict(findings=[odd]), None, {})
    assert signal.summary == f"{ATTACKER} asked this site for many pages that are not there."


def test_a_path_scan_counts_toward_a_campaign_as_a_second_sensor_and_names_no_agent():
    def attempt(n, rule, seconds):
        return re_.Signal(f"network:{n}", "network", rule, "MEDIUM", re_._iso(NOW + timedelta(seconds=seconds)), rule,
                          re_._entities(address=[ATTACKER], peer=[ATTACKER, f"192.168.1.{n}"]))
    reviewer = web_review.WebReviewer()
    ask(reviewer, 40)
    [web], _ = re_.web_signals(dict(findings=reviewer.findings), None, {})
    signals = [attempt(n, ("PORT_SCAN", "BRUTE_FORCE", "HOST_SWEEP")[n % 3], 5 * n) for n in range(7)] + [web]
    [raised] = campaigns.observe({}, signals, NOW + timedelta(minutes=2), campaigns.Settings(), re_._campaign_signal)
    assert raised.severity == "CRITICAL" and "seen by network, web;" in raised.summary
    assert "agent lure" not in raised.summary and "is driving it" not in raised.summary
    alone = campaigns.observe({}, [web], NOW + timedelta(minutes=2), campaigns.Settings(), re_._campaign_signal)
    assert alone == [], "a scan alone is one attempt of one kind"


# ------------------------------------------------------------------ the command line

def code(*argv):
    from megalodon.cli import main
    with pytest.raises(SystemExit) as done:
        main(list(argv))
    return done.value.code


def test_web_review_without_lures_reports_a_scan_and_exits_zero_for_a_medium_finding(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_text("".join(line(NOW + timedelta(seconds=n // 2), ATTACKER, f"/missing-{n:04d}", 404)
                           for n in range(45)))
    assert code("web-review", "--input", str(log)) == 0, "exit 1 is for HIGH and CRITICAL, as auth-review's is"
    report = json.loads(capsys.readouterr().out)
    [finding] = report["findings"]
    assert finding["rule_id"] == RULE and report["severity_counts"]["MEDIUM"] == 1
    assert report["lure_pages_watched"] == 0 and report["path_scan"]["not_found_requests"] == 45
    assert any("not a web application firewall" in limit for limit in report["limitations"])


def test_web_review_with_lures_reports_both_and_exits_one_for_the_lure(planted, tmp_path, capsys):
    [page] = planted["result"]["lure_pages"]
    log = tmp_path / "access.log"
    log.write_text("".join(line(NOW + timedelta(seconds=n // 2), ATTACKER, f"/missing-{n:04d}", 404)
                           for n in range(45)) + line(NOW + timedelta(minutes=1), ATTACKER, page, 200))
    assert code("web-review", "--input", str(log), "--lures", str(planted["manifest"])) == 1
    report = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in report["findings"]] == [RULE, "LURE_FOLLOWED"]
    assert report["severity_counts"] == dict(CRITICAL=1, HIGH=0, MEDIUM=1, LOW=0)


def test_web_review_exits_one_for_a_lure_asked_for_after_scans_filled_the_report(planted, tmp_path, capsys,
                                                                                 monkeypatch):
    monkeypatch.setattr(web_review, "MAX_FINDINGS", 2)
    [page] = planted["result"]["lure_pages"]
    log = tmp_path / "access.log"
    log.write_text("".join(line(NOW + timedelta(seconds=n // 2), f"198.51.100.{a + 1}", f"/missing-{n:04d}", 404)
                           for a in range(4) for n in range(40))
                   + line(NOW + timedelta(minutes=1), ATTACKER, page, 200))
    assert code("web-review", "--input", str(log), "--lures", str(planted["manifest"])) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["truncated"] is True
    assert report["severity_counts"] == dict(CRITICAL=1, HIGH=0, MEDIUM=4, LOW=0)
    assert [f["rule_id"] for f in report["findings"]] == [RULE, "LURE_FOLLOWED"]
