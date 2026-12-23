"""Races and failing backends in access logs: WEB_RACE_BURST (the same state-changing request many times in one
second) and WEB_UPSTREAM_FAILING (a long run of 502/503/504 answers to one address on several pages, after normal
answers). The shapes follow what ARTEX's RaceHTTP and its target-health check do (ARTEX 168fa12 and 2da648a, read from
the commit messages, not captured from a run). Every request is made up, from documentation addresses.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from megalodon import response_engine as re_
from megalodon import web_review
from megalodon.validation import ValidationError

ATTACKER = "203.0.113.77"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def line(target, status=200, *, at=NOW, address=ATTACKER, method="GET"):
    return (f'{address} - - [{at.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} HTTP/1.1" {status} 64 '
            f'"-" "-"\n').encode()


def review(lines, **settings):
    scan = web_review.ScanSettings(**settings) if settings else True
    reviewer = web_review.WebReviewer(scan=scan, reference=NOW)
    reviewer.feed(lines)
    return reviewer.report("synthetic")


def found(report, rule):
    return [f for f in report["findings"] if f["rule_id"] == rule]


def test_ten_identical_posts_in_one_second_are_a_race_and_fewer_or_spread_are_not():
    burst = [line("/api/coupons/redeem", method="POST") for _ in range(10)]
    report = review(burst)
    [finding] = found(report, web_review.RACE_RULE)
    assert finding["severity"] == "MEDIUM" and finding["evidence"]["requests"] == 10
    assert finding["evidence"]["method"] == "POST" and finding["evidence"]["page"] == "/api/coupons/redeem"
    assert report["path_scan"]["state_changing_requests"] == 10
    # A double click, nine in one second, ten spread over two seconds, ten GETs, ten different pages: none.
    assert not found(review(burst[:2]), web_review.RACE_RULE)
    assert not found(review(burst[:9]), web_review.RACE_RULE)
    spread = burst[:5] + [line("/api/coupons/redeem", method="POST", at=NOW + timedelta(seconds=1))] * 5
    assert not found(review(spread), web_review.RACE_RULE)
    assert not found(review([line("/api/coupons/redeem")] * 10), web_review.RACE_RULE)
    assert not found(review([line(f"/api/item/{n}/like", method="POST") for n in range(10)]), web_review.RACE_RULE)
    # One finding an hour per address, however long the burst; loopback is never named.
    assert len(found(review(burst * 3), web_review.RACE_RULE)) == 1
    assert not found(review([line("/x", method="DELETE", address="127.0.0.1")] * 20), web_review.RACE_RULE)
    assert found(review(burst[:4], race_requests=4), web_review.RACE_RULE)


def test_a_burst_that_straddles_a_logged_second_is_still_a_race():
    # After ARTEX #1802: a total that restarts at each boundary lets a burst hide in two quiet halves.
    def at(n, seconds):
        return [line("/api/coupons/redeem", method="POST", at=NOW + timedelta(seconds=seconds))] * n
    [finding] = found(review(at(9, 0) + at(9, 1)), web_review.RACE_RULE)
    assert finding["evidence"]["requests"] == 15 and finding["evidence"]["window_seconds"] == 2
    assert finding["evidence"]["threshold"] == 15 and "two consecutive logged seconds" in finding["message"]
    assert found(review(at(7, 0) + at(8, 1)), web_review.RACE_RULE)
    # Ten over two seconds, two seconds apart, or a gap of one quiet second: none.
    assert not found(review(at(7, 0) + at(7, 1)), web_review.RACE_RULE)
    assert not found(review(at(9, 0) + at(9, 2)), web_review.RACE_RULE)
    # A full burst in one second is still reported once, with its one-second window.
    [single] = found(review(at(9, 0) + at(12, 1)), web_review.RACE_RULE)
    assert single["evidence"]["window_seconds"] in (1, 2)
    [one] = found(review(at(12, 0) + at(9, 1)), web_review.RACE_RULE)
    assert one["evidence"]["window_seconds"] == 1 and one["evidence"]["requests"] == 10
    assert found(review(at(2, 0) + at(4, 1), race_requests=4), web_review.RACE_RULE)


def test_a_long_run_of_failed_backend_answers_after_normal_ones_is_reported():
    lines = [line("/", 200)] + [line(f"/page/{n % 3}", 502 + n % 3, at=NOW + timedelta(seconds=n)) for n in range(15)]
    report = review(lines)
    [finding] = found(report, web_review.FAIL_RULE)
    assert finding["severity"] == "MEDIUM" and finding["evidence"]["failures"] == 15
    assert finding["evidence"]["pages"] == 3 and finding["evidence"]["outage"] is False
    assert report["path_scan"]["upstream_failures"] == 15
    # Fourteen, one page only, never answered normally, a normal answer in between, 500s: none.
    assert not found(review(lines[:15]), web_review.FAIL_RULE)
    assert not found(review([line("/", 200)] + [line("/same", 503)] * 20), web_review.FAIL_RULE)
    assert not found(review(lines[1:] + lines[1:]), web_review.FAIL_RULE)
    broken = lines[:8] + [line("/ok", 404)] + lines[8:]
    assert not found(review(broken), web_review.FAIL_RULE)
    assert not found(review([line("/", 200)] + [line(f"/p{n % 2}", 500) for n in range(30)]), web_review.FAIL_RULE)
    # 500 and 501 neither count nor end a run.
    mixed = lines[:8] + [line("/p", 500)] + lines[8:]
    assert found(review(mixed), web_review.FAIL_RULE)
    assert found(review(lines[:6], failure_streak=5), web_review.FAIL_RULE)
    with pytest.raises(ValidationError):
        web_review.ScanSettings(failure_pages=0)


def test_other_addresses_failing_in_the_same_minute_make_it_a_likely_outage():
    others = [line("/", 503, address=f"198.51.100.{n}", at=NOW + timedelta(seconds=10)) for n in (1, 2)]
    lines = [line("/", 200)] + others + [line(f"/page/{n % 2}", 504, at=NOW + timedelta(seconds=n + 10))
                                         for n in range(15)]
    [finding] = found(review(lines), web_review.FAIL_RULE)
    assert finding["severity"] == "LOW" and finding["evidence"]["other_addresses_failing"] == 2
    assert "failed for everyone" in finding["message"]


def test_the_response_engine_describes_both_from_the_review_counts_alone():
    lines = ([line("/api/<b>", method="POST")] * 12 + [line("/", 200, address="198.51.100.40")]
             + [line(f"/p{n % 2}", 503, address="198.51.100.40", at=NOW + timedelta(seconds=n + 1)) for n in range(15)])
    report, _ = web_review.review(lines, source="s", reference=NOW)
    signals, _ = re_.web_signals(report)
    summaries = {s.rule_id: s.summary for s in signals}
    assert set(summaries) == {web_review.RACE_RULE, web_review.FAIL_RULE}
    assert "10 POST requests to one page" in summaries[web_review.RACE_RULE]
    assert "15 failed-backend answers in a row on 2 pages" in summaries[web_review.FAIL_RULE]
    assert all("<b>" not in text for text in summaries.values())
