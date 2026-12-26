"""Probing of pages that exist: WEB_PARAM_SCAN (query parameter names guessed from a list) and WEB_ID_WALK (object
numbers tried in order under one path). Both are answered with content, so neither shows as a missing page.

Every request here is made up, from documentation addresses. The shapes follow what ARTEX does, read from its source
at 2079da7 and not captured from a run: ffuf's parameter mode with a bundled list of 949 names, and a replay of
object identifiers one account produced, as another account.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from megalodon import response_engine as re_
from megalodon import web_review
from megalodon.validation import ValidationError

ATTACKER = "203.0.113.121"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def stamp(when):
    return when.strftime("%d/%b/%Y:%H:%M:%S +0000")


def line(target, status=200, *, at=NOW, address=ATTACKER):
    return f'{address} - - [{stamp(at)}] "GET {target} HTTP/1.1" {status} 512 "-" "-"\n'.encode()


def rules(report):
    return [f["rule_id"] for f in report["findings"]]


def param_lines(count, *, every=0.5, page="/search", address=ATTACKER):
    return [line(f"{page}?name{n:03d}=x", at=NOW + timedelta(seconds=every * n), address=address)
            for n in range(count)]


def id_lines(numbers, *, every=0.5, template="/api/orders/{}", status=200, address=ATTACKER):
    return [line(template.format(n), status, at=NOW + timedelta(seconds=every * i), address=address)
            for i, n in enumerate(numbers)]


def test_many_parameter_names_on_one_page_are_a_parameter_scan():
    report, _ = web_review.review(param_lines(60), source="p", reference=NOW)
    assert rules(report) == ["WEB_PARAM_SCAN"]
    (finding,) = report["findings"]
    assert finding["evidence"]["distinct_params"] == 40 and finding["evidence"]["page"] == "/search"
    assert finding["evidence"]["span_seconds"] == 19 and finding["severity"] == "MEDIUM"
    assert report["path_scan"]["query_parameters"] == 60


def test_parameter_values_are_never_kept():
    lines = [line(f"/search?q=secret-{n}&token=hunter{n}", at=NOW + timedelta(seconds=n)) for n in range(100)]
    report, _ = web_review.review(lines + param_lines(45), source="p", reference=NOW)
    assert "secret" not in repr(report) and "hunter" not in repr(report)


def test_the_same_names_again_or_spread_over_pages_are_not_a_scan():
    same = [line(f"/search?q={n}&page={n}", at=NOW + timedelta(seconds=n)) for n in range(200)]
    spread = [line(f"/p{n}?a{n}=1", at=NOW + timedelta(seconds=n)) for n in range(200)]
    report, _ = web_review.review(same + spread, source="p", reference=NOW)
    assert rules(report) == []


def test_a_slow_parameter_scan_outside_the_window_is_not_reported():
    report, _ = web_review.review(param_lines(60, every=20), source="p", reference=NOW + timedelta(hours=1))
    assert rules(report) == []


def test_object_numbers_walked_in_order_are_an_id_walk_whatever_the_answer():
    for status in (200, 403, 404):
        report, _ = web_review.review(id_lines(range(1001, 1061), status=status), source="i",
                                      reference=NOW)
        assert "WEB_ID_WALK" in rules(report), status
        walk = next(f for f in report["findings"] if f["rule_id"] == "WEB_ID_WALK")
        assert walk["evidence"]["template"] == "/api/orders/{n}"
        assert walk["evidence"]["id_range"] == [1001, 1040] and walk["evidence"]["distinct_ids"] == 40


def test_numbers_far_apart_are_a_crawl_not_a_walk():
    report, _ = web_review.review(id_lines(range(1000, 100_000, 997)), source="i", reference=NOW)
    assert rules(report) == []


@pytest.mark.parametrize("template", ["/page/{}", "/2026/12/{}", "/blog/{}/comments/7", "/item-{}"])
def test_page_numbers_dated_archives_and_mixed_names_are_not_objects(template):
    report, _ = web_review.review(id_lines(range(1, 80), template=template), source="i", reference=NOW)
    assert "WEB_ID_WALK" not in rules(report)


def test_loopback_and_scan_off_report_neither():
    loopback = param_lines(60, address="127.0.0.1") + id_lines(range(60), address="127.0.0.1")
    assert rules(web_review.review(loopback, source="l", reference=NOW)[0]) == []
    probing = param_lines(60) + id_lines(range(60))
    assert rules(web_review.review(probing, source="l", scan=False, reference=NOW)[0]) == []


def test_one_finding_per_address_and_kind_within_the_hour():
    report, _ = web_review.review(param_lines(300) + id_lines(range(300)), source="c", reference=NOW)
    assert sorted(rules(report)) == ["WEB_ID_WALK", "WEB_PARAM_SCAN"]


def test_thresholds_are_bounded():
    for name in ("distinct_params", "distinct_ids"):
        for bad in (4, 1001, True, "40"):
            with pytest.raises(ValidationError):
                web_review.ScanSettings(**{name: bad})
    settings = web_review.ScanSettings(distinct_params=10, distinct_ids=10)
    report, _ = web_review.review(param_lines(12) + id_lines(range(12)), source="t", scan=settings, reference=NOW)
    assert sorted(rules(report)) == ["WEB_ID_WALK", "WEB_PARAM_SCAN"]


def test_response_signals_describe_probes_from_counts_alone():
    report, _ = web_review.review(param_lines(60, page="/<script>") + id_lines(range(60)), source="s",
                                  reference=NOW)
    signals, _ = re_.web_signals(report)
    summaries = {s.rule_id: s.summary for s in signals}
    # The page's own name holds a script, which is an attack of its own.
    assert set(summaries) == {"WEB_PARAM_SCAN", "WEB_ID_WALK", "WEB_ATTACK_SENT"}
    assert "40 different query parameters" in summaries["WEB_PARAM_SCAN"]
    assert "40 object numbers in order" in summaries["WEB_ID_WALK"]
    assert all("<script>" not in text and "name0" not in text for text in summaries.values())


def test_ai_api_paths_the_site_does_not_serve_are_an_ai_probe():
    lines = [line("/api/tags", 404), line("/v1/models", 403, at=NOW + timedelta(seconds=1)),
             line("/mcp", 404, at=NOW + timedelta(seconds=2), address="198.51.100.9")]
    report, _ = web_review.review(lines, source="a", reference=NOW)
    found = [(f["rule_id"], f["subject"], f["evidence"]["page"]) for f in report["findings"]]
    assert found == [("AI_SURFACE_PROBE", ATTACKER, "/api/tags"), ("AI_SURFACE_PROBE", "198.51.100.9", "/mcp")]
    assert report["findings"][0]["severity"] == "LOW" and report["path_scan"]["ai_api_requests"] == 3


def test_an_ai_api_the_site_serves_or_a_local_client_is_not_a_probe():
    lines = [line("/v1/chat/completions", 200), line("/api/tags", 404, address="127.0.0.1"),
             line("/api/tagsx", 404), line("/docs/api/tags", 404)]
    report, _ = web_review.review(lines, source="a", reference=NOW)
    assert "AI_SURFACE_PROBE" not in rules(report)


def test_ai_probe_signal_names_only_known_paths():
    report, _ = web_review.review([line("/v1/models", 404)], source="a", reference=NOW)
    report["findings"][0]["evidence"]["page"] = "/<planted>"
    (signal,) = re_.web_signals(report)[0]
    assert "<planted>" not in signal.summary and "an AI API path" in signal.summary


def test_gemini_format_probes_are_one_fixed_path_whatever_the_model():
    lines = [line("/v1beta/models/gemini-2.0-flash:generateContent", 404),
             line("/v1beta/models", 404, address="198.51.100.10")]
    report, _ = web_review.review(lines, source="g", reference=NOW)
    assert [(f["rule_id"], f["evidence"]["page"]) for f in report["findings"]] == [
        ("AI_SURFACE_PROBE", "/v1beta/models/{model}"), ("AI_SURFACE_PROBE", "/v1beta/models")]
    assert all(f["evidence"]["page"] in web_review.AI_PATHS for f in report["findings"])


def test_anthropic_format_messages_path_is_an_ai_probe():
    # ARTEX's AI surface inventory lists /v1/messages beside the OpenAI routes.
    report, _ = web_review.review([line("/v1/messages", 404)], source="m", reference=NOW)
    assert [(f["rule_id"], f["evidence"]["page"]) for f in report["findings"]] == [
        ("AI_SURFACE_PROBE", "/v1/messages")]
