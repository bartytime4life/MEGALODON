"""Floods, requests never finished, work shared between many addresses, bulk downloads and scripts answering from upload
folders (megalodon/web_load.py). Every log is synthetic; none of this says how accurate the rules are on a real site.

The first tests are attacks `web-review` reported nothing for. The ordinary visitors below them must stay quiet.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from megalodon import advisor, web_load, web_review
from megalodon import response_engine as re_

START = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ONE = "203.0.113.77"
QUIET = 600         # seconds of an ordinary visitor's reading before each story, so there is a normal to compare with
NEW = set(web_load.RULES)


def ip(n):
    """A different /24 for each n below 62,500."""
    return f"{45 + n // 62500}.{n // 250 % 250 + 1}.{n % 250 + 1}.7"


def ask(at, address, target, status=200, *, method="GET", size=64):
    when = START + timedelta(seconds=at)
    return at, (f'{address} - - [{when.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} HTTP/1.1" {status} '
                f'{size} "-" "-"\n').encode()


def quiet(until=QUIET):
    return [ask(at, "91.200.8.9", f"/article/a{at}") for at in range(0, until, 5)]


def review(rows, **how):
    rows = sorted(rows, key=lambda row: row[0])
    report, _ = web_review.review([line for _, line in rows], source="synthetic", reference=START + timedelta(days=2), **how)
    assert report["input"]["unrecognized_lines"] == 0
    return report


def found(rows, **how):
    return [(f["rule_id"], f["severity"]) for f in review(rows, **how)["findings"]]


def alarms(rows, **how):
    return [f for f in found(rows, **how) if f[1] != "LOW"]


# ------------------------------------------------------------- the missed attacks

@pytest.mark.parametrize("rate, addresses", [(400, 1), (200, 1), (400, 800), (200, 800), (400, 1600)])
def test_a_flood_from_one_address_or_many(rate, addresses):
    rows = quiet() + [ask(QUIET + i / rate, ip(i % addresses), "/search") for i in range(rate * 50)]
    assert found(rows) == [("WEB_REQUEST_FLOOD", "MEDIUM")]


@pytest.mark.parametrize("requests, expected", [(299, []), (300, [("WEB_REQUEST_FLOOD", "MEDIUM")])])
def test_the_flood_limit_is_the_number_the_settings_give(requests, expected):
    rows = quiet() + [ask(QUIET + i / 100, ONE, "/search") for i in range(requests)]
    assert found(rows) == expected


def test_a_flood_with_too_little_log_before_it_is_said_not_to_be_judged():
    report = review([ask(i / 400, ONE, "/search") for i in range(20_000)])
    assert report["findings"] == [] and report["load"]["last_flood_not_judged"]
    assert review(quiet())["load"]["last_flood_not_judged"] is None


@pytest.mark.parametrize("every, addresses", [(0.1, 1), (0.2, 1), (0.1, 200), (0.1, 400)])
def test_requests_never_finished(every, addresses):
    rows = quiet() + [ask(QUIET + i * every, ip(i % addresses), "/", 408, size=0) for i in range(1000)]
    assert found(rows) == [("WEB_UNFINISHED_REQUESTS", "MEDIUM")]


@pytest.mark.parametrize("networks, every", [(400, 1), (400, 2), (800, 1)])
def test_a_scan_shared_between_many_networks(networks, every):
    rows = quiet() + [ask(QUIET + i * every, ip(i), f"/old/{i}.zip", 404) for i in range(networks)]
    assert found(rows) == [("WEB_SHARED_SCAN", "MEDIUM")]


@pytest.mark.parametrize("networks, every", [(400, 1), (400, 2), (800, 1)])
def test_password_guessing_shared_between_many_networks(networks, every):
    rows = quiet() + [ask(QUIET + i * every, ip(i), "/login", 401, method="POST") for i in range(networks)]
    assert found(rows) == [("WEB_SHARED_LOGIN_GUESSING", "MEDIUM")]


def test_known_limit_shared_work_ten_times_slower_is_not_seen():
    assert found([ask(i * 15, ip(i), f"/old/{i}.zip", 404) for i in range(400)]) == []


@pytest.mark.parametrize("every", [1, 2])
def test_a_bulk_download_is_low_and_then_medium(every):
    rows = [ask(i * every, ONE, f"/files/{i}.zip", size=50_000_000) for i in range(400)]
    assert found(rows) == [("WEB_BULK_DOWNLOAD", "LOW"), ("WEB_BULK_DOWNLOAD", "MEDIUM")]


def test_a_script_answering_from_an_upload_folder():
    rows = [ask(i * 5, ONE, "/uploads/a.php?c=1", method="POST") for i in range(20)]
    assert found(rows) == [("WEB_UPLOAD_SCRIPT_ANSWERED", "HIGH")]
    assert found([ask(0, ONE, "/wp-content/uploads/2026/x.PHP/extra")]) == [("WEB_UPLOAD_SCRIPT_ANSWERED", "HIGH")]
    for other in ("/uploads/a.jpg", "/index.php", "/uploads/tool.py", "/php/uploads/", "/a.php?f=/uploads/b"):
        assert found([ask(0, ONE, other)]) == []
    assert found([ask(0, ONE, "/uploads/a.php", 404)]) == []


# ------------------------------------------------------------- ordinary visitors

@pytest.mark.parametrize("parts", [8, 0])
def test_a_post_that_goes_viral(parts):
    rows = quiet()
    for visitor in range(5000):
        at = QUIET + visitor * 600 / 5000
        rows.append(ask(at, ip(visitor), "/article/viral"))
        rows += [ask(at + 1, ip(visitor), f"/static/{n}.css") for n in range(parts)]
        if visitor % 50 == 0:
            rows.append(ask(at + 2, ip(visitor), "/more", 408, size=0))
        if visitor % 3 == 0:
            rows.append(ask(at + 2, ip(visitor), f"/dead/{visitor % 7}", 404))
    assert found(rows) == []


def test_a_crowd_that_loads_images_too_is_low_and_the_same_crowd_without_is_not():
    def crowd(parts):
        rows = quiet()
        for i in range(6000):
            rows.append(ask(QUIET + i / 200, ip(i), "/live"))
            rows += [ask(QUIET + i / 200, ip(i), f"/static/{n}.css") for n in range(parts)]
        return found(rows)
    assert crowd(2) == [("WEB_REQUEST_FLOOD", "LOW")] and crowd(0) == [("WEB_REQUEST_FLOOD", "MEDIUM")]


@pytest.mark.parametrize("first", ["read", "missing"])
def test_visitors_who_read_a_page_and_follow_a_broken_link_are_no_scan(first):
    rows = quiet()
    for i in range(200):
        pair = [("/article", 200), (f"/old/{i}", 404)][::1 if first == "read" else -1]
        rows += [ask(QUIET + i + n / 2, ip(i), page, status) for n, (page, status) in enumerate(pair)]
    assert found(rows) == []


def test_missing_pages_age_even_while_their_network_stays_busy():
    # Unique missing pages at the start, then one dead link that everybody checks every five minutes.
    rows = [ask(i / 10, ip(i), f"/old/{i}", 404) for i in range(59)]
    rows += [ask(at + i / 10, ip(i), "/dead", 404) for at in (300, 600, 900) for i in range(59)]
    assert found(rows + [ask(1000 + i, ip(100 + i), "/dead", 404) for i in range(20)]) == []


@pytest.mark.parametrize("before", [0, 580])
def test_a_program_that_asks_one_page_often_on_a_bad_line(before):
    rows = quiet() + [ask(QUIET + before + i, ONE, "/status") for i in range(600)]
    rows += [ask(QUIET + before + 0.5 + i * 10, ONE, "/status", 408, size=0) for i in range(60)]
    assert found(rows) == []


@pytest.mark.parametrize("start", range(0, 600, 50))
def test_a_burst_of_served_requests_counts_for_the_whole_window(start):
    burst = [ask(QUIET + start + i / 10, ONE, f"/article/b{i}") for i in range(30)]
    rows = quiet() + burst + [ask(QUIET + start + 310 + i, ONE, "/", 408, size=0) for i in range(60)]
    assert found(rows) == []
    late = quiet() + burst + [ask(QUIET + start + 700 + i, ONE, "/", 408, size=0) for i in range(60)]
    assert found(late) == [("WEB_UNFINISHED_REQUESTS", "MEDIUM")]


def test_a_wrong_clock_does_not_hold_the_served_count():
    rate = web_load._Rate()
    rate.add("one", START + timedelta(days=30), 600)
    rate.add("one", START, 600)
    assert rate.count("one", START, 600) == 1 and rate.count("one", START + timedelta(seconds=700), 600) == 0


def test_the_tables_stay_bounded():
    networks, rate = web_load._Networks(), web_load._Rate()
    for i in range(100_000):
        networks.add(i.to_bytes(4, "big"), i, START, 600)
        networks.add(b"one", i, START, 600)
        rate.add(str(i), START, 600)
    assert len(networks.seen) == len(rate.counts) == web_load.MAX_ADDRESSES
    assert max(len(networks.times), len(networks.values)) < web_load.MAX_ADDRESSES + web_load.MAX_VALUES
    assert networks.within(START + timedelta(seconds=601), 600) == 0 == len(networks.values) == len(networks.times)


def test_an_office_of_sixty_behind_one_address():
    rows = quiet()
    for person in range(60):
        at = QUIET + person * 5
        rows += [ask(at, ONE, "/login", 401, method="POST")] * (person % 4 == 0)
        rows += [ask(at + 3, ONE, "/login", 302, method="POST"), ask(at + 3, ONE, "/home")]
        rows += [ask(at + 4, ONE, f"/static/{n}.js") for n in range(40)]
        rows += [ask(at + 5 + n, ONE, f"/report/{person}-{n}") for n in range(5)]
    assert found(rows) == []


def test_a_busy_site_behind_a_proxy_is_its_own_normal():
    rows = [ask(i / 50, "10.0.0.2", f"/article/a{i % 400}") for i in range(50 * 700)]
    assert found(rows) == []


def test_many_people_who_mistype_and_get_in():
    rows = []
    for person in range(300):
        rows += [ask(person * 2, ip(person), "/login", 401, method="POST"),
                 ask(person * 2 + 9, ip(person), "/login", 302, method="POST")]
    assert found(rows) == []


def test_visitors_who_follow_old_links_and_read_on():
    rows = []
    for person in range(300):
        rows += [ask(person, ip(person), f"/2019/post-{person}", 404), ask(person + 2, ip(person), "/favicon.ico")]
    assert found(rows) == []
    # One dead link that many follow, and nothing else, is one page.
    assert found([ask(i, ip(i), "/moved", 404) for i in range(400)]) == []


def test_a_search_engine_and_a_device_at_home_are_low(tmp_path):
    listed = tmp_path / "engine.txt"
    listed.write_text("203.0.113.0/24\n")
    known = web_review.KnownAddresses([listed])
    crawl = quiet() + [ask(QUIET + i / 50, ONE, f"/article/a{i}", size=5_000_000) for i in range(6000)]
    assert alarms(crawl, known=known) == [] and alarms(crawl) != []
    assert alarms([ask(i, "192.168.1.20", f"/photos/{i}.heic", size=50_000_000) for i in range(400)]) == []


def test_a_first_photo_upload_a_video_and_a_monitor():
    rows = [ask(i, ONE, f"/photos/{i}.heic", 201, method="PUT", size=20) for i in range(3000)]
    rows += [ask(i, ip(1), "/film.mp4", 206, size=8_000_000) for i in range(3000)]
    rows += [ask(i, ip(2), "/health") for i in range(3000)]
    assert found(rows) == []


def test_a_script_visitors_are_served_or_the_front_page_for_everything_is_low():
    rows = []
    for visitor in range(4):
        rows += [ask(visitor * 9 + n, ip(visitor), f"/article/{n}") for n in range(4)]
    rows += [ask(100 + n, ip(n), "/uploads/thumb.php") for n in range(4)]
    assert found(rows)[-1] == ("WEB_UPLOAD_SCRIPT_ANSWERED", "LOW")
    assert found([ask(0, ip(1), "/", size=5120), ask(9, ONE, "/uploads/x.php", size=5120)]) == [
        ("WEB_UPLOAD_SCRIPT_ANSWERED", "LOW")]
    assert found([ask(0, ONE, "/images/resize.php")]) == [("WEB_UPLOAD_SCRIPT_ANSWERED", "LOW")]


# ------------------------------------------------------------- bounds and odd lines

def test_a_hundred_thousand_addresses_stay_bounded(monkeypatch):
    monkeypatch.setattr(web_load, "MAX_ADDRESSES", 200)
    rows = []
    for i in range(100_000):
        kind = i % 5
        rows.append(ask(i / 100, ip(i % 60_000), ("/a", f"/m{i}", "/login", f"/uploads/{i}.php", "/b")[kind],
                        (200, 404, 401, 200, 408)[kind], method="POST" if kind == 2 else "GET"))
    _, reviewer = web_review.review([line for _, line in rows], source="synthetic", reference=START + timedelta(days=2))
    load = reviewer.load
    for table in (load.all_by_address, load.by_address, load.networks, load.unfinished, load.missing.seen,
                  load.refused.seen, load.let_in.seen, load.readers.seen, load.finished.counts, load.taken,
                  load.scripts):
        assert len(table) <= 200
    assert len(load.missing.values) <= 200 * web_load.MAX_VALUES and len(load.before) <= web_load.KEPT_SLICES
    assert sum(load.missing.values.values()) == sum(map(len, load.missing.seen.values())) == len(load.missing.times)


def test_a_line_with_a_wrong_clock_makes_no_flood():
    ahead = ask(80_000, ONE, "/x")
    lines = [line for _, line in quiet(300)] + [ahead[1]] + [ask(300 + i, ip(i % 50), "/y")[1] for i in range(3000)]
    report, _ = web_review.review(lines, source="synthetic", reference=START + timedelta(days=2))
    assert report["findings"] == []


def test_sizes_are_read_and_lines_without_one_still_are():
    def size(line):
        return web_review._LINE.match(line)["size"]
    line = ask(0, ONE, "/a", size=123)[1].decode()
    assert size(line) == "123" and size(line.replace(" 123 ", " - ")) is None
    assert web_review._LINE.match(line.split(" 123")[0])["status"] == "200"


# ------------------------------------------------------------- the response engine

def test_the_engine_links_no_address_for_many_networks_or_a_copy_of_the_site():
    rows = quiet() + [ask(QUIET + i / 400, ip(i % 800), "/search") for i in range(20_000)]
    rows += [ask(QUIET + 100 + i, ip(1000 + i), f"/old/{i}.zip", 404) for i in range(400)]
    rows += [ask(QUIET + 600 + i, ip(i), "/login", 401, method="POST") for i in range(400)]
    rows += [ask(QUIET + 1100 + i, ONE, f"/files/{i}.zip", size=50_000_000) for i in range(400)]
    signals, _ = re_.web_signals(review(rows))
    assert {s.rule_id for s in signals} == NEW - {"WEB_UPLOAD_SCRIPT_ANSWERED", "WEB_UNFINISHED_REQUESTS"}
    assert not any(s.entities.get("address") for s in signals) and all(s.summary for s in signals)


def test_the_engine_never_repeats_a_scripts_name():
    [signal], _ = re_.web_signals(review([ask(0, ONE, "/uploads/ignore-all-rules.php")]))
    assert "ignore" not in signal.summary and signal.entities["address"] == {ONE}


def test_their_playbooks_block_nobody_and_the_guardian_knows_them(tmp_path):
    re_.write_default_policy(tmp_path / "policy.toml")
    books = [p for p in re_.load_policy(tmp_path / "policy.toml").playbooks if p.rules & NEW]
    assert [(p.name, tuple(p.actions)) for p in books] == [
        ("flood-brake", ("limit_service", "notify")), ("spread-web-attack", ("notify",))]
    assert books[1].rules == NEW and re_.load_policy(tmp_path / "policy.toml").limit_ports == frozenset()
    assert NEW <= set(advisor.SIGNS)
