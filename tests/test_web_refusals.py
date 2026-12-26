"""Who is looking for something and who is only a visitor: WEB_REFUSAL_RUN, WEB_LOGIN_GUESSING, the fairness rules they
share with WEB_PATH_SCAN, and object numbers walked in a query.

Every request here is made up, from documentation addresses. The visitors' stories follow those Cantic Maze tests its
own rules with (Apache-2.0, commit b6e4d88), told in what an access log holds. None of this says how accurate the
rules are on a real site.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import advisor, cli, web_review
from megalodon import campaign as campaigns
from megalodon import response_engine as re_
from megalodon.validation import ValidationError

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ONE = "203.0.113.77"


class Site:
    """An access log being written: each visit a second after the last, unless `at` says when."""

    def __init__(self):
        self.lines, self.clock = [], 0.0

    def ask(self, target, status=200, *, address=ONE, method="GET", at=None, every=1.0):
        self.clock = self.clock + every if at is None else at
        when = NOW + timedelta(seconds=self.clock)
        self.lines.append((when, f'{address} - - [{when.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} '
                                 f'HTTP/1.1" {status} 64 "-" "-"\n'.encode()))
        return self

    def many(self, template, numbers, status=200, **how):
        for n in numbers:
            self.ask(template.format(n), status, **how)
        return self

    def findings(self, **how):
        lines = [text for _, text in sorted(self.lines, key=lambda line: line[0])]
        return web_review.review(lines, source="synthetic", reference=NOW + timedelta(days=2), **how)[0]["findings"]

    def found(self, **how):
        return [(f["rule_id"], f["severity"]) for f in self.findings(**how)]


def alarms(findings):
    return [f for f in findings if f[1] != "LOW"]


# ------------------------------------------------------------------ being refused

@pytest.mark.parametrize("status", [401, 403])
def test_an_address_refused_at_many_pages_and_served_nothing_is_reported(status):
    site = Site().many("/api/staff-{}", range(24), status)
    assert site.found() == []
    [finding] = site.many("/api/staff-{}", range(24, 60), status).findings()
    assert (finding["rule_id"], finding["severity"], finding["subject"]) == ("WEB_REFUSAL_RUN", "MEDIUM", ONE)
    assert finding["evidence"]["refused_pages"] == 25 and finding["evidence"]["served_pages"] == 0
    assert "Many people can share one address" in finding["message"]


def test_the_same_shut_page_again_or_a_slow_try_is_none():
    assert Site().many("/api/me?a=x{}", range(300), 401).found() == []
    assert Site().many("/api/staff-{}", range(60), 403, every=26).found() == []


def test_shut_objects_walked_in_order_are_the_walk_alone():
    assert Site().many("/api/orders/{}", range(1000, 1060), 403).found() == [("WEB_ID_WALK", "MEDIUM")]


def test_a_refused_page_is_shown_without_what_could_be_an_identifier():
    [finding] = Site().many("/reset/{:032x}/x", range(1, 40), 403).findings()
    assert "0000" not in json.dumps(finding)


# ------------------------------------------------------------------ passwords

def test_many_refused_sign_ins_are_guessing_and_one_let_through_after_is_high():
    site = Site().many("/login", range(200), 401, method="POST")
    assert site.found() == [("WEB_LOGIN_GUESSING", "MEDIUM")]
    findings = site.ask("/login", 302, method="POST").findings()
    assert [f["severity"] for f in findings] == ["MEDIUM", "HIGH"]
    assert "may have worked" in findings[1]["message"] and "Many people" in findings[1]["message"]
    assert findings[1]["evidence"]["refused_sign_ins"] == 100      # no more are kept
    assert findings[1]["attack"] == ["T1110"]


@pytest.mark.parametrize("page", ["/wp-login.php", "/user/login", "/users/sign_in", "/api/v1/auth/login", "/account/signin/",
                                  "/admin/login.aspx", "/api/auth/callback/credentials", "/api/authenticate", "/logon"])
def test_addresses_for_signing_in(page):
    assert Site().many(page, range(25), 403, method="POST").found() == [("WEB_LOGIN_GUESSING", "MEDIUM")]


@pytest.mark.parametrize("page", ["/oauth/token", "/api/session/refresh", "/blog/how-to-loginize", "/checkout", "/api/orders"])
def test_other_addresses_and_methods_are_no_sign_in(page):
    assert Site().many(page, range(90), 401, method="POST", every=3).found() == []
    assert Site().many("/login", range(90), 401).found() == []


def test_a_wrong_password_answered_as_any_page_is_not_seen_and_the_report_says_so():
    site = Site().many("/login", range(300), 200, method="POST", every=2)
    assert site.found() == []
    report, _ = web_review.review([], source="synthetic")
    assert any("Many sites answer 200 or a redirect instead" in text for text in report["limitations"])


def test_guessing_slower_than_the_window_is_not_seen():
    assert Site().many("/login", range(100), 401, method="POST", every=26).found() == []


# ------------------------------------------------------------------ what is ordinary for the site

def _dead_links(site, count=60, *, address=ONE):
    return site.many("/old-{}", range(count), 404, address=address)


def _visitor(site, number, *, served=60, dead=60):
    """A visitor of a network of their own who reads pages, and finds the same old links dead."""
    address = f"198.51.{number}.9"
    return _dead_links(site.many("/new-{}", range(served), address=address, every=0.5), dead, address=address)


def test_pages_everybody_is_turned_away_at_count_against_nobody():
    site = Site()
    assert _dead_links(site).found() == [("WEB_PATH_SCAN", "MEDIUM")]
    site = Site()
    for number in range(3):
        _visitor(site, number)
    assert _dead_links(site).found() == []
    # Two networks are not everybody, and nor are three visitors of one.
    site = Site()
    _visitor(site, 1), _visitor(site, 2)
    assert _dead_links(site).found() == [("WEB_PATH_SCAN", "MEDIUM")]
    # A day later it is asked anew.
    site = Site()
    for number in range(3):
        _visitor(site, number)
    site.clock += 86400
    assert _dead_links(site).found() == [("WEB_PATH_SCAN", "MEDIUM")]


def test_scanners_cannot_make_a_list_ordinary_for_each_other():
    """Three that work through one list, each after a look at the front pages, hide neither themselves nor a fourth."""
    site = Site()
    for number in range(3):
        _visitor(site, number, served=5)
    assert len(_dead_links(site).found()) == 4


def test_what_every_scanner_asks_for_is_never_ordinary():
    probes = ["/.env", "/.git/config", "/wp-login.php", "/wp-content/x", "/phpmyadmin/", "/cgi-bin/a", "/db.sql", "/site.bak",
              "/actuator/env", "/v1/models"]
    probes += [f"/.env.{n}" for n in range(40)]
    site = Site()
    for number in range(4):
        address = f"198.51.{number}.9"
        site.many("/new-{}", range(60), address=address, every=0.5)
        for probe in probes:
            site.ask(probe, 404, address=address)
    for probe in probes:
        site.ask(probe, 404)
    assert ("WEB_PATH_SCAN", "MEDIUM") in site.found()


def test_a_scanner_that_reads_pages_too_is_reported_at_four_times_the_count():
    site = Site()
    for n in range(200):
        site.ask(f"/missing-{n}", 404, every=0.5).ask(f"/page-{n}", every=0.5)
    [finding] = site.findings()
    assert finding["evidence"]["distinct_paths"] == 160
    # Files a page brings along say nothing: a scan from a real browser is found at the usual count.
    site = Site().many("/static/{}.js", range(100), every=0.1)
    assert _dead_links(site).found() == [("WEB_PATH_SCAN", "MEDIUM")]


# ------------------------------------------------------------------ addresses the owner knows

def _google(folder):
    path = folder / "searchbot.json"
    path.write_text(json.dumps({"creationTime": "2026-12-01", "prefixes": [
        {"ipv6Prefix": "2001:db8:4860::/64"}, {"ipv4Prefix": "203.0.113.64/27"}]}))
    return path


def test_a_search_engine_after_the_site_moved_is_low_with_its_list_and_named(tmp_path):
    known = web_review.KnownAddresses([_google(tmp_path)])
    [finding] = _dead_links(Site()).findings(known=known)
    assert finding["severity"] == "LOW" and finding["evidence"]["known_as"] == "searchbot.json"
    assert "known addresses searchbot.json" in finding["message"]
    [finding] = _dead_links(Site(), address="198.51.100.7").findings(known=known)
    assert finding["severity"] == "MEDIUM" and "known_as" not in finding["evidence"]
    # Knowing an address excuses how much it asks for, never what it sends.
    site = Site().many("/login", range(30), 401, method="POST").ask("/a?f=../../../etc/passwd")
    assert alarms(site.found(known=known)) == [("WEB_LOGIN_GUESSING", "MEDIUM"), ("WEB_ATTACK_SENT", "MEDIUM")]


def test_a_list_is_text_or_json_a_file_or_a_folder(tmp_path):
    folder = tmp_path / "lists"
    folder.mkdir()
    _google(folder)
    (folder / "scanner.txt").write_text("# ours\n198.51.100.0/24\n198.51.100.8 # inside it\n2001:db8:1::5\n\n")
    known = web_review.KnownAddresses([folder])
    names = {address: known.name(address) for address in
             ("203.0.113.63", "203.0.113.64", "203.0.113.95", "203.0.113.96", "198.51.100.200", "198.51.101.0", "2001:db8:1::5",
              "2001:db8:1::6", "2001:db8:4860::1")}
    assert names == {"203.0.113.63": None, "203.0.113.64": "searchbot.json", "203.0.113.95": "searchbot.json",
                     "203.0.113.96": None, "198.51.100.200": "scanner.txt", "198.51.101.0": None,
                     "2001:db8:1::5": "scanner.txt", "2001:db8:1::6": None, "2001:db8:4860::1": "searchbot.json"}
    assert web_review.KnownAddresses().name(ONE) is None


@pytest.mark.parametrize("text", ["", "# nothing\n", "not an address\n", "0.0.0.0/0\n", "::/0\n", "{", "{}", '{"prefixes": 3}',
                                  '{"prefixes": [{}]}', '{"prefixes": [3]}', '{"prefixes": [{"ipv4Prefix": 7}]}',
                                  "203.0.113.1/24\n", "[" * 100_000, '{"prefixes": ' + "[" * 100_000])
def test_a_list_that_cannot_be_read_is_refused(tmp_path, text):
    path = tmp_path / "list"
    path.write_text(text)
    with pytest.raises(ValidationError):
        web_review.KnownAddresses([path])


def test_a_list_that_is_missing_or_too_long_is_refused(tmp_path, monkeypatch):
    with pytest.raises(ValidationError):
        web_review.KnownAddresses([tmp_path / "none"])
    path = _google(tmp_path)
    monkeypatch.setattr(web_review, "MAX_KNOWN_RANGES", 1)
    with pytest.raises(ValidationError):
        web_review.KnownAddresses([path])
    monkeypatch.setattr(web_review, "MAX_KNOWN_BYTES", 10)
    with pytest.raises(ValidationError):
        web_review.KnownAddresses([path])


def test_web_review_takes_lists_from_the_command_line(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_bytes(b"".join(text for _, text in _dead_links(Site()).lines))

    def code(known):
        with pytest.raises(SystemExit) as ended:
            cli.main(["web-review", "--input", str(log), "--known", str(known)])
        return ended.value.code
    assert code(_google(tmp_path)) == 0
    assert json.loads(capsys.readouterr().out)["severity_counts"]["LOW"] == 1
    assert code(tmp_path / "none") == 2


# ------------------------------------------------------------------ object numbers in a query

def test_object_numbers_walked_in_a_query_are_a_walk():
    [finding] = Site().many("/invoice?lang=en&id={}", range(1000, 1200)).findings()
    assert (finding["rule_id"], finding["severity"]) == ("WEB_ID_WALK", "MEDIUM")
    assert finding["evidence"]["template"] == "/invoice?id={n}" and finding["evidence"]["id_range"] == [1000, 1039]


@pytest.mark.parametrize("target", [
    "/shoes?page={}", "/shoes?color=red&p={}", "/list?offset={}", "/list?limit={}", "/img?w={}", "/archive?year={}", "/feed?_={}",
    "/size?size={}", "/poll?since=17667500{:02d}", "/poll?mark=17667500{:02d}123", "/a?x1={0}&x2={0}", "/find?q={}"])
def test_numbers_in_a_query_that_name_no_object(target):
    assert Site().many(target, range(10, 80)).found() == []


# ------------------------------------------------------------------ visitors: none may raise an alarm

def test_forty_people_behind_one_address_who_each_follow_a_dead_link_and_read_on():
    site = Site()
    for n in range(40):
        site.ask(f"/old/shoe-{n}", 404, every=5).ask("/").ask(f"/shoes/model-{n % 20}")
    assert alarms(site.found()) == []


def test_forty_people_who_follow_a_dead_link_and_read_nothing_look_like_one_scanner():
    """A known look-alike: the log holds nothing that tells them apart, and the report's limitations say so."""
    assert _dead_links(Site(), 40).found() == [("WEB_PATH_SCAN", "MEDIUM")]
    report, _ = web_review.review([], source="synthetic")
    assert any("read nothing else look like one scanner" in text for text in report["limitations"])


def test_an_app_that_asks_for_everything_before_anybody_signs_in():
    site = Site()
    for _ in range(20):
        site.many("/api/part-{}", range(12), 401, every=0.1)
    assert alarms(site.ask("/api/login", 200, method="POST").many("/api/part-{}", range(12)).found()) == []


def test_somebody_who_mistypes_a_password_three_times():
    assert Site().many("/login", range(3), 401, method="POST").ask("/login", 302, method="POST").found() == []


def test_an_office_that_signs_in_at_nine_with_many_a_mistake():
    site = Site()
    for n in range(80):
        if n % 2:
            site.ask("/login", 401, method="POST")
        site.ask("/login", 302, method="POST")
    assert alarms(site.found()) == []


def test_a_monitor_that_asks_for_the_same_pages_all_day_through_a_bad_hour():
    site = Site()
    for minute in range(24 * 60):
        for page in ("/", "/health", "/shop", "/api/status"):
            site.ask(page, 404 if 600 <= minute < 630 else 403 if 630 <= minute < 660 else 200, at=minute * 60)
    assert alarms(site.found()) == []


def test_a_payment_service_whose_calls_are_refused():
    assert alarms(Site().many("/webhooks/payment", range(400), 401, method="POST", every=2).found()) == []


def test_a_shopper_who_searches_for_sizes_and_goes_through_the_pages():
    site = Site()
    for size in ("5'10\"", "6'", "32\"", "5' 11\" tall"):
        site.ask("/search?q=" + size.replace(" ", "+").replace('"', "%22"))
    assert alarms(site.many("/search?q=shoes&page={}", range(1, 60)).found()) == []


def test_somebody_who_searches_for_and_writes_about_sql():
    site = Site()
    for words in ("select+*+from+life", "how+to+union+select+in+sql", "drop+table+tutorial", "where+is+/etc/passwd"):
        site.ask(f"/search?q={words}")
    assert alarms(site.found()) == []


def test_a_link_checker_that_finds_many_dead_links_among_more_that_work():
    site = Site()
    for n in range(300):
        site.ask(f"/page-{n}", 404 if n % 4 == 0 else 200)
    assert alarms(site.found()) == []


# ------------------------------------------------------------------ the response engine

def _policy(folder, **sources):
    path = folder / "policy.toml"
    path.write_text(re_.DEFAULT_POLICY_TEXT)
    path.chmod(0o600)
    policy = re_.load_policy(path)
    off = {name: False if isinstance(value, bool) else "" for name, value in policy.sources.items()}
    return re_.Policy(**{**policy.__dict__, "sources": {**off, "web_scan": True, **sources}})


def test_the_engine_tells_them_in_fixed_words():
    site = Site().many("/<b>{}", range(40), 403).many("/login", range(30), 401, method="POST")
    site.ask("/login", 302, method="POST")
    lines = [text for _, text in site.lines]
    report, _ = web_review.review(lines, source="synthetic", reference=NOW + timedelta(days=1))
    told = {(s.rule_id, s.severity): s.summary for s in re_.web_signals(report)[0]}
    assert told == {
        ("WEB_REFUSAL_RUN", "MEDIUM"): f"{ONE} was refused at 25 different pages of this site within 24 s: trying doors "
                                       "that are shut.",
        ("WEB_LOGIN_GUESSING", "MEDIUM"): f"{ONE} was refused 25 sign-ins on this site: guessing passwords, or trying "
                                          "stolen ones.",
        ("WEB_LOGIN_GUESSING", "HIGH"): f"{ONE} was refused 30 sign-ins on this site and then one was let through: it may "
                                        "have worked, or be a colleague behind the same address."}


def test_no_playbook_for_them_does_more_than_notify_and_the_guardian_knows_them(tmp_path):
    books = [p for p in _policy(tmp_path).playbooks if p.rules & {"WEB_LOGIN_GUESSING", "WEB_REFUSAL_RUN"}]
    assert [(p.name, tuple(p.actions)) for p in books] == [("web-login-guessing", ("notify",))]
    assert {"WEB_LOGIN_GUESSING", "WEB_REFUSAL_RUN"} <= set(advisor.SIGNS)


def test_a_pass_reads_the_owners_lists_and_says_when_it_cannot(tmp_path):
    log = tmp_path / "access.log"
    log.write_bytes(b"".join(text for _, text in _dead_links(Site()).lines))
    at = NOW + timedelta(minutes=5)

    def collected(**sources):
        signals, gaps = re_.collect(_policy(tmp_path, web_log=str(log), **sources), {}, at)
        return [s.severity for s in signals if s.rule_id == "WEB_PATH_SCAN"], [g for g in gaps if "known" in g]
    assert collected() == (["MEDIUM"], [])
    assert collected(web_known=str(_google(tmp_path))) == (["LOW"], [])
    severities, [gap] = collected(web_known=str(tmp_path / "none"))
    assert severities == ["MEDIUM"] and gap.startswith("web: ")


def test_one_visitor_does_not_become_a_campaign_through_them():
    """The worst a person does here: a wrong password again and again, and doors that stay shut."""
    site = Site().many("/login", range(30), 401, method="POST").ask("/login", 302, method="POST")
    site.many("/team/room-{}", range(30), 403)
    report, _ = web_review.review([text for _, text in site.lines], source="synthetic",
                                  reference=NOW + timedelta(days=1))
    signals, _ = re_.web_signals(report)
    assert len(signals) == 3
    assert campaigns.observe({}, signals, NOW + timedelta(minutes=5), campaigns.Settings(), re_._campaign_signal) == []
