"""WEB_ATTACK_SENT: known attacks in the address of a request, read from an access log.

Every request here is made up, from documentation addresses, or an ordinary address from Cantic Maze's own list (see
the fixture's `source`). Attack strings are the textbook ones. None of this says how accurate the rule is on a real
site.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time
from urllib.parse import quote

import pytest

from megalodon import response_engine as re_
from megalodon import web_attack, web_review

ROOT = Path(__file__).resolve().parents[1]
ATTACKER = "203.0.113.77"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
RULE = "WEB_ATTACK_SENT"
ORDINARY = json.loads((ROOT / "tests/fixtures/web-ordinary-requests.json").read_text(encoding="utf-8"))

TRICKS = [
    ("injection", "1' OR '1'='1"),
    ("injection", "1 UNION SELECT null,version()"),
    ("injection", "1/**/union/**/select/**/1,2"),
    ("injection", "1' AND SLEEP(5)-- -"),
    ("traversal", "../../../../etc/passwd"),
    ("command", "$(sleep 5)"),
    ("script", "<script>alert(1)</script>"),
    ("template", "{{7*7}}"),
    ("exploit", "${jndi:ldap://a.example/b}"),
    ("cloud-keys", "http://169.254.169.254/latest/meta-data/"),
]


def line(target, status=200, *, at=0, address=ATTACKER, method="GET"):
    when = NOW + timedelta(seconds=at)
    return (f'{address} - - [{when.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} HTTP/1.1" {status} 64 '
            f'"-" "-"\n').encode()


def review(lines):
    return web_review.review(lines, source="synthetic", reference=NOW + timedelta(hours=6))[0]


def sent(report):
    return [f for f in report["findings"] if f["rule_id"] == RULE]


# ------------------------------------------------------------------ what is an attack

@pytest.mark.parametrize("kind, trick", TRICKS)
def test_each_kind_is_seen_plain_and_encoded_once_and_twice(kind, trick):
    once = quote(trick, safe="")
    for value in (trick.replace(" ", "+"), once, quote(once, safe="")):
        assert kind in web_attack.inspect(f"/item?id={value}").kinds, value
    assert kind in web_attack.inspect(f"/item/{once}").kinds


@pytest.mark.parametrize("kind, target", [
    ("traversal", "/%2e%2e/%2e%2e/%2e%2e/etc/passwd"),
    ("traversal", "/static/..%c0%af..%c0%af..%c0%afetc/passwd"),
    ("header-split", "/go%0d%0aSet-Cookie:%20a=b"),
    ("pollution", "/api/me?__proto__[admin]=1"),
    # Behind more fields than are read one by one, and inside an address that a field carries.
    ("injection", "/p?" + "&".join(f"a{n}=1" for n in range(300)) + "&z=1%27%20or%20%271%27=%271"),
    ("injection", "/track?url=" + quote("https://a.example/p?id=1' or '1'='1", safe="")),
])
def test_other_places_and_ways_to_write_one(kind, target):
    assert kind in web_attack.inspect(target).kinds


def test_the_escapes_a_server_writes_into_its_log_are_undone():
    # nginx writes a quote as \x22, Apache as \", and a backslash as \x5C or \\.
    for quoted in (r"\x22", r'\"'):
        assert web_attack.inspect(f"/p?id=1{quoted}%20or%20{quoted}1{quoted}={quoted}1").kinds == {"injection"}
    for slash in (r"\x5C", r"\\"):
        assert "traversal" in web_attack.inspect(f"/p?f={('..' + slash) * 6}windows{slash}win.ini").kinds


# ------------------------------------------------------------------ what is none

def test_nothing_ordinary_visitors_ask_for_is_an_attack():
    """The guard on the pattern file: a change to it that blames an ordinary visitor fails here."""
    targets = list(ORDINARY["addresses"])
    for value in ORDINARY["values"]:
        said = quote(value, safe="!'()*~")
        targets += [f"/search?q={said}", f"/pricing?note={said}", f"/checkout?city={said}&page=2"]
    assert len(targets) > 250
    assert [t for t in targets if web_attack.inspect(t).kinds] == []


def test_a_path_that_stays_inside_the_site_is_none_and_one_that_leaves_it_counts():
    assert not web_attack.inspect("/docs/../pricing").kinds and not web_attack.inspect("/a/b/../../c").kinds
    for target in ("/docs/../../pricing", "/../x", "/docs/%2e%2e/pricing", r"/docs/..\\x"):
        assert web_attack.inspect(target).kinds == {"traversal"}, target


def test_a_search_about_an_attack_is_none_and_a_search_that_is_one_counts():
    for words in ("how to read /etc/passwd", "union select 1,2", "what does ' or 1=1 -- do", "<script>alert(1)</script>",
                  "Login: ' OR 1=1 gets in"):
        assert not web_attack.inspect("/search?q=" + quote(words)).kinds, words
    assert web_attack.inspect("/search?q=" + quote("x' or 1=1-- -")).kinds == {"injection"}


def test_every_pattern_is_quick_on_text_made_to_be_slow():
    """The other guard on the pattern file. The bound is wide, for a busy machine: a runaway pattern takes for ever."""
    patterns = web_attack.load()
    tried = [p for _, p in patterns.in_text] + [patterns.climb_in_path, patterns.climb_in_query, patterns.line_in_path,
                                                patterns.pollution, patterns.plain, patterns.hook]
    pieces = ("a", "0", "/", "../", "%2e", "'", "\"a_", "' or ", " ", "\n", "<a ", "@a.", "A_", "=", "(", "x-", "%0a",
              "select ", "'a'")
    for pattern in tried:
        for piece in pieces:
            for length in (40, 160, 600, 2200, 8000):       # grows, so a bad one is caught while it still ends
                text = (piece * length)[:length] + "!"
                spent = []
                for _ in range(3):
                    started = time.perf_counter()
                    pattern.search(text)
                    spent.append(time.perf_counter() - started)
                assert min(spent) < 0.25, (pattern.pattern[:60], piece, length)


# ------------------------------------------------------------------ the finding

def test_one_attack_is_medium_once_an_hour_and_says_it_may_be_a_link():
    lines = [line("/item?id=1%27%20OR%20%271%27=%271", at=n) for n in range(5)]
    [finding] = sent(review(lines))
    assert finding["severity"] == "MEDIUM" and finding["attack"] == ["T1190"]
    assert finding["evidence"]["kinds"] == ["injection"] and finding["evidence"]["parameters"] == ["id"]
    assert finding["evidence"]["page"] == "/item" and finding["evidence"]["status"] == 200
    assert "ordinary visitor" in finding["message"] and "does not show whether it worked" in finding["message"]
    assert len(sent(review(lines + [line("/item?id=1%27%20OR%20%271%27=%271", at=3700)]))) == 2


def test_three_kinds_in_three_requests_are_high_and_fewer_or_slower_are_not():
    three = ["/a?id=1%27%20OR%20%271%27=%271", "/a?f=../../../../etc/passwd", "/a?n=%3Cscript%3Ealert(1)%3C/script%3E"]
    found = sent(review([line(t, at=n * 5) for n, t in enumerate(three)]))
    assert [f["severity"] for f in found] == ["MEDIUM", "HIGH"]
    assert found[1]["evidence"]["kinds"] == ["injection", "script", "traversal"]
    assert found[1]["evidence"]["requests"] == 3
    # Two kinds; three kinds in one link opened again and again; three over a longer time; three visitors.
    for lines in ([line(t, at=n) for n, t in enumerate(three[:2])],
                  [line("/a?" + "&".join(t.split("?")[1] for t in three), at=n) for n in range(9)],
                  [line(t, at=n * 601) for n, t in enumerate(three)],
                  [line(t, address=f"198.51.100.{n + 1}") for n, t in enumerate(three)]):
        assert {f["severity"] for f in sent(review(lines))} == {"MEDIUM"}


def test_nothing_that_was_sent_is_kept():
    secret = "ana.private@mail.example"
    report = review([
        line(f"/reset/{secret}/9f8e7d6c5b4a?email={secret}&code=771204&id=1%27%20OR%20%271%27=%271"),
        line(f"/item?{secret}%27%20or%201=1--=1", address="203.0.113.78")])
    text = json.dumps(sent(report))
    for kept in (secret, "ana.private", "771204", "9f8e7d6c5b4a", "OR", "1=1"):
        assert kept not in text
    assert sent(report)[0]["evidence"]["page"] == "/reset/{id}/{id}"


def test_this_machine_and_a_review_without_scans_report_none():
    attack = "/item?id=1%27%20OR%20%271%27=%271"
    assert not sent(review([line(attack, address="127.0.0.1")]))
    report, _ = web_review.review([line(attack)], source="s", reference=NOW, scan=False)
    assert not report["findings"]


def test_a_request_sent_again_counts_at_its_latest_time():
    three = ["/a?id=1%27%20OR%20%271%27=%271", "/a?f=../../../../etc/passwd", "/a?n=%3Cscript%3Ealert(1)%3C/script%3E"]
    lines = [line(three[0])] + [line(t, at=3600 + n) for n, t in enumerate(three)]
    assert [f["severity"] for f in sent(review(lines))] == ["MEDIUM", "MEDIUM", "HIGH"]
    # Still within the first one's window when it is sent again, past it when the others come.
    lines = [line(three[0]), line(three[0], at=500), line(three[1], at=700), line(three[2], at=701)]
    assert sent(review(lines))[-1]["severity"] == "HIGH"


def test_one_address_cannot_use_up_the_reading_and_what_was_not_read_is_counted(monkeypatch):
    monkeypatch.setattr(web_review, "MAX_ATTACK_READ_EACH", 2000)
    noise = [line("/p?a=" + "(" * 900 + str(n), at=n) for n in range(10)]
    attack = "/item?id=1%27%20OR%20%271%27=%271"
    report = review(noise + [line(attack, at=20), line(attack, address="198.51.100.9", at=21)])
    assert [f["subject"] for f in sent(report)] == ["198.51.100.9"]
    assert report["path_scan"]["requests_not_read_for_attacks"] == 8
    monkeypatch.setattr(web_review, "MAX_ATTACK_READ", 2000)
    report = review(noise + [line(attack, address="198.51.100.9", at=21)])
    assert not sent(report) and report["path_scan"]["requests_not_read_for_attacks"] == 8


# ------------------------------------------------------------------ the response engine

def _policy(folder):
    policy = folder / "policy.toml"
    policy.write_text(re_.DEFAULT_POLICY_TEXT)
    policy.chmod(0o600)
    return policy


def test_the_engine_tells_it_in_fixed_words_and_never_as_a_followed_lure():
    lines = [line(t, at=n) for n, t in enumerate(["/%3Cb%3E?id=1%27%20OR%20%271%27=%271",
                                                 "/a?f=../../../../etc/passwd", "/a?t=%7B%7B7*7%7D%7D"])]
    signals, _ = re_.web_signals(review(lines))
    assert [(s.rule_id, s.severity) for s in signals] == [(RULE, "MEDIUM"), (RULE, "HIGH")]
    assert "a database command" in signals[0].summary and "3 requests" in signals[1].summary
    assert all("does not show whether it worked" in s.summary and "lure" not in s.summary and "<b>" not in s.summary
               for s in signals)


def test_a_pass_that_could_not_read_every_request_says_so(monkeypatch, tmp_path):
    log = tmp_path / "access.log"
    log.write_bytes(b"".join(line("/p?a=" + "(" * 900 + str(n), at=n) for n in range(10)))
    policy = re_.Policy(**{**re_.load_policy(_policy(tmp_path)).__dict__,
                           "sources": {"audit_db": "", "process_review": False, "ancestry_allow_file": "",
                                       "rootkit_check": False, "credential_allow_file": "", "logins_manifest": "",
                                       "listeners_manifest": "", "web_log": str(log), "web_scan": True}})

    def missed(state):
        return [gap for gap in re_.collect(policy, state, NOW + timedelta(minutes=5))[1] if "may have been missed" in gap]
    assert not missed({})
    monkeypatch.setattr(web_review, "MAX_ATTACK_READ_EACH", 2000)
    assert len(missed({})) == 1 and "(((" not in missed({})[0]
    # Nothing newer than the last finding was left out.
    assert not missed({"web_cursor": {"at": "2026-12-26T12:01:00Z"}})


def test_a_web_rule_the_engine_has_no_words_for_is_not_told_as_a_lure():
    finding = {"rule_id": "WEB_SOMETHING_NEW", "severity": "MEDIUM", "observed_at": NOW.isoformat(),
               "subject": ATTACKER, "identity": "x", "evidence": {"source": ATTACKER, "page": "/x"}}
    [signal], _ = re_.web_signals({"findings": [finding]})
    assert "lure" not in signal.summary and "WEB_SOMETHING_NEW" in signal.summary


def test_the_default_policy_only_notifies_the_owner(tmp_path):
    books = [p for p in re_.load_policy(_policy(tmp_path)).playbooks if RULE in p.rules]
    assert [(p.name, tuple(p.actions)) for p in books] == [("web-attack-tries", ("notify",))]


# ------------------------------------------------------------------ the bundled file

def test_a_changed_pattern_file_is_refused(monkeypatch, tmp_path):
    folder = tmp_path / "web-attack-v1"
    folder.mkdir()
    for name in ("manifest.json", "patterns.json"):
        folder.joinpath(name).write_bytes((ROOT / "megalodon/reference/web-attack-v1" / name).read_bytes())
    folder.joinpath("patterns.json").write_bytes(folder.joinpath("patterns.json").read_bytes() + b" ")
    monkeypatch.setattr(web_attack.resources, "files", lambda _: tmp_path)
    web_attack.load.cache_clear()
    try:
        with pytest.raises(web_attack.WebAttackError, match="do not match their manifest"):
            web_attack.load()
    finally:
        monkeypatch.undo()
        web_attack.load.cache_clear()


def test_the_release_sbom_accounts_for_the_patterns():
    sys.path.insert(0, str(ROOT / "tools"))
    import release_evidence_packet as rep

    folder = rep.WEB_ATTACK_FOLDER
    members = {folder + p.name: p.read_bytes() for p in (ROOT / folder).iterdir()}
    claimed: set[str] = set()
    component = rep._web_attack_patterns(members, claimed)
    assert claimed == set(members) and component["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    members[folder + "patterns.json"] += b" "
    with pytest.raises(rep.PacketError):
        rep._web_attack_patterns(members, set())
