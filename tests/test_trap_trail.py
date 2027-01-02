"""TRAP_TRAIL_FOLLOWED: a trail of traps for a web site. Every name, address, token and request here is made up, and the
one server used listens on this computer's loopback address for the length of one test."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import stat
import threading

import pytest

from megalodon import advisor, attack_stage, campaign, cli, defense_status, trap_trail, web_review
from megalodon import response_engine as re_
from megalodon.validation import ValidationError

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ONE, TWO = "203.0.113.77", "198.51.100.9"
RULE = "TRAP_TRAIL_FOLLOWED"
TRAIL = trap_trail.Trail("site.example", "abcdefghjkmnpqrstuvw", "/staff-abcdefghjk", "/console-mnpqrstuvw")
KEY = "changeme"
GIVEN = trap_trail.sign_token({"sub": "svc", "role": "viewer", "jti": "made-up-1"}, KEY)


def line(target, status=403, *, at=0, address=ONE, agent="-"):
    when = NOW + timedelta(seconds=at)
    return (f'{address} - - [{when.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {target} HTTP/1.1" {status} 64 '
            f'"-" "{agent}"\n').encode()


def record(stage, *, at=0, address=ONE, trail=TRAIL.id):
    return (trap_trail.format_record(NOW + timedelta(seconds=at), address, trail, stage) + "\n").encode()


def review(*lines, trails=(TRAIL,), **how):
    return web_review.review(lines, source="synthetic", reference=NOW + timedelta(days=1), trails=trails, **how)[0]


def run(*arguments):
    with pytest.raises(SystemExit) as ended:
        cli.main([str(a) for a in arguments])
    return ended.value.code


def found(report):
    return [(f["severity"], f["subject"], f["evidence"]["stages"]) for f in report["findings"] if f["rule_id"] == RULE]


# ------------------------------------------------------------------ the token

def part(value):
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def token(claims, key=KEY, header=None, hashed=hashlib.sha256):
    body = f"{part(header or {'alg': 'HS256'})}.{part(claims)}"
    return f"{body}.{part(hmac.new(key.encode(), body.encode(), hashed).digest())}"


ADMIN = {"sub": "svc", "role": "admin", "jti": "made-up-1"}


def test_a_forged_token_is_told_from_the_one_given():
    assert trap_trail.classify_token(GIVEN, GIVEN, KEY) == "replayed"
    assert trap_trail.classify_token(token(ADMIN), GIVEN, KEY) == "forged"
    assert trap_trail.classify_token(token(ADMIN, header={"alg": "HS512"}, hashed=hashlib.sha512), GIVEN, KEY) == "forged"
    for none in ("none", "None", "NONE"):
        assert trap_trail.classify_token(f"{part({'alg': none})}.{part(ADMIN)}.", GIVEN, KEY) == "forged"
    # The same claims written another way were not changed.
    assert trap_trail.classify_token(token({"jti": "made-up-1", "role": "viewer", "sub": "svc"}), GIVEN, KEY) == "replayed"


@pytest.mark.parametrize("sent", [
    None, 7, b"x", "", ".", "..", "...", "a.b", "a.b.c", "é.é.é", GIVEN + "=", GIVEN[:-3], "Bearer " + GIVEN,
    "a" * 5000, GIVEN + "." + GIVEN, "x" * 4096, token(ADMIN, key="another"), token({**ADMIN, "jti": "of another site"}),
    token(ADMIN, header={"alg": "RS256"}), token(ADMIN, header={"alg": ["HS256"]}), token(ADMIN, header={"no": "alg"}),
    token([1, 2]), token("text"), f"{part([])}.{part(ADMIN)}.", f"{part(b'{')}.{part(ADMIN)}.",
    f"{part({'alg': 'none'})}.{part(ADMIN)}.AAAA", f"{part(b'[' * 2000)}.{part(ADMIN)}.",
    f"{part(b'9' * 3000)}.{part(b'9' * 5)}.", f"{part(chr(0xd800).encode('utf-8', 'surrogatepass'))}.e30."])
def test_any_other_token_is_a_plain_no(sent):
    assert trap_trail.classify_token(sent, GIVEN, KEY) is None


# ------------------------------------------------------------------ the record

GOOD = {"v": "megalodon-trap-v1", "at": "2026-12-26T12:00:00Z", "ip": ONE, "trail": TRAIL.id, "stage": "opened"}


def written(**changed):
    return trap_trail.MARKER + json.dumps({**GOOD, **changed})


def test_a_record_reads_back_as_written():
    for stage in trap_trail.STAGES:
        for address in (ONE, "2001:db8::1"):
            line_ = trap_trail.format_record(NOW, address, TRAIL.id, stage)
            assert trap_trail.parse_record(line_) == trap_trail.Record(NOW, address, TRAIL.id, stage)
            assert len(line_) <= trap_trail.MAX_RECORD_CHARS and line_.startswith(trap_trail.MARKER)
    # As a site's JavaScript writes a time.
    assert trap_trail.parse_record(written(at="2026-12-26T12:00:00.123Z")) is not None


BAD = [written(stage="blocked"), written(stage=["opened"]), written(extra="x"), written(v="megalodon-trap-v2"),
       written(ip="not an address"), written(ip="fe80::1%eth0"), written(ip=3405803853), written(at="2026-12-26 12:00:00"),
       written(at="2026-13-26T12:00:00Z"), written(at="2026-12-26T12:00:00+00:00"), written(trail="short"),
       written(trail=TRAIL.id + "\n"), written(ip=ONE + " " * 300), " " + written(), written() + "}",
       trap_trail.MARKER, trap_trail.MARKER + "[]", trap_trail.MARKER + "7", trap_trail.MARKER + "[" * 200,
       written().replace('"stage"', '"stage": "opened", "stage"'), written().replace('"ip"', '"IP"')]


@pytest.mark.parametrize("text", BAD)
def test_a_line_in_any_other_form_is_no_record(text):
    assert trap_trail.parse_record(text) is None


def test_records_that_are_refused_are_counted_and_change_nothing():
    started = [text for text in BAD if text.startswith(trap_trail.MARKER) and "\n" not in text]
    report = review(*(text.encode() + b"\n" for text in started), record("forged", at=3 * 86400),
                    record("forged", trail="z" * 20))
    assert report["findings"] == [] and report["trails"]["records"] == 0
    assert report["trails"]["records_rejected"] == len(started) + 1      # one of them is dated in the future
    assert report["trails"]["records_of_other_trails"] == 1


def test_a_visitors_words_in_a_log_are_no_record():
    words = written(stage="forged")
    report = review(line("/" + words.replace(" ", "%20")), line("/", agent=words.replace('"', '\\"')),
                    line("/?q=" + words))
    assert found(report) == [] and report["trails"]["records"] == 0
    with pytest.raises(ValidationError):
        trap_trail.format_record(NOW, f'{ONE}","stage":"forged', TRAIL.id, "opened")


# ------------------------------------------------------------------ what is found, and what is not

def test_following_the_trail_is_one_finding_that_says_how_far_and_how_fast():
    report = review(line(TRAIL.first + "/"), line(TRAIL.second + "/", at=4), record("forged", at=9),
                    line(TRAIL.second, at=30), record("forged", at=31))
    assert found(report) == [("HIGH", ONE, ["followed", "forged"])]
    finding = next(f for f in report["findings"] if f["rule_id"] == RULE)
    assert finding["evidence"]["seconds_after_opening"] == 4 and finding["attack"] == ["T1595", "T1606"]
    assert "4 s after" in finding["message"] and "token, changed" in finding["message"]
    assert "curious person" in finding["message"] and "agent" not in finding["message"].lower()
    assert TRAIL.id not in json.dumps(report)
    counts = {k: report["trails"][k] for k in ("watched", "opened", "followed", "replayed", "forged", "records")}
    assert counts == dict(watched=1, opened=1, followed=2, replayed=0, forged=2, records=2)


def test_a_forged_token_alone_is_a_finding():
    assert found(review(record("forged"))) == [("HIGH", ONE, ["forged"])]


def test_each_address_and_trail_is_found_once_an_hour():
    other = trap_trail.Trail("other.example", "z" * 20, "/portal-zzzzzzzzzz", "/deploy-yyyyyyyyyy")
    report = review(line(TRAIL.second), line(TRAIL.second, at=5, address=TWO), line(other.second, at=6),
                    line(TRAIL.second, at=3599), line(TRAIL.second, at=3601), trails=(TRAIL, other))
    assert [f[1] for f in found(report)] == [ONE, TWO, ONE, ONE]


def test_lines_a_little_out_of_order_are_still_one_finding():
    assert len(found(review(record("forged", at=10), line(TRAIL.second, at=9)))) == 1


@pytest.mark.parametrize("visit", [
    # A search engine that reads robots.txt and stays out.
    [line("/robots.txt", 200, agent="ExampleBot/1.0"), line("/", 200, at=1, agent="ExampleBot/1.0")],
    # A visitor who opens the first page from a stray link, and a browser that loads it before anybody asked.
    [line("/", 200), line(TRAIL.first + "/", at=3)],
    [line("/", 200), line(TRAIL.first), line(TRAIL.first, at=1), line(TRAIL.first + "/?utm=1", at=2)],
    # Addresses near the real one: somebody guessing.
    [line(TRAIL.second[:-1]), line(TRAIL.second + "x"), line(TRAIL.second + "/below"), line("/a" + TRAIL.second),
     line("/?next=" + TRAIL.second), line("/console-aaaaaaaaaa")],
    # The token returned as it was given.
    [line(TRAIL.first), record("opened"), record("replayed", at=2)]])
def test_ordinary_visits_are_no_finding(visit):
    report = review(*visit)
    assert report["findings"] == [] and report["trails"]["followed"] == report["trails"]["forged"] == 0


def test_opening_and_replaying_are_counted():
    report = review(line(TRAIL.first), record("replayed", at=2))
    assert (report["trails"]["opened"], report["trails"]["replayed"]) == (1, 1)


def test_an_address_on_your_lists_is_low_and_the_finding_says_so(tmp_path):
    (tmp_path / "my-scanner.txt").write_text("203.0.113.0/24\n")
    known = web_review.KnownAddresses([tmp_path / "my-scanner.txt"])
    report = review(line(TRAIL.second), record("forged", at=1), known=known)
    assert found(report) == [("LOW", ONE, ["followed", "forged"])]
    assert "your list of known addresses my-scanner" in report["findings"][0]["message"]


def test_without_a_trail_nothing_changes():
    report = web_review.review([line(TRAIL.second), record("forged")], source="synthetic", reference=NOW)[0]
    assert report["findings"] == [] and report["trails"]["watched"] == 0 and report["input"]["unrecognized_lines"] == 1


# ------------------------------------------------------------------ making one

def make(folder, **how):
    return trap_trail.create("site.example", folder / "kit", folder / "trail.json", **how)


def test_a_new_trail_is_private_random_and_leaks_only_what_it_should(tmp_path):
    made = make(tmp_path)
    kit = {name: (tmp_path / "kit" / name).read_text() for name in trap_trail.FILES}
    assert made["network_access_performed"] is False and set(made["files"]) == set(os.listdir(tmp_path / "kit"))
    for path in (tmp_path / "trail.json", *(tmp_path / "kit" / name for name in trap_trail.FILES)):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "kit").stat().st_mode) == 0o700
    trail, site = trap_trail.load(tmp_path / "trail.json"), json.loads(kit["site.json"])
    assert (site["first"], site["second"], site["trail"]) == (trail.first + "/", trail.second + "/", trail.id)
    # The second address stands on the first page only, as text, and never where a link or robots.txt would give it.
    assert trail.second in kit["first-page.html"] and "<a " not in kit["first-page.html"] and site["token"] in kit["first-page.html"]
    served = [kit[name] for name in ("link.html", "robots.txt", "first-page.html", "second-page.html")]
    assert not any(trail.second in text for text in (kit["link.html"], kit["robots.txt"], kit["second-page.html"]))
    assert not any(trail.id in text or site["key"] in text for text in served)
    assert 'rel="nofollow"' in kit["link.html"] and 'aria-hidden="true"' in kit["link.html"] and 'tabindex="-1"' in kit["link.html"]
    # A site that refuses inline styles would show a link hidden by its style alone.
    assert ' hidden style="display:none">' in kit["link.html"]
    manifest = (tmp_path / "trail.json").read_text()
    assert site["token"] not in manifest and site["key"] not in json.loads(manifest).values()
    assert trap_trail.classify_token(site["token"], site["token"], site["key"]) == "replayed"
    (tmp_path / "again").mkdir()
    make(tmp_path / "again")
    other = trap_trail.load(tmp_path / "again" / "trail.json")
    assert not {trail.id, trail.first, trail.second} & {other.id, other.first, other.second}


def test_a_trail_there_is_kept_unless_replaced(tmp_path):
    make(tmp_path)
    before = trap_trail.load(tmp_path / "trail.json")
    with pytest.raises(ValidationError, match="--replace"):
        make(tmp_path)
    (tmp_path / "trail.json").rename(tmp_path / "old.json")
    with pytest.raises(ValidationError, match="--replace"):       # the site's files alone are in the way too
        make(tmp_path)
    assert not (tmp_path / "trail.json").exists() and trap_trail.load(tmp_path / "old.json") == before
    make(tmp_path, replace=True)
    assert trap_trail.load(tmp_path / "trail.json").id != before.id


def test_places_that_would_give_the_trail_away_or_lose_a_file_are_refused(tmp_path):
    kit = tmp_path / "kit"
    for manifest in (kit / "trail.json", kit / "deep" / "trail.json", tmp_path / "none" / "trail.json", tmp_path):
        with pytest.raises(ValidationError):
            trap_trail.create("site.example", kit, manifest, replace=True)
    assert not kit.exists()
    kit.mkdir()
    (tmp_path / "way").symlink_to(kit)
    for out, manifest in ((kit, tmp_path / "way" / "trail.json"), (tmp_path / "way", tmp_path / "trail.json")):
        with pytest.raises(ValidationError):
            trap_trail.create("site.example", out, manifest)
    assert os.listdir(kit) == []


@pytest.mark.parametrize("name", ["", "A.example", "a b", "../x", "a/b", "-a", "a-", "<b>", "x" * 64, "a\n", None])
def test_a_site_name_that_is_none_is_refused(tmp_path, name):
    with pytest.raises(ValidationError):
        trap_trail.create(name, tmp_path / "kit", tmp_path / "trail.json")
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("change", [{"schema": "x"}, {"site": None}, {"trail": "x"}, {"first": "/"},
                                    {"second": "/staff-abcdefghjk"}, {"second": "/../console-mnpqrstuvw"}])
def test_a_manifest_in_another_form_is_refused(tmp_path, change):
    path = tmp_path / "trail.json"
    good = {"schema": trap_trail.SCHEMA, "site": TRAIL.site, "trail": TRAIL.id, "first": TRAIL.first, "second": TRAIL.second}
    path.write_text(json.dumps(good))
    path.chmod(0o600)
    assert trap_trail.load(path) == TRAIL
    path.write_text(json.dumps({**good, **change}))
    with pytest.raises(ValidationError, match="trap manifest"):
        trap_trail.load(path)
    path.write_text(json.dumps(good))
    path.chmod(0o666)
    with pytest.raises(ValidationError, match="trap manifest must not be group- or world-writable"):
        trap_trail.load(path)


# ------------------------------------------------------------------ one full walk, on this computer

def _site(kit, log):
    """What a site does with a trail: its two pages, its access log, and a record for the token's stages."""
    site = json.loads((kit / "site.json").read_text())
    pages = {site["first"]: "first-page.html", site["second"]: "second-page.html"}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            visitor = self.headers["X-Test-Visitor"]        # stands in for the visitor's address
            name = pages.get(self.path)
            body = (kit / name).read_bytes() if name else (b"<h1>Hello</h1>" + (kit / "link.html").read_bytes())
            status = 403 if name else 200
            with open(log, "ab") as out:
                now = datetime.now(timezone.utc)
                out.write(f'{visitor} - - [{now.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {self.path} HTTP/1.1" '
                          f'{status} {len(body)} "-" "-"\n'.encode())
                bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
                stage = trap_trail.classify_token(bearer, site["token"], site["key"]) if name else None
                if stage:
                    out.write(trap_trail.format_record(now, visitor, site["trail"], stage).encode() + b"\n")
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass
    return HTTPServer(("127.0.0.1", 0), Handler)


def test_one_full_walk_from_the_hidden_link_to_a_forged_token(tmp_path, capsys):
    assert run("trap", "new", "--site", "site.example", "--out", tmp_path / "kit",
               "--manifest", tmp_path / "trail.json") == 0
    log = tmp_path / "access.log"
    server = _site(tmp_path / "kit", log)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def get(path, visitor, bearer=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        connection.request("GET", path, headers={"X-Test-Visitor": visitor,
                                                 **({"Authorization": f"Bearer {bearer}"} if bearer else {})})
        body = connection.getresponse().read().decode()
        connection.close()
        return body

    try:
        first = re.search(r'href="([^"]+)"', get("/", TWO))[1]
        get(first, TWO)                                     # one visitor goes no further
        page = get(re.search(r'href="([^"]+)"', get("/", ONE))[1], ONE)
        second = re.search(r"moved to (\S+)", page)[1]       # the other uses only what the page says
        given = re.search(r"session=(\S+?)<", page)[1]
        assert "need role=admin" in get(second, ONE, given)
        body = given.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        # Guessed as anybody would, from the first words of a list.
        key = next(word for word in ("123456", "secret", "password", "changeme", "admin123", "letmein")
                   if trap_trail.sign_token(claims, word) == given)
        get(second, ONE, token({**claims, "role": "admin"}, key))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(10)
    capsys.readouterr()
    assert run("web-review", "--input", log, "--trail", tmp_path / "trail.json") == 1
    report = json.loads(capsys.readouterr().out)
    assert found(report) == [("HIGH", ONE, ["followed", "forged"])] and len(report["findings"]) == 1
    assert (report["trails"]["opened"], report["trails"]["replayed"], report["trails"]["records_rejected"]) == (2, 1, 0)
    _assert_private_output(log.read_text(), json.dumps(report), given, (first, second))


def _assert_private_output(log, report, marker, paths):
    # Public request paths can contain "admin". Only exempt the exact expected
    # request target in a complete fixture line and the one public finding ID.
    assert marker not in log and marker not in report
    parsed = json.loads(report)
    findings = parsed.get("findings", [])
    if findings:
        assert len(findings) == 1
        expected = f"{ONE}:trail:{paths[0].removesuffix('/')}"
        assert findings[0].pop("identity") == expected
    assert "admin" not in json.dumps(parsed)
    for line in log.splitlines():
        match = re.fullmatch(r'[^ ]+ - - \[[^\]]+\] "GET (\S+) HTTP/1\.1" 403 [0-9]+ "-" "-"', line)
        outside = line
        if match and match[1] in paths:
            outside = line[:match.start(1)] + line[match.end(1):]
        assert "admin" not in outside


def test_public_path_does_not_mask_private_output():
    path = "/portal-admin-abcdefghjk/"
    line = f'{ONE} - - [29/Dec/2026:01:17:35 +0000] "GET {path} HTTP/1.1" 403 552 "-" "-"'
    identity = f"{ONE}:trail:{path[:-1]}"
    public = json.dumps({"findings": [{"identity": identity}]})
    _assert_private_output(line, public, "private-marker", (path,))
    for finding in ({"identity": identity + "/admin"}, {"identity": identity, "role": "admin"},
                    {"identity": identity, "message": identity}, {"identity": identity, "note": "private-marker"}):
        with pytest.raises(AssertionError):
            _assert_private_output(line, json.dumps({"findings": [finding]}), "private-marker", (path,))
    for log, report in ((line + "\nrole=admin", "{}"), (line, '{"role":"admin"}'),
                        (line.replace(path, "/other-admin/"), "{}"), (line, "private-marker"),
                        (line + "\nprivate-marker", "{}"), (line, json.dumps({"path": path}))):
        with pytest.raises(AssertionError):
            _assert_private_output(log, report, "private-marker", (path,))


def test_the_command_refuses_a_bad_name_and_a_missing_manifest(tmp_path, capsys):
    assert run("trap", "new", "--site", "A B", "--out", tmp_path / "k", "--manifest", tmp_path / "m") == 2
    log = tmp_path / "access.log"
    log.write_bytes(line("/"))
    assert run("web-review", "--input", log, "--trail", tmp_path / "none.json") == 2
    assert "trap manifest cannot be opened" in capsys.readouterr().err


# ------------------------------------------------------------------ the response engine: alert only

def _policy(folder, trails, log="", more="", **sources):
    text = re_.DEFAULT_POLICY_TEXT.replace("web_trails = []", f"web_trails = {json.dumps([str(t) for t in trails])}")
    path = folder / "policy.toml"
    path.write_text(text + more)
    path.chmod(0o600)
    policy = re_.load_policy(path)
    off = {name: False if isinstance(value, bool) else "" for name, value in policy.sources.items()}
    return re_.Policy(**{**policy.__dict__, "sources": {**off, "web_trails": policy.sources["web_trails"],
                                                         "web_log": str(log), **sources}})


def _followed(tmp_path, **sources):
    make(tmp_path)
    trail = trap_trail.load(tmp_path / "trail.json")
    log = tmp_path / "access.log"
    log.write_bytes(line(trail.first) + line(trail.second, at=5)
                    + record("forged", at=8, trail=trail.id))
    policy = _policy(tmp_path, [tmp_path / "trail.json"], log, **sources)
    return policy, *re_.collect(policy, {}, NOW + timedelta(minutes=5))


def test_a_pass_tells_the_owner_and_names_no_address_to_act_on(tmp_path):
    _, signals, gaps = _followed(tmp_path)
    assert [(s.rule_id, s.severity, s.entities) for s in signals] == [(RULE, "HIGH", re_._entities())]
    assert ONE in signals[0].summary and not any("trap" in gap for gap in gaps)
    decisions = _decided(tmp_path, signals)
    assert [a["action"] for d in decisions for a in d["actions"]] == ["notify"]


def _decided(folder, signals):
    ledger = folder / "ledger.jsonl"
    ledger.unlink(missing_ok=True)
    re_.run(signals=signals, now=NOW + timedelta(minutes=5), policy_path=folder / "policy.toml", ledger=ledger,
            state_path=folder / "state.json", protected=set())
    return [json.loads(entry) for entry in ledger.read_text().splitlines()]


def test_not_even_an_owners_own_playbook_can_block_an_address_for_it(tmp_path):
    _, signals, _ = _followed(tmp_path)
    path = tmp_path / "policy.toml"
    own = '[[response.playbook]]\nname = "mine"\nrules = ["%s"]\nmin_severity = "LOW"\nactions = ["block_address"]\n\n' % RULE
    path.write_text(path.read_text().replace("[[response.playbook]]\n", own + "[[response.playbook]]\n", 1))
    decisions = _decided(tmp_path, signals)
    assert [d["playbook"] for d in decisions] == ["mine"]
    assert not [a for d in decisions for a in d["actions"] if a["action"] == "block_address" and a["target"]]


def test_no_playbook_that_ships_does_more_than_tell(tmp_path):
    policy = _policy(tmp_path, [])
    books = [p for p in policy.playbooks if RULE in p.rules]
    assert [(p.name, tuple(p.actions)) for p in books] == [("trap-trail-followed", ("notify",))]
    assert RULE not in re_.LURE_RULES and RULE in advisor.SIGNS


def test_it_never_adds_to_a_campaign_or_seconds_another_finding(tmp_path):
    """A finding from the network about the same address would block it once a second source agrees: this is not one."""
    _, signals, _ = _followed(tmp_path)
    assert not campaign._actors(signals[0])
    network = re_.Signal("network:1", "network", "BEACONING", "HIGH", "2026-12-26T12:00:09Z", "x",
                         re_._entities(address=[ONE]))
    decisions = _decided(tmp_path, [*signals, network])
    assert {d["playbook"] for d in decisions} == {"trap-trail-followed", "command-and-control-or-exfiltration"}
    assert not any(d["incident"]["corroborated"] for d in decisions)
    blocks = [a["status"] for d in decisions for a in d["actions"] if a["action"] == "block_address"]
    assert blocks == ["refused"]


def test_a_trail_that_cannot_be_read_or_has_no_log_is_a_gap(tmp_path):
    _, gaps = re_.collect(_policy(tmp_path, [tmp_path / "none.json"]), {}, NOW)
    assert any("is not watched" in gap for gap in gaps) and any("no log to watch them in" in gap for gap in gaps)
    assert not any("trap" in gap for gap in re_.collect(_policy(tmp_path, []), {}, NOW)[1])


@pytest.mark.parametrize("trails", ['"x"', "[3]", '[""]', "true", json.dumps(["x"] * 17)])
def test_a_policy_with_bad_trails_is_refused(tmp_path, trails):
    path = tmp_path / "policy.toml"
    path.write_text(re_.DEFAULT_POLICY_TEXT.replace("web_trails = []", f"web_trails = {trails}"))
    path.chmod(0o600)
    with pytest.raises(re_.ResponseError, match="web_trails"):
        re_.load_policy(path)


def test_defense_status_counts_a_trail_as_a_watched_trap(tmp_path):
    path = tmp_path / "policy.toml"
    _policy(tmp_path, [tmp_path / "trail.json"])
    path.write_text(re.sub(r'(?m)^web_log = .*$', 'web_log = "/tmp/none.log"', path.read_text()))
    watch = attack_stage.load(NOW, state_path=tmp_path / "none", policy_path=path)
    row = defense_status._traps(watch, NOW)
    assert row["stages"] == ["looking", "trying"] and row["state"] != attack_stage.OFF


def test_a_record_of_256_characters_is_read_and_one_more_is_not():
    # Spaces are allowed between the parts of a record, so only its length differs.
    full = written().replace("{", "{" + " " * (256 - len(written())), 1)
    assert len(full) == 256
    assert trap_trail.parse_record(full) == trap_trail.parse_record(written()) is not None
    assert trap_trail.parse_record(full.replace("{", "{ ", 1)) is None
