"""Each log format gives the same requests and logins to the same rules.

The lines are shaped as Caddy 2.11, nginx 1.31, Traefik 3.8, HAProxy 3.4 and Dropbear 2026.95 wrote them in containers,
with made-up requests and documentation addresses. IIS's are made from Microsoft's description of the format."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import auth_review, login_watch, web_formats, web_review

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
IP, FORGED = "203.0.113.9", "198.51.100.66"
ATTACK = "/index.php?id=1%27%20UNION%20SELECT%201,2,3--%20-"
SECRETS = ("PLANTEDCOOKIE", "PLANTEDAUTH", "PLANTEDTOKEN")


def caddy(path, status=200, at=0, ip=IP, method="GET", **more):
    headers = {"Cookie": ["sid=PLANTEDCOOKIE"], "Authorization": ["Bearer PLANTEDAUTH"], "X-Forwarded-For": [FORGED]}
    return json.dumps(dict(level="info", ts=NOW.timestamp() + at + 0.25, logger="http.log.access.log0",
                           msg="handled request", request=dict(remote_ip=ip, remote_port="47084", client_ip=ip,
                                                               proto="HTTP/2.0", method=method, host="site.test",
                                                               uri=path, headers=headers),
                           bytes_read=0, user_id="", duration=0.0001, size=2, status=status, **more),
                      separators=(",", ":"))


def nginx(path, status=200, at=0, ip=IP, method="GET", kind=0):
    when = NOW + timedelta(seconds=at)
    first = [dict(time_iso8601=when.isoformat(), request_method=method, request_uri=path),
             dict(time_local=when.strftime("%d/%b/%Y:%H:%M:%S +0000"), request=f"{method} {path} HTTP/1.1"),
             dict(msec=round(when.timestamp() + 0.123, 3), request=f"{method} {path} HTTP/1.1")][kind]
    return json.dumps(dict(first, remote_addr=ip, status=str(status), body_bytes_sent="154",
                           http_x_forwarded_for=FORGED, http_cookie="sid=PLANTEDCOOKIE",
                           http_authorization="Bearer PLANTEDAUTH"))


def traefik(path, status=200, at=0, ip=IP, method="GET"):
    when = (NOW + timedelta(seconds=at)).strftime("%Y-%m-%dT%H:%M:%S.832299425Z")
    # An entry point told to accept forwarded headers from anybody puts the visitor's own claim in ClientHost.
    return json.dumps({"ClientAddr": f"[{ip}]:45470" if ":" in ip else f"{ip}:45470", "ClientHost": FORGED,
                       "ClientPort": "45470", "DownstreamContentSize": 154, "DownstreamStatus": status,
                       "RequestMethod": method, "RequestPath": path, "StartUTC": when, "level": "info", "msg": "",
                       "time": when, "request_Cookie": "sid=PLANTEDCOOKIE", "request_Authorization": "PLANTEDAUTH"})


def haproxy(path, status=200, at=0, ip=IP, method="GET", kind=0):
    # HAProxy writes this machine's own time, and a `"` or `#` as #22 and #23.
    when = (NOW + timedelta(seconds=at)).astimezone()
    path = path.replace("#", "#23").replace('"', "#22")
    before = ["", "<142>Dec 28 12:00:00 lb haproxy[9]: ", "Dec 28 12:00:00 lb haproxy[9]: ",
              "<150>1 2026-12-28T12:00:00.770478+00:00 - haproxy 9 - - "][kind]
    return (f'{before}{ip}:59736 [{when.strftime("%d/%b/%Y:%H:%M:%S")}.769] web~ b/s1 0/0/0/0/+5 {status} +285 - - ---- '
            f'1/1/0/0/0 0/0 {{te#22st\\x|sid=PLANTEDCOOKIE|{FORGED}}} "{method} {path} HTTP/1.1"')


def vhost(path, status=200, at=0, ip=IP, method="GET"):
    when = (NOW + timedelta(seconds=at)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'cafe.de:443 {ip} - - [{when}] "{method} {path} HTTP/1.1" {status} 150 "-" "probe"'


IIS_HEAD = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", "#Date: 2026-12-28 12:00:00",
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
            "cs(Cookie) sc-status sc-substatus sc-win32-status time-taken X-Forwarded-For"]


def iis(path, status=200, at=0, ip=IP, method="GET"):
    stem, _, query = path.partition("?")
    when = (NOW + timedelta(seconds=at)).strftime("%Y-%m-%d %H:%M:%S")
    return (f"{when} 192.0.2.5 {method} {stem} {query or '-'} 443 - {ip} probe sid=PLANTEDCOOKIE {status} 0 0 5 "
            f"{FORGED}")


FORMATS = {
    "vhost_combined": (vhost, "vhost_combined", []),
    "caddy": (caddy, "Caddy JSON", []),
    **{f"nginx{kind}": (lambda *a, kind=kind, **k: nginx(*a, kind=kind, **k), "nginx JSON", []) for kind in range(3)},
    "traefik": (traefik, "Traefik JSON", []),
    **{f"haproxy{kind}": (lambda *a, kind=kind, **k: haproxy(*a, kind=kind, **k), "HAProxy httplog", [])
       for kind in range(4)},
    "iis": (iis, "IIS W3C", IIS_HEAD),
}
every_format = pytest.mark.parametrize("name", FORMATS)


def web(lines, **how):
    return web_review.review([line.encode() + b"\n" for line in lines], source="synthetic",
                             reference=NOW + timedelta(hours=1), **how)[0]


def found(report):
    return [(f["rule_id"], f["severity"], f["subject"]) for f in report["findings"]]


@every_format
def test_an_attack_is_found_and_the_format_is_shown(name):
    make, shown, head = FORMATS[name]
    report = web([*head, make(ATTACK, 404)])
    assert found(report) == [("WEB_ATTACK_SENT", "MEDIUM", IP)]
    assert report["formats"] == {shown: 1} and report["not_understood"] is None
    assert report["window"]["start"].startswith("2026-12-28T12:00:00")


@every_format
def test_the_rules_say_what_they_say_of_the_same_visits_in_combined(name):
    def visits(make):
        return ([make(f"/no{n}", 404, at=n) for n in range(45)]
                + [make("/login", 401, at=100 + n, method="POST") for n in range(30)]
                + [make("/login", 302, at=131, method="POST"), make('/q?a="x"&b=<script>alert(1)</script>', 200, at=140)]
                + [make(f"/api/orders/{n}", 200, at=150 + n) for n in range(45)])

    def combined(*args, **more):
        return vhost(*args, **more).partition(" ")[2].replace('a="x"', 'a=\\"x\\"')
    make, _, head = FORMATS[name]
    if name == "vhost_combined":
        def make(*args, **more):
            return "site.test:80 " + combined(*args, **more)
    expected, got = web(visits(combined)), web(head + visits(make))
    assert len(expected["findings"]) >= 4
    assert sorted(found(got)) == sorted(found(expected))


@every_format
def test_ordinary_visits_give_nothing(name):
    make, _, head = FORMATS[name]
    report = web(head + [make(page, 200, at=n) for n, page in enumerate(["/", "/about", "/style.css", "/blog?page=2"])])
    assert report["findings"] == [] and report["not_understood"] is None and report["input"]["requests"] == 4


@every_format
def test_broken_lines_are_counted_and_do_not_stop_the_review(name):
    make, _, head = FORMATS[name]
    good = make("/x", 200)
    broken = [good[:len(good) // 3], good[:len(good) // 2], good.replace("2026", "20x6").replace("1798", "x")]
    report = web(head + [good] * 10 + broken + [make(ATTACK, 404, at=5)])
    assert found(report) == [("WEB_ATTACK_SENT", "MEDIUM", IP)]
    assert report["input"]["requests"] == 11
    assert "not understood" in web(head + broken[:2] * 5)["not_understood"]


@every_format
def test_the_address_is_the_servers_own_and_no_secret_is_repeated(name):
    make, _, head = FORMATS[name]
    lines = head + [make(ATTACK + "&token=PLANTEDTOKEN", 404)] + \
        [make(f"/no{n}?token=PLANTEDTOKEN", 404, at=n) for n in range(45)]
    text = json.dumps(web(lines))
    assert IP in text and FORGED not in text
    assert not any(secret in text for secret in SECRETS)


@every_format
def test_ipv6(name):
    make, _, head = FORMATS[name]
    assert found(web([*head, make(ATTACK, 404, ip="2001:db8::9")])) == [("WEB_ATTACK_SENT", "MEDIUM", "2001:db8::9")]


# ------------------------------------------------------------------ JSON

def test_nginx_json_without_escape_json_is_read_too():
    """nginx's default escaping writes a quote as \\x22, which is no JSON. Every scanner sends quotes."""
    line = ('{"time_local":"28/Dec/2026:12:00:00 +0000","remote_addr":"203.0.113.9",'
            r'"request":"GET /q?a=\x22x\x22\x5Cy&b=<script>alert(1)</script> HTTP/1.1","status":404}')
    assert found(web([line])) == [("WEB_ATTACK_SENT", "MEDIUM", IP)]


def test_a_name_written_twice_is_not_read():
    """With `escape=none` a visitor can close the string and write an address of their own."""
    line = nginx("/x").replace('"status"', f'"remote_addr": "{FORGED}", "status"')
    report = web([line] * 3)
    assert report["input"]["requests"] == 0 and "not understood" in report["not_understood"]


def test_caddys_other_messages_are_not_requests_and_not_another_format():
    other = '{"level":"info","ts":1798459200.1,"logger":"tls","msg":"cleaning storage unit"}'
    assert web([other] * 9 + [caddy("/")])["not_understood"] is None
    assert "none is a request" in web([other] * 9)["not_understood"]


@pytest.mark.parametrize("stamp", ["2026-12-28T12:00:00Z", "28/Dec/2026:12:00:00 +0000", 1798459200000.5,
                                   1798459200000000000, "1798459200.5"])
def test_caddys_times(stamp):
    line = json.loads(caddy(ATTACK))
    line["ts"] = stamp
    assert web([json.dumps(line)])["window"]["start"].startswith("2026-12-28T12:00:00")


@pytest.mark.parametrize("stamp", ["2026/12/28 12:00:00", "2026-12-28T12:00:00", None, True, -1, 1e300, "9" * 400, [], {}])
def test_a_time_that_cannot_be_placed_leaves_the_request_unread(stamp):
    line = json.loads(caddy(ATTACK))
    line["ts"] = stamp
    report = web([json.dumps(line)])
    assert report["findings"] == [] and "not understood" in report["not_understood"]


def test_a_visitors_long_headers_cannot_hide_their_request():
    def padded(size):
        line = json.loads(caddy(ATTACK))
        line["request"]["headers"]["X-Long"] = ["a" * size]
        return json.dumps(line)
    assert found(web([padded(30_000)])) == [("WEB_ATTACK_SENT", "MEDIUM", IP)]
    assert "not understood" in web([padded(70_000)])["not_understood"]


@pytest.mark.parametrize("line", ["{" * 5000, "[" * 5000, '{"a":' * 3000, "{}", "[]", '{"request":{"uri":1}}',
                                  '{"request":{"uri":"/","method":["GET"]}}', '{"RequestPath":{},"ClientAddr":5}',
                                  '{"remote_addr":7,"request":[]}', '{"ts":' + "9" * 6000 + "}"])
def test_odd_json_is_no_request(line):
    assert web([line])["input"]["requests"] == 0


def test_a_new_line_in_a_json_address_stays_out_of_what_is_shown():
    line = caddy("/a\nfake\x1b[2Jline\ud800", 404)
    read = web_formats.FormatReader().read(line)
    assert read.line.target == "/a%0Afake%1B[2Jline?"


# ------------------------------------------------------------------ HAProxy and IIS

def test_a_line_haproxy_cut_short_is_still_read():
    """HAProxy ends a line at 1,024 characters by default, so a long address loses its closing quote."""
    line = haproxy(ATTACK + "&x=" + "A" * 900, 404)[:1000]
    assert not line.endswith('"') and found(web([line])) == [("WEB_ATTACK_SENT", "MEDIUM", IP)]


def test_what_scanners_leave_in_haproxys_log_is_not_another_format():
    lines = [haproxy("/").partition('"')[0] + '"<BADREQ>"',
             f"Dec 28 12:00:00 lb haproxy[9]: {IP}:1234 [28/Dec/2026:12:00:00.123] web/1: SSL handshake failure"]
    assert web(lines * 9)["not_understood"] is None


def test_iis_columns_are_taken_from_the_heading_and_can_change():
    lines = ["#Fields: time date c-ip cs-method cs-uri-stem sc-status", f"12:00:00 2026-12-28 {IP} GET /a 404",
             "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip",
             f"2026-12-28 12:00:01 GET /index.php {ATTACK.partition('?')[2]} {IP}"]
    report = web(lines)
    assert report["input"]["requests"] == 2 and found(report) == [("WEB_ATTACK_SENT", "MEDIUM", IP)]


def test_iis_without_the_visitors_address_is_not_read():
    lines = ["#Fields: date time cs-method cs-uri-stem sc-status", "2026-12-28 12:00:00 GET /a 404"]
    assert "not understood" in web(lines)["not_understood"]


def test_two_formats_in_one_log_are_both_shown():
    assert web([caddy("/"), vhost("/"), nginx("/")])["formats"] == \
        {"Caddy JSON": 1, "nginx JSON": 1, "vhost_combined": 1}


# ------------------------------------------------------------------ logins

def syslog(kind, message, n=0, program="sshd"):
    clock = f"11:{n // 60:02d}:{n % 60:02d}"
    return {
        "classic": f"Dec 28 {clock} h {program}[{100 + n}]: {message}",
        "busybox": f"Dec 28 {clock} h auth.info {program}[{100 + n}]: {message}",
        "rfc5424": f"<38>1 2026-12-28T{clock}.123Z h {program} {100 + n} - - {message}",
        "rfc5424_bare": f"1 2026-12-28T{clock}+00:00 h {program} {100 + n} ID47 "
                        f'[a@32473 b="x \\"] y" c="\\\\"][d@1 e=""] \ufeff{message}',
    }[kind]


def auth(lines):
    return auth_review.review([(line + "\n").encode() for line in lines], source="synthetic", reference=NOW,
                              zone=timezone.utc)[0]


KINDS = ("classic", "busybox", "rfc5424", "rfc5424_bare")
SSH = (lambda user: f"Failed password for {user} from {IP} port 4242 ssh2",
       lambda user: f"Accepted password for {user} from {IP} port 4242 ssh2")
DROPBEAR = (lambda user: f"Bad password attempt for '{user}' from {IP}:4242",
            lambda user: f"Password auth succeeded for '{user}' from {IP}:4242")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("program, words", [("sshd", SSH), ("dropbear", DROPBEAR)])
def test_a_login_after_many_refusals_is_found(kind, program, words):
    refused, let_in = words
    lines = [syslog(kind, refused("root"), n, program) for n in range(10)] + [syslog(kind, let_in("root"), 20, program)]
    report = auth(lines)
    assert report["not_understood"] is None
    assert {(f["rule_id"], f["severity"]) for f in report["findings"]} == \
        {("AUTH_SUCCESS_AFTER_FAILURES", "CRITICAL"), ("AUTH_FAILURE_BURST", "HIGH")}


@pytest.mark.parametrize("kind", KINDS)
def test_an_ordinary_login_gives_no_finding(kind):
    report = auth([syslog(kind, SSH[1]("ann")), syslog(kind, DROPBEAR[1]("ann"), 5, "dropbear")])
    assert report["findings"] == [] and report["not_understood"] is None


def test_dropbears_unknown_names_count_as_refusals():
    lines = [syslog("classic", f"Login attempt for nonexistent user from {IP}:{4000 + n}", n, "dropbear")
             for n in range(10)]
    assert [f["rule_id"] for f in auth(lines)["findings"]] == ["AUTH_FAILURE_BURST"]


@pytest.mark.parametrize("message", [
    f"Password auth succeeded for 'root' from {IP}:4242, extra auth required",
    f"Pubkey auth bad signature for 'root' with key SHA256:AAAA from {IP}:4242",
    f"Exit before auth from <{IP}:4242>: (user 'root', 11 fails): Max auth tries reached - user 'root'",
    f"Child connection from {IP}:4242"])
def test_what_dropbear_did_not_let_in_is_no_login(message):
    assert auth_review.dropbear_login(message) is None


def test_logins_check_reads_dropbear_and_rfc_5424():
    lines = [syslog("rfc5424", f"Pubkey auth succeeded for 'ann' with ssh-ed25519 key SHA256:AbC/9+ from {IP}:4", 0,
                    "dropbear"), syslog("busybox", DROPBEAR[1]("bob"), 1, "dropbear")]
    events = login_watch.events_from_lines(lines, reference=NOW)
    assert [(e["user"], e["source"], e["method"], e["key"]) for e in events] == \
        [("ann", IP, "publickey", "SHA256:AbC/9+"), ("bob", IP, "password", None)]


@pytest.mark.parametrize("line", ["<38>1 2026-12-28T11:00:00Z h sshd 1 - [a b=\"x] m", "<38>1 2026-13-45T11:00:00Z h p 1 - - m",
                                  "<38>1 - h p 1 - - m", "<38>2 2026-12-28T11:00:00Z h p 1 - - m",
                                  "<38>1 2026-12-28T11:00:00Z h p 1 - " + '[a b="' + "\\" * 3999])
def test_a_broken_rfc_5424_line_says_so(line):
    assert "not understood" in auth([line] * 3)["not_understood"]


def test_caddy_peer_and_private_query():
    row = json.loads(caddy('/fixture?token=PLANTEDTOKEN'))
    row['request']['client_ip'] = FORGED
    report = web([json.dumps(row)], lure_pages=['/fixture'])
    assert report['findings'][0]['subject'] == IP
    assert 'PLANTEDTOKEN' not in json.dumps(report)
    del row['request']['remote_ip']
    missing = web([json.dumps(row)], lure_pages=['/fixture'])
    assert not missing['findings'] and missing['not_understood']


def test_a_scanners_broken_requests_do_not_make_a_log_look_unread():
    probe = json.loads(nginx("/"))
    for name in ("request_method", "request_uri"):
        probe.pop(name, None)
    probe.update(request="\x16\x03\x01", status=400)
    quiet = web([nginx("/", at=n) for n in range(3)] + [json.dumps(probe)] * 5)
    assert quiet["not_understood"] is None and not quiet["findings"]
    del probe["request"]
    probe.update(request="GET / HTTP/1.1", remote_addr=None)
    assert web([nginx("/", at=n) for n in range(3)] + [json.dumps(probe)] * 5)["not_understood"]


def test_a_log_without_the_request_method_says_it_was_not_read():
    """A server can be set to leave a field out. A method that is there but broken is a visitor's, and stays quiet."""
    no_caddy, no_traefik = json.loads(caddy("/fixture")), json.loads(traefik("/fixture"))
    del no_caddy["request"]["method"], no_traefik["RequestMethod"]
    for row in (no_caddy, no_traefik, {"request": {"uri": "/private-marker"}}):
        report = web([json.dumps(row)] * 40, lure_pages=["/fixture"])
        assert "not understood" in report["not_understood"] and not report["findings"]
        assert report["input"]["unrecognized_lines"] == 40 and "private-marker" not in json.dumps(report)
    mixed = web([caddy("/")] * 3 + [json.dumps(no_caddy)] * 5)
    assert "only partly understood" in mixed["not_understood"]
    no_caddy["request"]["method"] = ""
    assert web([caddy("/")] * 3 + [json.dumps(no_caddy)] * 5)["not_understood"] is None
