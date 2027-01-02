"""Addresses ARTEX 0.7.3 waits at to be called back: looked up from here, and sent to a web server here.

Every code is made up, and every name is under a reserved one. The form is from ARTEX's published behaviour.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from megalodon import attack_stage, response_engine as engine, timeline, web_attack, web_review
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector
from tests.test_attack_stage import HOST
from tests.test_attack_stage import home as _home
from tests.test_attack_stage import run
from tests.test_oast_callback import hello, oast, query

home = _home
CODE = "0123456789abcdef" * 2
SERVER = "waiting.example"
NAME = f"oob-{CODE}.{SERVER}"
PAGE = f"http://{SERVER}/oob/oob_{CODE}"
VISITOR = "203.0.113.77"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
NAMES = ThreatDetectionSettings(dns_names=True, tls_fingerprints=True)


def line(target="/", referrer="-", agent="-", *, at=0, address=VISITOR, status=200):
    when = (NOW + timedelta(seconds=at)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{address} - - [{when}] "GET {target} HTTP/1.1" {status} 64 "{referrer}" "{agent}"\n'.encode()


def review(*lines):
    return web_review.review(lines, source="synthetic", reference=NOW + timedelta(hours=6))[0]


def sent(report):
    return [f for f in report["findings"] if f["evidence"].get("kinds") == ["call-home"]]


def kept_out(value):
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return CODE not in text and SERVER not in text


# ------------------------------------------------------------------ going out

@pytest.mark.parametrize("event, source", [(query(NAME), "dns_query"), (query(NAME.upper() + "."), "dns_query"),
                                           (hello(NAME), "tls_sni")])
def test_a_call_home_from_this_network_is_high_and_keeps_neither_code_nor_server(event, source):
    results = ThreatDetector(NAMES).analyze(event)
    [found] = oast(results)
    assert found.severity == "HIGH" and found.evidence["name_source"] == source
    assert found.evidence["name_form"] == "call-home" and "A test of your own looks the same" in found.message
    # DGA_DOMAIN would show the whole name beside it.
    assert "DGA_DOMAIN" not in {r.rule_id for r in results}
    assert all(kept_out(r.message) and kept_out(r.evidence) for r in results)


@pytest.mark.parametrize("name", [f"oob-{CODE[:-1]}.{SERVER}", f"oob-{CODE}0.{SERVER}", f"a.oob-{CODE}.{SERVER}",
                                  f"xoob-{CODE}.{SERVER}", f"oob-{'g' * 32}.{SERVER}", f"oob-{CODE}", "oob.example"])
def test_any_other_name_is_no_call_home(name):
    assert oast(ThreatDetector(NAMES).analyze(query(name))) == []


def test_names_are_read_only_when_they_are_turned_on():
    assert oast(ThreatDetector(ThreatDetectionSettings()).analyze(query(NAME))) == []


# ------------------------------------------------------------------ coming in

@pytest.mark.parametrize("server", ["waiting.test", "a.b", "203-0-113-9.example"])
@pytest.mark.parametrize("status", [200, 403])
def test_an_address_written_plainly_in_the_path_keeps_no_server(server, status):
    target = f"/fetch/http://{server}/oob/oob_{CODE}"
    report = review(*(line(f"{target}?id={n}%27%20or%20%271%27=%271", at=n, status=status) for n in range(60)))
    assert sent(report)[0]["evidence"]["page"] == web_attack.WITH_A_CODE
    assert server not in json.dumps(report) and CODE not in json.dumps(report)


@pytest.mark.parametrize("request_line, where", [
    (line(f"/go?url={PAGE}"), "query"), (line(f"/go?next={quote(PAGE, safe='')}"), "query"),
    (line(f"/go?q={quote(quote(f'//{NAME}/x', safe=''), safe='')}"), "query"),
    (line(f"/fetch/{quote(PAGE, safe='')}"), "path"), (line(f"/oob/oob_{CODE}"), "path"),
    (line(agent=f"Mozilla/5.0 {PAGE}"), "browser label"), (line(referrer=f"https://{NAME}/"), "referrer"),
    (line(f"/go?url={PAGE}", referrer=PAGE, agent=rf"() {{ :; }}; \x22curl {NAME}\x22"), "query, referrer, browser label"),
])
def test_an_address_to_call_home_at_is_an_attack_that_was_sent(request_line, where):
    report = review(request_line)
    [found] = sent(report)
    assert (found["rule_id"], found["severity"], found["evidence"]["where"]) == ("WEB_ATTACK_SENT", "MEDIUM", where)
    assert "does not show whether it worked" in found["message"] and "test of your own" in found["message"]
    assert kept_out(report)


@pytest.mark.parametrize("target", ["/oob/", "/oob/help", "/oob/oob_", f"/oob/oob_{CODE[:-1]}", f"/oob/oob_{CODE}0",
                                    "/go?url=https://shop.example/basket", f"/go?url=//oob-{CODE[:-1]}.{SERVER}",
                                    f"/go?url=//x.oob-{CODE}.{SERVER}", f"/file/{CODE}"])
def test_an_ordinary_address_is_quiet(target):
    assert sent(review(line(target))) == []


def test_it_is_said_once_an_hour_and_hides_no_other_attack():
    report = review(*(line(f"/go?url={PAGE}", at=n) for n in range(3)), line("/item?id=1%27%20or%20%271%27=%271", at=5))
    assert len(sent(report)) == 1 and len(report["findings"]) == 2


def test_the_code_stays_out_of_what_other_findings_show():
    lines = [line(f"/{n}/{PAGE}", status=404, at=n) for n in range(200)]
    lines += [line(f"/x/{PAGE}?name{n}=1", at=200 + n) for n in range(60)]
    report = review(*lines)
    assert {"WEB_PATH_SCAN", "WEB_PARAM_SCAN"} <= {f["rule_id"] for f in report["findings"]} and kept_out(report)


@pytest.mark.parametrize("row", [
    dict(ts=NOW.timestamp(), status=200, size=3, request=dict(remote_ip=VISITOR, method="GET", uri="/",
                                                              headers={"User-Agent": [f"x {PAGE}"]})),
    {"StartUTC": NOW.isoformat(), "ClientAddr": f"{VISITOR}:4000", "RequestMethod": "GET", "RequestPath": "/",
     "DownstreamStatus": 200, "request_User-Agent": PAGE},
    dict(remote_addr=VISITOR, time_iso8601=NOW.isoformat(), request="GET / HTTP/1.1", status="200", http_referer=PAGE),
])
def test_json_logs_are_searched_where_they_hold_those_headers(row):
    report = review(json.dumps(row).encode() + b"\n")
    assert len(sent(report)) == 1 and kept_out(report)


def test_an_iis_log_is_searched_too():
    report = review(b"#Fields: date time c-ip cs-method cs-uri-stem cs(User-Agent) cs(Referer) sc-status\n",
                    f"2026-12-26 12:00:00 {VISITOR} GET / curl+{PAGE} - 200\n".encode())
    assert [f["evidence"]["where"] for f in sent(report)] == ["browser label"]


def test_it_is_quick_on_text_made_to_be_slow():
    for text in ("oob-" * 16_000, "/oob/oob_" * 7_000, "%25" * 20_000):
        assert not web_attack.calls_home(text)


# ------------------------------------------------------------------ both, and what they may set off

def looked_up(at, src="192.168.1.10"):
    [found] = oast(ThreatDetector(NAMES).analyze(query(NAME, src=src)))
    row = (1, at.isoformat(), found.rule_id, found.severity, src, "192.168.1.1", found.message,
           json.dumps(dict(found.evidence)))
    return engine._detection_signal(f"network:{at:%M%S}", row)


def asked(at=0, address=VISITOR):
    [signal], _ = engine.web_signals(review(line(f"/go?url={PAGE}", at=at, address=address)), None, {},
                                     "/var/log/nginx/access.log")
    return signal


@pytest.mark.parametrize("seconds, said", [(0, "An attempt, then a call home"), (600, "An attempt, then a call home"),
                                           (-5, "only after it has answered"), (601, None), (-601, None)])
def test_an_attempt_and_a_call_home_within_ten_minutes_are_said_on_both(home, seconds, said):
    at = NOW + timedelta(seconds=seconds)
    run([asked(), looked_up(at)], max(at, NOW))
    rows = {r["rules"][0]: r for r in timeline.incidents(now=NOW + timedelta(hours=1))["incidents"]}
    assert set(rows) == {"WEB_ATTACK_SENT", "OAST_CALLBACK"}
    for rule, other in (("WEB_ATTACK_SENT", "OAST_CALLBACK"), ("OAST_CALLBACK", "WEB_ATTACK_SENT")):
        near = rows[rule]["stage"]["near"]
        if said is None:
            assert near == []
        else:
            assert [n["incident"] for n in near] == [rows[other]["incident"]] and said in near[0]["text"]
            assert "not compared" in near[0]["text"] and "the same test" in near[0]["text"]
    assert kept_out(timeline.events())


def test_another_attack_or_another_testing_service_is_not_paired():
    events = [dict(rule_id="WEB_ATTACK_SENT", incident="a", at=NOW.isoformat()),
              dict(rule_id="OAST_CALLBACK", incident="b", at=NOW.isoformat(), category="call-home")]
    assert attack_stage.nearby(events) == {}
    events[0]["category"], events[1]["category"] = "call-home", ""
    assert attack_stage.nearby(events) == {}


def test_a_flood_of_both_stays_small_and_quick():
    events = [dict(rule_id=rule, incident=f"{rule}{n}", at=NOW.isoformat(), category="call-home")
              for n in range(5_000) for rule in ("WEB_ATTACK_SENT", "OAST_CALLBACK")]
    hints = attack_stage.nearby(events)
    assert len(hints) == 10_000 and all(len(h) == attack_stage.MAX_NEAR for h in hints.values())


@pytest.mark.parametrize("linked", [False, True])
def test_an_incoming_code_links_no_address_so_it_blocks_nobody_and_backs_nothing(home, linked):
    """The sender is the same address the lookup came from. Linked, it would be the second source, and block it."""
    signal = asked(address="198.51.100.20")
    assert not any(signal.entities.values()) and signal.category == "call-home" and "198.51.100.20" in signal.summary
    if linked:
        signal = replace(signal, entities=engine._entities(address=["198.51.100.20"]))
    run([signal, looked_up(NOW, src="198.51.100.20")], NOW + timedelta(seconds=30))
    decisions = [json.loads(one) for one in Path(engine.DEFAULT_LEDGER).expanduser().read_text().splitlines()]
    [block] = [a for d in decisions for a in d["actions"] if a["action"] == "block_address"]
    # What speaks for blocking it. A reserved address is refused whatever speaks for it.
    assert [o["source"] for o in block["support"]["observations"]] == ["network"] + ["web"] * linked
    assert block["status"] == "refused" and not any(d["signal"]["rule_id"] == "WEB_ATTACK_SENT" for d in decisions)
    assert bool(json.loads(Path(engine.DEFAULT_STATE).expanduser().read_text())["campaigns"]
                .get("198.51.100.20", {}).get("attempts", [[]])[1:]) is linked


def test_a_call_home_around_a_file_that_came_back_adds_no_reason_to_block(home):
    """Both are said, and the decisions are the ones made for the same findings without the hints or the link."""
    address, shell = "198.51.100.20", "/var/www/html/uploads/x.php"
    for hour in range(3):
        at = NOW + timedelta(hours=hour)
        signals = engine.path_signals(dict(checked_at=at.isoformat(), findings=[
            dict(rule_id="SCRIPT_IN_UPLOAD_FOLDER", severity="HIGH", path=shell)]), "webroot", "path")
        signals += [replace(s, key=f"{s.key}:{hour}") for s in (asked(hour * 3600, address), looked_up(at, src=address))]
        engine.run(signals=[] if hour == 1 else signals, now=at, protected={HOST}, internal=(), looked=("webroot",))
    rows = timeline.incidents(now=NOW + timedelta(hours=3))["incidents"]
    links = [link for row in rows for link in row["returns"]["links"]]
    assert [k["how"] for k in links if k["value"] == shell] == ["removed_and_back"]
    assert all(row["stage"]["near"] for row in rows if "WEB_ATTACK_SENT" in row["rules"])
    decisions = [json.loads(one) for one in Path(engine.DEFAULT_LEDGER).expanduser().read_text().splitlines()]
    assert sorted(d["signal"]["rule_id"] for d in decisions) == ["OAST_CALLBACK"] * 2 + ["SCRIPT_IN_UPLOAD_FOLDER"]
    blocks = [a for d in decisions for a in d["actions"] if a["action"] == "block_address"]
    assert {a["target"] for a in blocks} == {address}
    assert {o["source"] for a in blocks for o in a["support"]["observations"]} == {"network"}
