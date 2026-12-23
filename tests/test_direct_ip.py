"""DIRECT_IP_CONNECT: a connection to a public address that no visible DNS answer named.

Implants often call a hard-coded address and skip DNS. With DNS names opted in, the threat detector learns every
address that captured DNS responses name, and reports a host that uses visible DNS connecting somewhere none of
them named. All traffic here is synthetic; addresses in 8.8.x.7 stand in for public hosts and no traffic was sent to them.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from megalodon.capture import _jsonl_event, _scapy_dns_answers
from megalodon.config import load_settings
from megalodon.models import MAX_DNS_ANSWERS, PacketEvent
from megalodon.rule_catalog import BY_ID
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector
from megalodon.validation import ValidationError

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
HOST, OTHER, RESOLVER = "192.168.1.50", "192.168.1.51", "192.168.1.1"
NAMED, UNNAMED = "8.8.100.7", "8.8.200.7"
HOUR = 3600


def answer(at, addresses, *, client=HOST):
    return PacketEvent(T0 + timedelta(seconds=at), RESOLVER, client, "DNS", src_port=53, dst_port=53000,
                       dns_answers=tuple(addresses), byte_count=120)


def query(at, *, src=HOST, name="www.example.com"):
    return PacketEvent(T0 + timedelta(seconds=at), src, RESOLVER, "DNS", src_port=53000, dst_port=53,
                       dns_query_name=name, dns_query_length=len(name), byte_count=80)


def connect(at, dst, *, src=HOST, port=443, flags=frozenset({"SYN"})):
    return PacketEvent(T0 + timedelta(seconds=at), src, dst, "TCP", src_port=50000, dst_port=port,
                       tcp_flags=frozenset(flags), byte_count=60)


def direct(detector, events):
    return [item for event in events for item in detector.analyze(event) if item.rule_id == "DIRECT_IP_CONNECT"]


def learned(**settings):
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=True, **settings))
    assert direct(detector, [answer(0, [NAMED]), query(HOUR + 10), answer(HOUR + 11, [NAMED])]) == []
    return detector


def test_a_connection_to_an_address_no_answer_named_is_reported():
    detector = learned()
    assert direct(detector, [connect(HOUR + 12, NAMED)]) == []
    found = direct(detector, [connect(HOUR + 20, UNNAMED, port=8080)])
    assert len(found) == 1
    finding = found[0]
    assert finding.rule_id == "DIRECT_IP_CONNECT"
    assert (finding.src_ip, finding.dst_ip, finding.severity) == (HOST, UNNAMED, "LOW")
    assert finding.evidence["response_target"] == UNNAMED and finding.evidence["port"] == 8080
    assert finding.evidence["seconds_since_source_query"] == 10
    assert "no DNS answer seen here named" in finding.message
    # One report per pair within the cooldown.
    assert direct(detector, [connect(HOUR + 30, UNNAMED, port=8080)]) == []


def test_nothing_is_reported_while_learning_or_without_visible_dns():
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=True))
    assert direct(detector, [connect(0, UNNAMED)]) == []                       # no answers seen yet
    assert direct(detector, [answer(10, [NAMED]), query(20), connect(30, UNNAMED)]) == []   # still learning
    # After learning, but answers have stopped (DNS moved to an encrypted path): quiet.
    assert direct(detector, [query(3 * HOUR), connect(3 * HOUR + 1, UNNAMED)]) == []


def test_a_host_whose_lookups_are_not_seen_is_not_judged():
    detector = learned()
    # OTHER never sent a visible query (DNS over HTTPS, or a resolver on another path).
    assert direct(detector, [connect(HOUR + 20, UNNAMED, src=OTHER)]) == []
    # HOST's last query is too old.
    assert direct(detector, [answer(3 * HOUR, [NAMED], client=OTHER), connect(3 * HOUR + 20, UNNAMED)]) == []


def test_resolvers_internal_destinations_replies_and_flows_are_left_alone():
    detector = learned()
    at = HOUR + 20
    quiet = [
        connect(at, "9.9.9.9", port=853),                          # DNS over TLS to a public resolver
        connect(at, "1.1.1.1", port=443),                          # DNS over HTTPS to a public resolver
        connect(at, "192.168.1.10", port=445),                     # internal destination
        connect(at, UNNAMED, flags={"SYN", "ACK"}),                # a reply, not a start
        connect(at, UNNAMED, flags=frozenset()),                   # a flow record carries no start
        PacketEvent(T0 + timedelta(seconds=at), HOST, UNNAMED, "UDP", src_port=5000, dst_port=443),
    ]
    assert direct(detector, quiet) == []


def test_the_rule_is_off_without_dns_names():
    detector = ThreatDetector(ThreatDetectionSettings())
    events = [answer(0, [NAMED]), query(HOUR + 10), connect(HOUR + 20, UNNAMED)]
    assert direct(detector, events) == []
    assert detector.answered == {} and detector.queriers == {}


def test_learning_and_query_windows_are_settings():
    detector = learned(direct_ip_learning_seconds=60, direct_ip_query_seconds=60)
    assert direct(detector, [connect(HOUR + 100, UNNAMED)]) == []              # query 90 s ago, window 60 s
    # DNS must still be visible too: the last answer counts against the same window.
    assert direct(detector, [query(HOUR + 200), connect(HOUR + 201, UNNAMED)]) == []
    assert len(direct(detector, [answer(HOUR + 202, [NAMED]), connect(HOUR + 203, UNNAMED)])) == 1


@pytest.mark.parametrize("field,value", [("direct_ip_learning_seconds", 59), ("direct_ip_query_seconds", 86401),
                                         ("direct_ip_learning_seconds", True)])
def test_out_of_range_settings_are_refused(field, value):
    with pytest.raises(ValueError, match=field):
        ThreatDetectionSettings(**{field: value})


def test_a_rolled_back_answer_is_forgotten():
    detector = learned()
    before = copy.deepcopy(detector)
    prepared = detector.prepare(answer(HOUR + 15, [UNNAMED]))
    assert UNNAMED in detector.answered
    prepared.rollback()
    assert detector.answered == before.answered and detector.answer_clock == before.answer_clock
    assert len(direct(detector, [connect(HOUR + 20, UNNAMED)])) == 1


def test_answers_share_the_tracked_key_limit():
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=True, max_tracked_keys=64))
    for n in range(40):
        detector.analyze(answer(n, [f"8.8.{n}.{m}" for m in range(1, 5)]))
    assert len(detector.lru) <= 64 and detector.state_size() <= 64 + 2


# ------------------------------------------------------------------ the dns_answers field

def test_answers_are_canonical_unique_and_bounded():
    event = answer(0, ["2001:DB8::1", "2001:db8:0::1", "8.8.4.4"])
    assert event.dns_answers == ("2001:db8::1", "8.8.4.4")
    assert event.to_dict()["dns_answers"] == ["2001:db8::1", "8.8.4.4"]
    assert "dns_answers" not in query(0).to_dict()
    for bad in ([], "8.8.4.4", ["not an address"], [f"10.0.0.{n}" for n in range(MAX_DNS_ANSWERS + 1)]):
        with pytest.raises(ValidationError):
            answer(0, bad) if not isinstance(bad, str) else PacketEvent(T0, RESOLVER, HOST, "DNS", dns_answers=bad)


def test_jsonl_rows_may_carry_answers():
    row = {"observed_at": "2030-01-01T00:00:00Z", "src_ip": RESOLVER, "dst_ip": HOST, "protocol": "DNS",
           "src_port": 53, "dst_port": 53000, "dns_answers": [NAMED]}
    assert _jsonl_event(json.dumps(row)).dns_answers == (NAMED,)


def test_scapy_answer_sections_keep_only_address_records():
    a = SimpleNamespace(type=1, rdata="8.8.4.4")
    aaaa = SimpleNamespace(type=28, rdata="2001:db8::1")
    cname = SimpleNamespace(type=5, rdata=b"alias.example.com.")
    broken = SimpleNamespace(type=1, rdata="999.1.1.1")
    assert _scapy_dns_answers(SimpleNamespace(an=[cname, a, broken, aaaa, a])) == ("8.8.4.4", "2001:db8::1")
    assert _scapy_dns_answers(SimpleNamespace(an=[cname])) is None
    assert _scapy_dns_answers(SimpleNamespace(an=None)) is None
    many = [SimpleNamespace(type=1, rdata=f"8.8.8.{n}") for n in range(1, 60)]
    assert len(_scapy_dns_answers(SimpleNamespace(an=many))) == MAX_DNS_ANSWERS
    # Older scapy chains records as payloads.
    end = SimpleNamespace(name="NoPayload")
    second = SimpleNamespace(name="DNS Resource Record", type=1, rdata="8.8.4.4", payload=end)
    first = SimpleNamespace(name="DNS Resource Record", type=5, rdata=b"x.", payload=second)
    assert _scapy_dns_answers(SimpleNamespace(an=first)) == ("8.8.4.4",)


def _tshark_row(*, sport="53", dport="53000", response="1", a="", aaaa="", proto="17"):
    from megalodon.offline import tshark
    values = {"frame.time_epoch": "1893456000", "ip.src": RESOLVER, "ip.dst": HOST, "ip.proto": proto,
              "frame.len": "120"}
    values.update({"udp.srcport": sport, "udp.dstport": dport} if proto == "17" else
                  {"tcp.srcport": sport, "tcp.dstport": dport, "tcp.flags": "0x0018"})
    values.update({"dns.flags.response": response, "dns.a": a, "dns.aaaa": aaaa})
    return "\t".join(values.get(name, "") for name in tshark.fields(True))


def test_tshark_rows_carry_unicast_answers():
    from megalodon.offline import tshark
    event = tshark.parse_fields(_tshark_row(a=f"{NAMED},8.8.4.4,{NAMED}", aaaa="2001:DB8::1"), dns_names=True)
    assert event.dns_answers == (NAMED, "8.8.4.4", "2001:db8::1") and event.dns_query_name is None
    # DNS over TCP from port 53 counts too.
    assert tshark.parse_fields(_tshark_row(proto="6", a=NAMED), dns_names=True).dns_answers == (NAMED,)
    # Capped like scapy; an odd value is skipped, never guessed.
    many = ",".join(f"8.8.8.{n}" for n in range(1, 60))
    assert len(tshark.parse_fields(_tshark_row(a=many), dns_names=True).dns_answers) == MAX_DNS_ANSWERS
    assert tshark.parse_fields(_tshark_row(a="999.1.1.1," + NAMED), dns_names=True).dns_answers == (NAMED,)
    for quiet in (_tshark_row(response="0", a=NAMED),             # a query
                  _tshark_row(response="1,1", a=NAMED),           # two DNS messages in one frame
                  _tshark_row(sport="5353", dport="5353", a=NAMED),  # multicast DNS names local hosts
                  _tshark_row(sport="5355", a=NAMED),             # LLMNR
                  _tshark_row(a="")):                             # a response without addresses
        assert tshark.parse_fields(quiet, dns_names=True).dns_answers is None


def test_tshark_answers_need_the_dns_opt_in_and_bound_the_row():
    from megalodon.offline import tshark
    assert "dns.a" not in tshark.FIELDS and "dns.aaaa" not in tshark.fixed_argv(7, tshark.Limits())
    assert tshark.row_limit(False) == 1024 and tshark.row_limit(True) == tshark.DNS_ROW_BYTES
    long_answer = _tshark_row(a=",".join(f"8.8.{n // 250}.{n % 250 + 1}" for n in range(200)))
    assert 1024 < len(long_answer) <= tshark.DNS_ROW_BYTES
    assert len(tshark.parse_fields(long_answer, dns_names=True).dns_answers) == MAX_DNS_ANSWERS
    with pytest.raises(tshark.OfflineError):
        tshark.parse_fields(_tshark_row(a=",".join(f"8.8.{n // 250}.{n % 250 + 1}" for n in range(1000))),
                            dns_names=True)


def test_tshark_answers_drive_the_rule_like_scapy():
    from megalodon.offline import tshark
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=True))
    first = tshark.parse_fields(_tshark_row(a=NAMED), dns_names=True)
    later = tshark.parse_fields(_tshark_row(a=NAMED).replace("1893456000", str(1893456000 + HOUR + 11)),
                                dns_names=True)
    events = [first, query(HOUR + 10), later, connect(HOUR + 12, NAMED), connect(HOUR + 20, UNNAMED)]
    found = direct(detector, events)
    assert [item.dst_ip for item in found] == [UNNAMED]


def test_catalog_and_settings_file_agree():
    rule = BY_ID["DIRECT_IP_CONNECT"]
    assert rule.severity == "LOW" and rule.attack == ("T1071",) and rule.response_party == "destination"
    assert "DNS over HTTPS" in rule.lookalikes
    shipped = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.toml").threat
    assert (shipped.direct_ip_learning_seconds, shipped.direct_ip_query_seconds) == (3600, 3600)


def test_answer_addresses_never_reach_the_database(tmp_path):
    from megalodon.config import Settings
    from megalodon.service import MegalodonService
    from megalodon.storage import Store

    db = tmp_path / "private" / "audit.db"
    settings = Settings(db_path=db, threat=ThreatDetectionSettings(dns_names=True))
    now = datetime.now(timezone.utc) - timedelta(seconds=60)
    # Unusual spellings that appear nowhere else in the database.
    routine = ["2001:db8:5eed:1::77", "2001:db8:5eed:2::77"]
    with Store(db) as store:
        service = MegalodonService(settings, store)
        service.process(PacketEvent(now, RESOLVER, HOST, "DNS", src_port=53, dst_port=53000,
                                    dns_answers=routine))
        assert len(store.connection.execute("SELECT * FROM events").fetchall()) == 1
    raw = b"".join(Path(p).read_bytes() for p in db.parent.iterdir() if p.is_file())
    for address in routine:
        assert address.encode() not in raw, f"answer {address} leaked into storage"
