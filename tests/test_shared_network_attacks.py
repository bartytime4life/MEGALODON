"""Floods, work shared between many addresses, and data in pings, counted by the host attacked
(megalodon/threat_detector.py). Every packet is synthetic; none of this says how accurate the rules are on a real network.

The first tests are attacks no rule reported before. The ordinary traffic below them must stay quiet.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import random

import pytest

from megalodon import response_engine as re_
from megalodon import threat_detector as td
from megalodon.models import PacketEvent
from megalodon.rule_catalog import BY_ID, THREAT_RULE_IDS
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector

START = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ME, PEER = "192.168.1.20", "45.9.9.9"
NEW = {rule for rule in THREAT_RULE_IDS if BY_ID[rule].response_party == "none"}


def ip(n):
    """A different public /24 for each n below 62,500, and other addresses after them."""
    return f"{45 + n // 62500}.{n // 250 % 250 + 1}.{n % 250 + 1}.7"


def pkt(at, src, dst, protocol="TCP", sport=None, dport=None, flags=(), size=60):
    return PacketEvent(observed_at=START + timedelta(seconds=at), src_ip=src, dst_ip=dst, protocol=protocol, src_port=sport,
                       dst_port=dport, tcp_flags=frozenset(flags), byte_count=size, interface="x")


def syn(at, src, port, sport=40000, dst=ME):
    return pkt(at, src, dst, "TCP", sport, port, ("SYN",))


def opens(at, src, port, sport=40000, dst=ME):
    """A connection that is accepted."""
    return [syn(at, src, port, sport, dst), pkt(at + .02, dst, src, "TCP", port, sport, ("SYN", "ACK")),
            pkt(at + .04, src, dst, "TCP", sport, port, ("ACK",))]


def alive(seconds):
    """The host's own ordinary traffic, so that what it sends is known to be seen."""
    return [event for at in range(0, int(seconds) + 1, 5) for event in (
        pkt(at, ME, "91.200.8.9", "TCP", 50001, 443, ("ACK",)), pkt(at + .1, "91.200.8.9", ME, "TCP", 443, 50001, ("ACK",)),
        pkt(at, ME, "192.168.1.1", "UDP", 50002, 53), pkt(at + .01, "192.168.1.1", ME, "UDP", 53, 50002, size=500))]


def run(events, detector=None):
    detector = detector or ThreatDetector()
    return [found for event in sorted(events, key=lambda e: e.observed_at) for found in detector.analyze(event)]


def names(events, detector=None):
    return sorted({(f.rule_id, f.severity) for f in run(events, detector) if f.rule_id in NEW})


# ------------------------------------------------------------- the missed attacks

@pytest.mark.parametrize("rate, sources", [(1000, 2000), (500, 2000), (1000, 4000), (1000, 100_000)])
def test_a_syn_flood_from_many_addresses(rate, sources):
    flood = [syn(i / rate, ip(i % sources), 443, 1024 + i % 60000) for i in range(rate * 12)]
    [found] = [f for f in run(alive(12) + flood) if f.rule_id in NEW]
    assert (found.rule_id, found.severity) == ("DISTRIBUTED_SYN_FLOOD", "HIGH")
    assert found.evidence["response_target"] == ME and found.evidence["attacked_port"] == 443
    assert found.evidence["never_finished"] == found.evidence["followed"]


def reflected(rate, servers, seconds=10):
    return [pkt(i / rate, ip(i % servers), ME, "UDP", (53, 123)[i % 2], 40000, size=1400) for i in range(rate * seconds)]


@pytest.mark.parametrize("rate, servers", [(1000, 1500), (500, 1500), (1000, 3000)])
def test_answers_nobody_asked_for(rate, servers):
    assert names(alive(12) + reflected(rate, servers)) == [("UDP_REFLECTION", "HIGH")]


@pytest.mark.parametrize("rate, sources", [(1000, 1), (500, 1), (1000, 2)])
def test_a_udp_flood_from_one_address(rate, sources):
    flood = [pkt(i / rate, ip(i % sources), ME, "UDP", 5000, 40000, size=1400) for i in range(rate * 20)]
    assert names(alive(20) + flood) == [("UDP_FLOOD", "MEDIUM")]


def test_a_udp_flood_from_many_addresses():
    flood = [pkt(i / 2000, ip(i), ME, "UDP", 5000, 27015, size=900) for i in range(40_000)]
    [found] = [f for f in run(alive(20) + flood) if f.rule_id in NEW]
    assert found.rule_id == "UDP_FLOOD" and found.evidence["sources_at_least"] == td.MAX_UDP_SENDERS


@pytest.mark.parametrize("sources, rate", [(40, 10), (40, 5), (80, 10)])
def test_a_port_scan_shared_between_many_addresses(sources, rate):
    scan = [syn(i / rate, ip(i % sources), 1000 + i) for i in range(200)]
    refused = [pkt(i / rate + .01, ME, ip(i % sources), "TCP", 1000 + i, 40000, ("RST", "ACK")) for i in range(200)]
    assert names(alive(40) + scan + refused) == names(alive(40) + scan) == [("SHARED_PORT_SCAN", "MEDIUM")]


@pytest.mark.parametrize("networks, every", [(300, 1), (300, 2), (600, 1)])
def test_ssh_opened_from_many_networks(networks, every):
    events = [e for i in range(600) for e in opens(i * every, ip(i % networks), 22, 40000 + i)]
    found = [f for f in run(events) if f.rule_id in NEW]
    assert {(f.rule_id, f.severity) for f in found} == {("DISTRIBUTED_BRUTE_FORCE", "MEDIUM")}
    assert found[0].evidence["service"] == "ssh" and found[0].evidence["response_target"] == ME


@pytest.mark.parametrize("every, size, peers", [(.2, 1400, 1), (.4, 1400, 1), (.2, 1400, 2), (.2, 84, 1)])
@pytest.mark.parametrize("inward", [False, True])
def test_data_carried_in_pings(every, size, peers, inward):
    pings = [pkt(i * every, *((ip(i % peers), ME) if inward else (ME, ip(i % peers))), "ICMP", size=size)
             for i in range(int(1800 / every))]
    assert names(pings) == [("ICMP_TUNNEL", "MEDIUM")]


def test_known_limits():
    # Thinner than the thresholds, and a flood of unanswered UDP small enough to be a stream.
    assert names(alive(600) + [syn(i * 5, ip(i), 1000 + i) for i in range(120)]) == []
    assert names([e for i in range(200) for e in opens(i * 15, ip(i), 22)]) == []
    assert names(alive(60) + [pkt(i / 100, PEER, ME, "UDP", 5000, 40000, size=1400) for i in range(6000)]) == []


# One plain example of each rule, for the Defense Matrix.

def test_forged_requests_from_many_addresses_are_one_flood():
    flood = [syn(i / 1000, ip(i), 443, 1024 + i) for i in range(6000)]
    assert names(alive(6) + flood) == [("DISTRIBUTED_SYN_FLOOD", "HIGH")]


def test_large_answers_nobody_asked_for_are_a_reflection():
    assert names(alive(5) + reflected(500, 100, 4)) == [("UDP_REFLECTION", "HIGH")]


def test_many_addresses_trying_a_few_ports_each_are_one_scan():
    assert names(alive(60) + [syn(i / 2, ip(i % 30), 2000 + i) for i in range(120)]) == [("SHARED_PORT_SCAN", "MEDIUM")]


def test_one_sign_in_service_opened_from_many_networks():
    assert names([e for i in range(80) for e in opens(i, ip(i), 3389)]) == [("DISTRIBUTED_BRUTE_FORCE", "MEDIUM")]


def test_large_pings_for_minutes_can_carry_data():
    assert names([pkt(i / 2, ME, PEER, "ICMP", size=1400) for i in range(1200)]) == [("ICMP_TUNNEL", "MEDIUM")]


# ------------------------------------------------------------- when one direction is seen

def test_a_capture_of_one_direction_is_undecided_and_low():
    assert names(reflected(1000, 1500)) == [("UDP_REFLECTION", "LOW")]
    assert names([pkt(i / 1000, PEER, ME, "UDP", 5000, 40000) for i in range(10_000)]) == [("UDP_FLOOD", "LOW")]
    [found] = [f for f in run([syn(i / 1000, ip(i % 2000), 443, i % 60000) for i in range(12_000)]) if f.rule_id in NEW]
    assert found.severity == "LOW" and found.evidence["undecided"] is True and "undecided" in found.message


def test_other_hosts_talking_does_not_decide_what_the_host_attacked_answered():
    others = [pkt(i, "192.168.1.30", "192.168.1.31", "TCP", 50001, 443, ("ACK",)) for i in range(12)]
    flood = [syn(i / 1000, ip(i % 2000), 443, i % 60000) for i in range(12_000)]
    assert names(others + flood) == [("DISTRIBUTED_SYN_FLOOD", "LOW")]


def test_an_undecided_finding_does_not_hold_back_the_decided_one():
    late = [pkt(at + 5, ME, "91.200.8.9", "TCP", 50001, 443, ("ACK",)) for at in range(10)]
    assert names(reflected(1000, 1500, 15) + late) == [("UDP_REFLECTION", "HIGH"), ("UDP_REFLECTION", "LOW")]


# ------------------------------------------------------------- ordinary traffic

def test_a_page_that_goes_viral():
    visits = [e for i in range(20_000) for e in opens(i / 1000, ip(i), 443, 1024 + i % 60000)]
    assert names(visits) == []


def test_a_busy_site_of_which_only_the_visitors_side_is_seen():
    visits = [e for i in range(12_000) for e in opens(i / 1000, ip(i), 443, 1024 + i % 60000) if e.dst_ip == ME]
    assert names(visits) == []


def test_a_two_hour_video_call():
    # No window of these rules is longer than ten minutes: the two hours are eight parts of 40 seconds, in full.
    parts = [900 * n for n in range(8)]
    call = [pkt(at + i / 250, PEER, ME, "UDP", 3478, 50000, size=1200) for at in parts for i in range(10_000)]
    back = [pkt(at + i / 25, ME, PEER, "UDP", 50000, 3478, size=300) for at in parts for i in range(1000)]
    assert names(call + back) == []


@pytest.mark.parametrize("down, up, size", [(128, 64, 400), (900, 400, 1400), (4000, 200, 1400)])
def test_a_game_a_vpn_and_a_fast_download(down, up, size):
    events = [pkt(i / down, PEER, ME, "UDP", 51820, 50000, size=size) for i in range(down * 30)]
    assert names(events + [pkt(i / up, ME, PEER, "UDP", 50000, 51820, size=90) for i in range(up * 30)]) == []


def test_a_name_server_that_asks_thousands_of_servers():
    events = []
    for i in range(12_000):
        events += [pkt(i / 200, ME, ip(i % 3000), "UDP", 1024 + i % 60000, 53, size=80),
                   pkt(i / 200 + .03, ip(i % 3000), ME, "UDP", 53, 1024 + i % 60000, size=1200)]
    assert names(events) == []


def test_an_office_behind_one_address_and_a_travelling_owner():
    events = [e for i in range(60) for n in range(10) for e in opens(i * 5 + n / 3, PEER, 443, 40000 + 10 * i + n)]
    events += [e for i in range(30) for e in opens(3 * i, ip(i), 22, 41000 + i)]
    assert names(events) == []


def test_a_nightly_backup_and_a_photo_upload():
    events = []
    for i in range(40_000):
        events.append(pkt(i / 200, ME, PEER, "UDP", 50000, 443, size=1400))
        if i % 10 == 0:
            events.append(pkt(i / 200 + .01, PEER, ME, "UDP", 443, 50000, size=60))
    assert names(events) == []


@pytest.mark.parametrize("peers, every, size", [(1, 1, 84), (3, 1, 84), (1, 1, 1472), (1, .5, 100)])
def test_monitoring_pings_all_day(peers, every, size):
    events = []
    for i in range(int(14_400 / every)):
        peer = ip(i % peers)
        events += [pkt(i * every, ME, peer, "ICMP", size=size), pkt(i * every + .02, peer, ME, "ICMP", size=size)]
    assert names(events) == []


def test_a_search_engine_and_a_mail_server_with_many_users():
    crawl = [e for i in range(6000) for e in opens(i / 10, f"66.249.{i % 40}.{i % 250 + 1}", 443, 1024 + i)]
    mail = [e for i in range(3000) for e in opens(i / 5, ip(i % 900), (993, 587, 25)[i % 3], 1024 + i)]
    assert names(crawl + mail) == []


def test_a_router_that_restarts_and_everything_reconnects():
    home = [f"192.168.1.{n}" for n in range(30, 90)]
    events = []
    for n, host in enumerate(home):
        events += [pkt(n / 20, host, "192.168.1.1", "UDP", 68, 67, size=340)]
        for i in range(60):
            at, server = 1 + (n * 60 + i) / 700, ip(i % 40)
            events += opens(at, host, 443, 40000 + i, server)
            events += [pkt(at, host, "192.168.1.1", "UDP", 41000 + i, 53),
                       pkt(at + .01, "192.168.1.1", host, "UDP", 53, 41000 + i, size=900)]
    # Peers outside try the connections they had before, and get no answer until the address is known again.
    events += [syn(1 + i / 30, ip(i % 90), 51413, 42000 + i) for i in range(900)]
    assert names(events) == []


def test_a_file_server_whose_many_ports_do_open():
    events = [e for i in range(400) for e in opens(i / 4, ip(i % 80), 30_000 + i)]
    assert names(events) == []


def test_many_ports_opened_at_once_that_answer_a_moment_later():
    events = [event for i in range(120) for event in opens(1 + i / 100_000, ip(i % 30), 2000 + i, 40000 + i)]
    assert names(alive(20) + events + opens(10, ip(31), 3000)) == []


def test_questions_long_ago_do_not_excuse_a_reflection():
    def answers(at):
        return [pkt(at + i / 500, f"91.200.{i % 40 + 1}.53", ME, "UDP", 53, 40000, size=1500) for i in range(1000)]
    asked = [pkt(1 + i / 100, ME, f"91.200.{i + 1}.53", "UDP", 40000, 53) for i in range(40)]
    assert names(alive(10) + asked + answers(5)) == []
    assert names(alive(125) + asked + answers(120)) == [("UDP_REFLECTION", "HIGH")]
    again = [pkt(at + i / 100, ME, f"91.200.{i + 1}.53", "UDP", 40000, 53) for at in (1, 50, 100) for i in range(40)]
    assert names(alive(125) + again + answers(120)) == []


def test_a_transfer_that_begins_after_many_others_talked():
    """Senders past the number followed one by one: their packets and the replies to them are both counted."""
    first = [event for i in range(256) for event in (
        pkt(1 + i / 1000, ip(i), ME, "UDP", 40000, 9000), pkt(1.0005 + i / 1000, ME, ip(i), "UDP", 9000, 40000))]
    later = [event for i in range(30_000) for event in (
        pkt(2 + i / 5000, PEER, ME, "UDP", 5000, 9000), pkt(2.0001 + i / 5000, ME, PEER, "UDP", 9000, 5000))]
    assert names(first + later) == []
    assert names(first + later[::2]) == [("UDP_FLOOD", "MEDIUM")]


def test_a_multicast_stream_and_an_allowlisted_sender():
    stream = [pkt(i / 1000, PEER, "239.1.1.1", "UDP", 5000, 5000, size=1300) for i in range(20_000)]
    assert names(alive(20) + stream) == []
    allowed = ThreatDetector(allowlist=(ipaddress.ip_network(PEER),))
    assert names(alive(20) + [pkt(i / 1000, PEER, ME, "UDP", 5, 6) for i in range(20_000)], allowed) == []


def test_having_your_own_network_on_the_allowlist_does_not_hide_an_attack_on_it():
    mine = ThreatDetector(allowlist=(ipaddress.ip_network("192.168.0.0/16"),))
    found = [f for f in run(alive(12) + reflected(1000, 1500), mine) if f.rule_id == "UDP_REFLECTION"]
    assert found[0].suppressed_reason is None


# ------------------------------------------------------------- a break-in behind a flood

def test_the_other_rules_still_fire_while_a_flood_runs():
    flood = [syn(i / 1000, ip(i), 22, 1024 + i % 60000) for i in range(60_000)]
    guesses = [e for i in range(25) for e in opens(10 + 2 * i, "185.7.7.7", 22, 50000 + i)]
    sweep = [syn(30 + i / 5, "192.168.1.66", 445, 50000, f"192.168.1.{100 + i}") for i in range(24)]
    beacon = [syn(1 + 6 * i, ME, 8443, 51000 + i, "8.8.8.8") for i in range(9)]
    found = {f.rule_id for f in run(flood + guesses + sweep + beacon)}
    assert found >= {"DISTRIBUTED_SYN_FLOOD", "BRUTE_FORCE", "HOST_SWEEP", "BEACONING"}
    assert "DISTRIBUTED_BRUTE_FORCE" not in found


def test_a_flood_of_a_sign_in_port_is_one_finding():
    flood = [syn(i / 1000, ip(i), 22, 1024 + i % 60000) for i in range(30_000)]
    assert names(alive(30) + flood) == [("DISTRIBUTED_SYN_FLOOD", "HIGH")]


# ------------------------------------------------------------- state

def test_a_hundred_thousand_addresses_stay_bounded():
    detector = ThreatDetector(ThreatDetectionSettings(max_tracked_keys=500))
    kinds = Counter()
    for i in range(100_000):
        at, who = i / 2000, ip(i)
        event = (syn(at, who, 22, i % 60000), syn(at, who, i % 65535 + 1), pkt(at, who, ME, "UDP", 53, i % 65535, size=900),
                 pkt(at, who, ME, "UDP", 4000, 4001), pkt(at, ME, who, "UDP", 4000, 53),
                 pkt(at, who, ME, "ICMP", size=1400))[i % 6]
        kinds.update(f.rule_id for f in detector.analyze(event))
    assert kinds and len(detector.lru) <= 500 and len(detector.pings) <= 500 and len(detector.asked) <= td.MAX_ASKED
    [victim] = detector.victims.values()
    assert len(victim.ports) <= td.MAX_FLOOD_PORTS and len(victim.udp) <= td.MAX_UDP_SENDERS
    assert len(victim.reflectors) <= td.MAX_FLOOD_SOURCES and len(victim.probes) <= td.MAX_SHARED_PROBES
    assert all(len(networks) <= td.MAX_LOGIN_NETWORKS for networks in victim.logins.values())
    for port in victim.ports.values():
        assert len(port.followed) <= td.MAX_HANDSHAKES and len(port.sources) <= td.MAX_FLOOD_SOURCES
        assert len(port.regulars) <= td.MAX_FLOOD_REGULARS and len(port.counts) <= td.FLOOD_SECONDS


def test_an_event_that_is_not_kept_leaves_no_trace():
    names_of = ("victims", "asked", "pings", "asked_slot", "last_emitted", "lru", "speakers")
    detector, rng = ThreatDetector(ThreatDetectionSettings(
        distributed_syn_flood_requests=100, udp_reflection_packets=50, udp_flood_packets=100,
        shared_scan_distinct_ports=20, distributed_brute_force_networks=10)), random.Random(3)
    at = 0.0
    for i in range(4000):
        at += rng.choice((.001, .01, .3))
        who, port = ip(rng.randrange(60)), rng.choice((22, 443, rng.randrange(1, 2000)))
        event = rng.choice((
            syn(at, who, port, rng.randrange(40)), pkt(at, who, ME, "TCP", rng.randrange(40), port, ("ACK",)),
            pkt(at, ME, who, "TCP", port, rng.randrange(40), rng.choice((("RST",), ("SYN", "ACK")))),
            pkt(at, who, ME, "UDP", rng.choice((53, 4000)), 4001, size=900), pkt(at, ME, who, "UDP", 4001, 53),
            pkt(at, who, ME, "ICMP", size=1400)))
        before = deepcopy({name: getattr(detector, name) for name in names_of}) if i % 7 == 0 else None
        prepared = detector.prepare(event)
        if before is not None:
            prepared.rollback()
            assert before == {name: getattr(detector, name) for name in names_of}
            prepared = detector.prepare(event)
        prepared.commit()


def test_one_packet_with_a_wrong_clock_makes_no_flood():
    ahead = [syn(90_000, PEER, 443), pkt(90_000, ME, PEER, "ICMP", size=1400)]
    detector = ThreatDetector()
    for event in [*alive(5), *ahead]:
        detector.analyze(event)
    visits = [e for i in range(1500) for e in opens(6 + i, ip(i), 443, 1024 + i)]
    assert names(visits + [pkt(6 + i, ME, PEER, "ICMP", size=84) for i in range(1500)], detector) == []


@pytest.mark.parametrize("name, value", [
    ("distributed_syn_flood_requests", 99), ("udp_reflection_packets", 0), ("udp_flood_packets", True),
    ("shared_scan_distinct_ports", 1001), ("distributed_brute_force_networks", 9), ("icmp_tunnel_kib", 1.5),
    ("icmp_tunnel_pings", 599)])
def test_settings_out_of_range_are_refused(name, value):
    with pytest.raises(ValueError, match=name):
        ThreatDetectionSettings(**{name: value})


# ------------------------------------------------------------- what is done about them

def signal(rule, **evidence):
    row = (1, "2026-12-26T12:00:00Z", rule, BY_ID[rule].severity, PEER, "203.0.113.5", "m",
           json.dumps({"response_target": "203.0.113.5", **evidence}))
    return re_._detection_signal("network:1", row)


@pytest.mark.parametrize("rule", sorted(NEW))
def test_no_finding_gives_the_engine_an_address_to_act_on(rule):
    found = signal(rule, sources_at_least=60)
    assert found.entities["address"] == set() and found.entities["peer"] == {"203.0.113.5"}
    assert signal(rule).entities["address"] == set() and PEER in signal(rule).entities["peer"]
    from megalodon import campaign
    assert campaign._actors(found) == []


def test_their_playbooks_block_nobody_and_limit_only_a_listed_port(tmp_path):
    re_.write_default_policy(tmp_path / "policy.toml")
    policy = re_.load_policy(tmp_path / "policy.toml")
    books = [p for p in policy.playbooks if p.rules & NEW]
    assert [(p.name, p.rules, tuple(p.actions)) for p in books] == [
        ("flood-brake", frozenset({"DISTRIBUTED_SYN_FLOOD", "WEB_REQUEST_FLOOD", "WEB_UNFINISHED_REQUESTS"}),
         ("limit_service", "notify")),
        ("spread-network-attack", NEW, ("notify",))]
    now = datetime(2026, 12, 26, 12, 1, tzinfo=timezone.utc)
    state = {}
    guards = re_.Guards(policy, state, now, protected={"203.0.113.5"})
    [decision] = re_.decide(policy, state, [signal("DISTRIBUTED_SYN_FLOOD", sources_at_least=256)], now, guards=guards)
    assert [(plan["action"], plan["status"]) for plan in decision["actions"]] == [
        ("limit_service", "refused"), ("notify", "would_apply")]


def test_automatic_block_planning_leaves_the_host_attacked_alone():
    from megalodon.config import BlockingSettings, Settings
    from megalodon.service import MegalodonService
    service = MegalodonService(Settings(blocking=BlockingSettings(enabled=True, auto_block=True)), None)
    [found] = [f for f in run(alive(6) + [syn(i / 1000, ip(i), 443, 1024 + i, ME) for i in range(6000)])
               if f.rule_id in NEW]
    action = service._action_for_detection(found)
    assert action.status == "not_attempted" and "names no address to block" in action.reason


@pytest.mark.parametrize("own, incidents", [(True, 1), (False, 2)])
def test_guessing_seen_on_the_network_and_in_the_login_log_is_one_incident(tmp_path, own, incidents):
    re_.write_default_policy(tmp_path / "policy.toml")
    policy = re_.load_policy(tmp_path / "policy.toml")
    now = datetime(2026, 12, 26, 12, 1, tzinfo=timezone.utc)
    report = dict(gaps=[], findings=[dict(
        rule_id="AUTH_DISTRIBUTED_GUESSING", severity="MEDIUM", observed_at="2026-12-26T12:00:30+00:00",
        subject="andy", message="m", evidence=dict(user="andy", networks=60))])
    signals, _ = re_.auth_signals(report)
    seen = signal("DISTRIBUTED_BRUTE_FORCE", networks=60, service_port=22)
    state = {}
    guards = re_.Guards(policy, state, now, protected={"203.0.113.5", "203.0.113.6"},
                        own={"203.0.113.5" if own else "203.0.113.6"})
    re_.decide(policy, state, [*signals, seen], now, guards=guards)
    assert len(state["incidents"]) == incidents
