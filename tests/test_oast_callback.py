"""OAST_CALLBACK: a lookup under a public out-of-band testing service means a payload ran."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon.models import PacketEvent
from megalodon.rule_catalog import BY_ID, THREAT_RULE_IDS
from megalodon.threat_detector import OAST_SUFFIXES, ThreatDetectionSettings, ThreatDetector, oast_service

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
HOST = "192.168.1.10"
# Synthetic callback names: a fixed token, never one taken from a real scan.
TOKEN = "c0ffee0000000000000000000000000000x"


def query(name, i=0, src=HOST):
    return PacketEvent(T0 + timedelta(seconds=i), src, "192.168.1.1", "DNS",
                       src_port=5353, dst_port=53, dns_query_name=name)


def hello(sni, i=0, src=HOST):
    return PacketEvent(T0 + timedelta(seconds=i), src, "198.51.100.7", "TCP", src_port=50000, dst_port=443,
                       tcp_flags=frozenset({"ACK", "PSH"}), tls_ja3="e8df55bdfa49d878dc07891c00a025ce",
                       tls_ja4="t13d171100_ab0a1bf427ad_8e6e362c5eac", tls_sni=sni)


def oast(results):
    return [item for item in results if item.rule_id == "OAST_CALLBACK"]


def test_a_lookup_under_a_public_oast_server_is_a_callback():
    found = oast(ThreatDetector(ThreatDetectionSettings(dns_names=True)).analyze(query(f"{TOKEN}.oast.pro")))
    assert [item.rule_id for item in found] == ["OAST_CALLBACK"]
    result = found[0]
    assert result.severity == "HIGH" and result.src_ip == HOST
    assert result.evidence["service"] == "oast.pro"
    assert result.evidence["name_source"] == "dns_query"
    assert result.evidence["callback_labels"] == 1
    assert result.evidence["longest_label_chars"] == len(TOKEN)
    assert "out-of-band testing service" in result.message


def test_the_callback_name_itself_is_never_kept():
    # A callback name is the payload's token and can carry encoded data.
    secretish = "bXlwYXNzd29yZA"
    result = oast(ThreatDetector(ThreatDetectionSettings(dns_names=True)).analyze(
        query(f"{secretish}.{TOKEN}.oast.live")))[0]
    text = json.dumps(result.evidence) + result.message
    assert secretish not in text and TOKEN not in text
    assert result.evidence["callback_labels"] == 2


@pytest.mark.parametrize("service", OAST_SUFFIXES)
def test_every_default_interactsh_server_is_matched(service):
    assert oast_service(f"{TOKEN}.{service}") == service


@pytest.mark.parametrize("name", ["oast.pro", "toast.pro", "x.notoast.pro", "oast.pro.example", "example.com",
                                  "oast.example", "x.oast.pro.evil.example"])
def test_other_names_are_not_callbacks(name):
    assert oast_service(name) is None
    assert oast(ThreatDetector(ThreatDetectionSettings(dns_names=True)).analyze(query(name))) == []


def test_case_and_trailing_dot_do_not_hide_a_callback():
    found = oast(ThreatDetector(ThreatDetectionSettings(dns_names=True)).analyze(query(f"{TOKEN}.OAST.Fun.")))
    assert [item.evidence["service"] for item in found] == ["oast.fun"]


def test_one_finding_per_host_and_service_within_the_cooldown():
    detector = ThreatDetector(ThreatDetectionSettings(dns_names=True))
    first = oast(detector.analyze(query(f"a{TOKEN}.oast.pro", 0)))
    again = oast(detector.analyze(query(f"b{TOKEN}.oast.pro", 1)))
    other_service = oast(detector.analyze(query(f"c{TOKEN}.oast.site", 2)))
    other_host = oast(detector.analyze(query(f"d{TOKEN}.oast.pro", 3, src="192.168.1.11")))
    assert (len(first), len(again), len(other_service), len(other_host)) == (1, 0, 1, 1)


def test_a_tls_session_to_a_callback_name_is_seen_with_fingerprints_on():
    detector = ThreatDetector(ThreatDetectionSettings(tls_fingerprints=True))
    found = oast(detector.analyze(hello(f"{TOKEN}.oast.me")))
    assert [item.evidence["name_source"] for item in found] == ["tls_sni"]
    assert "opened a TLS session to" in found[0].message


def test_names_are_not_read_unless_dns_names_are_turned_on():
    assert oast(ThreatDetector(ThreatDetectionSettings()).analyze(query(f"{TOKEN}.oast.pro"))) == []


def test_the_rule_is_catalogued_as_an_appended_threat_rule():
    # Rules added later (SEQUENTIAL_SCAN, SLOW_EXFILTRATION, DNS_TUNNEL_VOLUME, LATERAL_NEW_EDGE, DIRECT_IP_CONNECT) follow it; earlier ones keep their places.
    assert THREAT_RULE_IDS.index("OAST_CALLBACK") == THREAT_RULE_IDS.index("SLOW_SCAN") + 1
    rule = BY_ID["OAST_CALLBACK"]
    assert rule.severity == "HIGH" and rule.attack == ("T1071.004",)
    assert "authorized scanner" in rule.lookalikes
