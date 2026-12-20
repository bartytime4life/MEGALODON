"""LOOKALIKE_DOMAIN: a looked-up name that imitates a domain the operator listed. All names are synthetic."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from megalodon import lookalike
from megalodon.models import PacketEvent
from megalodon.rule_catalog import BY_ID, THREAT_RULE_IDS
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
HOST = "192.168.1.10"
PROTECTED = ("example.com", "examplebank.com")


def query(name, i=0, src=HOST):
    return PacketEvent(T0 + timedelta(seconds=i), src, "192.168.1.1", "DNS",
                       src_port=5353, dst_port=53, dns_query_name=name)


def hello(sni, i=0, src=HOST):
    return PacketEvent(T0 + timedelta(seconds=i), src, "8.8.9.7", "TCP", src_port=50000, dst_port=443,
                       tcp_flags=frozenset({"ACK", "PSH"}), tls_ja3="e8df55bdfa49d878dc07891c00a025ce",
                       tls_ja4="t13d171100_ab0a1bf427ad_8e6e362c5eac", tls_sni=sni)


def detector(**extra):
    return ThreatDetector(ThreatDetectionSettings(dns_names=True, lookalike_domains=PROTECTED, **extra))


def found(results):
    return [item for item in results if item.rule_id == "LOOKALIKE_DOMAIN"]


def test_a_lookup_of_a_look_alike_domain_is_reported():
    [result] = found(detector().analyze(query("login.examp1e.com")))
    assert result.rule_id == "LOOKALIKE_DOMAIN"
    assert result.severity == "MEDIUM" and result.src_ip == HOST
    assert result.evidence["kind"] == "homoglyph" and result.evidence["imitates"] == "example.com"
    assert result.evidence["registrable_domain"] == "examp1e.com" and result.evidence["name_source"] == "dns_query"
    assert {word.strip(",;") for word in result.message.split()} >= {"examp1e.com", "example.com"}


@pytest.mark.parametrize("name,kind,protected", [
    ("examp1e.com", "homoglyph", "example.com"),
    ("xn--xampl-ywef.com", "homoglyph", "example.com"),        # Cyrillic е in place of both e
    ("exarnple.com", "homoglyph", "example.com"),             # rn for m
    ("éxample.com".encode("idna").decode(), "homoglyph", "example.com"),
    ("exmaple.com", "typo", "example.com"),                   # two letters swapped
    ("examples.com", "typo", "example.com"),
    ("exampelbank.com", "typo", "examplebank.com"),
    ("exampebnak.com", "typo", "examplebank.com"),            # two edits on a 10+ letter label
    ("example-login.com", "combo", "example.com"),
    ("secure-examplebank.com", "combo", "examplebank.com"),
    ("example.co", "tld_swap", "example.com"),
    ("example.com.account-check.net", "subdomain", "example.com"),
])
def test_each_kind_of_imitation(name, kind, protected):
    assert lookalike.match(name, PROTECTED) == dict(kind=kind, protected=protected,
                                                     registrable_domain=lookalike.public_suffix.registrable_domain(
                                                         name), hostname=name)


@pytest.mark.parametrize("name", [
    "example.com", "www.example.com", "mail.examplebank.com",   # the listed domains themselves
    "unrelated.org", "sample.com",                            # two letters off a 7-letter label
    "examplebank-login.example.com",                          # under the listed domain
    "", "com", "not a name",
])
def test_the_listed_domains_and_unrelated_names_are_quiet(name):
    assert lookalike.match(name, PROTECTED) is None


def test_reported_once_per_source_and_domain_and_also_from_tls_names():
    detect = detector(tls_fingerprints=True)
    assert len(found(detect.analyze(query("examp1e.com")))) == 1
    assert found(detect.analyze(query("www.examp1e.com", 1))) == [], "cooldown per source and domain"
    [tls] = found(detect.analyze(hello("exarnple.com", 2)))
    assert tls.evidence["name_source"] == "tls_sni"


def test_off_without_a_list_or_dns_names():
    assert found(ThreatDetector(ThreatDetectionSettings(dns_names=True)).analyze(query("examp1e.com"))) == []
    assert found(ThreatDetector(ThreatDetectionSettings(lookalike_domains=PROTECTED)).analyze(
        query("examp1e.com"))) == []


@pytest.mark.parametrize("bad", [("com",), ("www.example.com",), ("abc.com",), (7,), tuple(
    f"example{n}.com" for n in range(65)), ["example.com"]])
def test_the_list_must_hold_registrable_domains(bad):
    with pytest.raises(ValueError):
        ThreatDetectionSettings(lookalike_domains=bad)


def test_the_list_is_normalized():
    settings = ThreatDetectionSettings(lookalike_domains=("Example.COM.", "example.com", "bücher.de"))
    assert settings.lookalike_domains == ("example.com", "xn--bcher-kva.de")


def test_damerau_levenshtein():
    assert lookalike.damerau_levenshtein("example", "exmaple") == 1
    assert lookalike.damerau_levenshtein("example", "sample") == 2
    assert lookalike.damerau_levenshtein("a", "abcdef") == 3, "capped"
    assert lookalike.damerau_levenshtein("kitten", "sitting") == 3


def test_the_rule_is_catalogued():
    assert "LOOKALIKE_DOMAIN" in THREAT_RULE_IDS
    # The bundled ATT&CK starter has no phishing or domain-acquisition technique; web protocols is the nearest.
    assert BY_ID["LOOKALIKE_DOMAIN"].attack == ("T1071.001",)


def test_internationalized_labels_are_compared_as_shown():
    # Codex review: punycode of unrelated Greek labels differs by one character, and an added word rewrites it.
    protected = lookalike.protected_domains(("αβγδ.com", "bücher.de"))
    assert lookalike.match("λμνξ.com".encode("idna").decode(), protected) is None
    combo = lookalike.match("bücher-login.de".encode("idna").decode(), protected)
    assert combo["kind"] == "combo" and combo["protected"] == "xn--bcher-kva.de"
    typo = lookalike.match("büchor.de".encode("idna").decode(), protected)
    assert typo["kind"] == "typo"


def test_a_subdomain_imitation_shows_the_whole_name():
    [result] = found(detector().analyze(query("example.com.account-check.net")))
    assert result.evidence["kind"] == "subdomain" and result.evidence["registrable_domain"] == "account-check.net"
    assert result.evidence["hostname"] == "example.com.account-check.net"
    assert "example.com.account-check.net," in result.message.split()
