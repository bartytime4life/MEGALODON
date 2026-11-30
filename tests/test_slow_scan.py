"""SLOW_SCAN: a port scan paced below the core PORT_SCAN rule's window.

The paces pinned here are the ones the ARTEX penetration-testing agent gives its scanners in its three noise
profiles (``nmap --max-rate`` 2, 5 and 20: quiet, balanced and aggressive). Only the slowest stays under PORT_SCAN.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import ipaddress
import sqlite3

import pytest

from megalodon.config import DetectionSettings, Settings, load_settings
from megalodon.detector import Detector
from megalodon.models import PacketEvent
from megalodon.service import MegalodonService
from megalodon.storage import Store
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector, registry_document
from megalodon.validation import ValidationError

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
SCANNER, TARGET, OTHER = "203.0.113.9", "192.0.2.20", "192.0.2.21"


def probe(at, port, *, src=SCANNER, dst=TARGET, flags=("SYN",), protocol="TCP", start=T0):
    return PacketEvent(start + timedelta(seconds=at), src, dst, protocol, src_port=40000, dst_port=port,
                       tcp_flags=frozenset(flags), byte_count=60)


def paced(ports_per_second, count=60, *, tries=1, first_port=1000, begin=0.0, **kwargs):
    """`count` ports, each tried `tries` times, at `ports_per_second` packets a second."""
    return [probe(begin + (index * tries + attempt) / ports_per_second, first_port + index, **kwargs)
            for index in range(count) for attempt in range(tries)]


def rules(found):
    return [item.rule_id for item in found]


def seen(detector, events):
    return [item for event in events for item in detector.analyze(event)]


def both_rules(events):
    """The rules the core detector and the threat-signal layer report for the same events."""
    core, threat = Detector(DetectionSettings(), clock=lambda: T0 + timedelta(days=1)), ThreatDetector()
    return {item.rule_id for event in events for item in core.analyze(event) + threat.analyze(event)}


# ------------------------------------------------------------------ the gap it closes

@pytest.mark.parametrize("profile,packets_per_second,expected", [
    ("quiet", 2, {"SLOW_SCAN"}), ("balanced", 5, {"PORT_SCAN"}), ("aggressive", 20, {"PORT_SCAN"}),
])
def test_each_artex_pace_is_reported_by_exactly_one_rule(tmp_path, profile, packets_per_second, expected):
    settings = Settings(db_path=tmp_path / f"{profile}.db")
    start = datetime.now(timezone.utc) - timedelta(seconds=120)
    with Store(settings.db_path) as store:
        service = MegalodonService(settings, store)
        found = {item.rule_id for event in paced(packets_per_second, start=start) for item in service.process(event)}
    assert found == expected
    with sqlite3.connect(settings.db_path) as connection:
        assert {row[0] for row in connection.execute("SELECT rule_id FROM detections")} == expected


def test_a_filtered_host_slows_the_balanced_pace_below_the_port_scan_rule():
    # Five packets a second with two retries each (nmap --max-rate 5 --max-retries 2 against a host that drops them)
    # is fewer than two new ports a second: under PORT_SCAN, and SLOW_SCAN's to report.
    assert both_rules(paced(5, tries=3)) == {"SLOW_SCAN"}


def test_no_pace_falls_between_the_two_rules():
    for tenths in range(5, 101):
        found = both_rules(paced(tenths / 10, count=80))
        assert found and found <= {"PORT_SCAN", "SLOW_SCAN"}, f"{tenths / 10} ports a second: {found}"


def test_finding_says_how_many_ports_over_how_long():
    found = seen(ThreatDetector(), paced(2))
    assert rules(found) == ["SLOW_SCAN"]
    finding = found[0]
    assert (finding.severity, finding.src_ip, finding.dst_ip) == ("MEDIUM", SCANNER, TARGET)
    assert finding.evidence == {
        "distinct_ports": 40, "threshold": 40, "window_seconds": 1800, "span_seconds": 19,
        "response_target": SCANNER, "detector_layer": "threat-signals"}
    assert finding.message == ("40 distinct ports tried on one host over 19s, "
                               "too slowly for the port-scan rule's 5s window")
    assert finding.suppressed_reason is None
    allowed = ThreatDetector(allowlist=(ipaddress.ip_network(SCANNER + "/32"),))
    assert seen(allowed, paced(2))[0].suppressed_reason == "source_allowlisted"


# ------------------------------------------------------------------ what counts

def test_fin_xmas_and_flagless_probes_count_and_replies_do_not():
    for flags in (("FIN",), ("FIN", "PSH", "URG"), ()):
        assert rules(seen(ThreatDetector(), paced(2, flags=flags))) == ["SLOW_SCAN"], flags
    for flags in (("SYN", "ACK"), ("ACK",), ("RST",), ("RST", "ACK")):
        assert seen(ThreatDetector(), paced(2, flags=flags)) == [], flags
    assert seen(ThreatDetector(), paced(2, protocol="UDP", flags=())) == []
    assert seen(ThreatDetector(), paced(2, dst=SCANNER)) == [], "a host talking to itself"


def test_ports_are_counted_per_pair_of_hosts_and_repeats_once():
    detector = ThreatDetector()
    spread = [probe(index / 2, 1000 + index, dst=(TARGET, OTHER)[index % 2]) for index in range(78)]
    assert seen(detector, spread) == [], "39 ports on each of two hosts"
    assert rules(seen(detector, [probe(40, 5000)])) == ["SLOW_SCAN"], "the fortieth on one of them"
    repeats = ThreatDetector()
    assert seen(repeats, [probe(index / 2, 1000 + index % 39) for index in range(400)]) == []
    assert len(repeats.slow[(SCANNER, TARGET)]) == 39


def test_ports_older_than_the_window_are_forgotten():
    detector = ThreatDetector(ThreatDetectionSettings(slow_scan_window_seconds=600))
    assert seen(detector, paced(0.5, count=39)) == []
    assert seen(detector, [probe(700, 9000)]) == [], "ten minutes after the 39th"
    assert list(detector.slow[(SCANNER, TARGET)]) == [9000]
    patient = ThreatDetector(ThreatDetectionSettings(slow_scan_window_seconds=86400))
    assert rules(seen(patient, paced(1 / 300, count=40))) == ["SLOW_SCAN"], "one port every five minutes"


# ------------------------------------------------------------------ one scan, one rule

def test_a_fast_scan_is_left_to_the_port_scan_rule_whatever_follows_it():
    detector = ThreatDetector()
    assert seen(detector, paced(100, count=1000)) == []
    # The scanner then connects to a port it found, and to one it had not tried: still the same fast scan.
    assert seen(detector, [probe(120, 1999), probe(180, 22)]) == []


def test_a_paced_scan_after_a_fast_one_is_reported_once_the_burst_has_passed():
    detector = ThreatDetector()
    assert seen(detector, paced(100, count=40)) == []
    later = seen(detector, paced(2, count=30, first_port=3000, begin=300))
    assert rules(later) == ["SLOW_SCAN"]
    # Twenty of the fast ports were still counted when the twentieth paced one arrived; the next one pushed
    # the burst below what PORT_SCAN reports.
    assert later[0].detected_at == T0 + timedelta(seconds=310)


def test_bursts_too_small_for_the_port_scan_rule_add_up():
    bursts = [probe(60 * burst + index / 15, 1000 + 15 * burst + index) for burst in range(3) for index in range(15)]
    assert both_rules(bursts) == {"SLOW_SCAN"}


def test_the_port_scan_rule_it_defers_to_is_the_configured_one():
    lenient = ThreatDetector(fast_scan=(5, 60))
    assert rules(seen(lenient, paced(5))) == ["SLOW_SCAN"], "PORT_SCAN raised to 60 ports no longer sees 5 a second"
    strict = ThreatDetector(fast_scan=(5, 10))
    assert seen(strict, paced(2)) == [], "PORT_SCAN lowered to 10 ports already reports 2 a second"


# ------------------------------------------------------------------ state

def test_cooldown_is_per_pair_and_rollback_restores_exact_state():
    detector = ThreatDetector()
    events = paced(2, count=40)
    for event in events[:-1]:
        assert detector.analyze(event) == []
    before = copy.deepcopy((detector.slow, detector.last_emitted, list(detector.lru)))
    prepared = detector.prepare(events[-1])
    assert rules(prepared.results) == ["SLOW_SCAN"]
    prepared.rollback()
    assert (detector.slow, detector.last_emitted, list(detector.lru)) == before
    assert rules(detector.analyze(events[-1])) == ["SLOW_SCAN"], "rollback consumed no cooldown"
    assert seen(detector, paced(2, count=40, first_port=2000, begin=30)) == [], "the same pair, within the cooldown"
    assert rules(seen(detector, paced(2, count=40, first_port=2000, begin=30, dst=OTHER))) == ["SLOW_SCAN"]
    assert rules(seen(detector, paced(2, count=40, first_port=4000, begin=700))) == ["SLOW_SCAN"], "after it"


def test_state_is_bounded_by_the_threshold_and_the_shared_lru():
    detector = ThreatDetector(ThreatDetectionSettings(max_tracked_keys=64))
    seen(detector, paced(2, count=500))
    assert len(detector.slow[(SCANNER, TARGET)]) == 40
    for index in range(2000):
        detector.analyze(probe(index / 1000, 80, src=f"198.51.{index // 250}.{index % 250 + 1}"))
    assert len(detector.lru) <= 64 and detector.state_size() <= 64
    assert (SCANNER, TARGET) not in detector.slow, "the least recently active pair is forgotten first"


# ------------------------------------------------------------------ settings

def test_settings_parse_refuse_and_are_described(tmp_path):
    path = tmp_path / "settings.toml"
    path.write_text("[threat_detection]\nslow_scan_window_seconds = 3600\nslow_scan_distinct_ports = 25\n",
                    encoding="utf-8")
    threat = load_settings(path).threat
    assert (threat.slow_scan_window_seconds, threat.slow_scan_distinct_ports) == (3600, 25)
    for body in ("slow_scan_window_seconds = 59", "slow_scan_window_seconds = 86401",
                 "slow_scan_distinct_ports = 1", "slow_scan_distinct_ports = 4097",
                 "slow_scan_distinct_ports = true", 'slow_scan_window_seconds = "1800"'):
        path.write_text("[threat_detection]\n" + body + "\n", encoding="utf-8")
        with pytest.raises(ValidationError):
            load_settings(path)
    document = registry_document()
    assert document["default_settings"]["slow_scan_window_seconds"] == 1800
    assert document["default_settings"]["slow_scan_distinct_ports"] == 40
    described = {rule["rule_id"]: rule for rule in document["rules"]}["SLOW_SCAN"]
    assert (described["severity"], described["attack"], described["response_party"]) == ("MEDIUM", ["T1046"], "source")


def test_service_gives_the_detector_the_configured_port_scan_rule(tmp_path):
    settings = Settings(db_path=tmp_path / "audit.db",
                        detection=DetectionSettings(port_scan_window_seconds=3, port_scan_distinct_ports=12))
    with Store(settings.db_path) as store:
        detector = MegalodonService(settings, store).threat_detector
    assert (detector._fast_window, detector._fast_ports) == (3_000_000, 12)
