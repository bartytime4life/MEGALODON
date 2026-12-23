"""SLOW_BRUTE_FORCE: a sequential test (Wald's SPRT, in Page's CUSUM form) on connection starts to one
authentication service, for guessing paced below the 15-in-60-seconds window. All traffic is synthetic."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import math

import pytest

from megalodon.models import PacketEvent
from megalodon.rule_catalog import BY_ID
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
GUESSER, SERVER = "8.8.9.7", "192.168.1.10"


def attempt(at, port=22, src=GUESSER, flags=frozenset({"SYN"})):
    return PacketEvent(T0 + timedelta(seconds=at), src, SERVER, "TCP", src_port=40000, dst_port=port,
                       tcp_flags=frozenset(flags), byte_count=60)


def slow(detector, events):
    return [item for event in events for item in detector.analyze(event) if item.rule_id == "SLOW_BRUTE_FORCE"]


def first_report(spacing, count=2000):
    detector = ThreatDetector()
    for n in range(count):
        if slow(detector, [attempt(n * spacing)]):
            return n + 1
    return None


def test_one_guess_a_minute_adds_up_to_a_slow_brute_force():
    detector = ThreatDetector()
    found = slow(detector, [attempt(n * 60) for n in range(20)])
    assert [item.rule_id for item in found] == ["SLOW_BRUTE_FORCE"]
    result = found[0]
    assert result.severity == "MEDIUM" and result.src_ip == GUESSER
    # Each start adds ln(60/6) = 2.30 nats and a minute drains 54/3600 * 60 = 0.9: 14 * 2.30 - 13 * 0.9 = 20.5.
    assert result.evidence["attempts"] == 14 and result.evidence["span_seconds"] == 13 * 60
    assert result.evidence["evidence_nats"] >= 20 and result.evidence["service"] == "ssh"
    assert "paced below the 15-in-60s rule" in result.message


def test_the_pace_decides_how_long_it_takes_and_slow_enough_never_adds_up():
    assert first_report(60) == 14
    assert 35 <= first_report(120) <= 45
    # 2.30 nats in, 2.25 out: just above the break-even pace, so it takes about 14 hours.
    assert 300 <= first_report(150, 400) <= 400
    assert first_report(180, 1000) is None, "2.30 nats in, 2.70 out: it never adds up"
    assert first_report(600) is None, "six an hour is the normal rate"


def test_a_fast_burst_is_left_to_the_window_rule():
    detector = ThreatDetector()
    found = [item.rule_id for n in range(60) for item in detector.analyze(attempt(n * 2))]
    assert "BRUTE_FORCE" in found and "SLOW_BRUTE_FORCE" not in found


def test_a_short_burst_under_the_window_rule_waits_for_a_whole_window():
    detector = ThreatDetector()
    # 14 tries in 26 s: 32 nats but inside one window, where BRUTE_FORCE (15) did not fire.
    assert slow(detector, [attempt(n * 2) for n in range(14)]) == []
    found = slow(detector, [attempt(90)])
    assert len(found) == 1 and found[0].evidence["attempts"] == 15 and found[0].evidence["span_seconds"] == 90


def test_only_connection_starts_to_authentication_services_count():
    detector = ThreatDetector()
    assert slow(detector, [attempt(n * 60, port=443) for n in range(30)]) == []
    assert slow(detector, [attempt(n * 60, flags={"SYN", "ACK"}) for n in range(30)]) == []


def test_a_quiet_spell_takes_the_evidence_away():
    detector = ThreatDetector()
    assert slow(detector, [attempt(n * 60) for n in range(10)]) == []
    score = detector.guess[(GUESSER, SERVER, 22)][0]
    assert score == pytest.approx(10 * math.log(10) - 9 * 0.9)
    # Half an hour later the run starts again from nothing.
    assert slow(detector, [attempt(10 * 60 + 1800 + n * 60) for n in range(10)]) == []
    assert detector.guess[(GUESSER, SERVER, 22)][3] == 10


def test_a_rolled_back_preparation_learns_nothing():
    detector = ThreatDetector()
    slow(detector, [attempt(n * 60) for n in range(13)])
    before = copy.deepcopy(detector.guess)
    prepared = detector.prepare(attempt(13 * 60))
    assert [item.rule_id for item in prepared.results] == ["SLOW_BRUTE_FORCE"]
    prepared.rollback()
    assert detector.guess == before
    assert len(slow(detector, [attempt(13 * 60)])) == 1


@pytest.mark.parametrize("changes", [dict(slow_brute_force_normal_per_hour=60, slow_brute_force_attack_per_hour=60),
                                     dict(slow_brute_force_threshold=0),
                                     dict(slow_brute_force_normal_per_hour=True)])
def test_bad_settings_are_refused(changes):
    with pytest.raises(ValueError):
        ThreatDetectionSettings(**changes)


def test_the_rule_is_catalogued():
    assert BY_ID["SLOW_BRUTE_FORCE"].attack == ("T1110",) and BY_ID["SLOW_BRUTE_FORCE"].severity == "MEDIUM"
