"""SEQUENTIAL_SCAN and SLOW_EXFILTRATION: evidence that adds up, at any pace.

The window rules count to a number inside a fixed time, so a scan or upload paced below the window is never
reported. These two rules accumulate evidence instead: a threshold random walk over first-contact outcomes (Jung et
al., IEEE S&P 2004) and Page's CUSUM over upload bytes. All traffic here is synthetic.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from megalodon.config import load_settings
from megalodon.models import PacketEvent
from megalodon.rule_catalog import BY_ID
from megalodon.threat_detector import MAX_WALK_CONTACTS, ThreatDetectionSettings, ThreatDetector, registry_document
from megalodon.validation import ValidationError

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
PROBER, TARGET, OTHER = "192.168.1.50", "192.168.1.10", "192.168.1.11"
MIB = 1024 * 1024


def tcp(at, src, dst, flags, src_port, dst_port, size=60):
    return PacketEvent(T0 + timedelta(seconds=at), src, dst, "TCP", src_port=src_port, dst_port=dst_port,
                       tcp_flags=frozenset(flags), byte_count=size)


def contact(at, port, answer, *, src=PROBER, dst=TARGET):
    """One first contact and the target's answer: "open", "closed" (reset) or None (dropped)."""
    events = [tcp(at, src, dst, {"SYN"}, 40000 + port % 20000, port)]
    if answer == "open":
        events.append(tcp(at + 0.01, dst, src, {"SYN", "ACK"}, port, 40000 + port % 20000))
    elif answer == "closed":
        events.append(tcp(at + 0.01, dst, src, {"RST", "ACK"}, port, 40000 + port % 20000))
    return events


def run(detector, events):
    return [item for event in events for item in detector.analyze(event)]


def named(found, rule):
    return [item for item in found if item.rule_id == rule]


# ------------------------------------------------------------------ SEQUENTIAL_SCAN

def test_a_paced_scan_of_refused_ports_is_a_sequential_scan():
    detector = ThreatDetector()
    # One port a minute: far below PORT_SCAN (20 in 5 s) and SLOW_SCAN (40 in 30 min).
    events = [event for n in range(12) for event in contact(60 * n, 1000 + n, "open" if n == 2 else "closed")]
    found = run(detector, events)
    assert [item.rule_id for item in found] == ["SEQUENTIAL_SCAN"]
    finding = found[0]
    # 9 refused, 1 answered: the walk reaches 8 at the tenth contact.
    assert finding.detected_at == T0 + timedelta(seconds=9 * 60 + 0.01)
    assert finding.evidence["net_failures"] == 8
    assert finding.evidence["failed_contacts"] == 9
    assert finding.evidence["answered_contacts"] == 1
    assert finding.evidence["distinct_hosts"] == 1
    assert finding.evidence["response_target"] == PROBER
    assert finding.severity == BY_ID["SEQUENTIAL_SCAN"].severity == "MEDIUM"
    assert PROBER in finding.message and "8 more times" in finding.message


def test_a_slow_sweep_of_one_port_across_hosts_is_reported():
    detector = ThreatDetector()
    hosts = [f"192.168.1.{n}" for n in range(100, 110)]
    events = [event for n, host in enumerate(hosts) for event in contact(120 * n, 445, "closed", dst=host)]
    found = named(run(detector, events), "SEQUENTIAL_SCAN")
    assert len(found) == 1 and found[0].evidence["distinct_hosts"] == 8


def test_dropped_contacts_count_only_when_the_target_is_visible():
    # A host firewall that drops probes sends no reset; the target never answers.
    blind = ThreatDetector()
    events = [event for n in range(20) for event in contact(30 * n, 2000 + n, None)]
    assert run(blind, events) == []          # the capture never saw the target send: unknown, not failed

    seen = ThreatDetector()
    # The target's own traffic shows this capture sees both directions.
    seen.analyze(tcp(-1, TARGET, "192.168.1.1", {"ACK"}, 5000, 22))
    found = named(run(seen, events), "SEQUENTIAL_SCAN")
    assert len(found) == 1
    assert found[0].evidence["unanswered_contacts"] == 8
    assert found[0].evidence["reply_window_seconds"] == 5


def test_answered_contacts_walk_down_and_the_floor_is_zero():
    detector = ThreatDetector()
    # An ordinary client: 30 first contacts answered, a few refused among them.
    events = [event for n in range(30) for event in contact(10 * n, 3000 + n, "closed" if n % 5 == 0 else "open")]
    assert run(detector, events) == []
    # The floor at zero: credit earned earlier does not hide a scan that starts later.
    later = [event for n in range(8) for event in contact(400 + 10 * n, 4000 + n, "closed")]
    found = run(detector, later)
    assert [item.rule_id for item in found] == ["SEQUENTIAL_SCAN"]
    assert found[0].evidence["answered_contacts"] == 24


def test_retries_and_outbound_contacts_do_not_step_the_walk():
    detector = ThreatDetector()
    # The same refused port, tried again and again, is one first contact.
    events = [event for n in range(20) for event in contact(10 * n, 8080, "closed")]
    assert run(detector, events) == []
    # Contacts from an internal host to public addresses fail for ordinary reasons (peers, blocked sites).
    events = [event for n in range(20) for event in contact(500 + 10 * n, 6881, "closed", dst=f"8.8.{n}.7")]
    assert run(detector, events) == []
    # Flow records carry no answer.
    flows = [PacketEvent(T0 + timedelta(seconds=n), PROBER, TARGET, "TCP", dst_port=5000 + n) for n in range(20)]
    assert run(detector, flows) == []


def test_an_inbound_scanner_from_outside_is_walked():
    detector = ThreatDetector()
    events = [event for n in range(8) for event in contact(30 * n, 100 + n, "closed", src="203.0.113.9")]
    found = run(detector, events)
    assert [item.rule_id for item in found] == ["SEQUENTIAL_SCAN"]
    assert found[0].evidence["response_target"] == "203.0.113.9"


def test_a_fast_scan_is_left_to_port_scan():
    detector = ThreatDetector()
    events = [event for n in range(30) for event in contact(n * 0.1, 1 + n, "closed")]
    assert named(run(detector, events), "SEQUENTIAL_SCAN") == []


def test_a_reply_settles_only_its_own_probe():
    detector = ThreatDetector()
    events = []
    for n in range(10):
        port = 7000 + n
        events.append(tcp(30 * n, PROBER, TARGET, {"SYN"}, 41000 + n, port))
        # A reset from another connection between the same hosts, then the probe's real answer.
        events.append(tcp(30 * n + 0.01, TARGET, PROBER, {"RST", "ACK"}, port, 52000 + n))
        events.append(tcp(30 * n + 0.02, TARGET, PROBER, {"SYN", "ACK"}, port, 41000 + n))
    assert run(detector, events) == []
    assert detector.walk_score[PROBER][2] == 10          # ten answered contacts


def test_a_same_port_burst_across_hosts_does_not_hide_a_later_slow_sweep():
    detector = ThreatDetector()
    hosts = [f"192.168.2.{n}" for n in range(1, 33)]
    # 20 refused contacts to port 445 within two seconds: one port, so PORT_SCAN cannot report them.
    burst = [event for n, host in enumerate(hosts[:20]) for event in contact(n * 0.1, 445, "closed", dst=host)]
    slow = [event for n, host in enumerate(hosts[20:]) for event in contact(30 + 30 * n, 445, "closed", dst=host)]
    found = run(detector, burst + slow)
    assert [item.rule_id for item in found] == ["SEQUENTIAL_SCAN"]


def test_a_score_whose_failures_were_forgotten_still_reports_without_error():
    detector = ThreatDetector()
    failed = [event for n in range(270) for event in contact(10 * n, 20000 + n, "closed")]
    answered = [event for n in range(MAX_WALK_CONTACTS) for event in contact(2700 + 10 * n, 40000 + n, "open")]
    found = run(detector, failed + answered)
    # The walk stays above 8 after the history has forgotten every failure; reports go on, without an error.
    assert detector.walk_score[PROBER][0] >= 8
    assert not any(outcome in {"refused", "silent"} for _, outcome, _ in detector.walk[PROBER].values())
    assert named(found, "SEQUENTIAL_SCAN")
    # The next contact after the cooldown reports from the score alone: no retained failure to index.
    walked = named(run(detector, contact(2700 + 10 * MAX_WALK_CONTACTS + 700, 60000, None)), "SEQUENTIAL_SCAN")
    assert walked[0].evidence["distinct_hosts"] == 0 and walked[0].evidence["span_seconds"] == 0


def test_an_idle_source_starts_a_new_walk():
    detector = ThreatDetector()
    first = [event for n in range(7) for event in contact(10 * n, 100 + n, "closed")]
    assert run(detector, first) == []
    later = [event for n in range(7) for event in contact(21600 + 100 + 10 * n, 200 + n, "closed")]
    assert run(detector, later) == []      # 7 then 7 after six idle hours: never 8 in one walk


def test_a_walk_remembers_a_bounded_number_of_contacts():
    detector = ThreatDetector(ThreatDetectionSettings(scan_walk_threshold=256))
    events = [event for n in range(MAX_WALK_CONTACTS + 50) for event in contact(n, 10000 + n, "open")]
    run(detector, events)
    assert len(detector.walk[PROBER]) == MAX_WALK_CONTACTS


# ------------------------------------------------------------------ SLOW_EXFILTRATION

def upload(seconds, kib_per_second, *, start=0, step=10, dst="8.8.4.4"):
    size = kib_per_second * 1024 * step
    return [tcp(start + t, PROBER, dst, {"ACK"}, 50000, 443, size) for t in range(0, seconds, step)]


def test_a_steady_upload_under_the_window_rule_adds_up():
    detector = ThreatDetector()
    # 1 GiB an hour: about 0.28 MiB a second, under DATA_EXFILTRATION's 100 MiB in 300 s.
    found = run(detector, upload(3600, 1024 * 1024 // 3600))
    assert [item.rule_id for item in found] == ["SLOW_EXFILTRATION"]
    finding = found[0]
    assert finding.evidence["excess_mebibytes"] == 512
    assert finding.evidence["allowance_kib_per_second"] == 128
    assert finding.evidence["response_target"] == "8.8.4.4"
    assert 3000 <= finding.evidence["span_seconds"] <= 3500       # about 56 minutes
    assert finding.severity == "MEDIUM"


def test_an_upload_at_the_allowance_never_reports():
    detector = ThreatDetector()
    assert run(detector, upload(36000, 128, step=60)) == []


def test_bursts_with_quiet_between_drain_away():
    detector = ThreatDetector()
    # 50 MiB every 10 minutes: 83 KiB/s on average, below the allowance.
    events = [tcp(600 * n, PROBER, "8.8.4.4", {"ACK"}, 50000, 443, 50 * MIB) for n in range(60)]
    assert run(detector, events) == []


def test_a_burst_reported_by_the_window_rule_is_not_reported_again():
    detector = ThreatDetector()
    burst = [tcp(t, PROBER, "8.8.4.4", {"ACK"}, 50000, 443, 2 * MIB) for t in range(0, 300, 1)]
    steady = upload(3000, 300, start=300, step=10)   # the same run goes on below the window rule
    found = run(detector, burst + steady)
    assert [item.rule_id for item in found] == ["DATA_EXFILTRATION"]


def test_a_long_transfer_is_reported_once_per_threshold_of_excess():
    detector = ThreatDetector()
    found = run(detector, upload(4 * 3600, 284, step=20))
    assert [item.rule_id for item in found] == ["SLOW_EXFILTRATION"] * 4


def test_only_internal_to_public_uploads_are_summed():
    detector = ThreatDetector()
    inbound = [tcp(t, "8.8.4.4", PROBER, {"ACK"}, 443, 50000, 10 * MIB) for t in range(0, 3600, 10)]
    lan = [tcp(t, PROBER, TARGET, {"ACK"}, 50000, 445, 10 * MIB) for t in range(0, 3600, 10)]
    assert run(detector, inbound + lan) == []


# ------------------------------------------------------------------ shared contract

def test_rollback_restores_both_rules_exactly():
    detector = ThreatDetector()
    detector.analyze(tcp(-1, TARGET, "192.168.1.1", {"ACK"}, 5000, 22))
    run(detector, [event for n in range(5) for event in contact(10 * n, 100 + n, None)])
    run(detector, upload(600, 900))
    before = copy.deepcopy(detector)
    for event in contact(100, 999, "closed") + upload(60, 900, start=700) + contact(400, 998, None):
        prepared = detector.prepare(event)
        prepared.rollback()
    for name in ("walk", "walk_score", "speakers", "trickle", "last_emitted", "lru"):
        assert getattr(detector, name) == getattr(before, name), name


def test_settings_are_bounded_and_load_from_toml(tmp_path):
    for name, value in (("scan_walk_threshold", 2), ("scan_walk_reply_seconds", 61),
                        ("scan_walk_idle_seconds", 10), ("slow_exfiltration_allowance_kib", 0),
                        ("slow_exfiltration_threshold_mib", True)):
        with pytest.raises(ValueError):
            ThreatDetectionSettings(**{name: value})
    path = tmp_path / "settings.toml"
    path.write_text("[threat_detection]\nscan_walk_threshold = 12\nslow_exfiltration_allowance_kib = 256\n")
    loaded = load_settings(path).threat
    assert (loaded.scan_walk_threshold, loaded.slow_exfiltration_allowance_kib) == (12, 256)
    path.write_text("[threat_detection]\nscan_walk_threshold = 1\n")
    with pytest.raises(ValidationError):
        load_settings(path)


def test_registry_describes_both_rules():
    document = registry_document()
    rules = {rule["rule_id"]: rule for rule in document["rules"]}
    assert rules["SEQUENTIAL_SCAN"]["attack"] == ["T1046", "T1018"]
    assert rules["SLOW_EXFILTRATION"]["response_party"] == "destination"
    assert document["default_settings"]["scan_walk_threshold"] == 8
    assert document["default_settings"]["slow_exfiltration_threshold_mib"] == 512


# ------------------------------------------------------------------ DNS_TUNNEL_VOLUME

def lookup(at, name, src=PROBER):
    return PacketEvent(T0 + timedelta(seconds=at), src, "192.168.1.1", "UDP", src_port=53000, dst_port=53,
                       dns_query_name=name)


def tunnel_names(count, chars=52):
    import base64
    import hashlib
    return [base64.b32encode(hashlib.sha256(str(n).encode()).digest()).decode().lower().rstrip("=")[:chars]
            + ".exfil-example.com" for n in range(count)]


def dns_detector(**settings):
    return ThreatDetector(ThreatDetectionSettings(dns_names=True, **settings))


def test_a_slow_dns_tunnel_adds_up_what_its_names_carry():
    detector = dns_detector()
    # One 52-character base32 name (about 234 bits) every 10 seconds: far under the churn rule's 30 a minute.
    everything = run(detector, [lookup(10 * n, name) for n, name in enumerate(tunnel_names(800))])
    assert "DNS_TUNNEL_CHURN" not in {item.rule_id for item in everything}
    found = named(everything, "DNS_TUNNEL_VOLUME")      # the names also read as generated (DGA_DOMAIN)
    finding = found[0]
    assert finding.evidence["carried_kib"] == 16
    assert finding.evidence["registrable_domain"] == "exfil-example.com"
    assert finding.evidence["allowance_bits_per_second"] == 2
    assert 5500 <= finding.evidence["span_seconds"] <= 6500       # about 100 minutes
    assert finding.evidence["response_target"] == PROBER
    assert any(word == "exfil-example.com" for word in finding.message.split())   # a whole word, not a substring


def test_repeated_and_ordinary_names_carry_nothing_new():
    detector = dns_detector()
    same = [lookup(n, "a1b2c3d4e5f6g7h8i9j0.exfil-example.com") for n in range(5000)]
    assert named(run(detector, same), "DNS_TUNNEL_VOLUME") == []
    sites = ["www", "mail", "cdn", "api", "static", "img", "login", "docs"]
    ordinary = [lookup(60 * n, f"{sites[n % 8]}{n % 40}.news-example.org") for n in range(2000)]
    assert named(run(detector, ordinary), "DNS_TUNNEL_VOLUME") == []


def templated_names(count):
    import random
    draw = random.Random(7)
    return [f"telemetry-session-{draw.randrange(10 ** 6):06d}.region-us-east-1.telemetry-example.net"
            for _ in range(count)]


def test_templated_names_are_charged_only_for_what_differs():
    # One templated name every 4 seconds for 80 minutes. Spelled at their own entropy these names would
    # add about 158 bits each and cross 16 KiB after about an hour; their LZ code against the previous
    # names is about 57 bits, which stays under the threshold.
    from megalodon import domain_signals
    names = templated_names(1200)
    spelled = sum(len(n.split(".telemetry")[0].replace(".", "")) * domain_signals.entropy(
        n.split(".telemetry")[0].replace(".", "")) for n in names) / len(names)
    assert spelled > 150
    assert named(run(dns_detector(), [lookup(4 * n, name) for n, name in enumerate(names)]), "DNS_TUNNEL_VOLUME") == []


def test_a_tunnel_that_wraps_its_data_in_a_template_still_adds_up():
    # Each name copies the previous one's template but carries 40 new base32 characters (about 200 bits).
    payloads = [name.split(".")[0][:40] for name in tunnel_names(800)]
    names = [f"telemetry-session-{data}.region-us-east-1.exfil-example.com" for data in payloads]
    found = named(run(dns_detector(), [lookup(10 * n, name) for n, name in enumerate(names)]), "DNS_TUNNEL_VOLUME")
    assert found and found[0].evidence["carried_kib"] == 16


def test_exempt_names_and_the_bare_domain_are_not_counted():
    detector = dns_detector(dns_volume_threshold_kib=1)
    names = [name.replace(".exfil-example.com", ".cloudfront.net") for name in tunnel_names(200)]
    names += [f"{n}.1.168.192.in-addr.arpa" for n in range(200)] + ["exfil-example.com"] * 50
    assert named(run(detector, [lookup(n, name) for n, name in enumerate(names)]), "DNS_TUNNEL_VOLUME") == []


def test_dns_volume_needs_dns_names_and_rolls_back():
    assert named(run(ThreatDetector(), [lookup(n, name) for n, name in enumerate(tunnel_names(1000))]),
                 "DNS_TUNNEL_VOLUME") == []
    detector = dns_detector()
    run(detector, [lookup(n, name) for n, name in enumerate(tunnel_names(50))])
    before = copy.deepcopy(detector)
    prepared = detector.prepare(lookup(100, tunnel_names(51)[-1]))
    prepared.rollback()
    assert (detector.carried, detector.carried_bits) == (before.carried, before.carried_bits)
