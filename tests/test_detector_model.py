"""Model-based tests of the detectors' prepare / commit / rollback contract.

The service prepares each event, then commits it only if the event's audit bundle commits, and rolls it back
otherwise. Hand-written tests check one rollback after a few events. These run long, seeded, random event streams
that mix every rule (brute force, sweeps, slow scans, exfiltration, beacons, decoys, watchlist, DNS names, TLS
ClientHellos, ARP, DHCP, neighbour discovery, DNS bypass) and resolve each preparation at random by commit,
rollback, or a lost handle unwound by rollback_pending. Two properties must hold after every step:

* **exact undo**: a rolled-back preparation leaves every piece of detector state, including the order of every
  ordered map, as it was before prepare;
* **differential equivalence**: the detector under test, whatever it rolled back, matches a reference detector fed
  only the committed events, in state and in every committed event's findings.

They also check the memory bound the threat detector documents: one LRU key cap over every per-key table. Every
event is synthetic: documentation and private address space, example.test names and made-up fingerprints.
"""
from __future__ import annotations

from collections import Counter, OrderedDict, deque
from datetime import datetime, timedelta, timezone
import random

import pytest

from megalodon.config import DetectionSettings
from megalodon.detector import Detector
from megalodon.models import PacketEvent
from megalodon.threat_detector import MAX_DHCP_SERVERS, MAX_IPV6_ROUTERS, ThreatDetectionSettings, ThreatDetector
from megalodon.watchlist import Watchlist, parse_lines

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
LAN = [f"192.168.1.{i}" for i in range(2, 9)]
PUBLIC = ["8.8.4.4", "1.1.1.1", "9.9.9.9", "203.0.113.66", "198.51.100.7"]
V6 = ["fe80::1", "fe80::2", "fe80::3"]
MACS = ["02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"]
NAMES = ["www.example.test", "a1b2c3d4e5f6g7h8.example.com", "xk2j9fq0zr7lm3pt8bq4.example.org",
         "data.oast.fun", "q.cdn.example.net", "zz9qq8ww7ee6rr5tt4yy.tunnel.example.com"]
JA3 = ["0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"]
IMMUTABLE = {"settings", "allowlist", "watchlist", "_decoy_ports", "_decoy_addresses", "_dhcp_servers",
             "_ipv6_routers", "_dns_resolvers", "_pending", "_fast_window", "_fast_ports"}


def canonical(value):
    """A comparable form that keeps the order of every dict, deque and list (dict == dict ignores it).

    A Counter is compared as a multiset: the core detector reads only how many distinct ports it holds, and its
    rollback may restore a port's count at a different position, which no reader can observe."""
    if isinstance(value, Counter):
        return ("counter", tuple(sorted(value.items())))
    if isinstance(value, (dict, OrderedDict)):
        return ("map", tuple((canonical(k), canonical(v)) for k, v in value.items()))
    if isinstance(value, (deque, list, tuple)):
        return (type(value).__name__, tuple(canonical(v) for v in value))
    if isinstance(value, (set, frozenset)):
        return ("set", tuple(sorted(map(repr, value))))
    return value


def state(detector):
    return canonical({name: value for name, value in sorted(vars(detector).items())
                      if name not in IMMUTABLE and not callable(value)})


def threat_event(rng: random.Random, at: datetime) -> PacketEvent:
    kind = rng.choice(("brute", "sweep", "slow", "exfil", "beacon", "decoy", "ioc", "dns", "tls", "arp", "dhcp",
                       "nd", "bypass"))
    src, dst = rng.choice(LAN), rng.choice(PUBLIC)
    syn = frozenset({"SYN"})
    if kind == "brute":
        return PacketEvent(at, rng.choice(PUBLIC), rng.choice(LAN[:2]), "TCP", src_port=40000,
                           dst_port=rng.choice((22, 3389)), tcp_flags=syn)
    if kind == "sweep":
        return PacketEvent(at, src, rng.choice(LAN + ["10.0.0.%d" % rng.randrange(1, 40)]), "TCP",
                           src_port=40001, dst_port=445, tcp_flags=syn)
    if kind == "slow":
        return PacketEvent(at, rng.choice(PUBLIC), LAN[0], "TCP", src_port=40002,
                           dst_port=rng.randrange(1000, 1100), tcp_flags=syn)
    if kind == "exfil":
        return PacketEvent(at, src, dst, "TCP", src_port=40003, dst_port=443,
                           byte_count=rng.choice((1500, 40 * 1024 * 1024)))
    if kind == "beacon":
        return PacketEvent(at, LAN[1], "1.1.1.1", "TCP", src_port=40004, dst_port=8443, tcp_flags=syn)
    if kind == "decoy":
        return PacketEvent(at, src, rng.choice(("192.168.1.250", LAN[0])), "TCP", src_port=40005,
                           dst_port=rng.choice((2323, 80)), tcp_flags=syn)
    if kind == "ioc":
        return PacketEvent(at, src, "203.0.113.66", "TCP", src_port=40006, dst_port=443, tcp_flags=syn)
    if kind == "dns":
        name = rng.choice(NAMES)
        if rng.random() < 0.5:
            name = f"x{rng.randrange(10**6)}.{name}"
        return PacketEvent(at, src, "192.168.1.1", "DNS", src_port=5353, dst_port=53, dns_query_name=name,
                           dns_query_length=len(name))
    if kind == "tls":
        return PacketEvent(at, src, dst, "TCP", src_port=40007, dst_port=443, tcp_flags=frozenset({"ACK", "PSH"}),
                           tls_ja3=rng.choice(JA3), tls_sni=rng.choice(NAMES + [None]))
    if kind == "arp":
        return PacketEvent(at, rng.choice(LAN[:3]), LAN[3], "ARP", arp_opcode=rng.choice((1, 2)),
                           arp_sender_mac=rng.choice(MACS))
    if kind == "dhcp":
        server = rng.choice(("192.168.1.1", "192.168.1.66", f"192.168.1.{rng.randrange(100, 125)}"))
        return PacketEvent(at, server, "255.255.255.255", "UDP", src_port=67, dst_port=68,
                           dhcp_message_type=rng.choice((2, 5)), dhcp_server_id=server)
    if kind == "nd":
        nd_type = rng.choice((134, 136))
        return PacketEvent(at, rng.choice(V6 + [f"fe80::{rng.randrange(16, 40):x}"]), "ff02::1", "ICMPV6", nd_type=nd_type, nd_mac=rng.choice(MACS),
                           nd_target=rng.choice(V6) if nd_type == 136 else None,
                           ra_router_lifetime=rng.choice((0, 1800)) if nd_type == 134 else None)
    return PacketEvent(at, src, rng.choice(("8.8.8.8", "1.1.1.1", "192.168.1.1")), "UDP", src_port=40008,
                       dst_port=rng.choice((53, 853)))


def threat_detector(max_keys: int) -> ThreatDetector:
    settings = ThreatDetectionSettings(
        max_tracked_keys=max_keys, alert_cooldown_seconds=5, decoy_ports=(2323,), decoy_addresses=("192.168.1.250",),
        dns_names=True, tls_fingerprints=True, lan_integrity=True, dns_bypass=True, brute_force_attempts=4,
        host_sweep_distinct_hosts=5, slow_scan_distinct_ports=6, exfiltration_threshold_mib=60,
        beacon_min_intervals=4, dns_churn_distinct_subdomains=4)
    return ThreatDetector(settings, watchlist=Watchlist(parse_lines(["203.0.113.66", "oast.fun"])))


def threat_bound(keys):
    """One LRU cap over every per-key table; DHCP servers and IPv6 routers are capped on their own."""
    def check(detector):
        assert len(detector.lru) <= keys
        assert len(detector.dhcp) <= MAX_DHCP_SERVERS and len(detector.routers) <= MAX_IPV6_ROUTERS
        assert detector.state_size() <= keys + MAX_DHCP_SERVERS + MAX_IPV6_ROUTERS
    return check


def findings(results):
    return [(r.rule_id, r.severity, r.src_ip, r.dst_ip, r.detected_at, r.message, repr(r.evidence)) for r in results]


def run_model(make, next_event, seed: int, steps: int, check_bound=None, start=T0):
    rng = random.Random(seed)
    tested, reference = make(), make()
    at = start
    counts = dict(commit=0, rollback=0, lost=0, found=0)
    for step in range(steps):
        at += timedelta(milliseconds=rng.choice((1, 50, 900, 4000, 30_000)))
        event = next_event(rng, at)
        before = state(tested)
        prepared = tested.prepare(event)
        choice = rng.random()
        if choice < 0.55:
            prepared.commit()
            counts['commit'] += 1
            expected = reference.analyze(event)
            assert findings(prepared.results) == findings(expected), f'step {step}: {event}'
            counts['found'] += bool(expected)
        elif choice < 0.85:
            prepared.rollback()
            counts['rollback'] += 1
            assert state(tested) == before, f'step {step}: rollback did not restore state after {event}'
        else:
            assert tested.rollback_pending() is True
            counts['lost'] += 1
            assert state(tested) == before, f'step {step}: rollback_pending did not restore state after {event}'
        assert state(tested) == state(reference), f'step {step}: differs from committed-only replay'
        if check_bound:
            check_bound(tested)
    return counts


@pytest.mark.parametrize("seed", range(6))
def test_threat_detector_rollback_is_exact_and_matches_a_committed_only_replay(seed):
    counts = run_model(lambda: threat_detector(16), threat_event, seed, 1500, threat_bound(16))
    assert counts['rollback'] > 300 and counts['lost'] > 100 and counts['found'] > 20, counts


@pytest.mark.parametrize("seed", range(3))
def test_threat_detector_state_with_a_roomy_cap(seed):
    counts = run_model(lambda: threat_detector(4096), threat_event, 100 + seed, 1000, threat_bound(4096))
    assert counts['found'] > 20, counts


def core_event(rng: random.Random, at: datetime) -> PacketEvent:
    src = rng.choice(("198.51.100.7", "198.51.100.8", "203.0.113.9", "192.168.1.5"))
    kind = rng.random()
    if kind < 0.5:
        flags = rng.choice(({"SYN"}, {"SYN", "ACK"}, {"FIN"}, set()))
        return PacketEvent(at, src, LAN[0], "TCP", src_port=40000, dst_port=rng.randrange(20, 60),
                           tcp_flags=frozenset(flags))
    if kind < 0.8:
        name = "q" * rng.randrange(5, 80) + ".example.test"
        return PacketEvent(at, src, "192.168.1.1", "DNS", src_port=5353, dst_port=53, dns_query_length=len(name))
    return PacketEvent(at, src, LAN[0], "UDP", src_port=40000, dst_port=rng.randrange(20, 60))


@pytest.mark.parametrize("seed", range(4))
def test_core_detector_rollback_is_exact_and_matches_a_committed_only_replay(seed):
    settings = DetectionSettings(syn_flood_threshold=6, port_scan_distinct_ports=5, dns_query_length=40,
                                 alert_cooldown_seconds=2, max_tracked_sources=3, max_events_per_source_window=8)

    def bound(detector):
        assert len(detector.source_order) <= 3

    # The core detector refuses events from the future, so this stream starts in the past.
    counts = run_model(lambda: Detector(settings), core_event, seed, 1500, bound, start=datetime(2025, 1, 1, tzinfo=timezone.utc))
    assert counts['rollback'] > 300 and counts['found'] > 20, counts


def test_the_model_notices_a_state_change_rollback_does_not_undo():
    """Negative control: state written behind the journal's back must fail the exact-undo property."""
    detector = threat_detector(16)
    before = state(detector)
    prepared = detector.prepare(PacketEvent(T0, LAN[0], "8.8.4.4", "TCP", src_port=1, dst_port=443,
                                            tcp_flags=frozenset({"SYN"})))
    detector.exfil_totals[("leak", "leak")] = 1           # a mutation no journal entry records
    prepared.rollback()
    assert state(detector) != before
    detector.exfil_totals.pop(("leak", "leak"))
    assert state(detector) == before


def test_the_model_notices_reordering():
    """Negative control: a rollback that restores the right entries in the wrong order must fail too."""
    first, second = OrderedDict(a=1, b=2), OrderedDict(b=2, a=1)
    assert first == dict(second) and canonical(first) != canonical(second)


def test_the_model_catches_a_journal_that_forgets_one_undo(monkeypatch):
    """Negative control in memory: a journal whose popleft records no inverse must fail the model, as a real
    regression in any rule's undo would."""
    from megalodon import threat_detector as td

    def forgetful_popleft(self, window):
        return window.popleft()

    monkeypatch.setattr(td._Journal, "popleft", forgetful_popleft)
    # A roomy cap keeps windows alive long enough to trim them. With 16 keys and the
    # newer per-source rules, LRU eviction drops most windows before any popleft runs.
    with pytest.raises(AssertionError, match=r"did not restore state|differs from committed-only replay"):
        run_model(lambda: threat_detector(4096), threat_event, 0, 1500, threat_bound(4096))
