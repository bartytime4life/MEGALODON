"""LATERAL_NEW_EDGE: the first admin-port connection between two internal hosts after learning.

Once one machine is taken, an attacker reaches the next over SSH, SMB, RPC, RDP, VNC or WinRM. Those internal
pairs are few and stable on a home or small-office network, so a pair never seen before is worth a look. All
traffic here is synthetic.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from megalodon.config import load_settings
from megalodon.models import PacketEvent
from megalodon.rule_catalog import BY_ID
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector, registry_document

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
ADMIN, LAPTOP, SERVER, NAS = "192.168.1.5", "192.168.1.20", "192.168.1.10", "192.168.1.11"
HOUR = 3600


def start(at, src, dst, port, flags=frozenset({"SYN"})):
    return PacketEvent(T0 + timedelta(seconds=at), src, dst, "TCP", src_port=50000, dst_port=port,
                       tcp_flags=frozenset(flags), byte_count=60)


def lateral(detector, events):
    return [item for event in events for item in detector.analyze(event) if item.rule_id == "LATERAL_NEW_EDGE"]


def test_a_first_admin_connection_after_learning_is_reported():
    detector = ThreatDetector()
    # Learning: the admin box reaches the server over SSH every hour for a day.
    learned = [start(h * HOUR, ADMIN, SERVER, 22) for h in range(25)]
    assert lateral(detector, learned) == []
    # After learning, the known pair stays quiet; the laptop opening SMB to the NAS is new.
    found = lateral(detector, [start(25 * HOUR, ADMIN, SERVER, 22), start(25 * HOUR + 1, LAPTOP, NAS, 445)])
    assert len(found) == 1
    finding = found[0]
    assert finding.rule_id == "LATERAL_NEW_EDGE"
    assert (finding.src_ip, finding.dst_ip, finding.severity) == (LAPTOP, NAS, "MEDIUM")
    assert finding.evidence["service"] == "SMB" and finding.evidence["new_edges"] == 1
    assert finding.evidence["source_had_admin_connections"] is False
    assert finding.evidence["hours_observed"] == 25
    assert "for the first time" in finding.message and "no admin-port connection before" in finding.message
    # The pair is now known: a repeat after the cooldown is quiet.
    assert lateral(detector, [start(27 * HOUR, LAPTOP, NAS, 445)]) == []


def test_nothing_is_reported_while_learning():
    detector = ThreatDetector()
    events = [start(n * 60, LAPTOP, f"192.168.1.{100 + n}", 3389) for n in range(30)]
    assert lateral(detector, events) == []


def test_a_known_admin_source_reaching_a_new_host_is_low():
    detector = ThreatDetector()
    lateral(detector, [start(0, ADMIN, SERVER, 22)])
    found = lateral(detector, [start(25 * HOUR, ADMIN, NAS, 22)])
    assert [item.severity for item in found] == ["LOW"]
    assert found[0].evidence["source_had_admin_connections"] is True


def test_only_internal_connection_starts_on_listed_ports_count():
    detector = ThreatDetector()
    lateral(detector, [start(0, ADMIN, SERVER, 22)])
    later = 25 * HOUR
    quiet = [
        start(later, LAPTOP, NAS, 443),                                # not an admin port
        start(later, LAPTOP, "8.8.4.4", 22),                           # public destination
        start(later, "8.8.4.4", NAS, 22),                              # public source
        start(later, LAPTOP, NAS, 22, {"SYN", "ACK"}),                 # a reply, not a start
        start(later, LAPTOP, NAS, 22, {"ACK"}),                        # mid-connection
        start(later, LAPTOP, LAPTOP, 22),                              # itself
        PacketEvent(T0 + timedelta(seconds=later), LAPTOP, NAS, "UDP", src_port=5000, dst_port=22, byte_count=60),
    ]
    assert lateral(detector, quiet) == []


def test_the_port_list_and_learning_period_are_settings():
    settings = ThreatDetectionSettings(lateral_ports=(2222,), lateral_learning_hours=1)
    detector = ThreatDetector(settings)
    lateral(detector, [start(0, ADMIN, SERVER, 2222)])
    assert lateral(detector, [start(2 * HOUR, LAPTOP, NAS, 22)]) == []
    found = lateral(detector, [start(2 * HOUR, LAPTOP, NAS, 2222)])
    assert len(found) == 1 and found[0].evidence["service"] == "remote administration"
    assert found[0].evidence["learning_hours"] == 1


@pytest.mark.parametrize("ports", [(0,), (22, 22), (True,), tuple(range(1, 66)), [22]])
def test_bad_port_lists_are_refused(ports):
    with pytest.raises(ValueError, match="lateral_ports"):
        ThreatDetectionSettings(lateral_ports=ports)


@pytest.mark.parametrize("hours", [0, 721, True])
def test_bad_learning_periods_are_refused(hours):
    with pytest.raises(ValueError, match="lateral_learning_hours"):
        ThreatDetectionSettings(lateral_learning_hours=hours)


def test_decoys_are_left_to_decoy_touch():
    settings = ThreatDetectionSettings(decoy_addresses=("192.168.1.250",))
    detector = ThreatDetector(settings)
    lateral(detector, [start(0, ADMIN, SERVER, 22)])
    found = [item.rule_id for item in detector.analyze(start(25 * HOUR, LAPTOP, "192.168.1.250", 22))]
    assert found == ["DECOY_TOUCH"]


def test_a_rolled_back_preparation_learns_nothing():
    detector = ThreatDetector()
    lateral(detector, [start(0, ADMIN, SERVER, 22)])
    before = copy.deepcopy(detector)
    prepared = detector.prepare(start(25 * HOUR, LAPTOP, NAS, 445))
    assert [item.rule_id for item in prepared.results] == ["LATERAL_NEW_EDGE"]
    prepared.rollback()
    assert detector.edges == before.edges and detector.admins == before.admins
    assert detector.edge_starts == before.edge_starts == {(ADMIN, SERVER, 22): 1}
    assert detector.last_emitted == before.last_emitted
    # The same connection is still new after the rollback.
    assert len(lateral(detector, [start(25 * HOUR, LAPTOP, NAS, 445)])) == 1


def test_the_first_admin_connection_starts_the_learning_clock_and_rollback_clears_it():
    detector = ThreatDetector()
    detector.analyze(start(0, ADMIN, SERVER, 443))
    assert detector.lateral_clock == {}
    prepared = detector.prepare(start(0, ADMIN, SERVER, 22))
    assert list(detector.lateral_clock) == ["since"]
    prepared.rollback()
    assert detector.lateral_clock == {}


def test_learned_pairs_share_the_tracked_key_limit():
    detector = ThreatDetector(ThreatDetectionSettings(max_tracked_keys=64))
    events = [start(n, f"192.168.2.{n}", SERVER, 445) for n in range(200)]
    lateral(detector, events)
    assert len(detector.lru) <= 64 and detector.state_size() <= 64
    # A pair forgotten under that limit is new again after learning: the documented cost of a bounded memory.
    assert len(lateral(detector, [start(25 * HOUR, "192.168.2.0", SERVER, 445)])) == 1


def test_catalog_settings_file_and_registry_agree():
    rule = BY_ID["LATERAL_NEW_EDGE"]
    assert rule.severity == "MEDIUM" and rule.attack == ("T1021",)
    assert "restart" in rule.lookalikes and "stored history" in rule.lookalikes
    shipped = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.toml").threat
    assert shipped.lateral_ports == ThreatDetectionSettings().lateral_ports
    assert shipped.lateral_learning_hours == 24
    document = registry_document()
    assert "lateral_ports" not in str(document)


# ----------------------------------------------------------------- restarts


def _service(tmp_path, **threat):
    from dataclasses import replace

    from megalodon.config import Settings
    from megalodon.service import MegalodonService
    from megalodon.storage import Store

    settings = Settings(db_path=tmp_path / "events.db")
    settings = replace(settings, threat=ThreatDetectionSettings(**threat))
    store = Store(settings.db_path)
    return store, MegalodonService(settings, store)


def _now_start(at, src, dst, port, flags=frozenset({"SYN"})):
    base = datetime.now(timezone.utc) - timedelta(hours=30)
    return PacketEvent(base + timedelta(seconds=at), src, dst, "TCP", src_port=50000, dst_port=port,
                       tcp_flags=frozenset(flags), byte_count=60)


def test_a_restart_relearns_known_pairs_and_the_learning_clock_from_the_store(tmp_path):
    store, service = _service(tmp_path)
    with store:
        # A day of learning: the admin box reaches the server, the laptop reaches the NAS.
        for h in range(26):
            service.process(_now_start(h * HOUR, ADMIN, SERVER, 22))
        service.process(_now_start(10 * HOUR, LAPTOP, NAS, 445))
        service.process(_now_start(26 * HOUR, LAPTOP, NAS, 445, {"SYN", "ACK"}))   # a reply is not a start
    store, service = _service(tmp_path)                                            # the service restarts
    with store:
        detector = service.threat_detector
        assert (ADMIN, SERVER, 22) in detector.edges and (LAPTOP, NAS, 445) in detector.edges
        assert len(detector.edges) == 2 and set(detector.admins) == {ADMIN, LAPTOP}
        # Start counts come back too (the SYN-ACK reply is not a start).
        assert detector.edge_starts == {(ADMIN, SERVER, 22): 26, (LAPTOP, NAS, 445): 1}
        # Known pairs stay quiet straight after the restart; a new pair is reported without a new learning day.
        assert [f for f in service.process(_now_start(27 * HOUR, LAPTOP, NAS, 445))
                if f.rule_id == "LATERAL_NEW_EDGE"] == []
        found = [f for f in service.process(_now_start(27 * HOUR + 5, LAPTOP, SERVER, 3389))
                 if f.rule_id == "LATERAL_NEW_EDGE"]
        assert len(found) == 1 and found[0].severity == "LOW"
        assert found[0].evidence["hours_observed"] == 27


def test_history_can_be_turned_off_and_is_bounded_by_its_window(tmp_path):
    store, service = _service(tmp_path)
    with store:
        service.process(_now_start(0, ADMIN, SERVER, 22))
    store, service = _service(tmp_path, lateral_history_days=0)
    with store:
        assert service.threat_detector.edges == {} and service.threat_detector.lateral_clock == {}
    store, service = _service(tmp_path, lateral_history_days=1)                    # the start is 30 h old
    with store:
        assert service.threat_detector.edges == {}


def test_relearning_skips_rows_the_live_rule_would_skip_and_keeps_the_key_limit():
    detector = ThreatDetector(ThreatDetectionSettings(max_tracked_keys=16, decoy_addresses=("192.168.1.250",)))
    rows = [(ADMIN, SERVER, 22, T0), (LAPTOP, "8.8.4.4", 22, T0), (LAPTOP, NAS, 443, T0),
            (LAPTOP, LAPTOP, 22, T0), (LAPTOP, "192.168.1.250", 22, T0), ("not-an-address", NAS, 22, T0)]
    rows += [(f"192.168.3.{n}", SERVER, 445, T0 + timedelta(seconds=n)) for n in range(40)]
    detector.learn_lateral_history(T0, rows)
    assert (ADMIN, SERVER, 22) not in detector.edges                                # oldest, pushed out by the limit
    assert detector.edge_starts == {}, "rows without a start count leave the pair uncounted"
    assert len(detector.lru) <= 16 and ("192.168.3.39", SERVER, 445) in detector.edges
    assert detector.lateral_clock == {"since": int(T0.timestamp() * 1_000_000)}
    assert ThreatDetector().learn_lateral_history(None, rows) == 0


@pytest.mark.parametrize("days", [-1, 366, True])
def test_bad_history_windows_are_refused(days):
    with pytest.raises(ValueError, match="lateral_history_days"):
        ThreatDetectionSettings(lateral_history_days=days)


def test_an_admin_host_that_never_reaches_new_peers_keeps_a_new_peer_at_medium():
    # A backup box: 40 SSH starts to one server, then one to a new host. Good-Turing: 0 pairs started once in
    # 40 starts, so its chance of a new peer is about 0 and the new pair stays MEDIUM although it is an admin host.
    detector = ThreatDetector()
    lateral(detector, [start(h * 1800, ADMIN, SERVER, 22) for h in range(40)])
    found = lateral(detector, [start(25 * HOUR, ADMIN, NAS, 445)])
    assert [item.severity for item in found] == ["MEDIUM"]
    evidence = found[0].evidence
    assert (evidence["source_admin_starts"], evidence["source_pairs_started_once"], evidence["new_peer_chance"]) == (
        40, 0, 0.0)
    assert evidence["source_had_admin_connections"] is True and "rarely reached a new peer" in found[0].message


def test_a_jump_box_that_often_reaches_new_peers_stays_low():
    detector = ThreatDetector()
    peers = [f"192.168.2.{n}" for n in range(1, 31)]
    lateral(detector, [start(n * 600, ADMIN, peer, 22) for n, peer in enumerate(peers)])
    found = lateral(detector, [start(25 * HOUR, ADMIN, NAS, 22)])
    assert [item.severity for item in found] == ["LOW"]
    assert found[0].evidence["new_peer_chance"] == 1.0 and found[0].evidence["source_admin_starts"] == 30


def test_pairs_relearned_without_counts_stay_out_of_the_estimate():
    detector = ThreatDetector()
    detector.learn_lateral_history(T0, [(ADMIN, SERVER, 22, T0), (ADMIN, NAS, 22, T0, 50), (ADMIN, LAPTOP, 22, T0, 0)])
    assert detector.edge_starts == {(ADMIN, NAS, 22): 50}
    lateral(detector, [start(60, ADMIN, SERVER, 22), start(61, ADMIN, NAS, 22)])
    assert detector.edge_starts == {(ADMIN, NAS, 22): 51}, "an uncounted pair stays uncounted"


def test_an_evicted_pair_takes_its_count_with_it():
    detector = ThreatDetector(ThreatDetectionSettings(max_tracked_keys=16))
    lateral(detector, [start(n, f"192.168.4.{n}", SERVER, 22) for n in range(1, 40)])
    assert set(detector.edge_starts) <= set(detector.edges) and 0 < len(detector.edge_starts) <= 16
    assert ("192.168.4.1", SERVER, 22) not in detector.edge_starts
