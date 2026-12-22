"""threat_detection.internal_networks: the owner's own networks numbered outside private space."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from megalodon import rhythm_check
from megalodon.config import load_settings
from megalodon.models import PacketEvent
from megalodon.threat_detector import ThreatDetectionSettings, ThreatDetector, is_internal, is_public
from megalodon.validation import ValidationError

T0 = datetime(2030, 1, 1, tzinfo=timezone.utc)
LAB = "172.40.0.50"      # TQH-C2's testbed C numbers its lab 172.40.0.0/24, which is not private space
PUBLIC = "8.8.0.7"


def _beacon(detector, src, dst, count=9):
    found = []
    for i in range(count):
        at = T0 + timedelta(seconds=60 * i)
        found += detector.analyze(PacketEvent(at, src, dst, "TCP", src_port=40000 + i, dst_port=443,
                                              tcp_flags=frozenset({"SYN"}), byte_count=60))
    return [item.rule_id for item in found]


def test_a_lab_on_non_private_space_is_invisible_until_named():
    assert _beacon(ThreatDetector(), LAB, PUBLIC) == []
    named = ThreatDetector(ThreatDetectionSettings(internal_networks=("172.40.0.0/24",)))
    assert _beacon(named, LAB, PUBLIC) == ["BEACONING"]


def test_an_owned_network_is_never_an_outside_destination():
    assert _beacon(ThreatDetector(), "10.0.0.5", PUBLIC) == ["BEACONING"]
    owned = ThreatDetector(ThreatDetectionSettings(internal_networks=("8.8.0.0/24",)))
    assert _beacon(owned, "10.0.0.5", PUBLIC) == []


def test_lateral_movement_between_named_hosts():
    settings = ThreatDetectionSettings(internal_networks=("172.40.0.0/24",), lateral_learning_hours=1)
    for named, expected in ((False, []), (True, ["LATERAL_NEW_EDGE"])):
        detector = ThreatDetector(settings if named else ThreatDetectionSettings(lateral_learning_hours=1))
        detector.analyze(PacketEvent(T0, "172.40.0.5", "172.40.0.6", "TCP", src_port=40000, dst_port=22,
                                     tcp_flags=frozenset({"SYN"})))
        later = T0 + timedelta(hours=2)
        found = detector.analyze(PacketEvent(later, "172.40.0.5", "172.40.0.9", "TCP", src_port=40001, dst_port=3389,
                                             tcp_flags=frozenset({"SYN"})))
        assert [item.rule_id for item in found] == expected


def test_helpers_and_copies_keep_the_networks():
    networks = ThreatDetector(ThreatDetectionSettings(internal_networks=("172.40.0.0/24", "2001:db8:40::/48")))
    extra = networks._internal_networks
    assert is_internal(LAB, extra) and not is_public(LAB, extra) and is_public(LAB)
    assert is_internal("2001:db8:40::5", extra) and not is_internal("2001:db8:41::5", extra)
    assert is_internal("::ffff:172.40.0.9", extra)  # an IPv4-mapped address is judged as IPv4
    assert copy.deepcopy(networks)._internal_networks == extra


@pytest.mark.parametrize("networks, message", [
    (("172.40.0.1/24",), "invalid network"),           # host bits: say what was meant
    (("0.0.0.0/0",), "not the whole space"),
    (("2.0.0.0/7",), "no wider than /8"),
    (("2000::/15",), "no wider than /8"),
    (("224.0.0.0/8",), "unicast"),
    (("127.0.0.0/8",), "unicast"),
    (("172.40.0.0/24", "172.40.0.0/24"), "distinct"),
    (tuple(f"172.40.{i}.0/24" for i in range(65)), "up to 64"),
    ((7,), "up to 64"),
])
def test_bad_networks_are_refused(networks, message):
    with pytest.raises(ValueError, match=message):
        ThreatDetectionSettings(internal_networks=networks)


def test_config_reads_the_setting_and_refuses_a_bad_one(tmp_path: Path):
    config = tmp_path / "settings.toml"
    config.write_text('[threat_detection]\ninternal_networks = ["172.40.0.0/24"]\n')
    assert load_settings(config).threat.internal_networks == ("172.40.0.0/24",)
    config.write_text('[threat_detection]\ninternal_networks = ["172.40.0.1/24"]\n')
    with pytest.raises(ValidationError):
        load_settings(config)


def test_the_rhythm_check_uses_the_same_networks():
    records = [(T0.timestamp() + 300 * i, LAB, PUBLIC, 443, "TCP") for i in range(12)]
    assert rhythm_check.check(records)["findings"] == []
    settings = rhythm_check.Settings(internal_networks=("172.40.0.0/24",))
    assert [f["rule_id"] for f in rhythm_check.check(records, settings=settings)["findings"]] == ["BEACON_COMB"]
    owned = rhythm_check.Settings(internal_networks=("8.8.0.0/24",))
    inside = [(t, "10.0.0.5", dst, port, proto) for t, _src, dst, port, proto in records]
    assert not any(r["public"] for r in rhythm_check.check(inside, settings=owned)["rhythms"])
    with pytest.raises(rhythm_check.RhythmError):
        rhythm_check.Settings(internal_networks=("not-a-network",))


def test_the_rhythm_command_reads_the_setting_from_the_config(tmp_path, monkeypatch, capsys):
    import json

    from megalodon import cli

    monkeypatch.setenv("HOME", str(tmp_path))
    data = tmp_path / "starts.jsonl"
    data.write_text("".join(json.dumps({"time": T0.timestamp() + 300 * i, "src": LAB, "dst": PUBLIC, "port": 443,
                                        "flags": "SYN"}) + "\n" for i in range(12)))
    config = tmp_path / "settings.toml"
    codes = []
    for networks in ("[]", '["172.40.0.0/24"]', '["172.40.0.1/24"]'):
        config.write_text(f"[threat_detection]\ninternal_networks = {networks}\n")
        with pytest.raises(SystemExit) as exit_:
            cli.entry(["rhythm", "check", "--input", str(data), "--config", str(config)])
        codes.append(exit_.value.code)
    assert codes == [0, 1, 2]  # unseen, found, refused
