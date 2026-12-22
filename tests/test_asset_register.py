"""Asset register reconciliation (coverage ID-06): owners, expected sensors and devices nobody listed."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import asset_register as ar
from megalodon import cli, fleet
from megalodon.dashboard_traffic import TrafficDashboardStore
from megalodon.models import PacketEvent
from megalodon.storage import Store


def register(*assets):
    return ar.parse_register(json.dumps({"schema": ar.SCHEMA, "assets": list(assets)}).encode())


REGISTER = register(
    {"name": "web-1", "owner": "Ops team", "sensor": True, "addresses": ["192.168.1.10"]},
    {"name": "db-1", "owner": "Data team", "sensor": True, "machine": "database-1", "addresses": ["192.168.1.11"]},
    {"name": "printer", "owner": "", "addresses": ["192.168.1.50"]},
    {"name": "nas", "owner": "Andy", "addresses": ["192.168.1.60", "fd00::60"]},
)
ROWS = [dict(machine="web-1", state="ok"), dict(machine="lab-7", state="ok")]
SEEN = {"192.168.1.10": 900, "192.168.1.50": 40, "192.168.1.77": 12, "fd00::99": 3, "8.8.4.7": 500,
        "224.0.0.251": 80, "255.255.255.255": 5, "127.0.0.1": 9}


def rules(report):
    return sorted((f["rule_id"], f["subject"]) for f in report["findings"])


def test_each_difference_between_register_and_observation():
    report = ar.reconcile(REGISTER, ROWS, SEEN, window_hours=168)
    assert rules(report) == [
        ("ADDRESS_UNREGISTERED", "192.168.1.77"),
        ("ADDRESS_UNREGISTERED", "fd00::99"),
        ("ASSET_NOT_OBSERVED", "db-1"),
        ("ASSET_NOT_OBSERVED", "nas"),
        ("ASSET_NO_OWNER", "printer"),
        ("ASSET_SENSOR_NOT_ENROLLED", "db-1"),
        ("MACHINE_UNREGISTERED", "lab-7"),
    ]
    assert report["completeness"] == dict(assets=4, with_owner=3, sensors_expected=2, sensors_live=1,
                                          internal_addresses_seen=4, internal_addresses_registered=2,
                                          registered_share=0.5)
    assert report["severity_counts"] == {"HIGH": 0, "MEDIUM": 3, "LOW": 2, "INFO": 2}
    assert report["gaps"] == []


def test_a_silent_sensor_is_high():
    report = ar.reconcile(REGISTER, [dict(machine="web-1", state="silent"), dict(machine="database-1", state="ok")],
                          SEEN)
    silent = [f for f in report["findings"] if f["rule_id"] == "ASSET_SENSOR_SILENT"]
    assert [(f["subject"], f["severity"]) for f in silent] == [("web-1", "HIGH")]
    assert report["completeness"]["sensors_live"] == 1


def test_what_was_not_read_is_a_gap_never_clean():
    report = ar.reconcile(REGISTER, None, None)
    assert rules(report) == [("ASSET_NO_OWNER", "printer")]
    assert report["completeness"]["sensors_live"] is None
    assert report["completeness"]["internal_addresses_seen"] is None
    assert report["completeness"]["registered_share"] is None
    assert any("fleet collector" in g for g in report["gaps"]) and any("unknown, not absent" in g for g in report["gaps"])
    sensorless = ar.reconcile(register({"name": "printer", "owner": "Desk", "addresses": ["192.168.1.50"]}), None,
                              {"192.168.1.50": 3})
    assert sensorless["gaps"] == [] and sensorless["findings"] == [], "no sensor expected: no collector is missed"
    empty = ar.reconcile(REGISTER, ROWS, {})
    assert any("holds no events" in g for g in empty["gaps"])
    truncated = ar.reconcile(REGISTER, ROWS, SEEN, observed_truncated=True)
    assert any("more distinct addresses" in g for g in truncated["gaps"])


@pytest.mark.parametrize("assets, message", [
    ([{"name": "a"}, {"name": "a"}], "used twice"),
    ([{"name": "a", "addresses": ["10.0.0.1"]}, {"name": "b", "addresses": ["10.0.0.1"]}], "also belongs to a"),
    ([{"name": "a", "addresses": ["not-an-ip"]}], "not an IP address"),
    ([{"name": "a", "sensor": True}, {"name": "b", "sensor": True, "machine": "a"}], "claimed by two assets"),
    ([{"name": "a", "machine": "x"}], "set sensor to true"),
    ([{"name": "a", "colour": "red"}], "only"),
    ([{"name": "../etc"}], "name must be"),
    ([{"name": "a", "sensor": "yes"}], "true or false"),
    ([{"name": "a", "owner": "x\ny"}], "owner must be"),
])
def test_a_wrong_register_is_refused_with_the_reason(assets, message):
    with pytest.raises(ar.RegisterError, match=message):
        register(*assets)


def test_duplicate_keys_and_extra_top_level_fields_are_refused():
    with pytest.raises(ar.RegisterError, match="repeats the key"):
        ar.parse_register(b'{"schema": "megalodon-asset-register-v1", "assets": [], "assets": []}')
    with pytest.raises(ar.RegisterError, match="nothing else"):
        ar.parse_register(json.dumps({"schema": ar.SCHEMA, "assets": [], "x": 1}).encode())
    assert register({"name": "m", "addresses": ["::ffff:10.0.0.9"]})["assets"][0]["addresses"] == ["10.0.0.9"]


def test_read_register_refuses_links_and_large_files(tmp_path):
    real = tmp_path / "assets.json"
    real.write_text(json.dumps({"schema": ar.SCHEMA, "assets": [{"name": "a", "owner": "o"}]}))
    assert ar.read_register(real)["assets"][0]["owner"] == "o"
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ar.RegisterError, match="cannot be opened"):
        ar.read_register(link)
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (ar.MAX_BYTES + 1))
    with pytest.raises(ar.RegisterError, match="larger than"):
        ar.read_register(big)


def test_a_draft_starts_from_what_is_observed_with_owners_empty():
    document, left_out = ar.draft(ROWS, SEEN)
    assert left_out == 0
    assert [a["name"] for a in document["assets"]][:2] == ["lab-7", "web-1"]
    assert all(a["owner"] == "" for a in document["assets"])
    devices = [a["addresses"][0] for a in document["assets"] if not a["sensor"]]
    assert devices == ["192.168.1.10", "192.168.1.50", "192.168.1.77", "fd00::99"]       # busiest first
    assert ar.parse_register(json.dumps(document).encode())["assets"]                   # a valid register


def test_the_command_reads_the_collector_and_the_traffic_store(tmp_path, monkeypatch, capsys):
    data = tmp_path / "fleet"
    fleet.enroll("web-1", "a" * 64, data=data)                  # enrolled, never heard from: silent
    path = tmp_path / "private" / "audit.db"
    at = datetime.now(timezone.utc) - timedelta(hours=1)
    with Store(path) as writer:
        run = writer.start_ingestion_run("scapy", started_at=at)
        for src in ("192.168.1.10", "192.168.1.10", "192.168.1.77"):
            writer.record_event_bundle(PacketEvent(at, src, "8.8.4.7", "TCP", src_port=40000, dst_port=443), [], [],
                                       run_id=run)
        writer.finish_ingestion_run(run, "source_exhausted", finished_at=at)
    with TrafficDashboardStore(path) as reader:
        counts, truncated = reader.address_counts((at - timedelta(minutes=1)).isoformat())
    assert counts == {"192.168.1.10": 2, "192.168.1.77": 1, "8.8.4.7": 3} and not truncated
    threat = type("T", (), {"internal_networks": ()})()
    monkeypatch.setattr(cli, "_load", lambda config: type("S", (), {"db_path": path, "threat": threat})())
    file = tmp_path / "assets.json"
    file.write_text(json.dumps({"schema": ar.SCHEMA, "assets": [
        {"name": "web-1", "owner": "Ops", "sensor": True, "addresses": ["192.168.1.10"]}]}))
    with pytest.raises(SystemExit) as exit_:
        cli.main(["fleet", "assets", str(file), "--data", str(data)])
    report = json.loads(capsys.readouterr().out)
    assert exit_.value.code == 1
    assert rules(report) == [("ADDRESS_UNREGISTERED", "192.168.1.77"), ("ASSET_SENSOR_SILENT", "web-1")]
    assert report["completeness"]["registered_share"] == 0.5 and report["window_hours"] == 168
    with pytest.raises(SystemExit) as exit_:
        cli.main(["fleet", "assets", "--draft", "--data", str(data)])
    assert exit_.value.code == 0
    assert [a["name"] for a in json.loads(capsys.readouterr().out)["assets"]] == [
        "web-1", "device-192-168-1-10", "device-192-168-1-77"]
    with pytest.raises(SystemExit) as exit_:
        cli.main(["fleet", "assets", "--data", str(data)])
    assert exit_.value.code == 2 and "--draft" in capsys.readouterr().err


def test_an_observed_mapped_address_is_the_registered_one():
    observed = {"::ffff:192.168.1.50": 3, "192.168.1.50": 2, "::ffff:192.168.1.77": 1}
    report = ar.reconcile(register({"name": "printer", "owner": "Desk", "addresses": ["::ffff:192.168.1.50"]}), None,
                          observed)
    assert rules(report) == [("ADDRESS_UNREGISTERED", "192.168.1.77")]
    assert report["completeness"]["internal_addresses_seen"] == 2 and report["completeness"]["registered_share"] == 0.5
    document, _ = ar.draft(None, observed)
    assert [a["addresses"] for a in document["assets"]] == [["192.168.1.50"], ["192.168.1.77"]]


def test_the_owner_s_own_networks_outside_private_space_count_as_devices_here():
    from megalodon.threat_detector import internal_networks

    observed = {"172.40.0.50": 4, "192.168.1.77": 1, "8.8.4.7": 9}
    assert rules(ar.reconcile(register(), None, observed)) == [("ADDRESS_UNREGISTERED", "192.168.1.77")]
    networks = internal_networks(("172.40.0.0/24",))   # threat_detection.internal_networks
    assert rules(ar.reconcile(register(), None, observed, internal_networks=networks)) == [
        ("ADDRESS_UNREGISTERED", "172.40.0.50"), ("ADDRESS_UNREGISTERED", "192.168.1.77")]
    document, _ = ar.draft(None, observed, networks)
    assert [a["addresses"] for a in document["assets"]] == [["172.40.0.50"], ["192.168.1.77"]]


def test_a_machine_name_as_long_as_the_fleet_accepts_can_be_claimed_and_drafted(tmp_path):
    long, twin = "m" * 253, "m" * 252
    for name in (long, twin):
        fleet.enroll(name, "a" * 64, data=tmp_path)
    rows = [dict(machine=long, state="ok"), dict(machine=twin, state="ok")]
    document, left_out = ar.draft(rows, None)
    parsed = ar.parse_register(json.dumps(document).encode())
    assert left_out == 0 and {a["machine"] for a in parsed["assets"]} == {long, twin}
    assert not [r for r in rules(ar.reconcile(parsed, rows, None)) if r[0] != "ASSET_NO_OWNER"]
    with pytest.raises(ar.RegisterError, match="fleet machine name"):
        register({"name": "a", "sensor": True, "machine": "m" * 254})


def test_a_draft_of_a_full_fleet_is_usable_and_says_what_it_left_out():
    rows = [dict(machine=f"m{n}", state="ok") for n in range(fleet.MAX_MACHINES)]
    observed = {f"10.0.{n // 250}.{n % 250 + 1}": 1 for n in range(1000)}
    document, left_out = ar.draft(rows, observed)
    raw = json.dumps(document, indent=2, sort_keys=True).encode()
    assert len(ar.parse_register(raw)["assets"]) == ar.MAX_ASSETS and len(raw) < ar.MAX_BYTES
    assert left_out == fleet.MAX_MACHINES + 1000 - ar.MAX_ASSETS
    more, left_out = ar.draft([dict(machine=f"m{n}", state="ok") for n in range(ar.MAX_ASSETS + 1)], None)
    assert len(ar.parse_register(json.dumps(more).encode())["assets"]) == ar.MAX_ASSETS and left_out == 1


def test_a_damaged_stored_address_is_never_read_whole_and_is_said(tmp_path):
    import sqlite3
    path = tmp_path / "private" / "audit.db"
    at = datetime.now(timezone.utc)
    with Store(path) as writer:
        run = writer.start_ingestion_run("scapy", started_at=at)
        for src in ("192.168.1.10", "192.168.1.11"):
            writer.record_event_bundle(PacketEvent(at, src, "8.8.4.7", "TCP", src_port=40000, dst_port=443), [], [],
                                       run_id=run)
        writer.finish_ingestion_run(run, "source_exhausted", finished_at=at)
    with sqlite3.connect(path) as raw:
        raw.execute("UPDATE events SET src_ip = ? WHERE src_ip = '192.168.1.11'", ("9" * 1_000_000,))
    raw.close()
    with TrafficDashboardStore(path) as reader:
        counts, incomplete = reader.address_counts((at - timedelta(minutes=1)).isoformat())
    assert counts == {"192.168.1.10": 1, "8.8.4.7": 2} and incomplete
