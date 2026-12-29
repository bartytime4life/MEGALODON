"""`megalodon siem export`: stored findings as ECS or OCSF, checked against what the two standards publish."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3

import pytest

from megalodon import cli, findings_export
from megalodon.dashboard_traffic import TrafficDashboardStore
from megalodon.models import ActionRecord, DetectionResult, PacketEvent
from megalodon.siem_export import _freeze, to_ecs_record, to_ocsf_record
from megalodon.storage import Store
from tests.test_siem_export import _validator

STANDARDS = json.loads((Path(__file__).parent / "fixtures/export-standards/siem-field-definitions.json").read_text())
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
SCANNER, OWN = "203.0.113.5", "192.0.2.9"


def ecs_errors(record):
    """What ECS 9.5.0 says is wrong with a record. `megalodon` is this project's own namespace."""
    fields, errors, found = STANDARDS["ecs"]["fields"], [], {}

    def walk(prefix, value):
        for key, item in value.items():
            name = prefix + key
            if isinstance(item, dict):
                walk(name + ".", item)
            else:
                found[name] = item
    walk("", {k: v for k, v in record.items() if k != "megalodon"})
    for name, value in found.items():
        rule = fields.get(name)
        if rule is None:
            errors.append(f"{name} is no ECS field")
            continue
        if isinstance(value, list) != rule["array"]:
            errors.append(f"{name} array")
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, int) != (rule["type"] == "long"):
                errors.append(f"{name} type")
            if rule.get("allowed") and item not in rule["allowed"]:
                errors.append(f"{name} value {item}")
            if rule["type"] == "date":
                datetime.fromisoformat(item)
    expected = [set(fields["event.category"]["expected_event_types"][c]) for c in found["event.category"]]
    if not all(set(found["event.type"]) <= types for types in expected):
        errors.append("event.type is not one the category expects")
    return errors


def ocsf_errors(record, name="network_activity", path=""):
    """What OCSF 1.9.0 says is wrong with a record. `unmapped` is where the standard puts what it has no name for."""
    rule, errors = STANDARDS["ocsf"]["definitions"][name], []
    attributes = rule["attributes"]
    errors += [f"{path}{key} is required" for key, a in attributes.items()
               if a["requirement"] == "required" and key not in record]
    needed = (rule["constraints"] or {}).get("at_least_one")
    if needed and not set(needed) & set(record):
        errors.append(f"{path} needs one of {needed}")
    for key, value in record.items():
        about = attributes.get(key)
        if about is None:
            errors.append(f"{path}{key} is no OCSF attribute here")
        elif about["type"] in STANDARDS["ocsf"]["definitions"]:
            errors += ocsf_errors(value, about["type"], f"{path}{key}.")
        elif key != "unmapped" and isinstance(value, int) != (about["type"] in (
                "integer_t", "long_t", "timestamp_t", "port_t")):
            errors.append(f"{path}{key} type {about['type']}")
        elif "enum" in about and value not in about["enum"]:
            errors.append(f"{path}{key} value")
    if name == "network_activity" and record["type_uid"] != record["class_uid"] * 100 + record["activity_id"]:
        errors.append("type_uid")
    return errors


CHECKS = {"ecs": (to_ecs_record, "ecsRecord", ecs_errors), "ocsf": (to_ocsf_record, "ocsfRecord", ocsf_errors)}


def _project(form, protocol="TCP", event=(SCANNER, OWN), finding=(SCANNER, OWN)):
    return _freeze(CHECKS[form][0](
        PacketEvent(NOW, *event, protocol, src_port=51000, dst_port=22, byte_count=60),
        DetectionResult(NOW, "PORT_SCAN", "HIGH", *finding, "synthetic"),
        run_id="run-1", event_id="event-1", detection_id="detection-1", source_kind="jsonl", ingested_at=NOW))


@pytest.mark.parametrize("protocol", ["TCP", "UDP", "ICMPV6", "DNS", "ARP", "IP"])
@pytest.mark.parametrize("form", CHECKS)
def test_a_record_is_what_the_standard_and_the_contract_describe(form, protocol):
    record = _project(form, protocol)
    assert CHECKS[form][2](record) == []
    assert list(_validator(CHECKS[form][1]).iter_errors(record)) == []


def test_the_checkers_notice_a_broken_record():
    ocsf = _project("ocsf")
    ocsf["type_uid"] = 1
    del ocsf["connection_info"]["direction_id"]
    ocsf["colour"] = "red"
    assert len(ocsf_errors(ocsf)) == 3
    ecs = _project("ecs")
    ecs["event"].update(kind="scare", type="info")
    ecs["rule"]["colour"] = "red"
    assert len(ecs_errors(ecs)) >= 3


def test_an_application_protocol_is_not_called_a_transport():
    ecs, ocsf = _project("ecs", "DNS"), _project("ocsf", "DNS")
    assert ecs["network"] == {"bytes": 60, "protocol": "dns"}
    assert ocsf["app_protocol_name"] == "dns" and "protocol_name" not in ocsf["connection_info"]
    ecs, ocsf = _project("ecs", "ARP"), _project("ocsf", "ARP")
    assert ecs["network"] == {"bytes": 60} and ecs["megalodon"]["protocol"] == ocsf["unmapped"]["protocol"] == "arp"
    assert _project("ecs", "ICMPV6")["network"]["transport"] == "ipv6-icmp"


@pytest.mark.parametrize("form,names", [("ecs", ("source", "destination")), ("ocsf", ("src_endpoint", "dst_endpoint"))])
def test_a_port_stays_with_its_address(form, names):
    turned = _project(form, finding=(OWN, SCANNER))
    assert [turned[n] for n in names] == [{"ip": OWN, "port": 22}, {"ip": SCANNER, "port": 51000}]
    other = _project(form, finding=("203.0.113.77", OWN))
    assert [other[n] for n in names] == [{"ip": "203.0.113.77"}, {"ip": OWN}]


def fill(path, source, count=1, *, finish="source_exhausted", message="synthetic", **evidence):
    with Store(path) as writer:
        run = writer.start_ingestion_run(source, started_at=NOW)
        for index in range(count):
            at = NOW + timedelta(seconds=index)
            writer.record_event_bundle(
                PacketEvent(at, SCANNER, OWN, "TCP", src_port=51000, dst_port=22, byte_count=60),
                [DetectionResult(at, "PORT_SCAN", "HIGH", SCANNER, OWN, message, evidence)],
                [ActionRecord(at, "block", SCANNER, "not_attempted", "synthetic")], run_id=run)
        if finish:
            writer.finish_ingestion_run(run, finish, finished_at=NOW + timedelta(hours=1))


@pytest.fixture
def store(tmp_path, monkeypatch):
    path = tmp_path / "private" / "audit.db"
    monkeypatch.setattr(cli, "_load", lambda config: type("S", (), {"db_path": path})())
    return path


def run(capsys, *argv):
    with pytest.raises(SystemExit) as stop:
        cli.main(["siem", "export", *map(str, argv)])
    shown = capsys.readouterr()
    return stop.value.code, json.loads(shown.out) if shown.out else shown.err


@pytest.mark.parametrize("form", CHECKS)
def test_the_command_writes_records_and_counts_what_it_left_out(form, store, capsys):
    fill(store, "sample", 2)
    fill(store, "jsonl", 3, secret="planted-measurement")
    out = store.parent / "findings.jsonl"
    code, summary = run(capsys, out, "--format", form, "--limit", 4)
    assert code == 0 and summary["findings_stored"] == 5 and summary["findings_written"] == 3
    assert summary["findings_left_out"] == 2 and summary["left_out"] == dict(
        older_than_the_limit=1, sample=1, no_record_of_the_run=0, damaged=0)
    records = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(records) == 3 and out.stat().st_mode & 0o777 == 0o600
    assert not [e for r in records for e in CHECKS[form][2](r)]
    assert "planted-measurement" not in out.read_text() and summary["sent"] is False
    code, error = run(capsys, out, "--format", form)
    assert code == 2 and "already exists" in error


def test_sample_findings_are_written_when_asked_for_and_marked(store, capsys):
    fill(store, "sample", 1)
    code, summary = run(capsys, store.parent / "a", "--format", "ecs", "--include-sample")
    assert code == 0 and summary["findings_left_out"] == 0
    assert json.loads((store.parent / "a").read_text())["megalodon"]["source_kind"] == "sample"


def test_an_unfinished_run_is_partial(store, capsys):
    fill(store, "jsonl", 1, finish="event_limit_reached")
    fill(store, "jsonl", 1, finish=None)
    code, summary = run(capsys, store.parent / "a", "--format", "ecs")
    records = [json.loads(line) for line in (store.parent / "a").read_text().splitlines()]
    assert code == 0 and summary["from_unfinished_runs"] == 2
    assert [r["megalodon"]["completeness"] for r in records] == ["partial", "partial"]
    assert records[1]["event"]["ingested"] == "2026-12-28T13:00:00.000Z"


@pytest.mark.parametrize("change", ["message=x'00ff'", "message='a' || char(10)", "severity='EXTREME'", "src_ip='x'",
                                    "message=printf('%5000d', 1)", "suppressed_reason=x'00'", "detected_at='soon'"])
def test_a_damaged_finding_is_counted_and_not_written(store, capsys, change):
    fill(store, "jsonl", 2)
    with sqlite3.connect(store) as db:
        db.execute(f"UPDATE detections SET {change} WHERE id = 1")
    db.close()
    code, summary = run(capsys, store.parent / "a", "--format", "ocsf")
    assert code == 0 and summary["left_out"]["damaged"] == 1 and summary["findings_written"] == 1


def test_a_finding_with_no_run_is_counted(store, capsys):
    fill(store, "jsonl", 1)
    with sqlite3.connect(store) as db:
        db.execute("DELETE FROM ingestion_run_events")
    db.close()
    code, summary = run(capsys, store.parent / "a", "--format", "ecs")
    assert code == 0 and summary["left_out"]["no_record_of_the_run"] == 1 and summary["findings_written"] == 0


def test_the_largest_limit_reads_within_the_readers_allowance(store):
    fill(store, "jsonl", 3)
    with sqlite3.connect(store) as db:
        for table in ("events", "detections"):
            columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})") if row[1] != "id"]
            for _ in range(12):
                db.execute(f"INSERT INTO {table} ({','.join(columns)}) SELECT {','.join(columns)} FROM {table}")
    db.close()
    with findings_export.FindingsStore(store) as reader:
        rows, stored = reader.findings(10_000)
    assert len(rows) == 10_000 and stored == 3 * 4096 and rows[0]["id"] == stored
    assert [r["id"] for r in rows] == list(range(stored, stored - 10_000, -1))


def test_the_huds_own_reader_still_may_not_read_these_columns(store):
    fill(store, "jsonl", 1)
    with TrafficDashboardStore(store) as reader, pytest.raises(sqlite3.DatabaseError):
        reader._connection.execute("SELECT recommendation FROM detections").fetchall()


def test_no_database_is_an_error_and_writes_nothing(store, capsys, tmp_path):
    code, _ = run(capsys, tmp_path / "a", "--format", "ecs")
    assert code == 2 and not (tmp_path / "a").exists()
