"""Stored findings as one MISP event file: public values only, to_ids false, exercise tag for synthetic data."""
from datetime import datetime, timedelta, timezone
import json
import os

import pytest

from megalodon import misp_export
from megalodon.dashboard_traffic import TrafficDashboardStore
from megalodon.models import ActionRecord, DetectionResult, PacketEvent
from megalodon.siem_export import SiemExportError
from megalodon.storage import Store

NOW = datetime(2026, 12, 19, 20, 0, tzinfo=timezone.utc)
UUID = '5f0d6b3a-0a7e-4c55-9a1f-2a4b6c8d0e1f'


def _row(rule='PORT_SCAN', severity='MEDIUM', src='8.8.4.7', dst='192.168.1.20', minutes=0, **extra):
    row = dict(detected_at=(NOW - timedelta(minutes=minutes)).isoformat(), rule_id=rule, severity=severity,
               src_ip=src, dst_ip=dst, evidence_json='{}', source_kind='scapy')
    row.update(extra)
    return row


def test_public_values_become_unverified_attributes_and_internal_ones_stay_out():
    rows = [_row(minutes=5), _row('SLOW_SCAN', 'LOW', minutes=1),
            _row('DGA_DOMAIN', 'HIGH', src='192.168.1.20', dst='8.8.8.7',
                 evidence_json=json.dumps({'domain': 'Qx7f2kd9zz.Example.NET.'}))]
    event, summary = misp_export.build_event(rows, now=NOW, event_uuid=UUID)
    e = event['Event']
    assert e['uuid'] == UUID and e['published'] is False and e['distribution'] == '0' and e['analysis'] == '0'
    assert e['threat_level_id'] == '1' and e['date'] == '2026-12-19' and e['Tag'] == [{'name': 'tlp:amber'}]
    by_value = {a['value']: a for a in e['Attribute']}
    assert set(by_value) == {'8.8.4.7', '8.8.8.7', 'qx7f2kd9zz.example.net'}
    assert all(a['to_ids'] is False and a['category'] == 'Network activity' for a in e['Attribute'])
    scanner = by_value['8.8.4.7']
    assert scanner['type'] == 'ip-src' and scanner['first_seen'] == '2026-12-19T19:55:00.000Z'
    assert scanner['last_seen'] == '2026-12-19T19:59:00.000Z'
    assert scanner['comment'] == 'MEGALODON finding, unverified: PORT_SCAN (MEDIUM), SLOW_SCAN (LOW)'
    assert by_value['qx7f2kd9zz.example.net']['type'] == 'domain'
    assert summary['internal_left_out'] == 3 and summary['findings_used'] == 3 and summary['exercise'] is False
    again, _ = misp_export.build_event(rows, now=NOW, event_uuid=UUID)
    assert again == event, 'same rows give the same event'


def test_sample_findings_and_the_exercise_flag_tag_the_event_as_an_exercise():
    event, summary = misp_export.build_event([_row(source_kind='sample')], now=NOW, tlp='green')
    assert {'name': 'exercise:generic'} in event['Event']['Tag'] and summary['sample_findings'] == 1
    assert {'name': 'tlp:green'} in event['Event']['Tag']
    event, _ = misp_export.build_event([_row()], now=NOW, exercise=True)
    assert {'name': 'exercise:generic'} in event['Event']['Tag']


def test_bad_rows_are_counted_not_exported_and_bad_options_are_refused():
    rows = [None, _row(rule='lower'), _row(severity='EXTREME'), dict(_row(), detected_at='yesterday'),
            _row(src='not-an-ip', dst='fe80::1')]
    event, summary = misp_export.build_event(rows, now=NOW, include_internal=True)
    assert summary['skipped_invalid'] == 4 and [a['value'] for a in event['Event']['Attribute']] == ['fe80::1']
    assert event['Event']['threat_level_id'] == '2'
    empty, summary = misp_export.build_event([], now=NOW)
    assert empty['Event']['Attribute'] == [] and empty['Event']['threat_level_id'] == '4'
    for kwargs in (dict(tlp='white'), dict(info=''), dict(info='a\nb'), dict(now=datetime(2026, 1, 1))):
        with pytest.raises(misp_export.MispExportError):
            misp_export.build_event([], **{'now': NOW, **kwargs})


def test_domain_text_must_be_a_real_name_and_mapped_addresses_are_canonical():
    rows = [_row(src='::ffff:8.8.4.7', evidence_json=json.dumps({'indicator': '8.8.8.8', 'domain': 'bad name.com'})),
            _row(evidence_json=None, evidence={'domain': 'x' * 300 + '.com'})]
    event, _ = misp_export.build_event(rows, now=NOW)
    assert [a['value'] for a in event['Event']['Attribute']] == ['8.8.4.7']


def test_the_file_is_new_private_json_and_an_existing_file_is_never_replaced(tmp_path):
    folder = tmp_path / 'out'
    folder.mkdir(mode=0o700)
    event, _ = misp_export.build_event([_row()], now=NOW, event_uuid=UUID)
    target = folder / 'event.json'
    size = misp_export.write_event(event, target)
    assert size == target.stat().st_size and (target.stat().st_mode & 0o777) == 0o600
    assert json.loads(target.read_text()) == event
    with pytest.raises(SiemExportError):
        misp_export.write_event(event, target)
    assert json.loads(target.read_text()) == event


def _run(cli, out):
    with pytest.raises(SystemExit) as exit_:
        cli.main(['misp', 'export', str(out)])
    return exit_.value.code


def test_the_command_reads_the_store_and_tags_sample_runs(tmp_path, monkeypatch, capsys):
    from megalodon import cli
    path = tmp_path / 'private' / 'audit.db'
    at = NOW - timedelta(hours=1)
    with Store(path) as writer:
        run = writer.start_ingestion_run('sample', started_at=at)
        detection = DetectionResult(at, 'PORT_SCAN', 'MEDIUM', '8.8.4.7', '192.168.1.20', 'synthetic', {}, 'ALERT')
        writer.record_event_bundle(PacketEvent(at, '8.8.4.7', '192.168.1.20', 'TCP', src_port=4444, dst_port=22),
                                   [detection], [ActionRecord(at, 'block', '8.8.4.7', 'not_attempted', 'synthetic')],
                                   run_id=run)
        writer.finish_ingestion_run(run, 'source_exhausted', finished_at=at)
    with TrafficDashboardStore(path) as reader:
        rows = reader.detections_for_export(10)
    assert rows[0]['source_kind'] == 'sample' and rows[0]['dst_ip'] == '192.168.1.20'
    monkeypatch.setattr(cli, '_load', lambda config: type('S', (), {'db_path': path})())
    out = tmp_path / 'private' / 'event.json'
    assert _run(cli, out) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary['exercise'] is True and summary['attributes'] == 1 and summary['to_ids'] is False
    event = json.loads(out.read_text())['Event']
    assert {'name': 'exercise:generic'} in event['Tag'] and event['Attribute'][0]['value'] == '8.8.4.7'
    assert _run(cli, out) == 2
    assert 'already exists' in capsys.readouterr().err
    assert oct(os.stat(out).st_mode & 0o777) == '0o600'


def test_domains_come_from_the_fields_each_rule_stores_them_in():
    from megalodon import misp_export
    oast = dict(detected_at="2026-12-19T10:00:00Z", rule_id="OAST_CALLBACK", severity="HIGH", src_ip="192.168.1.5",
                dst_ip="192.168.1.1", evidence_json=json.dumps(dict(service="oast.pro", lookups=1)))
    tunnel = dict(oast, rule_id="DNS_TUNNEL_CHURN", evidence_json=json.dumps(dict(registrable_domain="bad.example")))
    brute = dict(oast, rule_id="BRUTE_FORCE", evidence_json=json.dumps(dict(service="ssh.example")))
    event, summary = misp_export.build_event([oast, tunnel, brute], now=datetime(2026, 12, 19, tzinfo=timezone.utc))
    values = sorted(a["value"] for a in event["Event"]["Attribute"])
    assert values == ["bad.example", "oast.pro"], "a service name is a domain only where the rule says so"
    assert summary["findings_used"] == 2
