"""Threat-feed indicator matches as a MISP sightings file: feed matches only, public values, nothing sent."""
from datetime import datetime, timedelta, timezone
import json

import pytest

from megalodon import misp_sightings as ms
from megalodon.dashboard_traffic import TrafficDashboardStore
from megalodon.models import ActionRecord, DetectionResult, PacketEvent
from megalodon.siem_export import SiemExportError
from megalodon.storage import Store

NOW = datetime(2026, 12, 20, 20, 0, tzinfo=timezone.utc)


def _row(indicator='8.8.4.7', label='feed:abuse score:72', minutes=0, rule='IOC_MATCH', source='scapy', **extra):
    evidence = dict(matches=1, matched_address='8.8.4.7', matched_direction='destination', indicator=indicator)
    if label is not None:
        evidence['indicator_label'] = label
    evidence.update(extra)
    return dict(detected_at=(NOW - timedelta(minutes=minutes)).isoformat(), rule_id=rule, severity='HIGH',
                src_ip='192.168.1.20', dst_ip='8.8.4.7', evidence_json=json.dumps(evidence), source_kind=source)


def test_feed_matches_become_sightings_and_the_rest_stays_out():
    rows = [_row(minutes=3), _row('8.8.8.0/24', 'feed:ranges', minutes=2), _row('Bad.Example.', 'feed:dns', 1),
            _row(label='office scanner'), _row(label=None, minutes=5),            # own watchlist
            _row('10.0.0.0/8', 'feed:abuse'),                                      # non-public indicator
            _row(source='sample', minutes=9),                                      # bundled sample data
            _row(rule='PORT_SCAN'), dict(rule_id='IOC_MATCH', detected_at='x', evidence_json='{}'),
            _row(minutes=3)]                                                       # the same sighting again
    document, summary = ms.build_sightings(rows)
    assert document['Sighting'] == [
        dict(value='8.8.4.7', type='0', date_sighting=str(int((NOW - timedelta(minutes=3)).timestamp())),
             source='MEGALODON'),
        dict(value='8.8.8.0/24', type='0', date_sighting=str(int((NOW - timedelta(minutes=2)).timestamp())),
             source='MEGALODON'),
        dict(value='bad.example', type='0', date_sighting=str(int((NOW - timedelta(minutes=1)).timestamp())),
             source='MEGALODON')]
    assert summary['watchlist_left_out'] == 2 and summary['non_public_left_out'] == 1
    assert summary['sample_left_out'] == 1 and summary['skipped_invalid'] == 2 and summary['sightings'] == 3
    assert summary['feeds'] == {'abuse': 1, 'dns': 1, 'ranges': 1} and summary['network_delivery'] is False
    # Nothing about this network goes in: the matched internal address never appears.
    assert '192.168.1.20' not in json.dumps(document)


def test_watchlist_matches_on_request_and_source_names():
    document, summary = ms.build_sightings([_row(label='office scanner')], include_watchlist=True, source='lab-1')
    assert document['Sighting'][0]['source'] == 'lab-1' and summary['feeds'] == {'watchlist': 1}
    for bad in ('', 'x' * 65, 'a;b', '-lead'):
        with pytest.raises(ms.MispSightingsError):
            ms.build_sightings([], source=bad)


def test_the_file_is_new_and_never_replaced(tmp_path):
    folder = tmp_path / 'out'
    folder.mkdir(mode=0o700)
    document, _ = ms.build_sightings([_row()])
    target = folder / 'sightings.json'
    assert ms.write_sightings(document, target) == target.stat().st_size
    assert (target.stat().st_mode & 0o777) == 0o600 and json.loads(target.read_text()) == document
    with pytest.raises(SiemExportError):
        ms.write_sightings(document, target)


def test_the_command_reads_only_ioc_matches_from_the_store(tmp_path, monkeypatch, capsys):
    from megalodon import cli
    path = tmp_path / 'private' / 'audit.db'
    at = NOW - timedelta(hours=1)
    with Store(path) as writer:
        run = writer.start_ingestion_run('scapy', started_at=at)
        evidence = dict(matches=1, indicator='8.8.4.7', indicator_label='feed:abuse')
        for rule, ev in (('IOC_MATCH', evidence), ('PORT_SCAN', {})):
            detection = DetectionResult(at, rule, 'HIGH', '192.168.1.20', '8.8.4.7', 'synthetic', ev, 'ALERT')
            writer.record_event_bundle(PacketEvent(at, '192.168.1.20', '8.8.4.7', 'TCP', src_port=4444, dst_port=443),
                                       [detection], [ActionRecord(at, 'alert', '8.8.4.7', 'not_attempted', 'x')],
                                       run_id=run)
        writer.finish_ingestion_run(run, 'source_exhausted', finished_at=at)
    with TrafficDashboardStore(path) as reader:
        assert [r['rule_id'] for r in reader.detections_for_export(10, rule_id='IOC_MATCH')] == ['IOC_MATCH']
        assert len(reader.detections_for_export(10)) == 2
    monkeypatch.setattr(cli, '_load', lambda config: type('S', (), {'db_path': path})())
    out = tmp_path / 'private' / 'sightings.json'
    with pytest.raises(SystemExit) as exit_:
        cli.main(['misp', 'sightings', str(out)])
    assert exit_.value.code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary['sightings'] == 1 and summary['findings_read'] == 1
    assert json.loads(out.read_text())['Sighting'][0]['value'] == '8.8.4.7'
