"""megalodon exposure rank: which internet-facing service to close first, as context only."""
from __future__ import annotations

from datetime import datetime, timezone

from megalodon import exposure

NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)


def _doors(*findings):
    return {'ran': True, 'result': {'findings': list(findings)}}


def _vulns(*findings):
    return {'ran': True, 'result': {'findings': list(findings)}}


def _by_port(report):
    return {s['port']: s for s in report['services']}


def test_critical_door_outranks_high_door():
    report = exposure.rank(
        _doors({'rule_id': 'OPEN_CODE_RUNNER', 'severity': 'CRITICAL', 'service': 'jupyter', 'port': 8888},
               {'rule_id': 'OPEN_REMOTE_DESKTOP', 'severity': 'HIGH', 'service': 'vnc', 'port': 5900}),
        _vulns(), targeted_ports=set(), now=NOW)
    ports = [s['port'] for s in report['services']]
    assert ports == [8888, 5900]


def test_door_outranks_a_waiting_fix_at_the_same_severity():
    report = exposure.rank(
        _doors({'rule_id': 'OPEN_CODE_RUNNER', 'severity': 'CRITICAL', 'service': 'jupyter', 'port': 8888}),
        _vulns({'rule_id': 'VULNERABLE_EXPOSED_SERVICE', 'severity': 'CRITICAL', 'subject': 'nginx',
                'listening': ['0.0.0.0:443']}),
        targeted_ports=set(), now=NOW)
    assert [s['port'] for s in report['services']] == [8888, 443]


def test_a_targeted_service_is_marked_and_rises():
    report = exposure.rank(
        _doors({'rule_id': 'OPEN_REMOTE_DESKTOP', 'severity': 'HIGH', 'service': 'vnc', 'port': 5900}),
        _vulns({'rule_id': 'VULNERABLE_EXPOSED_SERVICE', 'severity': 'HIGH', 'subject': 'nginx',
                'listening': ['0.0.0.0:443']}),
        targeted_ports={443}, now=NOW)
    first = report['services'][0]
    assert first['port'] == 443 and first['targeted_this_week'] is True
    assert any('reached or tried' in r for r in first['reasons'])


def test_non_exposed_vulns_findings_are_ignored():
    report = exposure.rank(
        _doors(), _vulns({'rule_id': 'SECURITY_UPDATES_PENDING', 'severity': 'MEDIUM', 'subject': 'packages:apt'},
                         {'rule_id': 'KERNEL_FIX_NOT_RUNNING', 'severity': 'HIGH', 'subject': 'kernel'}),
        targeted_ports=set(), now=NOW)
    assert report['services'] == []


def test_same_port_from_both_readers_merges_with_both_sources():
    report = exposure.rank(
        _doors({'rule_id': 'OPEN_DATA_STORE', 'severity': 'HIGH', 'service': 'redis', 'port': 6379}),
        _vulns({'rule_id': 'VULNERABLE_EXPOSED_SERVICE', 'severity': 'CRITICAL', 'subject': 'redis',
                'listening': ['0.0.0.0:6379']}),
        targeted_ports=set(), now=NOW)
    assert len(report['services']) == 1
    item = report['services'][0]
    assert item['sources'] == ['doors', 'vulns']
    assert item['severity'] == 'CRITICAL'          # worst of the two
    assert 'turn on a login' in item['close'] and 'waiting fix' in item['close']


def test_ipv6_and_ipv4_listening_ports_are_parsed():
    report = exposure.rank(
        _doors(),
        _vulns({'rule_id': 'FIX_NOT_RUNNING_EXPOSED', 'severity': 'HIGH', 'subject': 'svc',
                'listening': ['[::]:8443', '10.0.0.1:8443']}),
        targeted_ports=set(), now=NOW)
    assert _by_port(report)[8443]['port'] == 8443


def test_missing_feeds_make_the_rank_partial_and_are_named():
    report = exposure.rank(None, None, targeted_ports=set(), now=NOW)
    assert report['services'] == []
    assert report['partial'] is True
    assert any('doors' in m for m in report['missing'])
    assert any('vulns' in m for m in report['missing'])
    assert any('incident history' in m for m in report['missing'])


def test_untrusted_or_not_run_record_counts_as_missing():
    report = exposure.rank({'error': 'cannot be trusted'}, {'ran': False}, targeted_ports={1}, now=NOW)
    assert report['partial'] is True
    assert any('doors' in m for m in report['missing']) and any('vulns' in m for m in report['missing'])


def test_all_feeds_present_is_not_partial():
    report = exposure.rank(
        _doors({'rule_id': 'OPEN_CODE_RUNNER', 'severity': 'CRITICAL', 'service': 'j', 'port': 8888}),
        _vulns(), targeted_ports={8888}, now=NOW)
    assert report['partial'] is False and report['missing'] == []


def test_exposure_is_never_a_response_engine_source():
    from megalodon import response_engine
    assert 'exposure' not in response_engine.SOURCES
    assert 'exposure' not in response_engine.DERIVED_SOURCES


def test_recent_targets_reads_ports_from_engine_events(monkeypatch):
    from megalodon import timeline
    events = [
        {'at': '2026-12-28T11:00:00Z', 'entities': {'port': ['443', '22'], 'address': ['203.0.113.7']}},
        {'at': '2026-10-01T00:00:00Z', 'entities': {'port': ['3306']}},   # outside the 168h window
    ]
    monkeypatch.setattr(timeline, 'events', lambda **k: events)
    ports = exposure.recent_targets(NOW, hours=168)
    assert ports == {443, 22}


def test_cli_exit_codes(tmp_path):
    from megalodon import cli, results
    folder = tmp_path / 'results'
    # exit 0 when nothing is ranked (no kept doors/vulns)
    args = cli.build_parser().parse_args(['exposure', 'rank', '--results-dir', str(folder)])
    assert cli._exposure(args) == 0
    # seed a doors result; now there is something to close -> exit 1
    results.keep('doors', {'findings': [{'rule_id': 'OPEN_CODE_RUNNER', 'severity': 'CRITICAL',
                                         'service': 'jupyter', 'port': 8888}]}, 1, folder=folder)
    assert cli._exposure(args) == 1
