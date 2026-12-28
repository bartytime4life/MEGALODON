"""megalodon fleet advise: suggest an attacker one machine saw to the others that have no sign of it."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from megalodon import fleet

KEY = 'a' * 64
NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)


@pytest.fixture
def collector(tmp_path):
    data = tmp_path / 'fleet'
    for machine in ('web-1', 'web-2', 'laptop'):
        fleet.enroll(machine, KEY, data=data)
    return data


def _event(data, machine, eid, severity, entities, at='2026-12-28T10:00:00Z'):
    fleet._append(data, machine, 'events',
                  {'kind': 'finding', 'event_id': eid, 'severity': severity, 'entities': entities, 'at': at})


def _rules(report):
    return {(f['indicator']['kind'], f['indicator']['value']): f for f in report['findings']}


def test_public_address_is_advised_to_machines_that_have_not_seen_it(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': ['203.0.113.7']})
    report = fleet.advise(data=collector, now=NOW)
    found = _rules(report)
    assert ('address', '203.0.113.7') in found
    item = found[('address', '203.0.113.7')]
    assert item['rule'] == 'FLEET_ATTACKER_SEEN_ELSEWHERE'
    assert item['severity'] == 'HIGH'
    assert item['advise_to'] == ['laptop', 'web-2']
    assert item['seen_on'] == [{'machine': 'web-1', 'severity': 'HIGH', 'at': '2026-12-28T10:00:00Z'}]


def test_address_seen_on_every_machine_is_not_advised(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': ['203.0.113.7']})
    _event(collector, 'web-2', 'e2', 'MEDIUM', {'address': ['203.0.113.7']})
    _event(collector, 'laptop', 'e3', 'LOW', {'address': ['203.0.113.7']})
    report = fleet.advise(data=collector, now=NOW)
    assert report['findings'] == []


@pytest.mark.parametrize('address', ['192.168.1.50', '10.9.9.9', '127.0.0.1', '169.254.1.1',
                                     '100.64.0.5', 'fe80::1', 'fd00::1'])
def test_a_machines_own_or_shared_address_is_never_advised(collector, address):
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': [address]})
    report = fleet.advise(data=collector, now=NOW)
    assert report['findings'] == []


def test_public_ipv6_is_advised(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': ['2606:4700:4700::1111']})
    report = fleet.advise(data=collector, now=NOW)
    assert ('address', '2606:4700:4700::1111') in _rules(report)


def test_low_severity_sighting_alone_does_not_justify_advice(collector):
    _event(collector, 'web-1', 'e1', 'LOW', {'address': ['203.0.113.7']})
    _event(collector, 'web-1', 'e2', 'INFO', {'name': ['quiet.test']})
    report = fleet.advise(data=collector, now=NOW)
    assert report['findings'] == []


def test_dropped_tool_file_is_advised_but_an_ordinary_path_is_not(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'file': ['/tmp/x9/stager']})
    _event(collector, 'web-1', 'e2', 'HIGH', {'file': ['/usr/bin/curl']})  # on every machine; not a link key
    found = _rules(fleet.advise(data=collector, now=NOW))
    assert ('file', '/tmp/x9/stager') in found
    assert not any(k == 'file' and v == '/usr/bin/curl' for k, v in found)
    assert 'megalodon malware check /tmp/x9/stager' in found[('file', '/tmp/x9/stager')]['suggestion']


def test_name_indicator_is_advised_with_a_watchlist_suggestion(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'name': ['evil-c2.test']})
    item = _rules(fleet.advise(data=collector, now=NOW))[('name', 'evil-c2.test')]
    assert item['advise_to'] == ['laptop', 'web-2']
    assert 'watchlist' in item['suggestion']


def test_address_suggestion_offers_watch_and_leaves_blocking_to_the_owner(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': ['203.0.113.7']})
    item = _rules(fleet.advise(data=collector, now=NOW))[('address', '203.0.113.7')]
    assert 'watchlist' in item['suggestion']
    assert 'enforcement policy' in item['suggestion']


def test_the_collector_promises_to_send_nothing(collector):
    report = fleet.advise(data=collector, now=NOW)
    assert 'sends nothing' in report['note']
    assert report['machines'] == ['laptop', 'web-1', 'web-2']


def test_sightings_outside_the_window_are_ignored(collector):
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': ['203.0.113.7']}, at='2026-11-01T00:00:00Z')
    report = fleet.advise(data=collector, hours=24, now=NOW)
    assert report['findings'] == []


def test_cli_exit_codes(collector):
    from megalodon import cli

    def run():
        args = cli.build_parser().parse_args(['fleet', 'advise', '--data', str(collector)])
        return cli._fleet(args)

    assert run() == 0            # nothing to advise yet
    _event(collector, 'web-1', 'e1', 'HIGH', {'address': ['203.0.113.7']})
    assert run() == 1            # a suggestion exists
