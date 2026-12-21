"""MISP's NACRE-02 exercise replayed through MEGALODON: an ip-port object is one flow, and near misses stay quiet.

The exercise (CC BY 4.0, MISP Synthetic Exercise World) shares a FLOW01 object: destination 198.51.100.27, port 8443,
TCP. Its facilitator expects an alert on R03 only. R04 to R06 differ by port, address and protocol, and R07 comes
after the guidance was retired. See tests/fixtures/nacre-02/README.md.
"""
import copy
import csv
from datetime import datetime, timezone
import json
from pathlib import Path

from megalodon import misp_feed, misp_share_guard, misp_sightings, threat_feeds
from megalodon.models import PacketEvent
from megalodon.threat_detector import ThreatDetector
from megalodon.watchlist import Watchlist, parse_lines

HERE = Path(__file__).with_name('fixtures') / 'nacre-02'
PARTNER = '10.20.0.5'           # a host on the receiving operator's own network


def _event(staged=True):
    """The shared event; staged=True marks FLOW01's address for detection, the exercise's own staging step."""
    document = json.loads((HERE / 'nacre-02-event.json').read_text(encoding='utf-8'))
    if staged:
        document = copy.deepcopy(document)
        for item in document['Event']['Object']:
            for attribute in item['Attribute']:
                if item['name'] == 'ip-port' and attribute['object_relation'] == 'ip-dst':
                    attribute['to_ids'] = True
    return document


def _flows():
    with open(HERE / 'nacre-02-replay.csv', encoding='utf-8', newline='') as handle:
        return [row for row in csv.DictReader(handle) if row['telemetry'] == 'flow']


def _replay(watchlist, rows):
    """Rows that raise IOC_MATCH. Each row is judged on its own, as the exercise does: no cooldown between them."""
    alerted = []
    for row in rows:
        detector = ThreatDetector(watchlist=watchlist)
        at = datetime.fromisoformat(row['time_utc'].replace('Z', '+00:00'))
        protocol = row['protocol'].upper()
        event = PacketEvent(at, PARTNER, row['destination_ip'], protocol, src_port=50000,
                            dst_port=int(row['destination_port']), tcp_flags=('SYN',) if protocol == 'TCP' else ())
        if any(result.rule_id == 'IOC_MATCH' for result in detector.analyze(event)):
            alerted.append(row['row'])
    return alerted


def _indicators(document):
    found, _dates, counts = misp_feed.parse_event(json.dumps(document).encode(), threat_feeds._key)
    return found, counts


def test_as_shared_nothing_is_offered_for_detection():
    found, counts = _indicators(_event(staged=False))
    assert found == [] and counts['used'] == 0 and counts['not_for_detection'] == 5


def test_the_staged_flow_object_alerts_on_its_tuple_only():
    found, counts = _indicators(_event())
    assert found == [('flow', '198.51.100.27,8443,tcp')] and counts['used'] == 1
    rows = [r for r in _flows() if r['row'] in {'R03', 'R04', 'R05', 'R06'}]
    assert _replay(Watchlist([(i, 'FLOW01') for i in found]), rows) == ['R03']          # the facilitator's expected result


def test_a_bare_address_indicator_would_have_alerted_on_two_near_misses():
    # What the address alone would do: R04 (another port) and R06 (UDP) are near misses the exercise allows.
    rows = [r for r in _flows() if r['row'] in {'R03', 'R04', 'R05', 'R06'}]
    assert _replay(Watchlist(parse_lines(['198.51.100.27'])), rows) == ['R03', 'R04', 'R06']


def test_after_the_correction_the_retired_flow_no_longer_alerts():
    [r07] = [r for r in _flows() if r['row'] == 'R07']
    assert _replay(Watchlist([(i, '') for i in _indicators(_event())[0]]), [r07]) == ['R07']     # before the correction
    assert _replay(Watchlist(()), [r07]) == []                                 # guidance retired at 09:50


def test_the_exercise_event_is_held_back_from_sharing_and_its_sightings_name_the_address():
    result = misp_share_guard.check(_event())
    # No TLP tag, and documentation addresses are not public: the guard says not to pass it on as real data.
    assert result['share'] is False and set(result['refusals']) == {'NO_TLP', 'NON_PUBLIC_ADDRESS'}
    row = dict(detected_at='2026-11-19T09:34:00+00:00', rule_id='IOC_MATCH', source_kind='scapy',
               evidence_json=json.dumps(dict(indicator='flow:198.51.100.27,8443,tcp', indicator_label='feed:nacre')))
    _document, summary = misp_sightings.build_sightings([row])
    # 198.51.100.27 is a documentation address, so even a sighting of it is left out as non-public.
    assert summary['non_public_left_out'] == 1 and summary['sightings'] == 0


def test_flow_indicator_syntax_and_matching():
    import pytest

    from megalodon.validation import ValidationError
    from megalodon.watchlist import render

    entries = parse_lines(['flow:::ffff:198.51.100.27,8443,TCP  # mapped address folds to IPv4',
                           'flow:2001:db8::5,53,udp'])
    assert [e[0] for e in entries] == [('flow', '198.51.100.27,8443,tcp'), ('flow', '2001:db8::5,53,udp')]
    watchlist = Watchlist(entries)
    assert watchlist.summary()['flows'] == 2 and len(watchlist) == 2
    assert watchlist.match_flow('2001:db8::5', 53, 'DNS') == ('flow:2001:db8::5,53,udp', '')
    assert watchlist.match_flow('198.51.100.27', 8443, 'UDP') is None
    assert watchlist.match('198.51.100.27') is None             # a flow is not an address indicator
    assert 'flow:198.51.100.27,8443,tcp' in render(entries, 'test')
    for bad in ('flow:198.51.100.0/24,80,tcp', 'flow:198.51.100.1,0,tcp', 'flow:198.51.100.1,80,icmp',
                'flow:198.51.100.1,80', 'flow:host.example,80,tcp', 'flow:198.51.100.1,８0,tcp'):
        with pytest.raises(ValidationError):
            parse_lines([bad])


def test_an_ip_port_object_without_one_protocol_stays_an_address():
    document = _event()
    for item in document['Event']['Object']:
        item['Attribute'] = [a for a in item['Attribute'] if a.get('object_relation') != 'protocol']
    found, _counts = _indicators(document)
    assert [str(i) for i in found] == ['198.51.100.27/32']


def _alerts(watchlist, destination, protocol, port, flags):
    event = PacketEvent(datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc), PARTNER, destination, protocol, src_port=50000,
                        dst_port=port, tcp_flags=flags)
    return [r for r in ThreatDetector(watchlist=watchlist).analyze(event) if r.rule_id == 'IOC_MATCH']


def test_the_flow_still_matches_through_nat64():
    watchlist = Watchlist([(('flow', '198.51.100.27,8443,tcp'), 'FLOW01')])
    [hit] = _alerts(watchlist, '64:ff9b::c633:641b', 'TCP', 8443, ('SYN',))
    assert hit.evidence['indicator'] == 'flow:198.51.100.27,8443,tcp'
    assert _alerts(watchlist, '64:ff9b::c633:641b', 'TCP', 8444, ('SYN',)) == []


def test_dns_over_tcp_is_not_a_udp_flow():
    udp = Watchlist([(('flow', '198.51.100.27,53,udp'), '')])
    tcp = Watchlist([(('flow', '198.51.100.27,53,tcp'), '')])
    assert _alerts(udp, '198.51.100.27', 'DNS', 53, ('PSH', 'ACK')) == []
    assert len(_alerts(tcp, '198.51.100.27', 'DNS', 53, ('PSH', 'ACK'))) == 1
    assert len(_alerts(udp, '198.51.100.27', 'DNS', 53, ())) == 1


def test_an_unhashable_object_relation_is_skipped_not_fatal():
    document = _event()
    for item in document['Event']['Object']:
        if item['name'] == 'ip-port':
            item['Attribute'].append(dict(item['Attribute'][0], object_relation=['ip-dst'], uuid='x'))
            item['Attribute'].append(dict(item['Attribute'][0], object_relation={'a': 1}, uuid='y'))
    found, _counts = _indicators(document)
    assert ('flow', '198.51.100.27,8443,tcp') in found
