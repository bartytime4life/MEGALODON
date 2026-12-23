"""A MISP event file checked before it is shared: TLP, exercise tags, non-public addresses, blocked rules."""
from datetime import datetime, timezone
import json

import pytest

from megalodon import cli, misp_export
from megalodon import misp_share_guard as guard

NOW = datetime(2026, 12, 20, 20, 0, tzinfo=timezone.utc)


def _event(tags=('tlp:green',), attributes=(), objects=(), **extra):
    event = dict(uuid='5f0d6b3a-0a7e-4c55-9a1f-2a4b6c8d0e1f', info='test', distribution='1', published=True,
                 Tag=[dict(name=t) for t in tags], Attribute=list(attributes), Object=list(objects))
    event.update(extra)
    return dict(Event=event)


def _attr(kind='ip-dst', value='8.8.4.7', uid='a1', **extra):
    return dict(dict(uuid=uid, type=kind, category='Network activity', value=value), **extra)


def _run(*argv):
    with pytest.raises(SystemExit) as exit_:
        cli.main(['misp', 'share-check', *argv])
    return exit_.value.code


def test_a_clean_event_may_be_shared():
    result = guard.check(_event(attributes=[_attr(), _attr('domain', 'bad.example', 'a2')]))
    assert result['share'] is True and result['refusals'] == {} and result['tlp'] == ['green']
    assert result['attributes'] == 2 and result['network_delivery'] is False


@pytest.mark.parametrize('tags, code', [
    ((), 'NO_TLP'), (('tlp:red',), 'TLP_NOT_ALLOWED'), (('tlp:amber+strict',), 'TLP_NOT_ALLOWED'),
    (('TLP:RED',), 'TLP_NOT_ALLOWED'), (('tlp:green', 'exercise:generic'), 'EXERCISE')])
def test_event_level_refusals(tags, code):
    result = guard.check(_event(tags=tags, attributes=[_attr()]))
    assert result['share'] is False and code in result['refusals']


def test_exercise_events_may_go_to_exercise_partners():
    assert guard.check(_event(tags=('tlp:green', 'exercise:generic')), allow_exercise=True)['share'] is True


@pytest.mark.parametrize('kind, value', [
    ('ip-src', '192.168.1.20'), ('ip-dst', '10.0.0.5'), ('ip-dst|port', '127.0.0.1|8080'),
    ('domain|ip', 'printer.example|172.16.4.4'), ('ip-dst', 'fe80::1'), ('ip-src', '::ffff:192.168.0.9'),
    ('ip-dst', '100.64.3.3'), ('ip-src', '10.1.0.0/16')])
def test_non_public_addresses_are_refused_and_their_values_never_shown(kind, value):
    result = guard.check(_event(attributes=[_attr(kind, value, 'secret-uuid')]))
    assert result['refusals'] == {'NON_PUBLIC_ADDRESS': 1}
    assert result['reasons'][0]['attribute'] == 'secret-uuid' and result['reasons'][0]['type'] == kind
    assert value.split('|')[-1].split('/')[0] not in json.dumps(result)


@pytest.mark.parametrize('kind, value', [
    ('ip-dst', '8.8.4.7'), ('domain|ip', 'relay.bad.example|8.8.8.7'), ('domain', '10.0.0.5.example'),
    ('ip-dst', 'not an address'), ('comment', '192.168.1.1')])
def test_public_and_non_address_values_pass(kind, value):
    assert guard.check(_event(attributes=[_attr(kind, value)]))['share'] is True


def test_object_attributes_and_attribute_tags_are_checked():
    objects = [dict(name='network-connection', Attribute=[_attr('ip-dst', '192.168.5.5', 'o1')])]
    attributes = [_attr(uid='a1', Tag=[dict(name='tlp:red')])]
    result = guard.check(_event(attributes=attributes, objects=objects))
    assert result['refusals'] == {'NON_PUBLIC_ADDRESS': 1, 'TLP_NOT_ALLOWED': 1}
    assert {r.get('object') for r in result['reasons']} == {'network-connection', None}


def test_rules_block_tags_types_categories_and_distribution():
    rules = dict(blocked_tags=['customer:*', 'internal'], blocked_attribute_types=['email-src'],
                 blocked_attribute_categories=['Person'], blocked_distribution_levels=['0'],
                 allowed_tlp=['clear', 'green'])
    event = _event(tags=('tlp:green', 'Customer:Acme'), distribution='0', attributes=[
        _attr('email-src', 'a@b.example', 'a1'), _attr('text', 'x', 'a2', category='Person'),
        _attr(uid='a3', Tag=[dict(name='internal')]), _attr(uid='a4', distribution='0')])
    result = guard.check(event, rules)
    assert result['refusals'] == {'BLOCKED_CATEGORY': 1, 'BLOCKED_DISTRIBUTION': 2, 'BLOCKED_TAG': 2,
                                  'BLOCKED_TYPE': 1}
    assert guard.check(_event(tags=('tlp:amber',)), rules)['refusals'] == {'TLP_NOT_ALLOWED': 1}


@pytest.mark.parametrize('rules, message', [
    ({'blocked_tag': []}, 'Unknown rule'), ({'blocked_tags': 'x'}, 'list of short strings'),
    ({'allowed_tlp': ['purple']}, 'allowed_tlp may only name'), ([], 'JSON object')])
def test_bad_rules_are_refused(rules, message):
    with pytest.raises(guard.ShareGuardError, match=message):
        guard.check(_event(), rules)


@pytest.mark.parametrize('document', [
    {}, {'Event': []}, {'Event': {'Attribute': {}}}, {'Event': {'Tag': [{}]}},
    {'Event': {'Tag': [], 'Attribute': [1]}}, {'Event': {'Object': [{'Attribute': 5}]}}])
def test_malformed_events_are_refused_with_a_reason(document):
    with pytest.raises(guard.ShareGuardError):
        guard.check(document)


def test_our_own_export_is_checked_end_to_end(tmp_path, capsys):
    rows = [dict(detected_at=NOW.isoformat(), rule_id='PORT_SCAN', severity='MEDIUM', src_ip='8.8.4.7',
                 dst_ip='192.168.1.20', evidence_json='{}', source_kind='scapy')]
    event, _summary = misp_export.build_event(rows, now=NOW)
    path = tmp_path / 'event.json'
    path.write_text(json.dumps(event))
    result = guard.check_file(path)
    # The export leaves internal addresses out and tags tlp:amber, so it may go; its notes say it is org-only.
    assert result['share'] is True and any('your organisation only' in note for note in result['notes'])
    assert _run(str(path)) == 0
    red, _ = misp_export.build_event(rows, now=NOW, tlp='red')
    path2 = tmp_path / 'red.json'
    path2.write_text(json.dumps(red))
    assert _run(str(path2)) == 1
    rules = tmp_path / 'rules.json'
    rules.write_text('{"allowed_tlp": ["clear", "green", "amber", "red"]}')
    assert _run(str(path2), '--rules', str(rules)) == 0
    path3 = tmp_path / 'dup.json'
    path3.write_text('{"Event": {}, "Event": {}}')
    assert _run(str(path3)) == 2
    assert 'repeats the key' in capsys.readouterr().err


def test_a_blocked_tlp_tag_on_an_attribute_is_refused_like_one_on_the_event():
    rules = dict(blocked_tags=['tlp:amber'])
    event = _event(attributes=[_attr(Tag=[dict(name='tlp:amber')])])
    assert guard.check(event, rules)['refusals'] == {'BLOCKED_TAG': 1}
    assert guard.check(_event(tags=('tlp:amber',)), rules)['refusals'] == {'BLOCKED_TAG': 1}
