"""Offline Sigma subset: closed translation, named refusals and review-only matching."""
from datetime import datetime, timezone
import json
import os
import socket
import subprocess

import pytest

from megalodon import sigma_rules
from megalodon.cli import main
from megalodon.models import PacketEvent
from megalodon.sigma_rules import SigmaRefused, compile_rule, matches, scan

NOW = datetime(2026, 12, 3, 8, 0, tzinfo=timezone.utc)

DNS_RULE = b"""title: Lookups of a known-bad domain
id: 0c1d2e3f-0000-4000-8000-000000000001
status: experimental
description: Synthetic test rule.
level: high
tags: [attack.command-and-control]
logsource:
  category: dns
  product: zeek
detection:
  selection:
    query|endswith:
      - '.evil.example'
      - 'bad.example'
  filter:
    query: 'allowed.bad.example'
  condition: selection and not filter
falsepositives: [Research]
"""

NET_RULE = b"""title: Outbound to a test range on SMB or RDP
logsource:
  category: network_connection
  product: linux
detection:
  range:
    DestinationIp|cidr: '203.0.113.0/24'
    Protocol: tcp
  ports:
    DestinationPort: [445, '3389']
  single:
    DestinationIp: '198.51.100.7'
  condition: (range and ports) or single
"""


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError('Sigma rules must never contact a host or run a program')
    for name in ('create_connection', 'getaddrinfo'):
        monkeypatch.setattr(socket, name, refuse)
    for name in ('run', 'Popen', 'call', 'check_call', 'check_output'):
        monkeypatch.setattr(subprocess, name, refuse)


def event(dst='8.8.8.8', port=53, protocol='UDP', query=None):
    return PacketEvent(NOW, '10.0.0.2', dst, protocol, 40000, port, dns_query_name=query)


def test_supported_dns_rule_compiles_to_a_review_only_check():
    rule = compile_rule(DNS_RULE)
    assert rule['category'] == 'dns' and rule['level'] == 'high'
    assert rule['condition'] == ['and', 'selection', ['not', 'filter']]
    assert rule['detection_authority'] is False and rule['containment_authority'] is False
    assert rule['action_authority'] == 'none'
    json.dumps(rule)
    assert matches(rule, event(query='c2.EVIL.example.'))  # case and a trailing dot do not matter
    assert matches(rule, event(query='bad.example'))
    assert not matches(rule, event(query='allowed.bad.example'))
    assert not matches(rule, event(query='evil.example.org'))
    assert not matches(rule, event(query=None))  # no query name, no DNS match


def test_network_rule_uses_cidr_ports_protocol_and_parentheses():
    rule = compile_rule(NET_RULE)
    assert matches(rule, event('203.0.113.9', 445, 'TCP'))
    assert matches(rule, event('203.0.113.9', 3389, 'tcp'))
    assert not matches(rule, event('203.0.113.9', 445, 'UDP'))
    assert not matches(rule, event('203.0.113.9', 80, 'TCP'))
    assert matches(rule, event('198.51.100.7', 9999, 'UDP'))
    assert matches(rule, event('::ffff:198.51.100.7', 1, 'TCP'))  # an IPv4-mapped peer is the IPv4 address


def rule_with(detection, category='dns', extra=''):
    return f'title: t\nlogsource:\n  category: {category}\ndetection:\n{detection}\n{extra}'.encode()


@pytest.mark.parametrize('raw, code, fragment', [
    (rule_with('  sel:\n    Image: a\n  condition: sel', 'process_creation'), 'LOGSOURCE_UNSUPPORTED', 'process_creation'),
    (rule_with('  sel:\n    query: a\n  condition: sel', '[dns]'), 'LOGSOURCE_UNSUPPORTED', 'category'),
    (rule_with('  sel:\n    query: a\n  condition: sel', '{dns: 1}'), 'LOGSOURCE_UNSUPPORTED', 'category'),
    (rule_with('  sel:\n    Image: a\n  condition: sel'), 'FIELD_UNSUPPORTED', 'Image'),
    (rule_with('  sel:\n    query|re: a\n  condition: sel'), 'MODIFIER_UNSUPPORTED', 're'),
    (rule_with('  sel:\n    query|contains|all: [a, b]\n  condition: sel'), 'MODIFIER_UNSUPPORTED', 'contains|all'),
    (rule_with("  sel:\n    query: '*.evil.example'\n  condition: sel"), 'VALUE_UNSUPPORTED', 'wildcard'),
    (rule_with('  sel:\n    query: null\n  condition: sel'), 'VALUE_UNSUPPORTED', 'non-empty'),
    (rule_with("  sel:\n    query|contains: '..'\n  condition: sel"), 'VALUE_UNSUPPORTED', 'empty once'),
    (rule_with('  sel:\n    DestinationPort: 70000\n  condition: sel', 'network_connection'), 'VALUE_UNSUPPORTED', '70000'),
    (rule_with("  sel:\n    DestinationPort: '\u00b2'\n  condition: sel", 'network_connection'), 'VALUE_UNSUPPORTED', '0 to 65535'),
    (rule_with("  sel:\n    DestinationPort: '\u0663'\n  condition: sel", 'network_connection'), 'VALUE_UNSUPPORTED', '0 to 65535'),
    (rule_with('  sel:\n    DestinationIp|cidr: 10.0.0.1/8\n  condition: sel', 'network_connection'), 'VALUE_UNSUPPORTED', 'network'),
    (rule_with('  sel:\n    Protocol: icmp\n  condition: sel', 'network_connection'), 'VALUE_UNSUPPORTED', 'icmp'),
    (rule_with('  sel:\n    - query: a\n    - query: b\n  condition: sel'), 'SELECTION_UNSUPPORTED', 'list'),
    (rule_with('  keywords:\n    - evil\n  condition: keywords'), 'SELECTION_UNSUPPORTED', 'list'),
    (rule_with('  sel1:\n    query: a\n  condition: 1 of sel*'), 'CONDITION_UNSUPPORTED', '1 of'),
    (rule_with('  sel:\n    query: a\n  condition: sel | count() > 5'), 'CONDITION_UNSUPPORTED', 'aggregations'),
    (rule_with('  sel:\n    query: a\n  condition: sel and other'), 'CONDITION_UNSUPPORTED', 'other'),
    (rule_with('  sel:\n    query: a\n  condition: (sel'), 'CONDITION_UNSUPPORTED', 'parenthesis'),
    (rule_with('  sel:\n    query: a\n  condition: [sel]'), 'CONDITION_UNSUPPORTED', 'lists'),
    (rule_with('  sel:\n    query: a\n  timeframe: 5m\n  condition: sel'), 'CONDITION_UNSUPPORTED', 'timeframe'),
    (rule_with('  sel:\n    query: a\n  condition: sel', extra='custom: 1\n'), 'SCHEMA', 'custom'),
    (rule_with('  sel:\n    query: a\n  condition: sel', extra='level: severe\n'), 'SCHEMA', 'severe'),
    (b'logsource: {category: dns}\ndetection: {sel: {query: a}, condition: sel}\n', 'SCHEMA', 'title'),
    (DNS_RULE + b'---\n' + DNS_RULE, 'SCHEMA', 'exactly one'),
    # A value YAML reads as an integer too long for str() is refused, not a traceback.
    pytest.param(rule_with('  sel:\n    DestinationPort: 0x' + 'f' * 3700 + '\n  condition: sel', 'network_connection'),
                 'VALUE_UNSUPPORTED', 'out of range', id='huge-integer-port'),
    pytest.param(rule_with('  sel:\n    query: a\n  condition: sel', '0x' + 'f' * 3700), 'LOGSOURCE_UNSUPPORTED',
                 'category', id='huge-integer-category'),
    # An empty modifier is an unknown modifier, not plain equality.
    (rule_with('  sel:\n    query|: a\n  condition: sel'), 'MODIFIER_UNSUPPORTED', 'modifier'),
    (rule_with("  sel:\n    DestinationIp|: '192.0.2.1'\n  condition: sel", 'network_connection'),
     'MODIFIER_UNSUPPORTED', 'modifier'),
    # DNS names compare case-insensitively in ASCII only; U+212A KELVIN SIGN lowercases to "k".
    (rule_with("  sel:\n    query: 'evil\u212a.example'\n  condition: sel"), 'VALUE_UNSUPPORTED', 'ASCII'),
    (rule_with("  sel:\n    query|contains: '\u212a'\n  condition: sel"), 'VALUE_UNSUPPORTED', 'ASCII'),
])
def test_unsupported_constructs_are_refused_with_a_named_reason(raw, code, fragment):
    with pytest.raises(SigmaRefused) as refused:
        compile_rule(raw)
    assert refused.value.code == code and fragment in refused.value.reason


@pytest.mark.parametrize('raw', [
    b'title: &a t\nlogsource: {category: dns}\ndetection: {sel: {query: *a}, condition: sel}\n',
    b'title: !!python/object:os.system t\n',
    b'title: t\ntitle: u\n',
    b'<<: {title: t}\n',
    b'title: [' * 20 + b']' * 20 + b'\n',
    b'\xff\xfe not utf-8',
])
def test_unsafe_or_malformed_yaml_is_refused_before_construction(raw):
    with pytest.raises(SigmaRefused) as refused:
        compile_rule(raw)
    assert refused.value.code == 'YAML_UNSUPPORTED'


def test_rule_size_and_counts_are_bounded(monkeypatch):
    with pytest.raises(SigmaRefused, match='RULE_TOO_LARGE'):
        compile_rule(b'#' * (sigma_rules.MAX_RULE_BYTES + 1))
    many = '\n'.join(f'  s{i}:\n    query: a' for i in range(sigma_rules.MAX_SELECTIONS + 1))
    with pytest.raises(SigmaRefused, match='SELECTION_UNSUPPORTED'):
        compile_rule(rule_with(many + '\n  condition: s0'))
    values = '[' + ', '.join(f'v{i}' for i in range(sigma_rules.MAX_VALUES + 1)) + ']'
    with pytest.raises(SigmaRefused, match='VALUE_UNSUPPORTED'):
        compile_rule(rule_with(f'  sel:\n    query: {values}\n  condition: sel'))
    deep = '(' * 10 + 'sel' + ')' * 10
    with pytest.raises(SigmaRefused, match='nested too deeply'):
        compile_rule(rule_with(f'  sel:\n    query: a\n  condition: "{deep}"'))


def test_scan_counts_every_match_and_lists_a_bounded_few(monkeypatch):
    monkeypatch.setattr(sigma_rules, 'MAX_MATCHES', 2)
    rule = compile_rule(DNS_RULE)
    result = scan(rule, [event(query=f'h{i}.evil.example') for i in range(5)] + [event(query='fine.example')])
    assert result['events_scanned'] == 6 and result['matched_total'] == 5 and len(result['matches']) == 2
    assert result['matches_truncated'] is True and result['action_authority'] == 'none'
    assert result['matches'][0]['query'] == 'h0.evil.example'


def run(argv):
    with pytest.raises(SystemExit) as stopped:
        main(argv)
    return stopped.value.code


def test_cli_checks_rules_and_matches_saved_events(tmp_path, capsys):
    good, bad = tmp_path/'good.yml', tmp_path/'bad.yml'
    good.write_bytes(DNS_RULE)
    bad.write_bytes(rule_with('  sel:\n    Image: a\n  condition: sel'))
    assert run(['sigma', 'check', str(good), str(bad)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert [r['status'] for r in report['rules']] == ['supported', 'refused']
    assert report['rules'][1]['code'] == 'FIELD_UNSUPPORTED' and report['supported'] == 1
    events = tmp_path/'events.jsonl'
    events.write_text(''.join(json.dumps(e.to_dict()) + '\n' for e in
                              [event(query='c2.evil.example'), event(query='fine.example'), event('1.1.1.1', 443, 'TCP')]))
    assert run(['sigma', 'match', '--rule', str(good), '--events', str(events)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['events_scanned'] == 3 and result['matched_total'] == 1
    assert result['matches'][0]['query'] == 'c2.evil.example'


def test_cli_refuses_symlinked_or_unsupported_inputs(tmp_path, capsys):
    good = tmp_path/'good.yml'
    good.write_bytes(DNS_RULE)
    link = tmp_path/'link.yml'
    os.symlink(good, link)
    assert run(['sigma', 'check', str(link)]) == 1
    assert json.loads(capsys.readouterr().out)['rules'][0]['code'] == 'SOURCE_UNSUPPORTED'
    assert run(['sigma', 'match', '--rule', str(good), '--events', str(tmp_path)]) == 2
    assert run(['sigma', 'match', '--rule', str(link), '--events', '-']) == 2
    assert 'SOURCE_UNSUPPORTED' in capsys.readouterr().err


def test_ipv4_mapped_addresses_match_in_both_forms():
    exact = compile_rule(rule_with("  sel:\n    DestinationIp: '::ffff:198.51.100.7'\n  condition: sel", 'network_connection'))
    assert exact['selections']['sel'][0]['values'] == ['198.51.100.7']
    assert matches(exact, event('::ffff:198.51.100.7')) and matches(exact, event('198.51.100.7'))
    mapped_range = compile_rule(rule_with("  sel:\n    DestinationIp|cidr: '::ffff:198.51.100.0/120'\n  condition: sel",
                                          'network_connection'))
    assert mapped_range['selections']['sel'][0]['values'] == ['198.51.100.0/24']
    assert matches(mapped_range, event('::ffff:198.51.100.9')) and matches(mapped_range, event('198.51.100.9'))
    every_ipv6 = compile_rule(rule_with("  sel:\n    DestinationIp|cidr: '::/0'\n  condition: sel", 'network_connection'))
    assert matches(every_ipv6, event('::ffff:198.51.100.9')) and not matches(every_ipv6, event('198.51.100.9'))


def test_trailing_dots_keep_label_boundaries_in_prefix_and_substring_patterns():
    prefix = compile_rule(rule_with("  sel:\n    query|startswith: 'Evil.'\n  condition: sel"))
    assert prefix['selections']['sel'][0]['values'] == ['evil.']
    assert matches(prefix, event(query='evil.example')) and not matches(prefix, event(query='evilnot.example'))
    inner = compile_rule(rule_with("  sel:\n    query|contains: '.evil.'\n  condition: sel"))
    assert matches(inner, event(query='a.evil.example')) and not matches(inner, event(query='a.evilnot.example'))
    exact = compile_rule(rule_with("  sel:\n    query: 'evil.example.'\n  condition: sel"))
    suffix = compile_rule(rule_with("  sel:\n    query|endswith: '.evil.example.'\n  condition: sel"))
    assert matches(exact, event(query='evil.example')) and matches(suffix, event(query='a.evil.example.'))


def test_the_end_of_a_name_is_a_label_boundary_too():
    # The root ends every name, so a value's trailing dot matches there as it matches before another label.
    inner = compile_rule(rule_with("  sel:\n    query|contains: 'evil.example.'\n  condition: sel"))
    assert matches(inner, event(query='c2.evil.example')) and matches(inner, event(query='c2.evil.example.'))
    assert matches(inner, event(query='evil.example.org')) and not matches(inner, event(query='evil.examples'))
    label = compile_rule(rule_with("  sel:\n    query|contains: '.evil.'\n  condition: sel"))
    assert matches(label, event(query='a.evil')) and not matches(label, event(query='a.evilnot'))
    prefix = compile_rule(rule_with("  sel:\n    query|startswith: 'localhost.'\n  condition: sel"))
    assert matches(prefix, event(query='localhost')) and not matches(prefix, event(query='localhostx'))
    # Without a trailing dot a value matches the same names as before.
    plain = compile_rule(rule_with("  sel:\n    query|contains: 'evil'\n  condition: sel"))
    assert matches(plain, event(query='evilnot.example')) and not matches(plain, event(query='good.example'))


def test_cli_check_reports_a_huge_integer_category_without_aborting_the_batch(tmp_path, capsys):
    odd, good = tmp_path/'odd.yml', tmp_path/'good.yml'
    odd.write_bytes(rule_with('  sel:\n    query: a\n  condition: sel', '0x' + 'f' * 3700))
    good.write_bytes(DNS_RULE)
    assert run(['sigma', 'check', str(odd), str(good)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert [r['status'] for r in report['rules']] == ['refused', 'supported']
    assert report['rules'][0]['code'] == 'LOGSOURCE_UNSUPPORTED'


def test_cli_check_reports_a_malformed_category_without_aborting_the_batch(tmp_path, capsys):
    odd, good = tmp_path/'odd.yml', tmp_path/'good.yml'
    odd.write_bytes(rule_with('  sel:\n    query: a\n  condition: sel', '[dns]'))
    good.write_bytes(DNS_RULE)
    assert run(['sigma', 'check', str(odd), str(good)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert [r['status'] for r in report['rules']] == ['refused', 'supported']
    assert report['rules'][0]['code'] == 'LOGSOURCE_UNSUPPORTED'
