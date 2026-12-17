"""Rhythm check: the Dirac comb fit, holes, inputs, the strip view and the CLI. Synthetic timing only."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import random

import pytest

from megalodon import cli
from megalodon import rhythm_check as rc
from megalodon.models import PacketEvent
from megalodon.threat_detector import ThreatDetector

T0 = 1_700_000_000.0
HOST, C2, NTP = '192.168.1.20', '45.33.32.156', '192.0.2.123'


def timer(seed, sleep, jitter, n, drop=()):
    r, t, out = random.Random(seed), T0, []
    for i in range(n):
        if i not in drop:
            out.append(t)
        t += sleep * (1 - r.random() * jitter)
    return out


def rows(times, dst=C2, port=443, protocol='TCP', src=HOST):
    return [(t, src, dst, port, protocol) for t in times]


@pytest.mark.parametrize('sleep,jitter,n', [(60, 0, 12), (60, .35, 20), (60, .5, 24), (7200, .1, 12),
                                             (21600, .3, 12)])
def test_comb_fits_jittered_and_slow_timers_the_interval_rule_misses(sleep, jitter, n):
    times = timer(3, sleep, jitter, n)
    comb = rc.fit(times)
    assert comb is not None
    centre = sleep * (1 - jitter / 2)
    assert abs(comb['period_seconds'] - centre) <= 0.2 * centre
    if jitter >= .35 or sleep > 3600:
        assert not rc.interval_rule_sees(times)


def test_missed_callbacks_become_holes_at_the_missing_teeth():
    times = timer(1, 600, 0, 30, drop=(6, 13, 21))
    comb = rc.fit(times)
    assert comb['missed_callbacks'] == 3 and comb['period_seconds'] == 600
    assert comb['holes'] == [T0 + 600 * k for k in (6, 13, 21)]


def test_neither_half_nor_double_the_period_is_chosen():
    comb = rc.fit(timer(2, 300, .1, 40))
    assert 270 <= comb['period_seconds'] <= 300


@pytest.mark.parametrize('kind', ['poisson', 'lognormal', 'bursts'])
def test_irregular_traffic_does_not_fit(kind):
    hits = 0
    for seed in range(200):
        r = random.Random(seed)
        if kind == 'poisson':
            gaps = [r.expovariate(1 / 60) for _ in range(30)]
        elif kind == 'lognormal':
            gaps = [r.lognormvariate(4, 1) for _ in range(30)]
        else:
            gaps = [r.choice([r.uniform(5, 20), r.uniform(300, 3000)]) for _ in range(30)]
        t, times = T0, []
        for gap in gaps:
            t += gap
            times.append(t)
        hits += rc.fit(times) is not None
    assert hits <= 1


def test_interval_rule_emulation_matches_the_live_detector():
    def live(times):
        detector = ThreatDetector()
        found = False
        for t in times:
            event = PacketEvent(datetime.fromtimestamp(t, timezone.utc), HOST, C2, 'TCP', 50000, 443,
                                frozenset({'SYN'}))
            found |= any(d.rule_id == 'BEACONING' for d in detector.analyze(event))
        return found
    for seed, jitter in ((1, 0), (2, .05), (3, .3), (4, .5)):
        times = timer(seed, 60, jitter, 20)
        assert rc.interval_rule_sees(times) == live(times)


def test_silent_expected_rhythm_is_a_medium_finding_and_a_live_one_is_not():
    ntp = [T0 + 64 * k for k in range(20)]
    expected = [dict(network=__import__('ipaddress').ip_network(NTP), port=123, label='time sync')]
    quiet = rc.check(rows(ntp, NTP, 123, 'UDP'), expected=expected, as_of=ntp[-1] + 64 * 10)
    [finding] = quiet['findings']
    assert finding['rule_id'] == 'RHYTHM_SILENT' and finding['severity'] == 'MEDIUM'
    assert finding['technique'] == 'T1685' and finding['overdue_callbacks'] >= 8
    live = rc.check(rows(ntp, NTP, 123, 'UDP'), expected=expected, as_of=ntp[-1] + 70)
    assert live['findings'] == [] and live['rhythms'][0]['kind'] == 'expected'


def test_beacon_finding_says_why_the_interval_rule_misses_it():
    times = timer(5, 7200, .1, 30, drop=(6, 13))
    result = rc.check(rows(times, port=8443))
    [finding] = result['findings']
    assert finding['rule_id'] == 'BEACON_COMB' and finding['interval_rule_sees'] is False
    assert 'period over one hour' in finding['why_interval_rule_misses']
    assert '2 missed callback(s)' in finding['why_interval_rule_misses']


def test_expected_list_and_non_public_destinations_are_not_beacons(tmp_path):
    listed = tmp_path / 'expected.txt'
    listed.write_text(f'# comment\n{C2}:443 vendor update check\n[2001:db8::1]:8080 lab\n10.0.0.0/8\n')
    expected = rc.read_expected(listed)
    assert [e['label'] for e in expected] == ['vendor update check', 'lab', '10.0.0.0/8']
    times = timer(6, 60, .3, 20)
    result = rc.check(rows(times) + rows(times, dst='192.168.1.1', port=514), expected=expected)
    assert {r['kind'] for r in result['rhythms']} == {'expected', 'internal'}
    assert result['findings'] == []
    bad = tmp_path / 'bad.txt'
    bad.write_text('not-an-address\n')
    with pytest.raises(rc.RhythmError, match='line 1'):
        rc.read_expected(bad)


def test_contact_starts_merge_retransmits_and_skip_inbound_and_established():
    assert rc.record(T0, HOST, C2, 443, 'TCP', {'SYN', 'ACK'}) is None
    assert rc.record(T0, HOST, C2, 443, 'ICMP') is None
    starts = [rc.record(T0, HOST, C2, 443, 'TCP', 'SYN'), rc.record(T0 + 1, HOST, C2, 443, 'TCP', 'SYN'),
              rc.record(T0 + 60, HOST, C2, 443, 'TCP', ''), rc.record(T0 + 60, C2, HOST, 443, 'TCP', 'SYN')]
    pairs, tcp, dropped = rc.starts_by_pair(starts, rc.Settings())
    assert pairs == {(HOST, C2, 443): [T0, T0 + 60]} and dropped == 0
    assert tcp == {(HOST, C2, 443): [T0, T0 + 1, T0 + 60]}


def test_reads_json_lines_and_zeek_conn_logs(tmp_path):
    jsonl = tmp_path / 'starts.jsonl'
    jsonl.write_text('\n'.join([json.dumps(dict(time=T0, src=HOST, dst=C2, port=443, flags='SYN')),
                                '{"broken"', json.dumps(dict(ts=T0 + 60, **{'id.orig_h': HOST, 'id.resp_h': C2,
                                                                          'id.resp_p': 443, 'proto': 'tcp',
                                                                          'history': 'ShADadFf'})),
                                json.dumps(dict(observed_at='2023-11-14T22:15:20Z', src_ip=HOST, dst_ip=C2,
                                                dst_port=443, protocol='UDP'))]))
    found, skipped, newest = rc.read_file(jsonl)
    assert [r[0] for r in found] == [T0, T0 + 60, T0 + 120] and skipped == 1 and newest == T0 + 120
    zeek = tmp_path / 'conn.log'
    zeek.write_text('#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n'
                    f'{T0}\tC1\t{HOST}\t50000\t{C2}\t443\ttcp\n{T0 + 60}\tC2\t{HOST}\t50001\t{C2}\t443\ttcp\n')
    found, skipped, _ = rc.read_file(zeek)
    assert found == [(T0, HOST, C2, 443, 'TCP'), (T0 + 60, HOST, C2, 443, 'TCP')] and skipped == 0


def test_store_pages_are_read_in_order_with_the_fixed_query():
    class Store:
        def __init__(self):
            self.pages = 0

        def rhythm_page(self, query, parameters):
            assert query == rc.STORE_QUERY
            self.pages += 1
            if self.pages == 1:
                return [dict(id=i, observed_at=datetime.fromtimestamp(T0 + i, timezone.utc).isoformat(),
                             src_ip=HOST, dst_ip=C2, protocol='TCP', dst_port=443,
                             tcp_flags='["SYN"]' if i % 2 else '["SYN", "ACK"]') for i in range(5000, 0, -1)]
            assert parameters['id'] == 1
            return []
    store = Store()
    found, truncated = rc.read_store(store, 24, now=T0 + 6000)
    assert len(found) == 2500 and not truncated and store.pages == 2
    assert found == sorted(found)


def test_strip_view_is_static_escaped_and_draws_holes(tmp_path):
    times = timer(1, 600, 0, 30, drop=(6, 13, 21))
    listed = tmp_path / 'expected.txt'
    listed.write_text(f'{C2}:443 <script>alert(1)</script>\n')
    result = rc.check(rows(times), expected=rc.read_expected(listed), as_of=times[-1] + 600 * 40)
    page = rc.render_html(result)
    assert '<script' not in page and '&lt;script&gt;' in page
    assert "default-src 'none'" in page
    assert page.count('<circle') == 3 + 12  # three holes inside the record, twelve overdue shown
    assert 'more overdue until' in page


def test_cli_exit_codes_and_html(tmp_path, capsys):
    data = tmp_path / 'starts.jsonl'
    data.write_text('\n'.join(json.dumps(dict(time=t, src=HOST, dst=C2, port=443, flags='SYN'))
                              for t in timer(7, 120, .4, 30)))
    view = tmp_path / 'view.html'
    with pytest.raises(SystemExit) as exit_:
        cli.entry(['rhythm', 'check', '--input', str(data), '--html', str(view)])
    assert exit_.value.code == 1
    result = json.loads(capsys.readouterr().out)
    assert result['schema'] == rc.SCHEMA and result['findings'][0]['rule_id'] == 'BEACON_COMB'
    assert view.read_text().startswith('<!DOCTYPE html>')
    quiet = tmp_path / 'quiet.jsonl'
    quiet.write_text(json.dumps(dict(time=T0, src=HOST, dst=C2, port=443)))
    with pytest.raises(SystemExit) as exit_:
        cli.entry(['rhythm', 'check', '--input', str(quiet)])
    assert exit_.value.code == 0
    assert json.loads(capsys.readouterr().out)['findings'] == []
    with pytest.raises(SystemExit) as exit_:
        cli.entry(['rhythm', 'check', '--input', str(tmp_path / 'missing.jsonl')])
    assert exit_.value.code == 2


def test_settings_refuse_out_of_range_values():
    with pytest.raises(rc.RhythmError):
        rc.Settings(max_jitter=0.95)
    with pytest.raises(rc.RhythmError):
        rc.Settings(min_period_seconds=600, max_period_seconds=60)
    assert timedelta(seconds=rc.silent_teeth(T0, T0 + 130, 60, rc.Settings()) * 60) == timedelta(minutes=1)


def test_audit_store_feeds_the_check_through_the_bounded_reader(tmp_path):
    from megalodon.dashboard_traffic import TrafficDashboardStore
    from megalodon.storage import StorageSchemaError, Store

    path = tmp_path / 'private' / 'audit.db'
    start = datetime(2026, 9, 17, tzinfo=timezone.utc)
    with Store(path) as writer:
        run = writer.start_ingestion_run('jsonl', started_at=start)
        for k in range(20):
            at = start + timedelta(seconds=90 * k + (k * 37 % 25))
            writer.record_event_bundle(PacketEvent(at, HOST, C2, 'TCP', 50000 + k, 443, frozenset({'SYN'})),
                                       [], [], run_id=run)
            writer.record_event_bundle(PacketEvent(at + timedelta(milliseconds=30), C2, HOST, 'TCP', 443,
                                                   50000 + k, frozenset({'SYN', 'ACK'})), [], [], run_id=run)
        writer.finish_ingestion_run(run, 'source_exhausted', finished_at=start + timedelta(hours=1))
        with TrafficDashboardStore(path) as reader:
            found, truncated = rc.read_store(reader, 24, now=start.timestamp() + 3600)
            with pytest.raises(StorageSchemaError):
                reader.rhythm_page('SELECT * FROM events', {})
    assert len(found) == 20 and not truncated
    result = rc.check(found, as_of=start.timestamp() + 1900)
    assert [f['rule_id'] for f in result['findings']] == ['BEACON_COMB']


def test_truncated_store_read_keeps_the_newest_starts():
    class Store:
        def rhythm_page(self, query, parameters):
            top = 10_000 if parameters['id'] > 10_000 else parameters['id'] - 1
            return [dict(id=i, observed_at=datetime.fromtimestamp(T0 + i, timezone.utc).isoformat(),
                         src_ip=HOST, dst_ip=C2, protocol='UDP', dst_port=53, tcp_flags='')
                    for i in range(top, max(0, top - 5000), -1)]
    found, truncated = rc.read_store(Store(), 24, now=T0 + 20_000, limit=7000)
    assert truncated and len(found) == 7000
    assert found[0][0] == T0 + 3001 and found[-1][0] == T0 + 10_000


def test_malformed_flag_types_are_skipped_not_fatal(tmp_path):
    data = tmp_path / 'starts.jsonl'
    data.write_text(json.dumps(dict(time=T0, src=HOST, dst=C2, port=443, flags=123)) + '\n'
                    + json.dumps(dict(time=T0 + 60, src=HOST, dst=C2, port=443, flags=['SYN'])))
    found, skipped, _ = rc.read_file(data)
    assert len(found) == 1 and skipped == 1


def test_udp_rhythm_is_not_claimed_for_the_tcp_only_interval_rule():
    times = [T0 + 60 * k for k in range(12)]
    [finding] = rc.check(rows(times, protocol='UDP'))['findings']
    assert finding['rule_id'] == 'BEACON_COMB' and finding['interval_rule_sees'] is False
    [finding] = rc.check(rows(times))['findings']
    assert finding['interval_rule_sees'] is True


def test_later_non_start_records_set_how_far_a_file_reaches(tmp_path, capsys):
    data = tmp_path / 'starts.jsonl'
    lines = [json.dumps(dict(time=T0 + 60 * k, src=HOST, dst=NTP, port=123, flags='SYN')) for k in range(12)]
    lines.append(json.dumps(dict(time=T0 + 60 * 11 + 600, src=HOST, dst=C2, port=443, flags='ACK')))
    data.write_text('\n'.join(lines))
    listed = tmp_path / 'expected.txt'
    listed.write_text(f'{NTP}:123 time sync\n')
    with pytest.raises(SystemExit) as exit_:
        cli.entry(['rhythm', 'check', '--input', str(data), '--expected', str(listed)])
    assert exit_.value.code == 1
    [finding] = json.loads(capsys.readouterr().out)['findings']
    assert finding['rule_id'] == 'RHYTHM_SILENT'


def test_an_out_of_range_period_does_not_hide_an_admissible_one():
    t, times = T0, [T0]
    for gap in [8, 10, 9, 11, 10, 14, 7, 7, 8, 12, 15, 12]:
        t += gap
        times.append(t)
    comb = rc.fit(times)
    assert comb is not None and comb['period_seconds'] >= 10
