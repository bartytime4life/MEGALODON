"""Selected finding facts and fake AI/Defense only: no host or provider effects."""
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import json
import sqlite3
import time
from threading import Event, RLock
from types import SimpleNamespace

import pytest

from megalodon.config import AISettings, Settings
from megalodon.evidence_storage import EvidenceStorage, GIB, ManagedDashboardReader, utc
from megalodon.findings_review import FindingsReview, FindingsBusy, FindingsReviewBlocked, selected_review_block, validate_action
from megalodon.models import ActionRecord, DetectionResult, PacketEvent


class FakeDefense:
    def __init__(self, clock):
        self.clock = clock
        self.calls = []
        self.eligible = {'1.1.1.1'}
        self.job = dict(state='idle', action=None, result=None, message='Synthetic response authority')
        self.plans = []

    def _target(self, ip):
        if ip not in self.eligible:
            raise ValueError('This address is protected or lacks a current observed connection.')
        return dict(ip=ip, ports=[dict(protocol='TCP', port=443, hint='HTTPS')], services=[])

    def snapshot(self, include_token=False):
        return dict(schema='megalodon-defense-v1', job=deepcopy(self.job), plans=deepcopy(self.plans),
                    active=[], recent=[], audit_ready=True, scope=dict(nmap_target='127.0.0.1/32', scan_folders=['Downloads']),
                    **({'token': 'd'*32} if include_token else {}))

    def start(self, body):
        self.calls.append(deepcopy(body))
        result = None
        if body['action'] == 'plan_containment':
            self._target(body['ip'])
            result = dict(id='e'*32, ip=body['ip'], duration_seconds=300, expires_at=utc(self.clock()+60),
                          effect='Synthetic local block preview', impact='Shared services may disconnect.')
            self.plans = [result]
        self.job = dict(state='finished', action=body['action'], result=result, message='Synthetic job only', request_id='f'*32)
        return self.snapshot()


@pytest.fixture
def service(private_tmp_path, synthetic_runtime_binding):
    clock = [datetime.now(timezone.utc).timestamp()]
    evidence = EvidenceStorage(Settings(db_path=private_tmp_path/'legacy.db'), home=private_tmp_path,
                               clock=lambda: clock[0], monotonic=lambda: clock[0])
    evidence.apply(evidence.preview(dict(profile='home', retention_days=14, cap_bytes=GIB))['preview_id'])
    configuration = SimpleNamespace(settings=Settings(ai=AISettings(enabled=True)))
    intelligence = SimpleNamespace(lock=RLock(), reviews={}, _valid=lambda item, ids=None: set(item['source_segments']) <= (ids if ids is not None else evidence.available_sources()))
    knowledge = SimpleNamespace(for_pattern=lambda rule: [])
    calls = []
    def model(settings, prompt, **kwargs):
        calls.append((settings, prompt, kwargs))
        facts = json.loads(prompt.split(' DATA ', 1)[1])['E1']
        return json.dumps(dict(explanation=f"The recorded {facts['rule']} finding concerns {facts.get('src_ip') or facts.get('device')}; intent is unknown.", alternative='Authorized inventory is possible.',
                               missing='Complete sensor coverage is unavailable.', citations=['E1'], workflow='contain'))
    defense = FakeDefense(lambda: clock[0])
    value = FindingsReview(evidence, intelligence, knowledge, configuration, defense, clock=lambda: clock[0], model=model)
    value.test_clock, value.model_calls = clock, calls
    yield value
    value.close(); evidence.close()


def packet(service, *, count=1, finding=True, completed=True, include_reply=False):
    writer = service.evidence.packet_writer()
    run = writer.start_ingestion_run('jsonl')
    stamp = datetime.fromtimestamp(service.clock()-30, timezone.utc)
    bundles = []
    for index in range(count):
        event = PacketEvent(stamp, '10.0.0.2', '1.1.1.1', 'TCP', 50000, 443, byte_count=100, interface='eth0')
        if include_reply and index == 1:
            event = PacketEvent(stamp, event.dst_ip, event.src_ip, event.protocol, event.dst_port,
                                event.src_port, tcp_flags=frozenset({'SYN', 'ACK'}), byte_count=60, interface='eth0')
        detections = [DetectionResult(stamp, 'PORT_SCAN', 'MEDIUM', event.src_ip, event.dst_ip, 'Synthetic detection',
                                    evidence=dict(distinct_ports=30, window_seconds=10))] if finding and index == 0 else []
        actions = [ActionRecord(stamp, 'alert', event.src_ip, 'not_attempted', 'Synthetic review only')] if detections else []
        bundles.append((event, detections, actions))
    for start in range(0, len(bundles), 256):
        writer.record_event_bundles(bundles[start:start+256], run_id=run)
    if completed:
        writer.finish_ingestion_run(run, 'source_exhausted'); writer.close()
    return writer


def selected(service, identifier=None):
    first = service.snapshot()
    identifier = identifier or first['items'][0]['id']
    return service.snapshot(selected=identifier)['selected']


def review(service, detail):
    service.action(dict(action='analyze', finding_id=detail['finding']['id'], context_sha256=detail['context_sha256']))
    service.worker.join(5)
    assert not service.worker.is_alive()
    return selected(service, detail['finding']['id'])


def synthetic_context_reference():
    return dict(id='d3fend@synthetic:reference', source='d3fend', edition='synthetic',
                identifier='reference', title='Synthetic defensive reference',
                url='https://example.invalid/reference', context_only=True,
                excerpt='Do not project this excerpt.')


def test_reference_context_is_metadata_only_and_never_queries_unknown_rules():
    review = object.__new__(FindingsReview)
    calls = []
    reference = synthetic_context_reference()
    review.knowledge = SimpleNamespace(for_pattern=lambda rule: calls.append(rule) or [reference])
    for rule in (None, [], 'UNMAPPED'):
        assert review._reference_context(dict(facts=dict(rule=rule))) == dict(state='not_mapped', reference=None)
    assert calls == []
    assert review._reference_context(dict(facts=dict(rule='PORT_SCAN'))) == dict(
        state='available', reference={k: v for k, v in reference.items() if k != 'excerpt'})
    assert calls == ['PORT_SCAN']


@pytest.mark.parametrize('value,state', [
    ([], 'no_match'), (None, 'unavailable'),
    ([{}], 'unavailable'),
    ([dict(synthetic_context_reference(), context_only=False)], 'unavailable'),
    ([dict(synthetic_context_reference(), source='unreviewed')], 'unavailable'),
    ([dict(synthetic_context_reference(), title='x'*241)], 'unavailable'),
    ([dict(synthetic_context_reference(), title='line\nfeed')], 'unavailable'),
    ([dict(synthetic_context_reference(), url='http://example.invalid')], 'unavailable'),
    ([synthetic_context_reference()]*4, 'unavailable'),
])
def test_reference_context_fails_closed_on_invalid_local_metadata(value, state):
    review = object.__new__(FindingsReview)
    review.knowledge = SimpleNamespace(for_pattern=lambda rule: value)
    assert review._reference_context(dict(facts=dict(rule='PORT_SCAN'))) == dict(state=state, reference=None)


def test_reference_context_missing_library_or_read_failure():
    review = object.__new__(FindingsReview)
    record = dict(facts=dict(rule='PORT_SCAN'))
    review.knowledge = None
    assert review._reference_context(record) == dict(state='unavailable', reference=None)

    def failed(rule):
        raise sqlite3.OperationalError('synthetic read failure')

    review.knowledge = SimpleNamespace(for_pattern=failed)
    assert review._reference_context(record) == dict(state='unavailable', reference=None)


def test_selected_finding_reference_context_is_separate_from_facts_and_model(service):
    packet(service)
    before = selected(service)
    service.knowledge.for_pattern = lambda rule: [synthetic_context_reference()]
    after = selected(service, before['finding']['id'])
    assert after['reference_context']['state'] == 'available'
    assert 'excerpt' not in after['reference_context']['reference']
    assert after['facts'] == before['facts']
    assert after['context_sha256'] == before['context_sha256']
    assert after['analysis']['state'] == 'not_requested'
    assert service.model_calls == [] and service.defense.calls == []


def test_selected_packet_uses_qualified_join_even_when_segments_reuse_ids():
    def source(dst_ip, flags, status, reason):
        db = sqlite3.connect(':memory:')
        db.row_factory = sqlite3.Row
        db.executescript('''
            CREATE TABLE detections (id, event_id, detected_at, rule_id, severity, evidence_json);
            CREATE TABLE events (id, observed_at, src_ip, dst_ip, src_port, dst_port, protocol, byte_count, tcp_flags, interface);
            CREATE INDEX idx_events_observed_at ON events(observed_at);
            CREATE TABLE ingestion_run_events (event_id, run_id);
            CREATE TABLE ingestion_runs (id, source, status, receipt_version, termination_reason);
        ''')
        time_iso = '2026-12-04T10:00:00+00:00'
        db.execute('INSERT INTO detections VALUES (7, 23, ?, "PORT_SCAN", "MEDIUM", "{}")', (time_iso,))
        db.execute('INSERT INTO events VALUES (23, ?, "192.0.2.10", ?, 40000, 443, "TCP", 54, ?, "eth0")',
                   (time_iso, dst_ip, flags))
        db.execute('INSERT INTO ingestion_run_events VALUES (23, 2)')
        db.execute('INSERT INTO ingestion_runs VALUES (2, "jsonl", ?, 3, ?)', (status, reason))
        return db

    first, second = 'a'*32, 'b'*32
    databases = {
        first: source('198.51.100.10', '["SYN"]', 'completed', 'source_exhausted'),
        second: source('198.51.100.20', '["RST"]', 'completed', 'source_exhausted'),
    }
    review = object.__new__(FindingsReview)
    review.evidence = SimpleNamespace(
        lock=RLock(), enabled=True, retention_days=14, derived_available=lambda entry: True,
        _catalog={'entries': [dict(id=segment, kind='core', category='packets', state='closed',
                                  created_at='2026-12-04T10:00:00+00:00') for segment in databases]},
        available_sources=lambda entries: {entry['id'] for entry in entries},
        _db=lambda entry: nullcontext(databases[entry['id']]),
    )
    review.lock = RLock()
    review.feedback = {}
    review.stop_event = Event()
    review.clock = lambda: datetime(2026, 12, 4, 10, 1, tzinfo=timezone.utc).timestamp()
    first_entry = review.evidence._catalog['entries'][0]
    first_entry.update(legacy=False, hud_capture=dict(session='c'*32, run_id=2, interface='eth0',
                                                      interface_received=18, dropped=2, skipped=1))

    def resolve(segment, with_packet=True):
        databases[segment].commit()
        return review._resolve(f'detector:{segment}:7', include_packet=with_packet)

    def reply(segment, id_, *, interface='eth0', run=2, time_iso='2026-12-04T10:00:01+00:00',
              protocol='TCP', source_port=443):
        database = databases[segment]
        database.execute('INSERT INTO events VALUES (?, ?, ?, "192.0.2.10", ?, 40000, ?, 60, ?, ?)',
                         (id_, time_iso, '198.51.100.10' if segment == first else '198.51.100.20',
                          source_port, protocol, '["SYN","ACK"]', interface))
        database.execute('INSERT INTO ingestion_run_events VALUES (?, ?)', (id_, run))

    try:
        reply(first, 24)
        reply(first, 25, interface='eth1')
        databases[first].execute('INSERT INTO ingestion_runs VALUES (3,"jsonl","completed",3,"source_exhausted")')
        reply(first, 26, run=3)
        reply(first, 27, time_iso='2026-12-04T10:00:16+00:00')
        reply(first, 28, protocol='UDP')
        reply(first, 29, source_port=8443)
        a, b = resolve(first), resolve(second)
        assert a['linked_packet']['id'] == b['linked_packet']['id'] == '23'
        assert a['linked_packet']['dst_ip'] == '198.51.100.10'
        assert b['linked_packet']['dst_ip'] == '198.51.100.20'
        assert a['linked_packet']['tcp_flags'] == ['SYN']
        assert b['linked_packet']['tcp_flags'] == ['RST']
        assert a['capture'] == dict(producer='tshark', segment=first, run_id='2', interface='eth0',
                                    interface_received=18, dropped=2, skipped=1)
        assert 'capture' not in b
        first_entry['hud_capture']['run_id'] = 3
        assert 'capture' not in resolve(first)
        first_entry['hud_capture'].update(run_id=2, dropped=True)
        assert 'capture' not in resolve(first)
        first_entry['hud_capture']['dropped'] = 2
        assert a['conversation'] == dict(
            interface='eth0', start='2026-12-04T09:59:45.000000Z', end='2026-12-04T10:00:15.000000Z',
            truncated=False, records=[dict(id='24', observed_at='2026-12-04T10:00:01.000000Z',
                                          byte_count='60', direction='reverse', tcp_flags=['ACK', 'SYN'])])
        assert b['conversation']['records'] == []
        assert a['context_sha256'] == resolve(first, False)['context_sha256']
        for id_ in range(30, 44):
            reply(first, id_, time_iso='2026-12-04T09:59:59+00:00')
        bounded = resolve(first)['conversation']
        assert bounded['truncated']
        assert [row['id'] for row in bounded['records']] == [str(i) for i in range(32, 44)]+['24']
        databases[first].execute("UPDATE events SET tcp_flags='null' WHERE id=24")
        malformed = resolve(first)
        assert malformed['linked_packet']['id'] == '23' and malformed['conversation'] is None
        databases[second].execute('UPDATE events SET interface=NULL WHERE id=23')
        unspecified = resolve(second)
        assert unspecified['linked_packet']['id'] == '23' and unspecified['conversation'] is None
        databases[second].execute("UPDATE events SET tcp_flags='null'")
        assert resolve(second)['linked_packet'] is None
        databases[second].execute("UPDATE ingestion_runs SET receipt_version=2")
        with pytest.raises(ValueError, match='Selected evidence expired'):
            resolve(second)
    finally:
        for db in databases.values():
            db.close()


def test_feed_reads_finding_outside_newest_500_packets_without_provider_or_actions(service):
    packet(service, count=600, include_reply=True)
    assert ManagedDashboardReader(service.evidence).traffic()['findings'] == []
    feed = service.snapshot()
    assert feed['state'] == 'available'
    assert len(feed['items']) == 1 and feed['items'][0]['kind'] == 'detector'
    detail = selected(service)
    assert detail['facts']['recorded_evidence'] == dict(distinct_ports=30, window_seconds=10)
    assert detail['linked_packet']['id'] == '1'
    assert detail['linked_packet']['dst_ip'] == '1.1.1.1'
    assert detail['linked_packet']['dst_port'] == 443
    assert detail['linked_packet']['run_status'] == 'completed'
    assert detail['conversation']['interface'] == 'eth0'
    reply = detail['conversation']['records'][0]
    assert (reply['id'], reply['direction'], reply['tcp_flags']) == ('2', 'reverse', ['ACK', 'SYN'])
    assert detail['conversation']['truncated']
    assert detail['impact']['targets'][0]['eligible'] is False
    assert detail['impact']['targets'][1]['ip'] == '1.1.1.1' and detail['impact']['targets'][1]['eligible']
    assert service.model_calls == [] and service.defense.calls == []


def test_real_managed_eve_intake_reaches_findings_and_saved_report(service):
    from megalodon.flow_ingestion import FlowIngestor
    from megalodon.reporting import ReportService
    path=service.evidence.home/'synthetic-eve.json'
    event=dict(timestamp=utc(service.clock()-20),event_type='alert',flow_id=7003,
        host='office-sensor',in_iface='mirror0',
        src_ip='192.0.2.10',dest_ip='198.51.100.20',src_port=40000,dest_port=443,proto='TCP',
        alert=dict(signature='Synthetic end-to-end sensor witness',signature_id=7003,severity=1,gid=1,rev=7))
    path.write_text(json.dumps(event)+'\n')
    worker=FlowIngestor(service.evidence,home=service.evidence.home,eve_path=path)
    assert worker.poll('suricata',include_flows=False)==1
    assert worker.poll('suricata',include_flows=False)==0
    feed=service.snapshot(source='sensor')
    assert feed['page']['returned']==1 and feed['items'][0]['severity']=='high'
    detail=service.snapshot(selected=feed['items'][0]['id'])['selected']
    assert 'Synthetic end-to-end sensor witness' in json.dumps(detail['facts'])
    assert detail['facts']['sensor_name']=='office-sensor' and detail['facts']['interface']=='mirror0'
    assert detail['facts']['sensor_identity_basis']=='producer_reported'
    assert detail['facts']['interface_basis']=='producer_reported'
    assert detail['facts']['gid']==1 and detail['facts']['rev']==7 and detail['facts']['rule']=='7003'
    assert any('engine, run and rules identity are unverified' in gap for gap in detail['gaps'])
    report=ReportService(service.evidence)
    try:
        job=report.create(dict(start=utc(service.clock()-60),end=utc(service.clock())))
        report.worker.join(20)
        assert report.job['state']=='ready'
        value=report.report(job['id'])
        assert value['summary']['finding_count']==1
        _,html=report.download(job['id'],'html')
        assert b'Synthetic end-to-end sensor witness' in html
    finally:report.close()
    assert service.model_calls==[] and service.defense.calls==[]


def test_historic_sensor_findings_keep_identity_unknown(service):
    service.evidence.append_records('findings',[dict(observed_at=utc(service.clock()-20),source='suricata-eve',
        data=dict(signature='Earlier observation',signature_id=42,severity=2,
                  src_ip='192.0.2.1',dst_ip='198.51.100.1',protocol='TCP'))])
    detail=selected(service)
    assert detail['facts']['sensor_identity_basis']=='unreported'
    assert not {'sensor_name','interface','gid','rev'} & detail['facts'].keys()
    assert 'Producer sensor identity was not recorded.' in detail['gaps']
    assert 'The sensor interface was not recorded.' in detail['gaps']


def test_sources_keep_separate_roles_and_patterns_do_not_invent_severity(service):
    packet(service)
    service.evidence.append_records('findings', [dict(observed_at=utc(service.clock()-20), source='suricata-eve',
        data=dict(signature='Synthetic sensor alert', signature_id=42, severity=1,
                  src_ip='1.1.1.1', dst_ip='10.0.0.2', src_port=443, dst_port=50000, protocol='TCP'))])
    dependency = next(e['id'] for e in service.evidence._catalog['entries'] if e['category'] == 'packets')
    service.intelligence.reviews['a'*32] = dict(id='a'*32, rule='PROTOCOL_SHIFT', sensor='accepted packet metadata',
        device='10.0.0.2', start=utc(service.clock()-100), end=utc(service.clock()-10), source_start=utc(service.clock()-100),
        source_segments=[dependency], evidence_refs=[dependency+':1'], facts=dict(tcp=20, udp=30),
        measurement='source-qualified records', what_happened='The recorded transport mix changed.', missing_information=['Coverage incomplete.'])
    feed = service.snapshot()
    assert {i['kind'] for i in feed['items']} == {'detector', 'sensor', 'pattern'}
    assert next(i for i in feed['items'] if i['kind'] == 'pattern')['severity'] == 'unknown'
    assert next(i for i in feed['items'] if i['kind'] == 'sensor')['severity'] == 'high'
    assert service.snapshot(source='sensor', severity='high')['page']['returned'] == 1
    assert service.snapshot(source='pattern', severity='critical')['state'] == 'empty'


def test_compaction_preserves_finding_identity_without_duplicates(service):
    packet(service, count=200)
    before = service.snapshot()['items'][0]['id']
    for _ in range(100):
        service.evidence.compact_step()
        if all(e.get('compaction_state') == 'complete' for e in service.evidence._catalog['entries'] if e['category'] == 'packets'):
            break
    service._read_cache = None
    feed = service.snapshot()
    assert [r['id'] for r in feed['items']] == [before]
    assert 'compaction' in feed['items'][0]['source_role']
    detail = selected(service, before)
    assert detail['linked_packet'] is None and 'conversation' not in detail


def test_layered_signals_reach_selected_facts_and_ai_without_response_authority(service):
    from megalodon.layered_review import layered_reviews
    from megalodon.security_patterns import candidate
    packet(service)
    dependency = next(e['id'] for e in service.evidence._catalog['entries'] if e['category'] == 'packets')
    end = int(service.clock() // 3600) * 3600
    start = end - 3600
    signals = [candidate(rule, ('192.0.2.1', 'fixture0', source, kind), start, end,
        {}, [dependency + ':1'], [dependency]) for rule, source, kind in [
            ('HOST_FANOUT', 'synthetic-flow', 'flow'), ('SYN_FLOOD', 'synthetic-packets', 'packet')]]
    item = layered_reviews(signals, start, end)[0][0]
    service.intelligence.reviews[item['id']] = item
    detail = selected(service, 'pattern:' + item['id'])
    assert detail['finding']['severity'] == 'unknown'
    assert detail['facts']['recorded_evidence']['signals'] == item['facts']['signals']
    assert 'not a verified host identity' in detail['facts']['coverage'][0]
    answer = review(service, detail)
    assert answer['analysis']['state'] == 'ready'
    assert answer['analysis']['workflow'] == 'evidence_summary'
    assert service.defense.calls == []


def test_review_uses_exact_selected_facts_and_manual_priority_and_persists(service):
    packet(service)
    detail = selected(service)
    answer = review(service, detail)
    assert answer['analysis']['state'] == 'ready'
    assert answer['analysis']['citations'] == [detail['finding']['id']]
    assert answer['analysis']['workflow'] == 'device_changes', 'Model cannot upgrade a selected review to containment'
    settings, prompt, kwargs = service.model_calls[0]
    assert kwargs['priority'] == 'manual' and kwargs['owner'].startswith('finding-')
    packet_text = json.loads(prompt.split(' DATA ', 1)[1])
    assert packet_text['E1'] == detail['facts']
    assert prompt.startswith('Analyze ONE recorded finding in DATA.E1')
    assert 'not a definition' in prompt and 'do not invent missing tools or configuration' in prompt
    assert 'Explain a local security review' not in prompt
    assert answer['analysis']['model'] == settings.model and answer['analysis']['model_digest'] == settings.model_digest
    assert service.defense.calls == []
    restarted = FindingsReview(service.evidence, service.intelligence, service.knowledge, service.configuration, service.defense)
    try:
        assert selected(restarted, detail['finding']['id'])['analysis']['state'] == 'ready'
    finally:
        restarted.close()


def test_unrelated_capture_writes_preserve_context_and_model_change_invalidates_review(service):
    writer = packet(service, completed=False)
    detail = selected(service)
    answer = review(service, detail)
    event = PacketEvent(datetime.fromtimestamp(service.clock()-1, timezone.utc), '10.0.0.2', '1.1.1.1', 'TCP', 50001, 443, byte_count=120)
    writer.record_event_bundle(event, [], [], run_id=1)
    service._read_cache = None
    current = selected(service, detail['finding']['id'])
    assert current['context_sha256'] == detail['context_sha256']
    assert current['analysis']['state'] == answer['analysis']['state'] == 'ready'
    service.configuration.settings = replace(service.configuration.settings,
        ai=replace(service.configuration.settings.ai, compute_mode='auto'))
    assert selected(service, detail['finding']['id'])['analysis']['state'] == 'invalidated'
    writer.finish_ingestion_run(1, 'source_exhausted'); writer.close()


def test_changed_evidence_invalidates_review_and_malformed_ai_preserves_facts(service):
    packet(service)
    detail = selected(service)
    service.model = lambda *a, **k: json.dumps(dict(explanation='Bad answer', alternative='Unknown', missing='Unknown', citations=['INVENTED'], workflow='contain'))
    assert review(service, detail)['analysis']['state'] == 'failed'
    assert selected(service)['facts'] == detail['facts']
    entry = next(e for e in service.evidence._catalog['entries'] if e['category'] == 'packets')
    with service.evidence._writer_db(entry) as db:
        db.execute('UPDATE detections SET evidence_json=?', (json.dumps(dict(distinct_ports=99)),)); db.commit()
    service._read_cache = None
    assert selected(service)['context_sha256'] != detail['context_sha256']
    with pytest.raises(ValueError, match='changed'):
        service.action(dict(action='analyze', finding_id=detail['finding']['id'], context_sha256=detail['context_sha256']))


def test_generic_selected_answer_fails_without_hiding_recorded_facts(service, monkeypatch):
    packet(service)
    detail = selected(service)
    monkeypatch.setattr('megalodon.intelligence.ai_provider.reject_response', lambda settings: None)
    service.model = lambda *a, **k: json.dumps(dict(
        explanation='It involves examining local device configurations, user permissions, and system settings.',
        alternative='A local security review identifies possible configuration risks.',
        missing='More tools and configuration values are needed.', citations=['E1'], workflow='evidence_summary'))
    answer = review(service, detail)
    assert answer['analysis']['state'] == 'failed'
    assert answer['analysis']['explanation'] is None
    assert answer['facts'] == detail['facts'] and service.defense.calls == []


def test_saved_selected_answer_requires_current_grounding_contract(service):
    packet(service)
    detail = selected(service)
    assert review(service, detail)['analysis']['state'] == 'ready'
    service.reviews[detail['finding']['id']]['analysis'].pop('explanation_contract')
    answer = selected(service, detail['finding']['id'])
    assert answer['analysis']['state'] == 'invalidated'
    assert answer['analysis']['explanation'] is None and answer['facts'] == detail['facts']


def test_expired_source_never_serves_review_or_allows_action(service):
    packet(service)
    detail = selected(service)
    review(service, detail)
    service.test_clock[0] += 15*86400
    assert service.snapshot()['items'] == []
    with pytest.raises(ValueError, match=r'expired|outside'):
        service.action(dict(action='analyze', finding_id=detail['finding']['id'], context_sha256=detail['context_sha256']))
    assert service.defense.calls == []


def test_cancel_is_owner_bound_single_worker_and_does_not_cancel_other_ai(service, monkeypatch):
    packet(service)
    detail = selected(service)
    entered, release = Event(), Event()
    def model(*args, **kwargs):
        entered.set(); release.wait(3)
        return json.dumps(dict(explanation='Recorded activity.', alternative='Routine task.', missing='Coverage.', citations=['E1'], workflow='evidence_summary'))
    service.model = model
    cancelled = []
    monkeypatch.setattr('megalodon.findings_review.ai_provider.cancel_current', lambda **kw: cancelled.append(kw))
    body = dict(action='analyze', finding_id=detail['finding']['id'], context_sha256=detail['context_sha256'])
    service.action(body); assert entered.wait(2)
    with pytest.raises(FindingsBusy): service.action(body)
    service.action(dict(action='cancel'))
    assert cancelled == [dict(owner=service.job['id'])]
    release.set(); service.worker.join(3)
    assert selected(service)['analysis']['state'] == 'cancelled'
    service.action(dict(action='cancel'))
    assert len(cancelled) == 1


@pytest.mark.parametrize('enabled,code', [(True, 'OWNER_MODEL_BINDING_NOT_RECORDED'), (False, 'DISABLED')])
def test_selected_review_release_hold_refuses_before_context_or_worker(enabled, code):
    # No synthetic runtime binding: the canonical release fence remains active.
    value = object.__new__(FindingsReview)
    value.stop_event = Event()
    value.configuration = SimpleNamespace(settings=Settings(ai=AISettings(enabled=enabled)))
    def forbidden(*args, **kwargs):
        pytest.fail('A blocked selected review must not resolve, persist or invoke a model')
    value._binding = value._persist = value.model = forbidden
    assert selected_review_block(value.configuration.settings.ai) == code
    with pytest.raises(FindingsReviewBlocked) as failure:
        value.action(dict(action='analyze', finding_id='pattern:'+'a'*32, context_sha256='b'*64))
    assert failure.value.code == code


def synthetic_review_scope():
    """Exercise the actual snapshot/cursor algorithm with inert retained records."""
    value = object.__new__(FindingsReview)
    value.clock = lambda: datetime(2026, 12, 6, 12, tzinfo=timezone.utc).timestamp()
    value._cursor_key = b'synthetic-local-cursor-key'
    value.lock = RLock()
    value.token = 'a'*32
    value.job = dict(state='idle')
    value.evidence = SimpleNamespace(enabled=True)
    value.configuration = SimpleNamespace(settings=Settings(ai=AISettings(enabled=False)))
    value.defense = FakeDefense(value.clock)
    value._settings_identity = lambda: 'b'*64
    value._bind_completed_preview = lambda: None
    value._valid = lambda row: True
    value._reference_context = lambda row: dict(state='not_mapped', reference=None)
    value._analysis = lambda row: dict(state='not_requested')
    value.impact = lambda row: dict(targets=[])
    records = [
        dict(finding=dict(id='pattern:'+str(i)*32, kind='pattern', severity='medium',
                          review_state=state, observed_at=utc(value.clock()-i)),
             facts=dict(rule='SYNTHETIC'), context_sha256=str(i)*64, evidence_refs=[], gaps=[])
        for i, state in enumerate(('unreviewed', 'expected', 'investigate', 'incorrect', 'expected'), 1)
    ]
    gaps = []
    value._collect = lambda start, end, source: (deepcopy(records), list(gaps), bool(gaps))
    return value, records, gaps


def test_review_scope_filters_before_paging_and_preserves_exact_selection():
    service, records, gaps = synthetic_review_scope()
    first = service.snapshot(review='reviewed', limit='1')
    assert first['scope']['review'] == 'reviewed'
    assert first['model']['review_block'] == 'DISABLED'
    assert first['model']['release_hold'] is True
    assert first['page']['candidate_count'] == 5  # pre-filter bounded candidates
    assert first['items'][0]['review_state'] == 'expected'
    assert first['page']['next_cursor']
    second = service.snapshot(cursor=first['page']['next_cursor'], limit='1')
    assert second['scope'] == first['scope']
    assert second['items'][0]['review_state'] == 'investigate'
    selected_id = records[4]['finding']['id']
    reopened = service.snapshot(review='expected', limit='1', selected=selected_id)
    assert reopened['selected']['finding']['id'] == selected_id  # outside returned page
    assert reopened['items'][0]['id'] != selected_id
    refused = service.snapshot(review='incorrect', selected=selected_id)
    assert refused['selected'] is None and 'no longer in this retained scope' in refused['selection_message']
    assert service.snapshot(review='unreviewed')['items'][0]['review_state'] == 'unreviewed'
    assert service.defense.calls == []
    gaps.append('Synthetic unavailable source')
    partial = service.snapshot(review='investigate', severity='critical')
    assert partial['items'] == [] and partial['state'] == 'partial'
    assert partial['gaps'] == gaps


def test_review_scope_cursor_rejects_changed_filter_or_assessment_and_keeps_legacy_shape():
    service, records, _ = synthetic_review_scope()
    first = service.snapshot(review='reviewed', limit='1')
    cursor = first['page']['next_cursor']
    with pytest.raises(ValueError, match='scope'):
        service.snapshot(review='expected', cursor=cursor)
    records[1]['finding']['review_state'] = 'incorrect'  # same membership and facts
    with pytest.raises(ValueError, match='evidence changed'):
        service.snapshot(cursor=cursor)
    legacy = service.snapshot(limit='1')
    assert 'review' not in legacy['scope']
    assert service.snapshot(review='all', limit='1')['scope'] == legacy['scope']
    assert 'review' not in service.snapshot(cursor=legacy['page']['next_cursor'])['scope']
    for invalid in ('', 'unknown', 'EXPECTED', None, []):
        with pytest.raises(ValueError, match='assessment filter'):
            service.snapshot(review=invalid)


def test_cursor_is_scope_bound_and_changed_window_requires_restart(service):
    for n in range(3):
        service.evidence.append_records('findings', [dict(observed_at=utc(service.clock()-n), source='suricata-eve', data=dict(signature='Alert '+str(n), severity=2))])
    first = service.snapshot(limit='1')
    assert first['page']['next_cursor']
    second = service.snapshot(limit='1', cursor=first['page']['next_cursor'])
    assert second['items'][0]['id'] != first['items'][0]['id']
    with pytest.raises(ValueError, match='scope'):
        service.snapshot(limit='1', source='detector', cursor=first['page']['next_cursor'])
    with pytest.raises(ValueError, match=r'expired|changed'):
        service.snapshot(cursor=first['page']['next_cursor']+'x')


def test_preview_is_context_bound_acknowledged_separate_and_rechecked(service):
    packet(service)
    detail = selected(service)
    base = dict(finding_id=detail['finding']['id'], context_sha256=detail['context_sha256'])
    service.action(dict(action='plan_containment', target_ip='1.1.1.1', **base))
    assert service.defense.calls == [dict(action='plan_containment', ip='1.1.1.1')]
    with pytest.raises(ValueError): service.action(dict(action='apply_containment', plan_id='e'*32))
    with pytest.raises(ValueError): service.action(dict(action='apply_containment', plan_id='e'*32, acknowledge_disruption=False))
    service.defense.eligible.clear()
    with pytest.raises(ValueError): service.action(dict(action='apply_containment', plan_id='e'*32, acknowledge_disruption=True))
    assert len(service.defense.calls) == 1
    service.defense.eligible.add('1.1.1.1')
    service.action(dict(action='apply_containment', plan_id='e'*32, acknowledge_disruption=True))
    assert service.defense.calls[-1] == dict(action='apply_containment', plan_id='e'*32)
    assert not service.plan_bindings


def test_preview_refuses_model_or_arbitrary_targets_and_expiry(service):
    packet(service)
    detail = selected(service)
    base = dict(finding_id=detail['finding']['id'], context_sha256=detail['context_sha256'])
    with pytest.raises(ValueError): service.action(dict(action='plan_containment', target_ip='8.8.8.8', **base))
    assert service.defense.calls == []
    service.action(dict(action='plan_containment', target_ip='1.1.1.1', **base))
    service.test_clock[0] += 61
    with pytest.raises(ValueError, match='expired'):
        service.action(dict(action='apply_containment', plan_id='e'*32, acknowledge_disruption=True))
    assert len(service.defense.calls) == 1


def test_feedback_is_not_resolution_or_detector_configuration(service):
    packet(service)
    detail = selected(service)
    service.action(dict(action='feedback', finding_id=detail['finding']['id'], context_sha256=detail['context_sha256'], choice='expected'))
    assert selected(service)['finding']['review_state'] == 'expected'
    assert service.snapshot(review='reviewed')['items'][0]['review_state'] == 'expected'
    assert service.snapshot(review='investigate')['items'] == []

    assert service.defense.calls == [] and service.model_calls == []
    assert ManagedDashboardReader(service.evidence).summary()['detections'] == 1


def test_reviews_add_up_to_a_rule_trust_posterior(service):
    packet(service)
    detail = selected(service)
    assert service.snapshot()['rule_trust'] == {} and detail['rule_trust'] is None
    service.action(dict(action='feedback', finding_id=detail['finding']['id'], context_sha256=detail['context_sha256'],
                        choice='incorrect'))
    rule = detail['facts']['rule']
    trust = service.snapshot()['rule_trust'][rule]
    assert trust['reviewed'] == 1 and trust['incorrect'] == 1 and trust['incorrect_share'] == pytest.approx(2 / 3, abs=1e-4)
    assert selected(service)['rule_trust'] == trust
    # The severity and review filters choose rows to show; the posterior covers the whole scope.
    assert service.snapshot(review='unreviewed')['rule_trust'] == {rule: trust}
    assert service.defense.calls == [] and service.model_calls == []


def test_review_scope_restores_an_existing_assessment_without_replaying_work(service):
    packet(service)
    detail = selected(service)
    identifier = detail['finding']['id']
    service.action(dict(action='feedback', finding_id=identifier,
                        context_sha256=detail['context_sha256'], choice='investigate'))
    restarted = FindingsReview(
        service.evidence, service.intelligence, service.knowledge, service.configuration, service.defense,
        clock=service.clock, model=lambda *a, **k: pytest.fail('Restoration must never invoke a model'),
    )
    try:
        restored = restarted.snapshot(review='investigate', selected=identifier)
        assert restored['items'][0]['id'] == identifier
        assert restored['selected']['finding']['review_state'] == 'investigate'
        assert restarted.snapshot(review='expected')['items'] == []
        assert restarted.job['state'] == 'idle'
        assert service.defense.calls == []
    finally:
        restarted.close()


def test_interrupted_review_restore_is_not_ready_or_automatically_replayed(service):
    packet(service)
    record = service._resolve(service.snapshot()['items'][0]['id'])
    service._persist(record, 'selected-finding-review-v1', dict(settings_identity=service._settings_identity(),
        reference_rule='PORT_SCAN', references_identity=__import__('megalodon.findings_review', fromlist=['digest']).digest([]),
        analysis=dict(state='running', model=service.configuration.settings.ai.model,
                      model_digest=service.configuration.settings.ai.model_digest, message='Requested', citations=[], references=[])))
    restarted = FindingsReview(service.evidence, service.intelligence, service.knowledge, service.configuration, service.defense,
                               model=lambda *a, **k: pytest.fail('Restoration must never invoke a model'))
    try:
        detail = selected(restarted, record['finding']['id'])
        assert detail['analysis']['state'] == 'failed'
        assert 'previous HUD stopped' in detail['analysis']['message']
        assert restarted.job['state'] == 'idle'
    finally:
        restarted.close()


def test_preserved_pattern_does_not_inherit_generic_legacy_ai_explanation(service):
    packet(service)
    dependency = next(e['id'] for e in service.evidence._catalog['entries'] if e['category'] == 'packets')
    service.intelligence.reviews['a'*32] = dict(id='a'*32, rule='SYN_FLOOD', sensor='preserved finding',
        device='1.1.1.1', start=utc(service.clock()-100), end=utc(service.clock()-10), source_start=utc(service.clock()-100),
        source_segments=[dependency], evidence_refs=[dependency+':1'], facts=dict(preserved_finding=True),
        measurement='preserved reference', what_happened='An earlier detector finding was preserved.', missing_information=[],
        analysis=dict(state='ready', explanation='Generic legacy definition; do not inherit this.'))
    detail = selected(service, 'pattern:'+'a'*32)
    assert detail['analysis']['state'] == 'not_requested'
    assert 'counts, thresholds and window are unavailable' in detail['facts']['coverage'][0]
    assert detail['facts']['recorded_evidence'] == {'preserved_finding': True}
    assert service.model_calls == []
    service.model = lambda *a, **k: json.dumps(dict(
        explanation='A SYN flood finding reference for 1.1.1.1 was preserved; intent remains unknown.',
        alternative='An authorized load test or retransmissions could explain the earlier observation.',
        missing='Original counts, thresholds and evaluation window are unavailable.', citations=['E1'], workflow='contain'))
    answer = review(service, detail)
    assert answer['analysis']['state'] == 'ready'
    assert answer['facts']['recorded_evidence'] == {'preserved_finding': True}
    assert answer['analysis']['workflow'] == 'evidence_summary' and service.defense.calls == []


@pytest.mark.parametrize('change', ['model', 'reference'])
def test_selected_review_rejects_model_or_reference_change_during_inference(service, change):
    packet(service)
    reference = dict(id='test-reference', source='test', edition='one', identifier='T1046',
                     title='Synthetic reference', url='https://example.invalid/reference', excerpt='Reference context only.', context_only=True)
    current = [reference]
    service.knowledge.for_pattern = lambda rule: deepcopy(current)
    detail = selected(service)
    def model(*args, **kwargs):
        if change == 'model':
            service.configuration.settings = replace(service.configuration.settings,
                ai=replace(service.configuration.settings.ai, compute_mode='auto'))
        else:
            current[0] = dict(reference, edition='two')
        return json.dumps(dict(explanation='The recorded PORT_SCAN finding reports 30 distinct ports; intent is unknown.', alternative='Authorized inventory.',
                               missing='Complete coverage.', citations=['E1', 'K1'], workflow='contain'))
    service.model = model
    answer = review(service, detail)
    assert service.job['state'] == 'failed'
    assert answer['analysis']['state'] == 'invalidated'
    assert answer['facts'] == detail['facts']
    assert service.defense.calls == []


def test_many_packet_segments_have_bounded_fast_finding_reads(service, capsys):
    # 32 source segments and 19,200 packet records, with each finding deliberately
    # outside its segment's latest 500 packets. Only detector rows are queried.
    for _ in range(32):
        packet(service, count=600)
    before = time.monotonic()
    feed = service.snapshot(limit='50')
    elapsed = time.monotonic()-before
    before = time.monotonic()
    service.snapshot(start=feed['scope']['start'], end=feed['scope']['end'], limit='50')
    second = time.monotonic()-before
    assert len(feed['items']) == 32
    assert elapsed < 4.5, 'Finding read must obey its bounded work deadline'
    assert service.model_calls == [] and service.defense.calls == []
    print(json.dumps(dict(synthetic=True, source_segments=32, packet_records=19200, findings=32,
                          first_read_seconds=round(elapsed, 4), repeated_scope_seconds=round(second, 4))))


@pytest.mark.parametrize('body', [
    {'action': 'execute', 'command': 'anything'}, {'action': 'apply_containment', 'plan_id': 'a'*32, 'acknowledge_disruption': 1},
    {'action': 'analyze', 'finding_id': 'pattern:'+'a'*32, 'context_sha256': 'b'*64, 'command': 'anything'},
    {'action': 'feedback', 'finding_id': 'pattern:'+'a'*32, 'context_sha256': 'b'*64, 'choice': []},
])
def test_closed_request_shape(body):
    with pytest.raises(ValueError): validate_action(body)


def test_pattern_prior_context_requires_the_same_selected_evidence():
    from megalodon.findings_review import SELECTED_EXPLANATION_CONTRACT, digest

    identifier = 'a' * 32
    key = 'pattern:' + identifier
    item = dict(id=identifier, start='2026-12-04T10:00:00Z', end='2026-12-04T10:01:00Z',
                rule='REGULAR_INTERVAL', facts={'count': 3}, evidence_refs=['original'],
                source_segments=['segment'])
    review = object.__new__(FindingsReview)
    review.lock = RLock()
    review.feedback = {}
    review.reviews = {}
    review.job = {'finding_id': None, 'state': 'idle'}
    review.knowledge = None
    review.configuration = SimpleNamespace(settings=Settings())
    review.clock = lambda: datetime(2026, 12, 4, 10, 2, tzinfo=timezone.utc).timestamp()
    review.evidence = SimpleNamespace(enabled=True, retention_days=1)
    review._available = lambda: {'segment'}
    review.intelligence = SimpleNamespace(
        lock=RLock(), reviews={identifier: item}, feedback={identifier: 'Expected activity'},
        _valid=lambda entry, available: True,
    )

    def current():
        return review._patterns(0, review.clock(), identifier=identifier)[0]

    original = current()
    identity = original['context_sha256']
    review.feedback[key] = dict(context_sha256=identity, choice='investigate')
    review.reviews[key] = dict(
        context_sha256=identity, settings_identity=review._settings_identity(),
        source_start=item['start'], source_segments=['segment'],
        reference_rule=item['rule'], references_identity=digest([]),
        analysis=dict(state='ready', explanation_contract=SELECTED_EXPLANATION_CONTRACT,
                      explanation='Previous interpretation', citations=[key]),
    )
    assert current()['finding']['review_state'] == 'investigate'
    assert review._analysis(current())['explanation'] == 'Previous interpretation'

    item['facts']['count'] = 4
    changed = current()
    assert changed['context_sha256'] != identity
    assert changed['finding']['review_state'] == 'unreviewed'
    analysis = review._analysis(changed)
    assert analysis['state'] == 'invalidated'
    assert analysis['explanation'] is None and analysis['citations'] == []
    assert original['finding']['review_state'] == 'unreviewed'
    assert review.feedback[key]['context_sha256'] == identity
