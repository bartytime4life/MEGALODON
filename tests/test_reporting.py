"""Reports use synthetic local evidence and an explicit clock, never live traffic."""
from datetime import datetime, timezone
import json
import math
import os
import random
from zoneinfo import ZoneInfo

import pytest

from megalodon.config import Settings
from megalodon.evidence_storage import EvidenceStorage, GIB, utc
from megalodon.models import PacketEvent
from megalodon.reporting import ReportService, latest_slot, schedule_value, _resource_mean, _csv_safe

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='Local Linux managed reports')


@pytest.fixture
def report_service(tmp_path):
    tmp_path.chmod(0o700)
    stamp = [datetime(2026, 9, 30, 18, tzinfo=timezone.utc).timestamp()]
    manager = EvidenceStorage(Settings(db_path=tmp_path/'old.db'), home=tmp_path, clock=lambda:stamp[0], monotonic=lambda:stamp[0])
    policy = manager.preview(dict(profile='home',retention_days=14,cap_bytes=20*GIB))
    manager.apply(policy['preview_id'])
    service = ReportService(manager, zone=ZoneInfo('America/Chicago'))
    service.test_clock = stamp
    yield service
    service.close()
    manager.close()


def add(service, category, data, source='fixture', age=60):
    return service.evidence.append_records(category,[dict(observed_at=utc(service.clock()-age),source=source,data=data)])


def make(service, start=None, end=None):
    job = service.create(dict(start=utc(start or service.clock()-86400),end=utc(end or service.clock())))
    service.worker.join(20)
    assert service.job['state']=='ready', service.job
    return service.report(job['id'])


def test_empty_report_is_saved_with_explicit_missing_data(report_service):
    value = make(report_service)
    assert value['summary']['packet_records']==0
    assert value['coverage']['partial']
    assert any('No retained evidence' in v for v in value['coverage']['gaps'])
    assert report_service.snapshot()['reports'][0]['id']==value['id']
    assert report_service.evidence.history(category='reports')['total']>0


def test_all_segments_more_than_dashboard_window_and_report_exclusion(report_service):
    manager=report_service.evidence
    writer=manager.packet_writer()
    run=writer.start_ingestion_run('jsonl')
    for n in range(601):
        event=PacketEvent(datetime.fromtimestamp(report_service.clock()-60,timezone.utc),'192.0.2.1','198.51.100.1','TCP',40000,443,byte_count=100)
        writer.record_event_bundle(event,[],[],run_id=run)
        if n==299:writer.rotate()
    writer.finish_ingestion_run(run,'source_exhausted');writer.close()
    first=make(report_service)
    second=make(report_service)
    assert first['summary']['packet_records']==601
    assert first['summary']['packet_bytes']==60100
    assert second['summary']['packet_records']==601
    assert second['coverage']['processed_records']==601


def test_flow_counters_are_deduplicated_and_sources_separate(report_service):
    base=dict(source_id='1',first_seen=utc(report_service.clock()-120),byte_basis='ip_bytes',sent_bytes=100,received_bytes=200)
    add(report_service,'flows',base,source='suricata-eve')
    add(report_service,'flows',dict(base,sent_bytes=150),source='suricata-eve')
    add(report_service,'flows',base,source='zeek-conn')
    value=make(report_service)
    groups={r['source']:r for r in value['flow_sources']}
    assert groups['suricata-eve']['connections']==1
    assert groups['suricata-eve']['records']==2
    assert groups['suricata-eve']['sent_bytes']==150
    assert groups['zeek-conn']['sent_bytes']==100
    assert value['summary']['packet_records']==0


def test_flow_report_keeps_producers_interfaces_and_unknown_identity_separate(report_service):
    base=dict(source_id='1',first_seen=utc(report_service.clock()-120),byte_basis='ip_bytes',sent_bytes=100,received_bytes=200)
    scopes=[('sensor-a','mirror0'),('sensor-b','mirror0'),('sensor-a','mirror1'),(None,None)]
    for name,interface in scopes:
        data=dict(base)
        if name is not None:data['sensor_name']=name
        if interface is not None:data['interface']=interface
        add(report_service,'flows',data,source='suricata-eve')
        add(report_service,'flows',dict(data,sent_bytes=150),source='suricata-eve')
    report=make(report_service)
    groups=report['flow_sources']
    assert {(g['sensor_name'],g['interface']) for g in groups}==set(scopes)
    assert all(g['connections']==1 and g['records']==2 and g['sent_bytes']==150 for g in groups)
    assert next(g for g in groups if g['sensor_name'] is None)['sensor_identity_basis']=='unreported'
    _,html=report_service.download(report['id'],'html')
    assert b'Reported sensor' in html and b'sensor-a' in html and b'mirror1' in html and b'Not recorded' in html


def test_invalid_producer_scope_does_not_hide_remaining_report_flows(report_service):
    base=dict(source_id='1',first_seen=utc(report_service.clock()-120),byte_basis='ip_bytes',sent_bytes=100,received_bytes=200)
    add(report_service,'flows',dict(base,sensor_name=['invalid']),source='suricata-eve')
    add(report_service,'flows',dict(base,sensor_name='sensor-a'),source='suricata-eve')
    report=make(report_service)
    assert len(report['flow_sources'])==1 and report['flow_sources'][0]['sensor_name']=='sensor-a'
    assert any('invalid producer identity labels' in gap for gap in report['coverage']['gaps'])


def test_report_producer_group_bound_remains_explicit(report_service,monkeypatch):
    import megalodon.reporting as reporting
    monkeypatch.setattr(reporting,'MAX_KEYS',2)
    base=dict(source_id='1',first_seen=utc(report_service.clock()-120),byte_basis='ip_bytes',sent_bytes=100,received_bytes=200)
    for name in ('sensor-a','sensor-b','sensor-c'):
        add(report_service,'flows',dict(base,sensor_name=name),source='suricata-eve')
    report=make(report_service)
    assert len(report['flow_sources'])==2 and report['coverage']['flow_totals_truncated']
    assert any('producer/interface groups' in gap for gap in report['coverage']['gaps'])


def test_findings_html_and_csv_are_inert_and_paginated(report_service):
    for _n in range(3):
        add(report_service,'findings',dict(signature='<script>alert(1)</script>',severity='=2+2',src_ip='192.0.2.1',dst_ip='198.51.100.1'))
    value=make(report_service)
    _mime,html=report_service.download(value['id'],'html')
    assert '<script>' not in html.decode()
    assert '&lt;script&gt;' in html.decode()
    assert 'http://' not in html.decode() and 'https://' not in html.decode()
    _mime,csv=report_service.download(value['id'],'csv')
    assert "'=2+2" in csv.decode()
    page=report_service.findings(value['id'],offset=1,limit=1)
    assert page['total']==3 and len(page['records'])==1 and page['truncated']
    assert value['findings'][0]['evidence_reference'].count(':')==1


def test_resource_sample_formats_match_host_sampler(report_service):
    add(report_service,'resources',dict(system={'cpu_percent':10},suite={'cpu_percent':2,'memory_percent':3},network={'interfaces':[{'name':'eth0','rx_bps':125000,'tx_bps':250000}]}))
    value=make(report_service)
    sample=value['resources'][0]
    assert sample['suite_cpu_percent']==2
    assert sample['interfaces']['eth0']['receive_bytes_per_second']==125000
    assert sample['interfaces']['eth0']['send_bytes_per_second']==250000
    assert 'eth0' in report_service.download(value['id'],'html')[1].decode()


@pytest.mark.parametrize('scenario', ['small_boundary', 'isolated_spike', 'varied_samples'])
def test_report_resource_means_do_not_accumulate_compaction_rounding(report_service, scenario):
    if scenario == 'small_boundary':
        values = [.001] + [0] * 16 + [.001] * 16
    elif scenario == 'isolated_spike':
        values = [1] + [0] * 9999
    else:
        rng = random.Random(20261111)
        values = [rng.randrange(100001) / 1000 for _ in range(10000)]
    expected = round(math.fsum(values) / len(values), 3)
    for offset in range(0, len(values), 256):
        report_service.evidence.append_records('resources', [dict(
            observed_at=utc(report_service.clock() - 60), source='synthetic-cpu',
            data=dict(system={'cpu_percent': value},
                      suite={'cpu_percent': value, 'memory_percent': value}))
            for value in values[offset:offset + 256]])
    report = make(report_service)
    assert report['summary']['resource_samples'] == len(values)
    sample, = report['resources']
    assert sample['samples'] == len(values)
    for metric in ('system_cpu_percent', 'suite_cpu_percent', 'suite_memory_percent'):
        assert sample[metric] == expected
        assert sample['metric_samples'][metric] == len(values)
    assert set(sample) == {'bin', 'samples', 'system_cpu_percent', 'suite_cpu_percent',
                           'suite_memory_percent', 'interfaces', 'metric_samples'}


def test_per_device_topology_rows_form_the_latest_bounded_map(report_service,tmp_path,monkeypatch):
    from types import SimpleNamespace
    import megalodon.network_topology as topology
    addresses=[dict(ifname='eth0',address='02:00:00:00:00:01',addr_info=[dict(local='192.168.2.10',prefixlen=24)])]
    neighbors=[dict(dev='eth0',dst=f'192.168.2.{n}',state=['REACHABLE']) for n in (20,21,22,23,24,99)]
    def run(argv,limit,timeout,cancel):
        return json.dumps(addresses if 'address' in argv else neighbors if 'neigh' in argv else []).encode(),0
    home=tmp_path/'network';home.mkdir(mode=0o700)
    network=topology.NetworkTopology(SimpleNamespace(live_snapshot=lambda:dict(capture={},connections=[],totals={})),SimpleNamespace(snapshot=lambda:{}),
                                     home=home,run=run,evidence=report_service.evidence)
    try:
        for age in (600,120):  # An earlier pass's departed device stays out of the latest map.
            monkeypatch.setattr(topology,'_now',lambda age=age:utc(report_service.clock()-age))
            network._refresh_passive();network._persist_observations()
            neighbors.pop()
    finally:network.close()
    expected=['192.168.2.10']+[f'192.168.2.{n}' for n in range(20,25)]
    value=make(report_service)
    assert value['summary']['network_samples']==13
    assert value['network']['observed_at']==utc(report_service.clock()-120)
    assert [n['ip'] for n in value['network']['data']['nodes']]==expected
    assert not any('topology snapshot was unavailable' in g for g in value['coverage']['gaps'])
    assert value['coverage']['aggregation_complete']
    html=report_service.download(value['id'],'html')[1].decode()
    section=html[html.index('Latest retained network map'):]
    assert 'No retained topology nodes.' not in section
    assert all(ip in section for ip in expected[1:]) and '192.168.2.99' not in html
    assert json.loads(report_service.download(value['id'],'json')[1])['network']['data']['nodes'][1]['ip']=='192.168.2.20'
    monkeypatch.setattr('megalodon.reporting.MAX_NETWORK_NODES',3)
    value=make(report_service)
    assert [n['ip'] for n in value['network']['data']['nodes']]==expected[:3]
    assert any('network map is limited to 3 devices' in g for g in value['coverage']['gaps'])
    assert not value['coverage']['aggregation_complete']


def test_partial_or_unverifiable_device_pass_is_disclosed(report_service):
    # A pass is written in 200-device batches; an interrupted write or
    # retention can leave part of it, which must not read as the whole map.
    def device(n,count,age=120):
        node=dict(id=f'ip-192.168.2.{n}',ip=f'192.168.2.{n}',name=f'Device {n}',interface='eth0',role='device')
        data=dict(node=node,window_seconds=60)
        if count is not None:data['pass_devices']=count
        add(report_service,'network',data,source='network-device-observation',age=age)
    for n in (20,21):device(n,3)
    value=make(report_service)
    assert [n['ip'] for n in value['network']['data']['nodes']]==['192.168.2.20','192.168.2.21']
    assert any('partial: 1 of 3 devices could not be found' in g for g in value['coverage']['gaps'])
    assert not value['coverage']['aggregation_complete']
    device(22,3)
    value=make(report_service)
    assert not any('network observation' in g for g in value['coverage']['gaps'])
    assert value['coverage']['aggregation_complete']
    # Rows without a pass count (or with disagreeing counts) cannot be verified.
    for n,count in ((30,None),(31,None)):device(n,count,age=60)
    value=make(report_service)
    assert [n['ip'] for n in value['network']['data']['nodes']]==['192.168.2.30','192.168.2.31']
    assert any('includes every device could not be verified' in g for g in value['coverage']['gaps'])
    assert not value['coverage']['aggregation_complete']


def test_legacy_topology_snapshot_rows_still_render(report_service):
    add(report_service,'network',dict(nodes=[dict(id='ip-legacy',ip='192.168.5.5',name='Legacy printer',interface='eth0',role='device')],edges=[]),source='network-topology',age=300)
    value=make(report_service)
    assert value['network']['data']['nodes'][0]['name']=='Legacy printer'
    assert 'Legacy printer' in report_service.download(value['id'],'html')[1].decode()


def test_report_integrity_and_source_expiry(report_service):
    add(report_service,'network',{'nodes':[]},age=86400)
    value=make(report_service)
    report_service.test_clock[0]+=14*86400
    with pytest.raises(ValueError,match='expired'):report_service.report(value['id'])


def test_partial_report_work_limit(report_service,monkeypatch):
    add(report_service,'network',{'nodes':[]})
    monkeypatch.setattr('megalodon.reporting.MAX_RECORDS',0)
    value=make(report_service)
    assert any('work limit' in x for x in value['coverage']['gaps'])


def test_cancel_preserves_ready_reports_and_single_job(report_service,monkeypatch):
    saved=make(report_service)
    def held(*args):
        while not report_service.cancel_event.wait(.01):pass
        report_service._check()
    monkeypatch.setattr(report_service,'_aggregate',held)
    request={'start':utc(report_service.clock()-120),'end':utc(report_service.clock())}
    first=report_service.create(request)
    assert report_service.create(request)['id']==first['id']
    with pytest.raises(ValueError,match='already'):report_service.create({})
    report_service.cancel()
    # A request after the cancel is refused, not folded into the cancelled job.
    with pytest.raises(ValueError,match='already'):report_service.create(request)
    report_service.worker.join(3)
    assert report_service.job['state']=='cancelled'
    assert report_service.report(saved['id'])['id']==saved['id']


def test_daily_catchup_is_once_and_survives_restart(report_service):
    add(report_service,'network',{'nodes':[]},age=4*3600)
    report_service.tick();report_service.worker.join(20)
    assert report_service.job['state']=='ready'
    identifier=report_service.job['report_id']
    report_service.tick()
    assert report_service.job['report_id']==identifier
    new=ReportService(report_service.evidence,zone=report_service.zone)
    new.tick()
    assert new.job['state']=='idle'
    assert new.settings['completed_slot']==report_service.settings['completed_slot']
    new.close()


def test_completion_checkpoint_recovers_settings_write_failure(report_service,monkeypatch):
    # Manifest+checkpoint precede the operational settings rename.
    original=report_service._save_settings
    attempts=[0]
    def fail_completion():
        attempts[0]+=1
        if attempts[0]>2:raise OSError('interrupted rename')
        return original()
    monkeypatch.setattr(report_service,'_save_settings',fail_completion)
    report_service.tick();report_service.worker.join(20)
    assert len(report_service.manifests())==1
    new=ReportService(report_service.evidence,zone=report_service.zone)
    new.tick()
    assert new.job['state']=='idle'
    new.close()


@pytest.mark.parametrize('day,expected',[
    ('2026-03-08T08:45:00+00:00','2026-03-08T08:30:00+00:00'),
    ('2026-11-01T09:00:00+00:00','2026-11-01T08:30:00+00:00'),
])
def test_dst_nonexistent_or_standard_slot(day,expected):
    schedule=dict(enabled=True,time='02:30',frequency='daily',weekday=0)
    _identity,stamp=latest_slot(schedule,datetime.fromisoformat(day).timestamp(),ZoneInfo('America/Chicago'))
    assert stamp==datetime.fromisoformat(expected).timestamp()


def test_dst_repeated_hour_uses_first_fold():
    schedule=dict(enabled=True,time='01:30',frequency='daily',weekday=0)
    zone=ZoneInfo('America/Chicago')
    first=latest_slot(schedule,datetime(2026,11,1,6,45,tzinfo=timezone.utc).timestamp(),zone)
    repeated=latest_slot(schedule,datetime(2026,11,1,7,45,tzinfo=timezone.utc).timestamp(),zone)
    assert first==repeated


@pytest.mark.parametrize('frequency,first,second',[
    ('daily',(2026,10,31),(2026,11,1)),   # fall back: the slots are 25 hours apart
    ('daily',(2027,3,13),(2027,3,14)),    # spring forward: 23 hours apart
    ('weekly',(2026,10,26),(2026,11,2)),  # a week containing the fall-back change
])
def test_consecutive_scheduled_reports_meet_across_dst(report_service,frequency,first,second):
    zone=ZoneInfo('America/Chicago')
    report_service.configure(dict(enabled=True,time='09:00',frequency=frequency,weekday=0))
    ranges=[]
    for day in (first,second):
        report_service.test_clock[0]=datetime(*day,9,5,tzinfo=zone).timestamp()
        report_service.tick();report_service.worker.join(20)
        assert report_service.job['state']=='ready', report_service.job
        saved = report_service.report(report_service.job['report_id'])
        assert saved['report_history']['daily'] is (frequency == 'daily')
        ranges.append((report_service.job['start'],report_service.job['end']))
    assert ranges[1][0]==ranges[0][1]
    assert datetime.fromisoformat(ranges[1][0].replace('Z','+00:00')).astimezone(zone).hour==9


def test_weekly_and_clock_backwards_do_not_duplicate(report_service):
    report_service.configure(dict(enabled=True,time='09:00',frequency='weekly',weekday=0))
    report_service.tick();report_service.worker.join(20)
    saved=report_service.settings['completed_slot']
    report_service.test_clock[0]-=7*86400
    report_service.tick()
    assert report_service.settings['completed_slot']==saved


def test_new_report_survives_expiry_of_an_older_report_saved_beside_it(report_service):
    from uuid import uuid4
    manager=report_service.evidence
    now=manager.clock();day=86400
    old,new=uuid4().hex,uuid4().hex
    report_service._run(old,now-13.5*day,now-13*day,None)
    report_service._run(new,now-3600,now,None)
    assert report_service.report(new)['id']==new
    report_service.test_clock[0]+=0.6*day
    manager.monotonic=lambda:report_service.test_clock[0]
    for key,entry in list(manager._generic.items()):
        manager._seal(entry);manager._generic.pop(key)
    manager._ensure_space()
    with pytest.raises(ValueError):report_service.report(old)
    # The recent report's own sources keep it for about 13 more days.
    assert report_service.report(new)['id']==new


@pytest.mark.parametrize('value',[{}, {'enabled':1,'time':'09:00','frequency':'daily'}, {'enabled':True,'time':'25:00','frequency':'daily'}, {'enabled':True,'time':'09:00','frequency':'hourly'}, {'enabled':True,'time':'09:00','frequency':'weekly','weekday':True}, {'enabled':True,'time':'09:00','frequency':[]}, {'enabled':True,'time':'09:00','frequency':{}}])
def test_schedule_validation(value):
    with pytest.raises(ValueError):schedule_value(value)


def test_schedule_change_syncs_file_and_directory(report_service,monkeypatch):
    import os
    import stat
    seen=[];original=os.fsync
    def sync(descriptor):
        seen.append(stat.S_ISDIR(os.fstat(descriptor).st_mode))
        original(descriptor)
    monkeypatch.setattr('megalodon.reporting.os.fsync',sync)
    report_service.configure(dict(enabled=False,time='09:00',frequency='daily',weekday=0))
    assert seen==[False,True]


@pytest.mark.parametrize('identifier',['../catalog.json','a'*31,'A'*32, '%2e%2e',None])
def test_download_identifiers_are_not_paths(report_service,identifier):
    with pytest.raises(ValueError):report_service.report(identifier)


def test_report_uses_exact_chunk_references_and_marks_eviction(report_service):
    value=make(report_service)
    manifest=report_service._manifest_values()[0]
    assert manifest['references'] and manifest['references'][0]['first']>0
    # Remove a referenced chunk's identity from the catalog without touching a
    # user source; the same condition occurs after oldest-first expiry.
    identity=manifest['references'][0]['segment']
    assert report_service.report(value['id'])['id']==value['id']
    # Preserve the manifest but simulate a missing chunk row.
    entry=next(e for e in report_service.evidence._catalog['entries'] if e['id']==identity)
    with report_service.evidence.lock, report_service.evidence._db(entry,write=True) as db:
        db.execute('DELETE FROM records WHERE id=?',(manifest['references'][0]['first'],));db.commit()
    with pytest.raises(ValueError,match='incomplete'):report_service.report(value['id'])


def test_resource_means_preserve_missing_sample_weights():
    a=_resource_mean([{'system':{'cpu_percent':10}},{'system':{'cpu_percent':None}}])
    b=_resource_mean([a,{'system':{'cpu_percent':20}}])
    assert b['system_cpu_percent']==15
    assert b['metric_samples']['system_cpu_percent']==2


@pytest.mark.parametrize('value',[' =1+2','\ufeff@SUM(A1)','\x00text','\ttext','\n=1',' -2'])
def test_csv_formula_guard_handles_prefixes(value):
    assert _csv_safe(value).startswith("'")


def test_csv_preserves_zero():
    assert _csv_safe(0)=='0'


def test_readable_chart_labels_units_times_empty_states(report_service):
    add(report_service,'resources',dict(system={'cpu_percent':10},suite={'cpu_percent':2,'memory_percent':3},network={'interfaces':[{'name':'eth0','rx_bps':125000,'tx_bps':250000}]}))
    value=make(report_service)
    html=report_service.download(value['id'],'html')[1].decode()
    assert 'Peak interval receive: 1 Mbps' in html
    assert 'Mbps · average of retained samples' in html
    assert '14 days · 20.0 GiB maximum · detailed packet metadata' in html
    assert 'Sep 30, 2026' in html and 'CDT' in html
    assert 'No packet records were returned for this time range' in html
    assert 'No connection summaries were retained' in html
    assert '<th scope="col">Interval begins</th>' in html
    assert "{'profile':" not in html
    assert report_service.manifests()[0]['state']=='ready'
    assert value['coverage']['partial'] and value['coverage']['aggregation_complete']


def test_core_findings_and_action_links_remain_qualified(report_service):
    from megalodon.models import DetectionResult,ActionRecord
    manager=report_service.evidence;writer=manager.packet_writer();run=writer.start_ingestion_run('jsonl')
    stamp=datetime.fromtimestamp(report_service.clock()-60,timezone.utc)
    packet=PacketEvent(stamp,'192.0.2.1','198.51.100.1','TCP',40000,443,byte_count=100)
    finding=DetectionResult(stamp,'TEST','HIGH',packet.src_ip,packet.dst_ip,'Synthetic high finding')
    action=ActionRecord(stamp,'ALERT',packet.src_ip,'not_attempted','Synthetic observation')
    writer.record_event_bundle(packet,[finding],[action],run_id=run)
    writer.finish_ingestion_run(run,'source_exhausted');writer.close()
    value=make(report_service)
    assert value['summary']['finding_count']==1
    assert value['summary']['response_count']==1
    assert value['findings'][0]['id'].count(':')==2
    assert value['responses'][0]['state']=='not_attempted'
    html=report_service.download(value['id'],'html')[1].decode()
    assert '1 high-priority finding needs review' in html
    assert 'MEGALODON / HIGH' in html
    assert 'Packet records per interval' in html


@pytest.mark.parametrize('recorded,truncated',((3,False),(5,True)))
def test_response_total_is_uncapped_and_dropped_detail_is_partial(report_service,monkeypatch,recorded,truncated):
    import megalodon.reporting as reporting
    monkeypatch.setattr(reporting,'MAX_FINDINGS',3)
    receipts=[f'r{i}' for i in range(recorded)]+['r0']  # A repeated receipt counts once.
    report_service.evidence.append_records('audit',[dict(observed_at=utc(report_service.clock()-60),source='companion',
        data=dict(state='succeeded',receipt_id=receipt,action='block')) for receipt in receipts])
    value=make(report_service)
    manifest=next(m for m in report_service.manifests() if m['id']==value['id'])
    assert value['summary']['response_count']==recorded
    assert len(value['responses'])==3
    assert any(g.startswith('Response detail') for g in value['coverage']['gaps']) is truncated
    assert value['coverage']['aggregation_complete'] is not truncated
    assert manifest['state']==('incomplete' if truncated else 'ready')
    assert value['coverage']['response_details_truncated'] is truncated


def test_grouping_limit_is_disclosed_and_marks_report_partial(report_service,monkeypatch):
    import megalodon.reporting as reporting
    monkeypatch.setattr(reporting,'MAX_KEYS',4)
    writer=report_service.evidence.packet_writer();run=writer.start_ingestion_run('jsonl')
    early=datetime.fromtimestamp(report_service.clock()-3600,timezone.utc)
    for n in range(5):  # One-off peers fill the grouping table first.
        writer.record_event_bundle(PacketEvent(early,f'10.0.0.{n}','192.0.2.1','UDP',40000,53,byte_count=60),[],[],run_id=run)
    late=datetime.fromtimestamp(report_service.clock()-60,timezone.utc)
    for _ in range(20):
        writer.record_event_bundle(PacketEvent(late,'203.0.113.99','192.0.2.1','TCP',40000,443,byte_count=1500),[],[],run_id=run)
    writer.finish_ingestion_run(run,'source_exhausted');writer.close()
    value=make(report_service)
    manifest=next(m for m in report_service.manifests() if m['id']==value['id'])
    assert '203.0.113.99' not in value['endpoints']
    assert value['endpoints']['Other / grouping limit']==22  # Two later peers, then 20 packets.
    assert any("combined in 'Other / grouping limit'" in g for g in value['coverage']['gaps'])
    assert value['coverage']['aggregation_complete'] is False
    assert manifest['state']=='incomplete'
    assert value['coverage']['grouping_limited'] is True


def test_grouping_overflow_bucket_survives_the_leading_endpoint_cut(report_service,monkeypatch):
    import megalodon.reporting as reporting
    monkeypatch.setattr(reporting,'MAX_KEYS',40)
    writer=report_service.evidence.packet_writer();run=writer.start_ingestion_run('jsonl')
    stamp=datetime.fromtimestamp(report_service.clock()-600,timezone.utc)
    for n in range(39):  # 39 sources plus one destination fill the table; each outranks the overflow.
        for _ in range(3):
            writer.record_event_bundle(PacketEvent(stamp,f'10.0.1.{n}','192.0.2.1','UDP',40000,53,byte_count=60),[],[],run_id=run)
    writer.record_event_bundle(PacketEvent(stamp,'203.0.113.7','192.0.2.1','UDP',40000,53,byte_count=60),[],[],run_id=run)
    writer.finish_ingestion_run(run,'source_exhausted');writer.close()
    value=make(report_service)
    assert value['endpoints']['Other / grouping limit']==1
    assert len(value['endpoints'])==31  # the 30 leaders plus the disclosed overflow bucket
    assert any("combined in 'Other / grouping limit'" in g for g in value['coverage']['gaps'])


def test_mobile_and_print_chart_labels_keep_intrinsic_size(report_service):
    from megalodon.reporting import REPORT_CSS
    html=report_service.download(make(report_service)['id'],'html')[1].decode()
    assert '.chart-scroll .chart{min-width:640px}' in REPORT_CSS
    assert '.chart-scroll .chart,.chart-scroll .topology-chart{min-width:0;height:auto}' in REPORT_CSS
    assert 'height:160px' not in REPORT_CSS and 'height:150px' not in REPORT_CSS
    assert 'tabindex="0" role="region" aria-label="Report chart' not in html  # Empty charts remain plain messages.


def test_embedded_and_downloaded_briefings_share_one_stylesheet(report_service):
    from megalodon.reporting import REPORT_CSS

    document = report_service.download(make(report_service)['id'], 'html')[1].decode()
    # The sandboxed dashboard replaces inline styles with /assets/report.css.
    assert 'Daily executive briefing' in document
    assert '.rh-track' in REPORT_CSS
    assert document.count('<style>') == 1
    assert f'<style>{REPORT_CSS}</style>' in document


def test_operator_cancellation_skips_only_that_scheduled_occurrence(report_service,monkeypatch):
    def held(*args):
        while not report_service.cancel_event.wait(.01):pass
        report_service._check()
    monkeypatch.setattr(report_service,'_aggregate',held)
    report_service.tick();report_service.cancel();report_service.worker.join(3)
    identity=report_service.job['id'];report_service.test_clock[0]+=600
    report_service.tick()
    assert report_service.job['id']==identity and report_service.job['state']=='cancelled'


def test_pattern_report_escapes_text_and_expires_with_dependencies(report_service):
    from types import SimpleNamespace
    from megalodon.security_patterns import candidate
    add(report_service,'flows',dict(src_ip='192.0.2.1',dst_ip='198.51.100.1'))
    segment=next(e['id'] for e in report_service.evidence._catalog['entries'] if e['category']=='flows')
    review=candidate('REGULAR_INTERVAL',('192.0.2.1','fixture0','zeek','flow'),report_service.clock()-60,report_service.clock()-1,
                     {'label':'<script>alert(1)</script>'},[segment+':1'],[segment])
    review['analysis']=dict(explanation='<img src=x onerror=alert(1)>',references=[],alternative='Scheduled backup',missing='Full visibility')
    report_service.intelligence=SimpleNamespace(report_context=lambda *a:dict(reviews=[review],dependencies=[segment],coverage='Synthetic fixture',truncated=False))
    value=make(report_service)
    raw=report_service.download(value['id'],'html')[1].decode()
    assert '<img src=x' not in raw and '&lt;img' in raw and '&lt;script&gt;' in raw
    assert 'What happened' in raw and 'What you can do' in raw
    manifest=next(v for v in report_service.evidence.history(category='reports')['records'] if v['source']=='report-manifest')
    report_service.evidence.save_case([manifest['id']])
    with report_service.evidence.lock:
        next(e for e in report_service.evidence._catalog['entries'] if e['id']==segment)['state']='needs_review'
    assert report_service.manifests()[0]['state']=='expired'
    assert not report_service.evidence.history(category='cases')['records']
    with pytest.raises(ValueError,match='expired'):report_service.report(value['id'])


def test_executive_history_is_source_bounded_and_legacy_reports_still_open(report_service):
    from megalodon.reporting import render_html
    from megalodon.managed_receipts import ManagedReceipts

    end = report_service.clock()
    for source, category in [('suricata-eve', 'flows'), ('suricata-eve', 'findings'),
                             ('zeek-conn', 'flows'), ('zeek-sample', 'flows'),
                             ('zeek-sample', 'findings'), ('unknown', 'flows')]:
        add(report_service, category, dict(source_id='one', first_seen=utc(end-86400)),
            source=source, age=86400)
    add(report_service, 'findings', {}, source='suricata-eve', age=0)
    for channel in ('qwen', 'defense'):
        ledger = ManagedReceipts(report_service.evidence, channel)
        ledger.append('example', dict(state='not_attempted'))
        ledger.append('example', dict(state='failed'))
    report_service.test_clock[0] += 1
    value = make(report_service, start=end-86400, end=end+1)
    history = value['report_history']
    assert not history['daily']
    assert sum(history['rows']) == value['coverage']['matched_records']
    assert all(len(row) == 48 and row[0] == 1 for row in history['channels'].values())
    assert history['channels']['Zeek samples'][-1] == 0
    document = render_html(value)
    assert 'Executive briefing' in document and 'Daily executive briefing' not in document
    assert '1/48 · longest gap 47' in document
    assert 'AI tool history' in document and '1 recorded' in document
    assert 'Saved Qwen outcomes</dt><dd>1</dd>' in document
    assert '<script' not in document
    assert 'report_history' not in report_service.manifests()[0]
    del value['report_history']
    legacy = render_html(value)
    assert 'Executive briefing' not in legacy and 'Traffic over time' in legacy


def test_app_trends_count_known_readings_before_compaction(report_service):
    def sample(cpu, rss, *, coverage='complete', key='core', processes=1):
        app = dict(id=key, name='untrusted name', cpu_percent=cpu, rss_bytes=rss, process_count=processes)
        add(report_service, 'resources', dict(apps=[app], coverage={'processes': coverage}),
            source='local host counters')

    for _ in range(33):
        sample(0, None)
    sample(34, 0)
    sample(None, 2048)
    sample(True, -1)
    sample(100, 500, processes=0)
    sample(100, 500, coverage='partial')
    sample(100, 500, key='unknown')
    value = make(report_service)
    history = value['report_history']
    assert history['daily'] and history['excluded_app_samples'] == 2
    assert set(history['apps']) == {'core'}
    assert history['apps']['core']['cpu_percent'] == [None]*47 + [1.0]
    assert history['apps']['core']['rss_bytes'] == [None]*47 + [1024.0]
    document = report_service.download(value['id'], 'html')[1].decode()
    assert 'Daily executive briefing' in document and 'untrusted name' not in document
    assert '1/48 · peak 1.0 KiB' in document and '1/48 · peak 1%' in document


def test_storage_trends_do_not_bridge_missing_or_out_of_range_samples():
    from megalodon.report_history import _growth

    samples = [[0, 2], [60, 100], [120, 101], [1800, 120], [1860, 90],
               [3600, 0], [3750, 3], [3810, 4], [5400, 7], [5460, 7],
               [86399, 1], [86400, 80]]
    trend = _growth(samples, 0, 86400, 60)
    assert trend == [1, -30, None, 0] + [None]*44
    assert _growth(samples, 0, 86400, None) == [None]*48
    assert _growth(samples[::-1], 0, 86400, 0) == [None]*48
    assert _growth([[0, True], [60, 1]], 0, 86400, 0) == [None]*48


def test_sensor_overview_counts_channels_once_and_locates_first_tied_gap():
    from megalodon.report_history import CHANNELS, _sensors

    channels = {name: [0] * 48 for name in CHANNELS.values()}
    channels['Suricata flows'] = [900] * 48
    channels['Suricata flows'][3:5] = [0, 0]
    channels['Suricata flows'][46:] = [0, 0]
    channels['Zeek samples'][1] = 1
    channels['Suricata alerts'][1] = 10
    channels['Zeek connections'][1] = 2
    document = _sensors({'channels': channels}, lambda i: f'<T{i}>')
    assert 'At least one</dt><dd>44<small> / 48' in document
    assert 'Two or more</dt><dd>1<small> / 48' in document
    assert 'No rows</dt><dd>4<small> / 48' in document
    assert 'Longest gap (first tie) · 2 intervals · &lt;T3&gt; → &lt;T5&gt;' in document
    assert '<T3>' not in document
    assert document.count('4 of 4 channels') == 1
    assert document.count('1 of 4 channels') == 43
    assert document.count('0 of 4 channels') == 4


def test_sensor_overview_empty_full_and_terminal_gap():
    from megalodon.report_history import CHANNELS, _overlap

    channels = {name: [0] * 48 for name in CHANNELS.values()}
    summary, _ = _overlap(channels, str)
    assert 'Longest gap · 48 intervals · 0 → 48' in summary
    channels['Zeek samples'] = [1] * 48
    summary, track = _overlap(channels, str)
    assert 'At least one channel returned rows in each interval.' in summary
    assert 'Two or more</dt><dd>0<' in summary
    assert 'Scale · 0 to 4' in track
    channels['Zeek samples'][-1] = 0
    assert 'Longest gap · 1 interval · 47 → 48' in _overlap(channels, str)[0]
