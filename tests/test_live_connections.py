from dataclasses import replace
from datetime import datetime, timezone
from ipaddress import ip_address
from types import SimpleNamespace

import pytest

from megalodon.background_monitor import BackgroundMonitor
from megalodon.live_connections import LiveConnections, MAX_CONNECTIONS, MAX_TRACKED
from megalodon.models import PacketEvent
from megalodon.offline_locations import OfflineLocations


LOCATION=dict(latitude=38.9137,longitude=-94.6712,label='Approximate test region',country='US',accuracy_radius_km=None,source='DB-IP City Lite',approximate=True)


class Geo:
    def snapshot(self):
        return {'anchor':dict(LOCATION)}
    def lookup(self, address):
        return dict(LOCATION) if ip_address(address).is_global else None
    def refresh(self):
        pass


def packet(src='10.0.0.3',dst='8.8.8.8',sport=40000,dport=443,flags=frozenset(),size=100):
    return PacketEvent(datetime.now(timezone.utc),src,dst,'TCP',sport,dport,tcp_flags=flags,byte_count=size)


def snapshot(cache,state='running'):
    return cache.snapshot({'state':state},{'enabled':True})


@pytest.mark.parametrize(('name', 'label'), [
    ('www.facebook.com', 'Facebook'), ('API.GitHub.COM.', 'GitHub'),
    ('google.com', 'Google'), ('login.microsoft.com', 'Microsoft'),
    ('chatgpt.com', 'ChatGPT'), ('chat.openai.com', 'ChatGPT'),
    ('claude.ai', 'Claude'), ('registry.ollama.com', 'Ollama'),
    ('api.openai.com', 'OpenAI'), ('api.anthropic.com', 'Anthropic'),
])
def test_outbound_tls_projects_only_the_service_label(name, label):
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    event = replace(packet(), tls_sni=name)
    cache.observe(event)
    row = snapshot(cache)['connections'][0]
    assert row['service_hint'] == label
    assert event.tls_sni not in repr(cache._flows) and event.tls_sni not in repr(row)
    assert '_service' not in row


@pytest.mark.parametrize('fields', [
    dict(tls_sni='notgithub.com'), dict(tls_sni='github.com.example'),
    dict(tls_sni='tenant.github.io'), dict(dst_port=11434),
    dict(protocol='UDP', dst_port=53, dns_query_name='google.com'),
    dict(tls_sni='github.com', src_ip='8.8.8.8', dst_ip='10.0.0.3'),
    dict(tls_sni='github.com', src_ip='10.0.0.4'),
    dict(tls_sni='github.com', dst_ip='10.0.0.3'),
    dict(tls_sni='github.com', src_port=None),
    dict(tls_sni='github.com', protocol='SCTP'),
])
def test_no_service_hint_without_unambiguous_outbound_tls(fields):
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    cache.observe(replace(packet(), **fields))
    assert 'service_hint' not in snapshot(cache)['connections'][0]


def test_labels_follow_the_tuple_across_replies_without_naming_a_shared_ip():
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    cache.observe(replace(packet(), tls_sni='github.com'))
    cache.observe(packet('8.8.8.8', '10.0.0.3', 443, 40000))
    cache.observe(packet(sport=40001))
    cache.observe(replace(packet(), protocol='UDP', tls_sni='chatgpt.com'))
    hints = {(r['protocol'], r['a']['port']): r.get('service_hint') for r in snapshot(cache)['connections']}
    assert hints == {('TCP', 40000): 'GitHub', ('TCP', 40001): None, ('UDP', 40000): 'ChatGPT'}


@pytest.mark.parametrize('other', ['google.com', 'unknown.example'])
def test_conflicting_names_stay_unresolved_until_a_new_handshake(other):
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    for name in ('github.com', other, 'github.com'):
        cache.observe(replace(packet(), tls_sni=name))
    assert 'service_hint' not in snapshot(cache)['connections'][0]
    cache.observe(packet(flags={'SYN'}))
    cache.observe(replace(packet(), tls_sni='google.com'))
    assert snapshot(cache)['connections'][0]['service_hint'] == 'Google'


def test_unnamed_client_hello_on_a_reused_udp_tuple_drops_the_hint():
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    event = replace(packet(), protocol='UDP')
    cache.observe(replace(event, tls_sni='github.com'))
    cache.observe(event)
    assert snapshot(cache)['connections'][0]['service_hint'] == 'GitHub'
    cache.observe(replace(event, tls_ja3='a' * 32))
    assert 'service_hint' not in snapshot(cache)['connections'][0]


@pytest.mark.parametrize('inbound', [False, True])
def test_bare_syn_clears_previous_service_even_if_close_was_missed(inbound):
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    cache.observe(replace(packet(), tls_sni='google.com'))
    syn = packet('8.8.8.8', '10.0.0.3', 443, 40000) if inbound else packet()
    cache.observe(replace(syn, tcp_flags={'SYN'}))
    assert 'service_hint' not in snapshot(cache)['connections'][0]


def test_summary_application_metadata_cannot_supply_a_service_hint():
    cache = LiveConnections(Geo())
    cache._local = {'10.0.0.3'}
    stamp = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    cache.observe_summary(dict(source='suricata-eve', data=dict(
        source_id='1', first_seen=stamp, last_seen=stamp, app_proto='GitHub',
        src_ip='10.0.0.3', dst_ip='8.8.8.8', src_port=40000, dst_port=443, protocol='TCP',
        sent_bytes=100, received_bytes=0, sent_packets=1, received_packets=0)))
    assert 'service_hint' not in snapshot(cache)['connections'][0]


def test_directions_come_from_observed_packets_and_exact_local_addresses():
    clock=[0]
    cache=LiveConnections(Geo(),clock=lambda:clock[0])
    cache._local={'10.0.0.3'}
    cache.observe(packet())
    row=snapshot(cache)['connections'][0]
    assert row['a']['local'] and row['a']['location']['latitude']==38.9137
    assert row['a']['location_role']=='local_exit_anchor'
    assert row['b']['location_role']=='observed_network_endpoint'
    assert row['a_to_b']['packets']==1 and row['b_to_a']['packets']==0
    cache.observe(packet('8.8.8.8','10.0.0.3',443,40000,size=60))
    data=snapshot(cache)
    assert len(data['connections'])==1
    row=data['connections'][0]
    assert row['b_to_a']['packets']==1 and row['b_to_a']['bytes']==60
    assert data['totals']['bytes']==160
    cache.observe(packet('10.0.0.4','8.8.4.4'))
    other=snapshot(cache)['connections'][1]
    assert not other['a']['local'] and other['a']['location'] is None


def test_idle_closed_and_stopped_flows_do_not_claim_activity():
    clock=[0]
    cache=LiveConnections(Geo(),clock=lambda:clock[0])
    cache.observe(packet())
    assert snapshot(cache)['totals']['active']==1
    assert snapshot(cache,'stopped')['totals']['active']==0
    assert not snapshot(cache,'failed')['connections'][0]['active']
    clock[0]=16
    assert not snapshot(cache)['connections'][0]['active']
    cache.observe(packet(flags=frozenset({'RST'})))
    assert snapshot(cache)['connections'][0]['state']=='closed'
    assert snapshot(cache)['totals']['active']==0
    cache.observe(packet(flags=frozenset({'SYN'})))
    assert snapshot(cache)['connections'][0]['a_to_b']['packets']==1
    clock[0]=77
    assert snapshot(cache)['connections']==[]


def test_ipv6_reverse_packets_share_one_flow_and_unknown_peers_stay_unmapped():
    cache=LiveConnections(Geo())
    cache._local={'fd00::3'}
    cache.observe(packet('fd00::3','2606:4700:4700::1111'))
    cache.observe(packet('2606:4700:4700::1111','fd00::3',443,40000))
    data=snapshot(cache)
    assert len(data['connections'])==1
    assert data['connections'][0]['a']['ip']=='fd00::3'
    cache.observe(packet('fd00::3','fd00::4'))
    assert snapshot(cache)['totals']['unmapped']==1


def test_dual_stack_local_addresses_share_only_the_explicit_vpn_exit_anchor():
    class VpnGeo(Geo):
        def snapshot(self):
            return {'anchor':dict(LOCATION,label='Synthetic VPN exit')}
    cache=LiveConnections(VpnGeo())
    cache._local={'10.0.0.3','2001:4860:4860::8844'}
    cache.observe(packet('10.0.0.3','8.8.8.8'))
    cache.observe(packet('2001:4860:4860::8844','2606:4700:4700::1111'))
    data=snapshot(cache)
    local=[endpoint for row in data['connections'] for endpoint in (row['a'],row['b']) if endpoint['local']]
    peers=[endpoint for row in data['connections'] for endpoint in (row['a'],row['b']) if not endpoint['local']]
    assert {endpoint['location_role'] for endpoint in local}=={'local_exit_anchor'}
    assert {endpoint['location']['label'] for endpoint in local}=={'Synthetic VPN exit'}
    assert {endpoint['location_role'] for endpoint in peers}=={'observed_network_endpoint'}


def test_live_cache_and_response_are_bounded():
    clock=[0]
    cache=LiveConnections(Geo(),clock=lambda:clock[0])
    for i in range(MAX_TRACKED+50):
        clock[0]+=0.001
        cache.observe(packet(sport=2000+i))
    data=snapshot(cache)
    assert len(cache._flows)==MAX_TRACKED
    assert len(data['connections'])==MAX_CONNECTIONS
    assert data['totals']['truncated']
    import json
    assert len(json.dumps(data).encode())<256*1024


def test_long_unicode_location_names_cannot_expand_http_response_past_limit():
    class LongGeo(Geo):
        def lookup(self,address):
            return dict(LOCATION,label='🌐'*162)
    cache=LiveConnections(LongGeo())
    for i in range(MAX_CONNECTIONS):
        cache.observe(packet('1.1.1.1','8.8.8.8',sport=2000+i))
    import json
    data=snapshot(cache)
    assert len(json.dumps(data).encode())<=256*1024
    assert data['totals']['truncated']


def test_location_detail_preserves_provider_coordinates_without_five_degree_snapping():
    reader=SimpleNamespace(get=lambda ip: {'location':{'latitude':38.9137,'longitude':-94.6712},'country':{'iso_code':'US','names':{'en':'United States'}},'city':{'names':{'en':'Test city'}}})
    locations=OfflineLocations(reader)
    assert locations.detail('8.8.8.8')['latitude']==38.9137
    assert locations.detail('8.8.8.8')['accuracy_radius_km'] is None
    assert locations.detail('10.0.0.3') is None
    # The legacy history/CSV contract retains its existing coarse behavior.
    assert locations.lookup(['8.8.8.8'])['locations']['8.8.8.8']['latitude']==40


def test_background_retries_only_finite_success_and_stops_on_failure():
    class Capture:
        def __init__(self): self.state='stopped';self.starts=0
        def snapshot(self): return {'state':self.state}
        def start(self, interface): self.starts+=1; self.state='failed'
        def stop(self): self.state='stopped'
    capture=Capture()
    monitor=BackgroundMonitor(capture,Geo())
    monitor.start('eth0')
    monitor._thread.join(3)
    assert capture.starts==1
    assert monitor.snapshot()['state']=='failed'
    monitor.stop()
    assert not monitor.snapshot()['enabled']


def test_stop_during_background_warmup_cannot_later_start_capture():
    capture=SimpleNamespace(snapshot=lambda:{'state':'idle'},start=lambda iface: (_ for _ in ()).throw(AssertionError('late capture')),stop=lambda:None)
    monitor=BackgroundMonitor(capture,Geo())
    monitor.start('eth0')
    monitor.stop()
    assert not monitor._thread.is_alive()
    assert monitor.snapshot()['state']=='stopped'


def test_slow_capture_shutdown_still_stops_background_monitoring():
    def overrun():raise ValueError('Capture shutdown has not completed; check status again.')
    capture=SimpleNamespace(snapshot=lambda:{'state':'running'},start=lambda iface:None,stop=overrun)
    monitor=BackgroundMonitor(capture,Geo())
    monitor.start('eth0')
    with pytest.raises(ValueError,match='shutdown has not completed'):monitor.stop()
    assert not monitor._thread.is_alive()
    assert monitor.snapshot()['enabled'] is False and monitor.snapshot()['state']=='stopped'


def test_summary_baseline_eviction_keeps_recently_updated_long_lived_flow():
    cache=LiveConnections(Geo());cache._local={'10.0.0.3'}
    base=datetime.now(timezone.utc).replace(microsecond=0).timestamp()-10
    def update(flow,sent,second):
        stamp=datetime.fromtimestamp(base+second,timezone.utc).isoformat().replace('+00:00','Z')
        cache.observe_summary(dict(source='suricata-eve',data=dict(source_id=str(flow),first_seen='2026-01-01T00:00:00Z',last_seen=stamp,
            src_ip='10.0.0.3',dst_ip='8.8.8.8',src_port=1024+flow,dst_port=443,protocol='TCP',completed=False,byte_basis='ip',
            sent_bytes=sent,received_bytes=0,sent_packets=1,received_packets=0)))
    update(0,100,1)
    for flow in range(1,MAX_TRACKED):update(flow,1,1)
    update(0,200,2)  # the long-lived flow is now the most recently updated baseline
    update(MAX_TRACKED,1,2)  # one more identity forces an eviction
    update(0,1200,3)
    assert sum(p['sent_bytes'] for p in snapshot(cache)['timeline'])==1100


def test_bare_syn_after_fin_starts_a_new_flow_on_a_reused_tuple():
    cache=LiveConnections(Geo());cache._local={'10.0.0.3'}
    cache.observe(packet(flags=frozenset({'SYN'})))
    cache.observe(packet(size=5000))
    cache.observe(packet('8.8.8.8','10.0.0.3',443,40000,flags=frozenset({'FIN','ACK'})))
    cache.observe(packet('8.8.8.8','10.0.0.3',443,40000,flags=frozenset({'SYN','ACK'})))  # not a new connection
    assert snapshot(cache)['connections'][0]['b_to_a']['packets']==2
    cache.observe(packet(flags=frozenset({'SYN'}),size=60))
    row=snapshot(cache)['connections'][0]
    assert row['state']=='recent' and row['a_to_b']['packets']==1 and row['a_to_b']['bytes']==60 and row['b_to_a']['packets']==0
